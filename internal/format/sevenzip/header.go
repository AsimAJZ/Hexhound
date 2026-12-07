package sevenzip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeSignatureInvalid        = "sevenzip.signature_invalid"
	CodeVersionUnsupported      = "sevenzip.version_unsupported"
	CodeStartHeaderCRCMismatch  = "sevenzip.start_header_crc_mismatch"
	CodeNextHeaderBoundsInvalid = "sevenzip.next_header_bounds_invalid"
	CodeNextHeaderCRCMismatch   = "sevenzip.next_header_crc_mismatch"
	CodeTrailingData            = "sevenzip.trailing_data"
	CodePolicyNextHeaderSize    = "sevenzip.policy_next_header_size"
)

var sig7Z = []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}

// Header holds parsed metadata from the 32-byte 7z SignatureHeader.
type Header struct {
	MajorVersion        uint8
	MinorVersion        uint8
	StartHeaderCRC      uint32
	NextHeaderOffset    uint64
	NextHeaderSize      uint64
	NextHeaderCRC       uint32
	AbsNextHeaderOffset int64
}

// HeaderResult is the outcome of parsing and verifying the 7z SignatureHeader
// and trailing NextHeader envelope. CanParseNextHeader is true only when a
// non-empty, CRC-verified NextHeader is within policy bounds.
type HeaderResult struct {
	Header             Header
	Findings           []scan.Finding
	Status             scan.AnalysisStatus
	StatusReason       string
	CanParseNextHeader bool
}

// ParseHeader reads the 32-byte 7z SignatureHeader at offset 0, verifies both
// StartHeaderCRC and NextHeaderCRC, and enforces NextHeader size bounds.
func ParseHeader(ra io.ReaderAt, fileSize int64) HeaderResult {
	res := HeaderResult{
		Status: scan.StatusComplete,
	}

	if fileSize < SignatureHeaderSize {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("File is only %d byte(s); a valid 7z archive requires at least a %d-byte SignatureHeader.", fileSize, SignatureHeaderSize),
		))
		return res
	}

	var raw [SignatureHeaderSize]byte
	if err := readExactAt(ra, raw[:], 0); err != nil {
		return incompleteHeader(res, fmt.Sprintf("reading 7z SignatureHeader: %v", err))
	}

	if !bytes.Equal(raw[0:6], sig7Z) {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			"Missing 7z magic signature (expected 37 7A BC AF 27 1C at offset 0).",
		))
		return res
	}

	hdr := Header{
		MajorVersion:     raw[6],
		MinorVersion:     raw[7],
		StartHeaderCRC:   binary.LittleEndian.Uint32(raw[8:12]),
		NextHeaderOffset: binary.LittleEndian.Uint64(raw[12:20]),
		NextHeaderSize:   binary.LittleEndian.Uint64(raw[20:28]),
		NextHeaderCRC:    binary.LittleEndian.Uint32(raw[28:32]),
	}
	res.Header = hdr

	// 1. Validate 7z format major version (7z specification uses major version 0).
	if hdr.MajorVersion != 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeVersionUnsupported,
			fmt.Sprintf("Unsupported 7z archive major version %d.%d (expected major version 0).", hdr.MajorVersion, hdr.MinorVersion),
		))
		return res
	}

	// 2. Verify StartHeaderCRC (IEEE CRC-32 over bytes 12..32).
	computedStartCRC := crc32.ChecksumIEEE(raw[12:32])
	if computedStartCRC != hdr.StartHeaderCRC {
		res.Findings = append(res.Findings, specFinding(
			CodeStartHeaderCRCMismatch,
			fmt.Sprintf("7z StartHeaderCRC mismatch (header declares 0x%08X, computed 0x%08X).", hdr.StartHeaderCRC, computedStartCRC),
		))
		return res
	}

	// 3. Validate NextHeader offset and size against fileSize with overflow protection.
	absNext := uint64(SignatureHeaderSize) + hdr.NextHeaderOffset
	if absNext < uint64(SignatureHeaderSize) {
		res.Findings = append(res.Findings, specFinding(
			CodeNextHeaderBoundsInvalid,
			"7z NextHeaderOffset overflows 64-bit file offset bounds.",
		))
		return res
	}

	nextEnd := absNext + hdr.NextHeaderSize
	if nextEnd < absNext || nextEnd > uint64(fileSize) {
		res.Findings = append(res.Findings, specFinding(
			CodeNextHeaderBoundsInvalid,
			fmt.Sprintf("7z NextHeader range [offset=%d, size=%d] extends past EOF (%d bytes).", absNext, hdr.NextHeaderSize, fileSize),
		))
		return res
	}

	hdr.AbsNextHeaderOffset = int64(absNext)
	res.Header = hdr

	// 4. Flag trailing bytes appended after the end of NextHeader.
	if nextEnd < uint64(fileSize) {
		trailing := uint64(fileSize) - nextEnd
		res.Findings = append(res.Findings, specFinding(
			CodeTrailingData,
			fmt.Sprintf("Found %d trailing byte(s) after the end of the 7z NextHeader (offset %d).", trailing, nextEnd),
		))
	}

	// 5. Enforce policy cap on NextHeaderSize before streaming or allocating.
	if hdr.NextHeaderSize > MaxNextHeaderBytes {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyNextHeaderSize,
			fmt.Sprintf("7z NextHeader size (%d bytes) exceeds HexHound's %d-byte metadata inspection limit.", hdr.NextHeaderSize, MaxNextHeaderBytes),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("7z NextHeader size exceeded %d-byte policy cap", MaxNextHeaderBytes)
		return res
	}

	// 6. Verify NextHeaderCRC via bounded streaming read.
	crcOK, err := verifyNextHeaderCRC(ra, hdr.AbsNextHeaderOffset, hdr.NextHeaderSize, hdr.NextHeaderCRC)
	if err != nil {
		return incompleteHeader(res, fmt.Sprintf("verifying 7z NextHeaderCRC at offset %d: %v", hdr.AbsNextHeaderOffset, err))
	}
	if !crcOK {
		res.Findings = append(res.Findings, specFinding(
			CodeNextHeaderCRCMismatch,
			fmt.Sprintf("7z NextHeaderCRC mismatch (header declares 0x%08X).", hdr.NextHeaderCRC),
		))
		return res
	}

	// Empty archives legitimately have NextHeaderSize == 0 and NextHeaderCRC == 0.
	if hdr.NextHeaderSize == 0 {
		return res
	}

	res.CanParseNextHeader = true
	return res
}

func verifyNextHeaderCRC(ra io.ReaderAt, offset int64, size uint64, expectedCRC uint32) (bool, error) {
	h := crc32.NewIEEE()
	if size == 0 {
		return h.Sum32() == expectedCRC, nil
	}

	buf := make([]byte, crcBufSize)
	rem := size
	pos := offset

	for rem > 0 {
		chunk := uint64(len(buf))
		if chunk > rem {
			chunk = rem
		}
		if err := readExactAt(ra, buf[:chunk], pos); err != nil {
			return false, err
		}
		_, _ = h.Write(buf[:chunk])
		pos += int64(chunk)
		rem -= chunk
	}

	return h.Sum32() == expectedCRC, nil
}

func readExactAt(ra io.ReaderAt, buf []byte, off int64) error {
	if len(buf) == 0 {
		return nil
	}
	n, err := ra.ReadAt(buf, off)
	if err != nil && !(err == io.EOF && n == len(buf)) {
		return err
	}
	if n != len(buf) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func specFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleFormatSpec,
		Explanation: detail + " This is a 7z file-format specification violation, not proof that the file is malicious or merely corrupted.",
	}
}

func policyFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleHexHoundPolicy,
		Explanation: detail + " This is a HexHound security/resource-policy Indicator, not proof that the file is malicious.",
	}
}

func incompleteHeader(res HeaderResult, reason string) HeaderResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanParseNextHeader = false
	return res
}
