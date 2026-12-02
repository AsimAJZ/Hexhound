package zip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	eocdMinSize          = 22
	zip64LocatorSize     = 20
	zip64EOCDMinSize     = 56
	zip64EOCDMinBodySize = 44 // 56 - 12 (signature + record-size field)

	sentinel16 = 0xFFFF
	sentinel32 = 0xFFFFFFFF
)

var (
	sigEOCD         = []byte{0x50, 0x4B, 0x05, 0x06} // PK\x05\x06
	sigZIP64Locator = []byte{0x50, 0x4B, 0x06, 0x07} // PK\x06\x07
	sigZIP64EOCD    = []byte{0x50, 0x4B, 0x06, 0x06} // PK\x06\x06
)

const (
	CodeEOCDMissing          = "zip.eocd_missing"
	CodeTrailingData         = "zip.trailing_data_after_eocd"
	CodeZIP64Invalid         = "zip.zip64_invalid"
	CodeCDBoundsInvalid      = "zip.cd_bounds_invalid"
	CodeMultiDiskUnsupported = "zip.multidisk_unsupported"
	CodePolicyCDSize         = "zip.policy_cd_size"
	CodePolicyEntryCount     = "zip.policy_entry_count"
)

// EOCD holds the validated End of Central Directory metadata (with ZIP64
// fields resolved when present).
type EOCD struct {
	Offset        int64 // byte offset of the 32-bit EOCD record
	DirectoryEnd  int64 // upper bound before EOCD (or ZIP64 EOCD if earlier)
	DiskNumber    uint32
	CDStartDisk   uint32
	DiskEntries   uint64
	TotalEntries  uint64
	CDSize        uint64
	CDOffset      uint64
	CommentLength uint16
	IsZIP64       bool
}

// EOCDResult is the outcome of locating and validating the archive's EOCD.
// CanWalkCD is true only when it is safe for cd.go to walk the Central Directory.
type EOCDResult struct {
	EOCD         EOCD
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
	CanWalkCD    bool
}

// FindEOCD locates and validates the ZIP End of Central Directory (and ZIP64
// structures if used) from the tail of ra.
func FindEOCD(ra io.ReaderAt, fileSize int64) EOCDResult {
	res := EOCDResult{
		Status: scan.StatusComplete,
	}

	if fileSize < eocdMinSize {
		res.Findings = append(res.Findings, specFinding(
			CodeEOCDMissing,
			fmt.Sprintf("File is %d bytes; a valid ZIP archive requires at least a %d-byte End of Central Directory record.", fileSize, eocdMinSize),
		))
		return res
	}

	windowSize := fileSize
	if windowSize > MaxEOCDSearchWindow {
		windowSize = MaxEOCDSearchWindow
	}
	windowStart := fileSize - windowSize

	tail := make([]byte, windowSize)
	if _, err := ra.ReadAt(tail, windowStart); err != nil && err != io.EOF {
		return incompleteEOCD(res, fmt.Sprintf("reading ZIP tail for EOCD: %v", err))
	}

	// Scan backwards for PK\x05\x06. Prefer an exact match whose comment ends at EOF.
	// Keep the rightmost plausible candidate ending before EOF to detect trailing payloads.
	exactIdx := -1
	trailingIdx := -1
	for i := len(tail) - eocdMinSize; i >= 0; i-- {
		if !bytes.Equal(tail[i:i+4], sigEOCD) {
			continue
		}
		commentLen := int64(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
		endPos := windowStart + int64(i) + eocdMinSize + commentLen
		if endPos == fileSize {
			exactIdx = i
			break
		}
		if endPos < fileSize && trailingIdx == -1 {
			trailingIdx = i
		}
	}

	idx := exactIdx
	if idx == -1 {
		idx = trailingIdx
	}
	if idx == -1 {
		res.Findings = append(res.Findings, specFinding(
			CodeEOCDMissing,
			"No valid ZIP End of Central Directory (PK\\x05\\x06) record found within the final 65,557 bytes.",
		))
		return res
	}

	raw := tail[idx : idx+eocdMinSize]
	eocdOffset := windowStart + int64(idx)
	commentLen := binary.LittleEndian.Uint16(raw[20:22])
	eocdEnd := eocdOffset + eocdMinSize + int64(commentLen)

	if eocdEnd < fileSize {
		res.Findings = append(res.Findings, specFinding(
			CodeTrailingData,
			fmt.Sprintf("Found %d trailing byte(s) after the ZIP End of Central Directory comment.", fileSize-eocdEnd),
		))
	}

	eocd := EOCD{
		Offset:        eocdOffset,
		DirectoryEnd:  eocdOffset,
		DiskNumber:    uint32(binary.LittleEndian.Uint16(raw[4:6])),
		CDStartDisk:   uint32(binary.LittleEndian.Uint16(raw[6:8])),
		DiskEntries:   uint64(binary.LittleEndian.Uint16(raw[8:10])),
		TotalEntries:  uint64(binary.LittleEndian.Uint16(raw[10:12])),
		CDSize:        uint64(binary.LittleEndian.Uint32(raw[12:16])),
		CDOffset:      uint64(binary.LittleEndian.Uint32(raw[16:20])),
		CommentLength: commentLen,
	}

	// Resolve ZIP64 if any EOCD field uses a 0xFFFF / 0xFFFFFFFF sentinel.
	needsZIP64 := eocd.DiskNumber == sentinel16 ||
		eocd.CDStartDisk == sentinel16 ||
		eocd.DiskEntries == sentinel16 ||
		eocd.TotalEntries == sentinel16 ||
		eocd.CDSize == sentinel32 ||
		eocd.CDOffset == sentinel32

	if needsZIP64 {
		z64, zFindings, zErr := readZIP64EOCD(ra, fileSize, eocd)
		res.Findings = append(res.Findings, zFindings...)
		if zErr != nil {
			return incompleteEOCD(res, fmt.Sprintf("reading ZIP64 structures: %v", zErr))
		}
		if len(zFindings) > 0 {
			res.EOCD = eocd
			return res
		}
		eocd = z64
	}

	res.EOCD = eocd

	// Reject multi-disk archives (cannot be safely validated from a single file).
	if eocd.DiskNumber != 0 || eocd.CDStartDisk != 0 || eocd.DiskEntries != eocd.TotalEntries {
		res.Findings = append(res.Findings, policyFinding(
			CodeMultiDiskUnsupported,
			fmt.Sprintf("Archive declares multi-disk layout (disk=%d, cdStartDisk=%d, diskEntries=%d, totalEntries=%d); single-file static analysis cannot inspect split archives.", eocd.DiskNumber, eocd.CDStartDisk, eocd.DiskEntries, eocd.TotalEntries),
		))
		return incompleteEOCD(res, "multi-disk ZIP archives are not supported for single-file analysis")
	}

	// Validate Central Directory bounds against the file and EOCD offset (overflow-safe).
	if eocd.DirectoryEnd < 0 || eocd.CDOffset > uint64(eocd.DirectoryEnd) || eocd.CDSize > uint64(eocd.DirectoryEnd)-eocd.CDOffset {
		res.Findings = append(res.Findings, specFinding(
			CodeCDBoundsInvalid,
			fmt.Sprintf("Central Directory range [offset=%d, size=%d] falls outside valid pre-EOCD bounds (0..%d).", eocd.CDOffset, eocd.CDSize, eocd.DirectoryEnd),
		))
		return res
	}

	// Enforce HexHound resource caps before allocating or walking the Central Directory.
	if eocd.CDSize > MaxCentralDirSize {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyCDSize,
			fmt.Sprintf("Central Directory size (%d bytes) exceeds HexHound's %d-byte limit.", eocd.CDSize, MaxCentralDirSize),
		))
		return incompleteEOCD(res, fmt.Sprintf("Central Directory size %d exceeded %d-byte policy cap", eocd.CDSize, MaxCentralDirSize))
	}
	if eocd.TotalEntries > MaxEntryCount {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyEntryCount,
			fmt.Sprintf("Archive declares %d Central Directory entries, exceeding HexHound's %d-entry limit.", eocd.TotalEntries, MaxEntryCount),
		))
		return incompleteEOCD(res, fmt.Sprintf("entry count %d exceeded %d-entry policy cap", eocd.TotalEntries, MaxEntryCount))
	}

	res.CanWalkCD = true
	return res
}

func readZIP64EOCD(ra io.ReaderAt, fileSize int64, base EOCD) (EOCD, []scan.Finding, error) {
	if base.Offset < zip64LocatorSize {
		return base, []scan.Finding{specFinding(
			CodeZIP64Invalid,
			"EOCD contains ZIP64 sentinel values, but there is no room before EOCD for a 20-byte ZIP64 locator.",
		)}, nil
	}

	locatorOffset := base.Offset - zip64LocatorSize
	var loc [zip64LocatorSize]byte
	if _, err := ra.ReadAt(loc[:], locatorOffset); err != nil {
		return base, nil, err
	}
	if !bytes.Equal(loc[0:4], sigZIP64Locator) {
		return base, []scan.Finding{specFinding(
			CodeZIP64Invalid,
			"EOCD contains ZIP64 sentinel values, but the preceding 20 bytes do not have the ZIP64 locator signature (PK\\x06\\x07).",
		)}, nil
	}

	z64Offset := binary.LittleEndian.Uint64(loc[8:16])
	if z64Offset > uint64(math.MaxInt64) || int64(z64Offset) > locatorOffset-zip64EOCDMinSize {
		return base, []scan.Finding{specFinding(
			CodeZIP64Invalid,
			fmt.Sprintf("ZIP64 EOCD offset %d is out of bounds before ZIP64 locator at offset %d.", z64Offset, locatorOffset),
		)}, nil
	}

	var rec [zip64EOCDMinSize]byte
	if _, err := ra.ReadAt(rec[:], int64(z64Offset)); err != nil {
		return base, nil, err
	}
	if !bytes.Equal(rec[0:4], sigZIP64EOCD) {
		return base, []scan.Finding{specFinding(
			CodeZIP64Invalid,
			"ZIP64 locator does not point to a valid ZIP64 EOCD signature (PK\\x06\\x06).",
		)}, nil
	}

	recordSize := binary.LittleEndian.Uint64(rec[4:12])
	if recordSize < zip64EOCDMinBodySize || recordSize > uint64(fileSize)-z64Offset-12 {
		return base, []scan.Finding{specFinding(
			CodeZIP64Invalid,
			fmt.Sprintf("ZIP64 EOCD record size %d is invalid for file size %d.", recordSize, fileSize),
		)}, nil
	}

	out := base
	out.IsZIP64 = true
	out.DirectoryEnd = int64(z64Offset)
	out.DiskNumber = binary.LittleEndian.Uint32(rec[16:20])
	out.CDStartDisk = binary.LittleEndian.Uint32(rec[20:24])
	out.DiskEntries = binary.LittleEndian.Uint64(rec[24:32])
	out.TotalEntries = binary.LittleEndian.Uint64(rec[32:40])
	out.CDSize = binary.LittleEndian.Uint64(rec[40:48])
	out.CDOffset = binary.LittleEndian.Uint64(rec[48:56])
	return out, nil, nil
}

func specFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleFormatSpec,
		Explanation: detail + " This is a ZIP file-format specification violation, not proof that the file is malicious or merely corrupted.",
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

func incompleteEOCD(res EOCDResult, reason string) EOCDResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanWalkCD = false
	return res
}
