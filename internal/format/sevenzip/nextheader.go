package sevenzip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf16"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// 7z Property IDs (NIDs) per the 7z binary format specification.
const (
	nidEnd                   byte = 0x00
	nidHeader                byte = 0x01
	nidArchiveProperties     byte = 0x02
	nidAdditionalStreamsInfo byte = 0x03
	nidMainStreamsInfo       byte = 0x04
	nidFilesInfo             byte = 0x05
	nidPackInfo              byte = 0x06
	nidUnpackInfo            byte = 0x07
	nidSubStreamsInfo        byte = 0x08
	nidSize                  byte = 0x09
	nidCRC                   byte = 0x0A
	nidFolder                byte = 0x0B
	nidCodersUnPackSize      byte = 0x0C
	nidNumUnPackStream       byte = 0x0D
	nidEmptyStream           byte = 0x0E
	nidEmptyFile             byte = 0x0F
	nidAnti                  byte = 0x10
	nidName                  byte = 0x11
	nidCTime                 byte = 0x12
	nidATime                 byte = 0x13
	nidMTime                 byte = 0x14
	nidWinAttributes         byte = 0x15
	nidComment               byte = 0x16
	nidEncodedHeader         byte = 0x17
	nidStartPos              byte = 0x18
	nidDummy                 byte = 0x19
)

const (
	CodeHeaderMalformed         = "sevenzip.header_malformed"
	CodePackBoundsInvalid       = "sevenzip.pack_bounds_invalid"
	CodePolicyFilesLimit        = "sevenzip.policy_files_limit"
	CodePolicyFoldersLimit      = "sevenzip.policy_folders_limit"
	CodePolicyUncompressedSize  = "sevenzip.policy_uncompressed_size"
	CodePolicyCompressionRatio  = "sevenzip.policy_compression_ratio"
	CodePolicyEncodedHeaderSize = "sevenzip.policy_encoded_header_size"
	CodeEncrypted               = "sevenzip.encrypted"
	CodeEncodedHeader           = "sevenzip.encoded_header"
	CodePathTraversal           = "sevenzip.path_traversal"
	CodeSymlinkEntry            = "sevenzip.symlink_entry"
	CodeRiskyEntry              = "sevenzip.risky_entry"
)

// codec7zAES is the 4-byte 7z Method ID for AES-256-CBC + SHA-256 encryption.
var codec7zAES = []byte{0x06, 0xF1, 0x07, 0x01}

var risky7zExtensions = map[string]struct{}{
	".exe": {}, ".dll": {}, ".scr": {}, ".bat": {}, ".cmd": {},
	".ps1": {}, ".vbs": {}, ".vbe": {}, ".js": {}, ".jse": {},
	".wsf": {}, ".wsh": {}, ".hta": {}, ".lnk": {}, ".iso": {},
	".img": {}, ".msi": {}, ".com": {}, ".pif": {}, ".jar": {},
}

var errTruncated7z = errors.New("unexpected end of 7z metadata")

// NextHeaderResult is the outcome of parsing the 7z NextHeader database.
type NextHeaderResult struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

type streamsSummary struct {
	totalPacked   uint64
	totalUnpacked uint64
	hasAES        bool
	packBoundsErr string
}

// ParseNextHeader reads the CRC-verified NextHeader bytes (already bounded to
// MaxNextHeaderBytes by ParseHeader) and inspects stream and file metadata.
func ParseNextHeader(ra io.ReaderAt, hdr Header) NextHeaderResult {
	res := NextHeaderResult{
		Status: scan.StatusComplete,
	}

	if hdr.NextHeaderSize == 0 {
		return res
	}
	if hdr.NextHeaderSize > MaxNextHeaderBytes {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyNextHeaderSize,
			fmt.Sprintf("7z NextHeader size (%d bytes) exceeds HexHound's %d-byte limit.", hdr.NextHeaderSize, MaxNextHeaderBytes),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("7z NextHeader size exceeded %d-byte policy cap", MaxNextHeaderBytes)
		return res
	}

	buf := make([]byte, hdr.NextHeaderSize)
	if err := readExactAt(ra, buf, hdr.AbsNextHeaderOffset); err != nil {
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("reading 7z NextHeader at offset %d: %v", hdr.AbsNextHeaderOffset, err)
		return res
	}

	cur := &byteCursor{buf: buf}
	rootID, err := cur.readByte()
	if err != nil {
		res.Findings = append(res.Findings, specFinding(CodeHeaderMalformed, "7z NextHeader is empty or truncated."))
		return res
	}

	switch rootID {
	case nidHeader:
		parseRawHeader(cur, hdr, &res)

	case nidEncodedHeader:
		sum, err := parseStreamsInfo(cur, hdr, &res)
		if err != nil {
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderMalformed,
				fmt.Sprintf("Malformed 7z EncodedHeader StreamsInfo: %v.", err),
			))
			return res
		}
		if sum.packBoundsErr != "" {
			res.Findings = append(res.Findings, specFinding(CodePackBoundsInvalid, sum.packBoundsErr))
		}
		if sum.hasAES {
			res.Findings = append(res.Findings, policyFinding(
				CodeEncrypted,
				"7z archive uses AES-256 header encryption (7zAES); archive file list and streams cannot be inspected statically without credentials.",
			))
			return res
		}
		if sum.totalUnpacked > MaxNextHeaderBytes {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyEncodedHeaderSize,
				fmt.Sprintf("7z EncodedHeader declares %d uncompressed metadata bytes, exceeding HexHound's %d-byte metadata cap.", sum.totalUnpacked, MaxNextHeaderBytes),
			))
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("7z EncodedHeader unpacked size exceeded %d-byte policy cap", MaxNextHeaderBytes)
			return res
		}
		res.Findings = append(res.Findings, policyFinding(
			CodeEncodedHeader,
			fmt.Sprintf("7z archive uses a compressed EncodedHeader (%d packed -> %d unpacked metadata bytes); inner file entries are not decompressed by HexHound's pure-metadata scanner.", sum.totalPacked, sum.totalUnpacked),
		))

	default:
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderMalformed,
			fmt.Sprintf("Unexpected root 7z NextHeader property ID 0x%02X (expected 0x01 kHeader or 0x17 kEncodedHeader).", rootID),
		))
	}

	return res
}

func parseRawHeader(cur *byteCursor, hdr Header, res *NextHeaderResult) {
	var (
		hasMainStreams bool
		mainSum        streamsSummary
	)

	for {
		propID, err := cur.readByte()
		if err != nil {
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderMalformed,
				"7z kHeader ended unexpectedly before 0x00 kEnd marker.",
			))
			return
		}

		switch propID {
		case nidEnd:
			evaluateStreamsSummary(mainSum, hasMainStreams, res)
			return

		case nidArchiveProperties:
			if err := skipArchiveProperties(cur); err != nil {
				res.Findings = append(res.Findings, specFinding(
					CodeHeaderMalformed,
					fmt.Sprintf("Malformed 7z ArchiveProperties block: %v.", err),
				))
				return
			}

		case nidAdditionalStreamsInfo:
			if _, err := parseStreamsInfo(cur, hdr, res); err != nil {
				res.Findings = append(res.Findings, specFinding(
					CodeHeaderMalformed,
					fmt.Sprintf("Malformed 7z AdditionalStreamsInfo block: %v.", err),
				))
				return
			}

		case nidMainStreamsInfo:
			sum, err := parseStreamsInfo(cur, hdr, res)
			if err != nil {
				res.Findings = append(res.Findings, specFinding(
					CodeHeaderMalformed,
					fmt.Sprintf("Malformed 7z MainStreamsInfo block: %v.", err),
				))
				return
			}
			hasMainStreams = true
			mainSum = sum

		case nidFilesInfo:
			if err := parseFilesInfo(cur, res); err != nil {
				if res.Status != scan.StatusIncomplete {
					res.Findings = append(res.Findings, specFinding(
						CodeHeaderMalformed,
						fmt.Sprintf("Malformed 7z FilesInfo block: %v.", err),
					))
				}
				return
			}

		default:
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderMalformed,
				fmt.Sprintf("Unexpected property ID 0x%02X inside 7z kHeader.", propID),
			))
			return
		}
	}
}

func evaluateStreamsSummary(sum streamsSummary, present bool, res *NextHeaderResult) {
	if !present {
		return
	}
	if sum.packBoundsErr != "" {
		res.Findings = append(res.Findings, specFinding(CodePackBoundsInvalid, sum.packBoundsErr))
	}
	if sum.hasAES {
		res.Findings = append(res.Findings, policyFinding(
			CodeEncrypted,
			"7z archive streams use AES-256 encryption (7zAES); encrypted payloads cannot be inspected statically without credentials.",
		))
	}
	if sum.totalUnpacked > MaxUncompressedBytes {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyUncompressedSize,
			fmt.Sprintf("7z declared uncompressed stream size (%d bytes) exceeds HexHound's %d-byte limit.", sum.totalUnpacked, MaxUncompressedBytes),
		))
		if res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("7z uncompressed size exceeded %d-byte policy cap", MaxUncompressedBytes)
		}
	}
	if sum.totalPacked >= MinCompressedBytesForRatio && sum.totalUnpacked > 0 {
		ratio := float64(sum.totalUnpacked) / float64(sum.totalPacked)
		if ratio > MaxCompressionRatio {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyCompressionRatio,
				fmt.Sprintf("7z archive exhibits an extreme declared compression ratio (%.1fx: %d packed -> %d unpacked bytes), exceeding HexHound's %.0fx threshold.", ratio, sum.totalPacked, sum.totalUnpacked, MaxCompressionRatio),
			))
		}
	}
}

func skipArchiveProperties(cur *byteCursor) error {
	for {
		propType, err := cur.readByte()
		if err != nil {
			return err
		}
		if propType == nidEnd {
			return nil
		}
		sz, err := cur.readNumber()
		if err != nil {
			return err
		}
		if err := cur.skip(sz); err != nil {
			return err
		}
	}
}

func parseStreamsInfo(cur *byteCursor, hdr Header, res *NextHeaderResult) (streamsSummary, error) {
	var (
		sum          streamsSummary
		numFolders   uint64
		folderUnpack []uint64
		folderHasCRC []bool
	)

	for {
		propID, err := cur.readByte()
		if err != nil {
			return sum, err
		}

		switch propID {
		case nidEnd:
			return sum, nil

		case nidPackInfo:
			packedTotal, boundsErr, err := parsePackInfo(cur, hdr)
			if err != nil {
				return sum, err
			}
			sum.totalPacked = packedTotal
			if boundsErr != "" && sum.packBoundsErr == "" {
				sum.packBoundsErr = boundsErr
			}

		case nidUnpackInfo:
			nf, unpackSizes, hasCRC, hasAES, err := parseUnpackInfo(cur, res)
			if err != nil {
				return sum, err
			}
			numFolders = nf
			folderUnpack = unpackSizes
			folderHasCRC = hasCRC
			if hasAES {
				sum.hasAES = true
			}
			for _, u := range unpackSizes {
				if sum.totalUnpacked+u < sum.totalUnpacked {
					sum.totalUnpacked = ^uint64(0)
				} else {
					sum.totalUnpacked += u
				}
			}

		case nidSubStreamsInfo:
			if err := skipSubStreamsInfo(cur, numFolders, folderUnpack, folderHasCRC); err != nil {
				return sum, err
			}

		default:
			return sum, fmt.Errorf("unexpected property ID 0x%02X in StreamsInfo", propID)
		}
	}
}

func parsePackInfo(cur *byteCursor, hdr Header) (uint64, string, error) {
	packPos, err := cur.readNumber()
	if err != nil {
		return 0, "", err
	}
	numPackStreams, err := cur.readNumber()
	if err != nil {
		return 0, "", err
	}
	if numPackStreams > MaxFiles {
		return 0, "", fmt.Errorf("NumPackStreams (%d) exceeds safety bound", numPackStreams)
	}

	absStart := uint64(SignatureHeaderSize) + packPos
	if absStart < uint64(SignatureHeaderSize) {
		return 0, "7z PackPos overflows 64-bit file offset bounds", nil
	}

	var (
		totalPacked uint64
		boundsErr   string
		sawSizes    bool
	)

	for {
		propID, err := cur.readByte()
		if err != nil {
			return totalPacked, boundsErr, err
		}

		switch propID {
		case nidEnd:
			if numPackStreams > 0 && !sawSizes && absStart > uint64(hdr.AbsNextHeaderOffset) {
				boundsErr = fmt.Sprintf("7z PackPos (%d) starts past NextHeader offset (%d)", absStart, hdr.AbsNextHeaderOffset)
			}
			return totalPacked, boundsErr, nil

		case nidSize:
			sawSizes = true
			cursorPos := absStart
			for i := uint64(0); i < numPackStreams; i++ {
				sz, err := cur.readNumber()
				if err != nil {
					return totalPacked, boundsErr, err
				}
				if totalPacked+sz < totalPacked {
					totalPacked = ^uint64(0)
				} else {
					totalPacked += sz
				}
				nextPos := cursorPos + sz
				if nextPos < cursorPos || nextPos > uint64(hdr.AbsNextHeaderOffset) {
					if boundsErr == "" {
						boundsErr = fmt.Sprintf("7z packed stream %d [offset=%d, size=%d] extends past NextHeader offset (%d)", i, cursorPos, sz, hdr.AbsNextHeaderOffset)
					}
				}
				cursorPos = nextPos
			}

		case nidCRC:
			if err := skipDigests(cur, numPackStreams); err != nil {
				return totalPacked, boundsErr, err
			}

		default:
			return totalPacked, boundsErr, fmt.Errorf("unexpected property ID 0x%02X in PackInfo", propID)
		}
	}
}

func parseUnpackInfo(cur *byteCursor, res *NextHeaderResult) (uint64, []uint64, []bool, bool, error) {
	propID, err := cur.readByte()
	if err != nil {
		return 0, nil, nil, false, err
	}
	if propID != nidFolder {
		return 0, nil, nil, false, fmt.Errorf("expected 0x0B kFolder in UnpackInfo, got 0x%02X", propID)
	}

	numFolders, err := cur.readNumber()
	if err != nil {
		return 0, nil, nil, false, err
	}
	if numFolders > MaxFolders {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyFoldersLimit,
			fmt.Sprintf("7z archive declares %d compression folders, exceeding HexHound's %d-folder inspection limit.", numFolders, MaxFolders),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("7z folder count exceeded %d-folder policy cap", MaxFolders)
		return 0, nil, nil, false, errors.New("folder policy cap exceeded")
	}

	external, err := cur.readByte()
	if err != nil {
		return 0, nil, nil, false, err
	}
	if external != 0 {
		if _, err := cur.readNumber(); err != nil {
			return 0, nil, nil, false, err
		}
		return numFolders, nil, nil, false, fmt.Errorf("external folder definitions are unsupported")
	}

	folderOutStreams := make([]uint64, numFolders)
	hasAES := false

	for f := uint64(0); f < numFolders; f++ {
		numCoders, err := cur.readNumber()
		if err != nil {
			return 0, nil, nil, false, err
		}
		if numCoders == 0 || numCoders > MaxCodersPerFolder {
			return 0, nil, nil, false, fmt.Errorf("invalid NumCoders %d in folder %d", numCoders, f)
		}

		var totalIn, totalOut uint64
		for c := uint64(0); c < numCoders; c++ {
			flags, err := cur.readByte()
			if err != nil {
				return 0, nil, nil, false, err
			}
			if flags&0x80 != 0 {
				return 0, nil, nil, false, fmt.Errorf("reserved coder flag bit 0x80 set")
			}
			codecLen := uint64(flags & 0x0F)
			codecID, err := cur.readBytes(codecLen)
			if err != nil {
				return 0, nil, nil, false, err
			}
			if bytes.Equal(codecID, codec7zAES) {
				hasAES = true
			}

			inStreams := uint64(1)
			outStreams := uint64(1)
			if flags&0x10 != 0 {
				inStreams, err = cur.readNumber()
				if err != nil {
					return 0, nil, nil, false, err
				}
				outStreams, err = cur.readNumber()
				if err != nil {
					return 0, nil, nil, false, err
				}
			}
			totalIn += inStreams
			totalOut += outStreams

			if flags&0x20 != 0 {
				propsSize, err := cur.readNumber()
				if err != nil {
					return 0, nil, nil, false, err
				}
				if err := cur.skip(propsSize); err != nil {
					return 0, nil, nil, false, err
				}
			}
		}

		if totalOut == 0 || totalIn == 0 {
			return 0, nil, nil, false, fmt.Errorf("folder %d has zero input or output streams", f)
		}
		bindPairs := totalOut - 1
		if totalIn <= bindPairs {
			return 0, nil, nil, false, fmt.Errorf("folder %d has invalid stream binding counts (in=%d, out=%d)", f, totalIn, totalOut)
		}
		for bp := uint64(0); bp < bindPairs; bp++ {
			if _, err := cur.readNumber(); err != nil {
				return 0, nil, nil, false, err
			}
			if _, err := cur.readNumber(); err != nil {
				return 0, nil, nil, false, err
			}
		}

		packedStreams := totalIn - bindPairs
		if packedStreams > 1 {
			for ps := uint64(0); ps < packedStreams; ps++ {
				if _, err := cur.readNumber(); err != nil {
					return 0, nil, nil, false, err
				}
			}
		}

		folderOutStreams[f] = totalOut
	}

	nextID, err := cur.readByte()
	if err != nil {
		return 0, nil, nil, false, err
	}
	if nextID != nidCodersUnPackSize {
		return 0, nil, nil, false, fmt.Errorf("expected 0x0C kCodersUnPackSize in UnpackInfo, got 0x%02X", nextID)
	}

	folderUnpack := make([]uint64, numFolders)
	for f := uint64(0); f < numFolders; f++ {
		var lastSize uint64
		for s := uint64(0); s < folderOutStreams[f]; s++ {
			sz, err := cur.readNumber()
			if err != nil {
				return 0, nil, nil, false, err
			}
			lastSize = sz
		}
		folderUnpack[f] = lastSize
	}

	folderHasCRC := make([]bool, numFolders)
	for {
		tailID, err := cur.readByte()
		if err != nil {
			return 0, nil, nil, false, err
		}
		switch tailID {
		case nidEnd:
			return numFolders, folderUnpack, folderHasCRC, hasAES, nil
		case nidCRC:
			defined, err := readDigestMask(cur, numFolders)
			if err != nil {
				return 0, nil, nil, false, err
			}
			folderHasCRC = defined
		default:
			return 0, nil, nil, false, fmt.Errorf("unexpected trailing property 0x%02X in UnpackInfo", tailID)
		}
	}
}

func skipSubStreamsInfo(cur *byteCursor, numFolders uint64, folderUnpack []uint64, folderHasCRC []bool) error {
	subCounts := make([]uint64, numFolders)
	for i := range subCounts {
		subCounts[i] = 1
	}

	for {
		propID, err := cur.readByte()
		if err != nil {
			return err
		}
		switch propID {
		case nidEnd:
			return nil

		case nidNumUnPackStream:
			for f := uint64(0); f < numFolders; f++ {
				n, err := cur.readNumber()
				if err != nil {
					return err
				}
				subCounts[f] = n
			}

		case nidSize:
			for f := uint64(0); f < numFolders; f++ {
				if subCounts[f] <= 1 {
					continue
				}
				for s := uint64(0); s < subCounts[f]-1; s++ {
					if _, err := cur.readNumber(); err != nil {
						return err
					}
				}
			}

		case nidCRC:
			var numDigests uint64
			for f := uint64(0); f < numFolders; f++ {
				if subCounts[f] == 1 && f < uint64(len(folderHasCRC)) && folderHasCRC[f] {
					continue
				}
				numDigests += subCounts[f]
			}
			if err := skipDigests(cur, numDigests); err != nil {
				return err
			}

		default:
			return fmt.Errorf("unexpected property ID 0x%02X in SubStreamsInfo", propID)
		}
	}
}

func parseFilesInfo(cur *byteCursor, res *NextHeaderResult) error {
	numFiles, err := cur.readNumber()
	if err != nil {
		return err
	}
	if numFiles > MaxFiles {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyFilesLimit,
			fmt.Sprintf("7z archive declares %d file entries, exceeding HexHound's %d-entry inspection limit.", numFiles, MaxFiles),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("7z file count exceeded %d-entry policy cap", MaxFiles)
		return errors.New("file count policy cap exceeded")
	}

	var (
		names       []string
		symlinkList []string
	)

	for {
		propID, err := cur.readByte()
		if err != nil {
			return err
		}
		if propID == nidEnd {
			break
		}
		if propID == nidDummy {
			sz, err := cur.readNumber()
			if err != nil {
				return err
			}
			if err := cur.skip(sz); err != nil {
				return err
			}
			continue
		}

		propSize, err := cur.readNumber()
		if err != nil {
			return err
		}
		propBytes, err := cur.readBytes(propSize)
		if err != nil {
			return err
		}

		switch propID {
		case nidName:
			parsed, err := parse7zNames(propBytes, numFiles)
			if err != nil {
				return err
			}
			names = parsed

		case nidWinAttributes:
			symlinks, err := parse7zSymlinkAttrs(propBytes, numFiles, names)
			if err != nil {
				return err
			}
			symlinkList = symlinks
		}
	}

	var (
		traversalSamples []string
		riskySamples     []string
		traversalTotal   int
		riskyTotal       int
	)

	for _, name := range names {
		if is7zPathTraversal(name) {
			traversalTotal++
			if len(traversalSamples) < MaxSampleEntries {
				traversalSamples = append(traversalSamples, name)
			}
		}
		if is7zRiskyEntry(name) {
			riskyTotal++
			if len(riskySamples) < MaxSampleEntries {
				riskySamples = append(riskySamples, name)
			}
		}
	}

	if traversalTotal > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodePathTraversal,
			fmt.Sprintf("Detected %d 7z entry path(s) with directory traversal or rooted path components (e.g., %s); path traversal entries can escape extraction directories (Zip Slip).", traversalTotal, format7zSamples(traversalSamples, traversalTotal)),
		))
	}
	if len(symlinkList) > 0 {
		sample := symlinkList
		if len(sample) > MaxSampleEntries {
			sample = sample[:MaxSampleEntries]
		}
		res.Findings = append(res.Findings, policyFinding(
			CodeSymlinkEntry,
			fmt.Sprintf("Detected %d symbolic-link / reparse-point entry(s) inside 7z archive (e.g., %s); archive symlinks can redirect file writes outside target directories.", len(symlinkList), format7zSamples(sample, len(symlinkList))),
		))
	}
	if riskyTotal > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeRiskyEntry,
			fmt.Sprintf("Detected %d high-risk executable or script entry(s) inside 7z archive (e.g., %s).", riskyTotal, format7zSamples(riskySamples, riskyTotal)),
		))
	}

	return nil
}

func parse7zNames(propBytes []byte, numFiles uint64) ([]string, error) {
	if numFiles == 0 {
		return nil, nil
	}
	if len(propBytes) < 1 {
		return nil, errTruncated7z
	}
	if propBytes[0] != 0 {
		// External name stream; skip without error.
		return nil, nil
	}

	raw := propBytes[1:]
	if len(raw)%2 != 0 {
		return nil, fmt.Errorf("odd byte length (%d) in UTF-16LE 7z kName stream", len(raw))
	}

	names := make([]string, 0, numFiles)
	pos := 0
	for i := uint64(0); i < numFiles; i++ {
		var u16 []uint16
		foundNull := false
		for pos+1 < len(raw) {
			cp := binary.LittleEndian.Uint16(raw[pos : pos+2])
			pos += 2
			if cp == 0 {
				foundNull = true
				break
			}
			u16 = append(u16, cp)
		}
		if !foundNull {
			return nil, fmt.Errorf("unterminated UTF-16LE filename at entry %d", i)
		}
		names = append(names, string(utf16.Decode(u16)))
	}

	return names, nil
}

func parse7zSymlinkAttrs(propBytes []byte, numFiles uint64, names []string) ([]string, error) {
	if numFiles == 0 {
		return nil, nil
	}
	sub := &byteCursor{buf: propBytes}
	defined, err := readBoolMask(sub, numFiles)
	if err != nil {
		return nil, err
	}
	external, err := sub.readByte()
	if err != nil {
		return nil, err
	}
	if external != 0 {
		return nil, nil
	}

	var symlinks []string
	for i := uint64(0); i < numFiles; i++ {
		if !defined[i] {
			continue
		}
		b, err := sub.readBytes(4)
		if err != nil {
			return nil, err
		}
		attr := binary.LittleEndian.Uint32(b)
		const (
			winAttrReparsePoint uint32 = 0x00000400
			winAttrUnixExt      uint32 = 0x00008000
			unixModeTypeMask    uint32 = 0xF000
			unixModeSymlink     uint32 = 0xA000
		)
		isWinSymlink := attr&winAttrReparsePoint != 0
		isUnixSymlink := (attr&winAttrUnixExt != 0) && (((attr >> 16) & unixModeTypeMask) == unixModeSymlink)
		if isWinSymlink || isUnixSymlink {
			label := fmt.Sprintf("entry#%d", i)
			if i < uint64(len(names)) && names[i] != "" {
				label = names[i]
			}
			symlinks = append(symlinks, label)
		}
	}
	return symlinks, nil
}

func readDigestMask(cur *byteCursor, count uint64) ([]bool, error) {
	defined, err := readBoolMask(cur, count)
	if err != nil {
		return nil, err
	}
	for _, ok := range defined {
		if ok {
			if err := cur.skip(4); err != nil {
				return nil, err
			}
		}
	}
	return defined, nil
}

func skipDigests(cur *byteCursor, count uint64) error {
	_, err := readDigestMask(cur, count)
	return err
}

func readBoolMask(cur *byteCursor, count uint64) ([]bool, error) {
	allDefined, err := cur.readByte()
	if err != nil {
		return nil, err
	}
	out := make([]bool, count)
	if allDefined != 0 {
		for i := range out {
			out[i] = true
		}
		return out, nil
	}

	maskBytes := (count + 7) / 8
	raw, err := cur.readBytes(maskBytes)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < count; i++ {
		if raw[i/8]&(1<<(7-(i%8))) != 0 {
			out[i] = true
		}
	}
	return out, nil
}

func is7zPathTraversal(name string) bool {
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return true
	}
	if len(name) >= 2 && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) && name[1] == ':' {
		return true
	}
	norm := strings.ReplaceAll(name, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func is7zRiskyEntry(name string) bool {
	norm := strings.ReplaceAll(name, `\`, "/")
	ext := strings.ToLower(path.Ext(norm))
	_, ok := risky7zExtensions[ext]
	return ok
}

func format7zSamples(samples []string, total int) string {
	quoted := make([]string, len(samples))
	for i, s := range samples {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	if total > len(samples) {
		return fmt.Sprintf("%s (+%d more)", strings.Join(quoted, ", "), total-len(samples))
	}
	return strings.Join(quoted, ", ")
}

// byteCursor provides bounds-checked sequential reads over a bounded byte slice.
type byteCursor struct {
	buf []byte
	pos int
}

func (c *byteCursor) readByte() (byte, error) {
	if c.pos >= len(c.buf) {
		return 0, errTruncated7z
	}
	b := c.buf[c.pos]
	c.pos++
	return b, nil
}

func (c *byteCursor) readBytes(n uint64) ([]byte, error) {
	rem := uint64(len(c.buf) - c.pos)
	if n > rem {
		return nil, errTruncated7z
	}
	end := c.pos + int(n)
	out := c.buf[c.pos:end]
	c.pos = end
	return out, nil
}

func (c *byteCursor) skip(n uint64) error {
	rem := uint64(len(c.buf) - c.pos)
	if n > rem {
		return errTruncated7z
	}
	c.pos += int(n)
	return nil
}

// readNumber decodes a 7z variable-length uint64 NUMBER.
func (c *byteCursor) readNumber() (uint64, error) {
	first, err := c.readByte()
	if err != nil {
		return 0, err
	}
	mask := byte(0x80)
	var val uint64
	for i := 0; i < 8; i++ {
		if first&mask == 0 {
			high := uint64(first & (mask - 1))
			val += high << (i * 8)
			return val, nil
		}
		b, err := c.readByte()
		if err != nil {
			return 0, err
		}
		val |= uint64(b) << (8 * i)
		mask >>= 1
	}
	return val, nil
}
