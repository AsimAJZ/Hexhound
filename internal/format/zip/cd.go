package zip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	cdfhMinSize = 46
	lfhMinSize  = 30

	flagEncrypted      uint16 = 0x0001
	flagDataDescriptor uint16 = 0x0008

	methodAES uint16 = 99

	zip64ExtraHeaderID uint16 = 0x0001

	madeByUnix        uint8  = 3
	posixFileTypeMask uint32 = 0xF000
	posixSymlinkType  uint32 = 0xA000
)

var sigCDFH = []byte{0x50, 0x4B, 0x01, 0x02} // PK\x01\x02

const (
	CodeCDEntryInvalid          = "zip.cd_entry_invalid"
	CodeCDEntryTruncated        = "zip.cd_entry_truncated"
	CodeCDCountMismatch         = "zip.cd_entry_count_mismatch"
	CodeEntryOffsetInvalid      = "zip.entry_offset_invalid"
	CodePrependedData           = "zip.prepended_data"
	CodePathTraversal           = "zip.path_traversal"
	CodeSymlinkEntry            = "zip.symlink_entry"
	CodeDuplicateEntryName      = "zip.duplicate_entry_name"
	CodeEncryptedEntries        = "zip.encrypted_entries"
	CodeOverlappingEntries      = "zip.overlapping_entries"
	CodePolicyTotalUncompressed = "zip.policy_total_uncompressed_size"
	CodePolicyCompressionRatio  = "zip.policy_compression_ratio"
)

// CDEntry represents one parsed Central Directory File Header.
type CDEntry struct {
	Index             int
	Name              string
	VersionMadeBy     uint16
	VersionNeeded     uint16
	Flags             uint16
	Method            uint16
	CRC32             uint32
	CompressedSize    uint64
	UncompressedSize  uint64
	DiskNumberStart   uint32
	InternalAttr      uint16
	ExternalAttr      uint32
	LocalHeaderOffset uint64
	IsEncrypted       bool
	IsSymlink         bool
	UsesDataDesc      bool
	OffsetValid       bool
}

// CDResult is the output of walking and validating the ZIP Central Directory.
type CDResult struct {
	Entries       []CDEntry
	Findings      []scan.Finding
	Status        scan.AnalysisStatus
	StatusReason  string
	CanInspectLFH bool
}

// WalkCentralDirectory parses all Central Directory entries described by eocd
// and runs static structural, traversal, symlink, encryption, and zip-bomb checks.
func WalkCentralDirectory(ra io.ReaderAt, eocd EOCD) CDResult {
	res := CDResult{
		Status: scan.StatusComplete,
	}

	if eocd.CDSize == 0 {
		if eocd.TotalEntries != 0 {
			res.Findings = append(res.Findings, specFinding(
				CodeCDCountMismatch,
				fmt.Sprintf("EOCD declares %d entries, but Central Directory size is 0 bytes.", eocd.TotalEntries),
			))
			return res
		}
		res.CanInspectLFH = true
		return res
	}

	// eocd.go already bounded CDSize <= MaxCentralDirSize (64 MiB).
	cdBuf := make([]byte, eocd.CDSize)
	sr := io.NewSectionReader(ra, int64(eocd.CDOffset), int64(eocd.CDSize))
	if _, err := io.ReadFull(sr, cdBuf); err != nil {
		return incompleteCD(res, fmt.Sprintf("reading Central Directory bytes: %v", err))
	}

	entries := make([]CDEntry, 0, min(eocd.TotalEntries, 256))
	seenNormalized := make(map[string]string)
	reportedDuplicates := make(map[string]struct{})

	var (
		offset            uint64
		totalUncompressed uint64
		uncompOverflow    bool

		encryptedCount int
		firstEncrypted string

		highRatioCount int
		worstRatio     float64
		worstRatioName string
		worstUncomp    uint64
		worstComp      uint64
		worstInfinite  bool

		minLFHOffset   uint64 = math.MaxUint64
		hasValidOffset bool
	)

	for offset < uint64(len(cdBuf)) {
		// Defense-in-depth cap in case EOCD lied about TotalEntries.
		if uint64(len(entries)) >= MaxEntryCount {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyEntryCount,
				fmt.Sprintf("Central Directory contains more than HexHound's %d-entry inspection limit.", MaxEntryCount),
			))
			return incompleteCD(res, fmt.Sprintf("Central Directory entry count exceeded %d-entry policy cap", MaxEntryCount))
		}

		if uint64(len(cdBuf))-offset < cdfhMinSize {
			res.Findings = append(res.Findings, specFinding(
				CodeCDEntryTruncated,
				fmt.Sprintf("Central Directory truncated at byte %d: fewer than %d bytes remain for entry header.", offset, cdfhMinSize),
			))
			res.Entries = entries
			return res
		}

		hdr := cdBuf[offset : offset+cdfhMinSize]
		if !bytes.Equal(hdr[0:4], sigCDFH) {
			res.Findings = append(res.Findings, specFinding(
				CodeCDEntryInvalid,
				fmt.Sprintf("Expected Central Directory signature (PK\\x01\\x02) at CD offset %d, found 0x%02X%02X%02X%02X.", offset, hdr[0], hdr[1], hdr[2], hdr[3]),
			))
			res.Entries = entries
			return res
		}

		nameLen := uint64(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := uint64(binary.LittleEndian.Uint16(hdr[30:32]))
		commentLen := uint64(binary.LittleEndian.Uint16(hdr[32:34]))
		recordLen := uint64(cdfhMinSize) + nameLen + extraLen + commentLen

		if recordLen > uint64(len(cdBuf))-offset {
			res.Findings = append(res.Findings, specFinding(
				CodeCDEntryTruncated,
				fmt.Sprintf("Central Directory entry #%d at CD offset %d extends past Central Directory end.", len(entries), offset),
			))
			res.Entries = entries
			return res
		}

		nameBytes := cdBuf[offset+cdfhMinSize : offset+cdfhMinSize+nameLen]
		extraBytes := cdBuf[offset+cdfhMinSize+nameLen : offset+cdfhMinSize+nameLen+extraLen]

		entry := CDEntry{
			Index:             len(entries),
			Name:              string(nameBytes),
			VersionMadeBy:     binary.LittleEndian.Uint16(hdr[4:6]),
			VersionNeeded:     binary.LittleEndian.Uint16(hdr[6:8]),
			Flags:             binary.LittleEndian.Uint16(hdr[8:10]),
			Method:            binary.LittleEndian.Uint16(hdr[10:12]),
			CRC32:             binary.LittleEndian.Uint32(hdr[16:20]),
			CompressedSize:    uint64(binary.LittleEndian.Uint32(hdr[20:24])),
			UncompressedSize:  uint64(binary.LittleEndian.Uint32(hdr[24:28])),
			DiskNumberStart:   uint32(binary.LittleEndian.Uint16(hdr[34:36])),
			InternalAttr:      binary.LittleEndian.Uint16(hdr[36:38]),
			ExternalAttr:      binary.LittleEndian.Uint32(hdr[38:42]),
			LocalHeaderOffset: uint64(binary.LittleEndian.Uint32(hdr[42:46])),
		}
		entry.IsEncrypted = (entry.Flags&flagEncrypted != 0) || entry.Method == methodAES
		entry.UsesDataDesc = entry.Flags&flagDataDescriptor != 0
		entry.IsSymlink = isUnixSymlink(entry.VersionMadeBy, entry.ExternalAttr)

		// Resolve ZIP64 per-entry sentinels if present.
		if entry.UncompressedSize == sentinel32 ||
			entry.CompressedSize == sentinel32 ||
			entry.LocalHeaderOffset == sentinel32 ||
			entry.DiskNumberStart == sentinel16 {
			if !applyZIP64Extra(&entry, extraBytes) {
				res.Findings = append(res.Findings, specFinding(
					CodeZIP64Invalid,
					fmt.Sprintf("Central Directory entry #%d (%q) uses ZIP64 sentinel values without a valid 0x0001 ZIP64 extra field.", entry.Index, entry.Name),
				))
				res.Entries = entries
				return res
			}
		}

		// Validate that LocalHeaderOffset + minimum LFH + compressed payload fits before Central Directory.
		if entry.LocalHeaderOffset <= eocd.CDOffset &&
			eocd.CDOffset-entry.LocalHeaderOffset >= lfhMinSize &&
			entry.CompressedSize <= eocd.CDOffset-entry.LocalHeaderOffset-lfhMinSize {
			entry.OffsetValid = true
			if entry.LocalHeaderOffset < minLFHOffset {
				minLFHOffset = entry.LocalHeaderOffset
				hasValidOffset = true
			}
		} else {
			res.Findings = append(res.Findings, specFinding(
				CodeEntryOffsetInvalid,
				fmt.Sprintf("Central Directory entry %q declares local header offset %d and compressed size %d outside pre-CD bounds (0..%d).", entry.Name, entry.LocalHeaderOffset, entry.CompressedSize, eocd.CDOffset),
			))
		}

		// Security check: Zip Slip / path traversal.
		if isPathTraversal(entry.Name) {
			res.Findings = append(res.Findings, policyFinding(
				CodePathTraversal,
				fmt.Sprintf("Archive entry %q contains path traversal, absolute path, drive prefix, or null byte (Zip Slip indicator).", entry.Name),
			))
		}

		// Security check: Unix symlink inside archive.
		if entry.IsSymlink {
			res.Findings = append(res.Findings, policyFinding(
				CodeSymlinkEntry,
				fmt.Sprintf("Archive entry %q is marked as a Unix symbolic link (POSIX mode 0120000); symlinks inside archives can be chained to escape extraction directories.", entry.Name),
			))
		}

		// Security check: duplicate normalized entry paths.
		norm := normalizeEntryPath(entry.Name)
		if prevName, exists := seenNormalized[norm]; exists {
			if _, alreadyReported := reportedDuplicates[norm]; !alreadyReported {
				reportedDuplicates[norm] = struct{}{}
				res.Findings = append(res.Findings, policyFinding(
					CodeDuplicateEntryName,
					fmt.Sprintf("Archive contains duplicate normalized entry path %q (seen as %q and %q), which causes extractor ambiguity.", norm, prevName, entry.Name),
				))
			}
		} else {
			seenNormalized[norm] = entry.Name
		}

		// Track encrypted entries (summarized after loop to avoid log flooding).
		if entry.IsEncrypted {
			if encryptedCount == 0 {
				firstEncrypted = entry.Name
			}
			encryptedCount++
		}

		// Track total declared uncompressed size (overflow-safe).
		if entry.UncompressedSize > math.MaxUint64-totalUncompressed {
			uncompOverflow = true
		} else {
			totalUncompressed += entry.UncompressedSize
		}

		// Track high compression ratios on entries >= MinBytesForRatioCheck.
		if entry.UncompressedSize >= MinBytesForRatioCheck {
			if entry.CompressedSize == 0 {
				highRatioCount++
				if !worstInfinite {
					worstInfinite = true
					worstRatioName = entry.Name
					worstUncomp = entry.UncompressedSize
					worstComp = 0
				}
			} else {
				ratio := float64(entry.UncompressedSize) / float64(entry.CompressedSize)
				if ratio > MaxCompressionRatio {
					highRatioCount++
					if !worstInfinite && ratio > worstRatio {
						worstRatio = ratio
						worstRatioName = entry.Name
						worstUncomp = entry.UncompressedSize
						worstComp = entry.CompressedSize
					}
				}
			}
		}

		entries = append(entries, entry)
		offset += recordLen
	}

	res.Entries = entries

	// Verify actual Central Directory entry count matches EOCD.
	if uint64(len(entries)) != eocd.TotalEntries {
		res.Findings = append(res.Findings, specFinding(
			CodeCDCountMismatch,
			fmt.Sprintf("EOCD declares %d entries, but Central Directory contains %d.", eocd.TotalEntries, len(entries)),
		))
	}

	// Flag prepended data before the earliest Local File Header (polyglot / SFX indicator).
	if hasValidOffset && minLFHOffset > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodePrependedData,
			fmt.Sprintf("Found %d byte(s) prepended before the earliest ZIP Local File Header (offset %d); this can indicate a self-extracting wrapper or multi-format polyglot.", minLFHOffset, minLFHOffset),
		))
	}

	// Emit summarized archive-wide security findings.
	if encryptedCount > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeEncryptedEntries,
			fmt.Sprintf("Archive contains %d encrypted entry/entries (e.g., %q); encrypted payloads prevent static content inspection.", encryptedCount, firstEncrypted),
		))
	}

	if uncompOverflow || totalUncompressed > MaxTotalUncompressedSize {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyTotalUncompressed,
			fmt.Sprintf("Combined declared uncompressed size (%d bytes) exceeds HexHound's %d-byte static zip-bomb threshold.", totalUncompressed, MaxTotalUncompressedSize),
		))
	}

	if highRatioCount > 0 {
		if worstInfinite {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyCompressionRatio,
				fmt.Sprintf("Archive contains %d entry/entries exceeding HexHound's %.0f:1 compression ratio limit (worst: %q declares %d uncompressed bytes from 0 compressed bytes).", highRatioCount, MaxCompressionRatio, worstRatioName, worstUncomp),
			))
		} else {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyCompressionRatio,
				fmt.Sprintf("Archive contains %d entry/entries exceeding HexHound's %.0f:1 compression ratio limit (worst: %q at %.1f:1, %d bytes from %d compressed bytes).", highRatioCount, MaxCompressionRatio, worstRatioName, worstRatio, worstUncomp, worstComp),
			))
		}
	}

	// Detect overlapping payload spans (non-recursive "better zip bomb" technique).
	if overlapFinding, found := detectOverlappingSpans(entries); found {
		res.Findings = append(res.Findings, overlapFinding)
	}

	res.CanInspectLFH = true
	return res
}

// applyZIP64Extra reads the 0x0001 ZIP64 extra field block in strict APPNOTE order
// for whichever standard 32-bit/16-bit fields contained sentinel values.
func applyZIP64Extra(entry *CDEntry, extra []byte) bool {
	for i := 0; i+4 <= len(extra); {
		headerID := binary.LittleEndian.Uint16(extra[i : i+2])
		dataSize := int(binary.LittleEndian.Uint16(extra[i+2 : i+4]))
		i += 4
		if i+dataSize > len(extra) {
			return false
		}
		if headerID != zip64ExtraHeaderID {
			i += dataSize
			continue
		}

		block := extra[i : i+dataSize]
		pos := 0
		if entry.UncompressedSize == sentinel32 {
			if pos+8 > len(block) {
				return false
			}
			entry.UncompressedSize = binary.LittleEndian.Uint64(block[pos : pos+8])
			pos += 8
		}
		if entry.CompressedSize == sentinel32 {
			if pos+8 > len(block) {
				return false
			}
			entry.CompressedSize = binary.LittleEndian.Uint64(block[pos : pos+8])
			pos += 8
		}
		if entry.LocalHeaderOffset == sentinel32 {
			if pos+8 > len(block) {
				return false
			}
			entry.LocalHeaderOffset = binary.LittleEndian.Uint64(block[pos : pos+8])
			pos += 8
		}
		if entry.DiskNumberStart == sentinel16 {
			if pos+4 > len(block) {
				return false
			}
			entry.DiskNumberStart = binary.LittleEndian.Uint32(block[pos : pos+4])
		}
		return true
	}
	return false
}

func isUnixSymlink(versionMadeBy uint16, externalAttr uint32) bool {
	if uint8(versionMadeBy>>8) != madeByUnix {
		return false
	}
	mode := (externalAttr >> 16) & posixFileTypeMask
	return mode == posixSymlinkType
}

func isPathTraversal(name string) bool {
	if strings.ContainsRune(name, '\x00') {
		return true
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(norm, "/") {
		return true
	}
	// Catch Windows drive-letter prefixes such as "C:/..." or "C:foo".
	if len(norm) >= 2 && isASCIIAlpha(norm[0]) && norm[1] == ':' {
		return true
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func normalizeEntryPath(name string) string {
	norm := strings.ReplaceAll(name, "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimRight(norm, "/")
	return strings.ToLower(norm)
}

type entrySpan struct {
	index  int
	name   string
	start  uint64
	minEnd uint64 // LocalHeaderOffset + lfhMinSize + CompressedSize
}

func detectOverlappingSpans(entries []CDEntry) (scan.Finding, bool) {
	spans := make([]entrySpan, 0, len(entries))
	for _, e := range entries {
		if !e.OffsetValid {
			continue
		}
		spans = append(spans, entrySpan{
			index:  e.Index,
			name:   e.Name,
			start:  e.LocalHeaderOffset,
			minEnd: e.LocalHeaderOffset + lfhMinSize + e.CompressedSize,
		})
	}
	if len(spans) < 2 {
		return scan.Finding{}, false
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].index < spans[j].index
	})

	overlapCount := 0
	var firstA, firstB string
	maxSpan := spans[0]

	for i := 1; i < len(spans); i++ {
		cur := spans[i]
		if cur.start < maxSpan.minEnd {
			if overlapCount == 0 {
				firstA = maxSpan.name
				firstB = cur.name
			}
			overlapCount++
		}
		if cur.minEnd > maxSpan.minEnd {
			maxSpan = cur
		}
	}

	if overlapCount == 0 {
		return scan.Finding{}, false
	}

	return policyFinding(
		CodeOverlappingEntries,
		fmt.Sprintf("Detected %d overlapping ZIP entry span(s) (e.g., %q overlaps %q); overlapping compressed payloads are a known non-recursive zip-bomb and parser-differential technique.", overlapCount, firstA, firstB),
	), true
}

func incompleteCD(res CDResult, reason string) CDResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanInspectLFH = false
	return res
}
