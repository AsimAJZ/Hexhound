package zip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

var sigLFH = []byte{0x50, 0x4B, 0x03, 0x04} // PK\x03\x04

const (
	CodeLFHInvalidSignature = "zip.lfh_invalid_signature"
	CodeLFHTruncated        = "zip.lfh_truncated"
	CodeLFHFilenameMismatch = "zip.lfh_filename_mismatch"
	CodeLFHMetadataMismatch = "zip.lfh_metadata_mismatch"
)

// LFHResult holds the findings from cross-checking Local File Headers
// against Central Directory entries.
type LFHResult struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// InspectLocalHeaders reads each valid Central Directory entry's Local File Header
// and checks signature validity, exact payload bounds, LFH-vs-CD parity, and exact
// span overlaps without decompressing entry data.
func InspectLocalHeaders(
	ra io.ReaderAt,
	eocd EOCD,
	entries []CDEntry,
	cdAlreadyFlaggedOverlap bool,
) LFHResult {
	res := LFHResult{
		Status: scan.StatusComplete,
	}

	var (
		fixedHdr [lfhMinSize]byte

		invalidSigCount int
		firstInvalidSig string

		truncatedCount int
		firstTruncated string

		zip64ErrCount int
		firstZIP64Err string

		nameMismatchCount int
		firstCDName       string
		firstLFHName      string

		metaMismatchCount  int
		firstMetaName      string
		firstMetaDiffField string

		exactSpans = make([]entrySpan, 0, len(entries))
	)

	for _, entry := range entries {
		if !entry.OffsetValid {
			continue
		}

		if err := readExactAt(ra, fixedHdr[:], int64(entry.LocalHeaderOffset)); err != nil {
			return incompleteLFH(res, fmt.Sprintf("reading Local File Header for %q: %v", entry.Name, err))
		}

		if !bytes.Equal(fixedHdr[0:4], sigLFH) {
			if invalidSigCount == 0 {
				firstInvalidSig = fmt.Sprintf("%q at offset %d (found 0x%02X%02X%02X%02X)", entry.Name, entry.LocalHeaderOffset, fixedHdr[0], fixedHdr[1], fixedHdr[2], fixedHdr[3])
			}
			invalidSigCount++
			continue
		}

		lfhFlags := binary.LittleEndian.Uint16(fixedHdr[6:8])
		lfhMethod := binary.LittleEndian.Uint16(fixedHdr[8:10])
		lfhCRC := binary.LittleEndian.Uint32(fixedHdr[14:18])
		lfhComp := uint64(binary.LittleEndian.Uint32(fixedHdr[18:22]))
		lfhUncomp := uint64(binary.LittleEndian.Uint32(fixedHdr[22:26]))
		nameLen := uint64(binary.LittleEndian.Uint16(fixedHdr[26:28]))
		extraLen := uint64(binary.LittleEndian.Uint16(fixedHdr[28:30]))

		remaining := eocd.CDOffset - entry.LocalHeaderOffset
		headerTotal := uint64(lfhMinSize) + nameLen + extraLen
		if headerTotal > remaining {
			if truncatedCount == 0 {
				firstTruncated = fmt.Sprintf("%q (LFH header length %d overruns Central Directory at offset %d)", entry.Name, headerTotal, eocd.CDOffset)
			}
			truncatedCount++
			continue
		}

		payloadOverruns := entry.CompressedSize > remaining-headerTotal
		if payloadOverruns {
			if truncatedCount == 0 {
				firstTruncated = fmt.Sprintf("%q (LFH header + %d compressed bytes overruns Central Directory at offset %d)", entry.Name, entry.CompressedSize, eocd.CDOffset)
			}
			truncatedCount++
		} else {
			exactSpans = append(exactSpans, entrySpan{
				index:  entry.Index,
				name:   entry.Name,
				start:  entry.LocalHeaderOffset,
				minEnd: entry.LocalHeaderOffset + headerTotal + entry.CompressedSize,
			})
		}

		// Header fits before Central Directory; read bounded filename + extra field (max ~128 KiB).
		varBuf := make([]byte, int(nameLen+extraLen))
		if err := readExactAt(ra, varBuf, int64(entry.LocalHeaderOffset)+lfhMinSize); err != nil {
			return incompleteLFH(res, fmt.Sprintf("reading Local File Header name/extra for %q: %v", entry.Name, err))
		}
		lfhName := string(varBuf[:nameLen])
		lfhExtra := varBuf[nameLen:]

		// Resolve ZIP64 sizes in the LFH extra field if either 32-bit size is a sentinel.
		if lfhComp == sentinel32 || lfhUncomp == sentinel32 {
			u64, c64, ok := parseLFHZIP64Extra(lfhExtra, lfhUncomp == sentinel32, lfhComp == sentinel32)
			if !ok {
				if zip64ErrCount == 0 {
					firstZIP64Err = entry.Name
				}
				zip64ErrCount++
			} else {
				if lfhUncomp == sentinel32 {
					lfhUncomp = u64
				}
				if lfhComp == sentinel32 {
					lfhComp = c64
				}
			}
		}

		// Parser-differential check 1: filename parity.
		if lfhName != entry.Name {
			if nameMismatchCount == 0 {
				firstCDName = entry.Name
				firstLFHName = lfhName
			}
			nameMismatchCount++
		}

		// Parser-differential check 2: metadata parity.
		var diffs []string
		lfhEncrypted := (lfhFlags&flagEncrypted != 0) || lfhMethod == methodAES
		lfhUsesDataDesc := lfhFlags&flagDataDescriptor != 0

		if lfhMethod != entry.Method {
			diffs = append(diffs, fmt.Sprintf("method (CD=%d, LFH=%d)", entry.Method, lfhMethod))
		}
		if lfhEncrypted != entry.IsEncrypted {
			diffs = append(diffs, fmt.Sprintf("encryption flag (CD=%t, LFH=%t)", entry.IsEncrypted, lfhEncrypted))
		}
		if lfhUsesDataDesc != entry.UsesDataDesc {
			diffs = append(diffs, fmt.Sprintf("data-descriptor flag (CD=%t, LFH=%t)", entry.UsesDataDesc, lfhUsesDataDesc))
		}

		// When Bit 3 (data descriptor) is set, the LFH is allowed to leave CRC/sizes as 0.
		if !lfhUsesDataDesc {
			if lfhCRC != entry.CRC32 {
				diffs = append(diffs, fmt.Sprintf("CRC-32 (CD=0x%08X, LFH=0x%08X)", entry.CRC32, lfhCRC))
			}
			if lfhComp != entry.CompressedSize {
				diffs = append(diffs, fmt.Sprintf("compressed size (CD=%d, LFH=%d)", entry.CompressedSize, lfhComp))
			}
			if lfhUncomp != entry.UncompressedSize {
				diffs = append(diffs, fmt.Sprintf("uncompressed size (CD=%d, LFH=%d)", entry.UncompressedSize, lfhUncomp))
			}
		} else {
			if lfhCRC != 0 && lfhCRC != entry.CRC32 {
				diffs = append(diffs, fmt.Sprintf("CRC-32 (CD=0x%08X, LFH=0x%08X)", entry.CRC32, lfhCRC))
			}
			if lfhComp != 0 && lfhComp != entry.CompressedSize {
				diffs = append(diffs, fmt.Sprintf("compressed size (CD=%d, LFH=%d)", entry.CompressedSize, lfhComp))
			}
			if lfhUncomp != 0 && lfhUncomp != entry.UncompressedSize {
				diffs = append(diffs, fmt.Sprintf("uncompressed size (CD=%d, LFH=%d)", entry.UncompressedSize, lfhUncomp))
			}
		}

		if len(diffs) > 0 {
			if metaMismatchCount == 0 {
				firstMetaName = entry.Name
				firstMetaDiffField = strings.Join(diffs, ", ")
			}
			metaMismatchCount++
		}
	}

	if invalidSigCount > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeLFHInvalidSignature,
			fmt.Sprintf("Found %d entry/entries whose Local File Header lacks the PK\\x03\\x04 signature (e.g., %s).", invalidSigCount, firstInvalidSig),
		))
	}

	if truncatedCount > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeLFHTruncated,
			fmt.Sprintf("Found %d entry/entries whose Local File Header or payload extends past Central Directory bounds (e.g., %s).", truncatedCount, firstTruncated),
		))
	}

	if zip64ErrCount > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeZIP64Invalid,
			fmt.Sprintf("Found %d entry/entries with ZIP64 sentinels in the Local File Header but no valid 0x0001 ZIP64 extra field (e.g., %q).", zip64ErrCount, firstZIP64Err),
		))
	}

	if nameMismatchCount > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeLFHFilenameMismatch,
			fmt.Sprintf("Detected %d filename mismatch(es) between Central Directory and Local File Header (e.g., CD=%q vs LFH=%q); filename discrepancies are a classic ZIP parser-differential technique.", nameMismatchCount, firstCDName, firstLFHName),
		))
	}

	if metaMismatchCount > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeLFHMetadataMismatch,
			fmt.Sprintf("Detected %d metadata mismatch(es) between Central Directory and Local File Header (e.g., %q differs in %s).", metaMismatchCount, firstMetaName, firstMetaDiffField),
		))
	}

	if !cdAlreadyFlaggedOverlap {
		if overlapFinding, found := detectExactSpanOverlaps(exactSpans); found {
			res.Findings = append(res.Findings, overlapFinding)
		}
	}

	return res
}

// parseLFHZIP64Extra reads uncompressed and compressed 64-bit sizes from an LFH
// 0x0001 ZIP64 extra field block. Per APPNOTE 4.5.3, an LFH ZIP64 block normally
// includes both 8-byte sizes; we also handle single-sentinel writers gracefully.
func parseLFHZIP64Extra(extra []byte, needUncomp, needComp bool) (uncomp, comp uint64, ok bool) {
	for i := 0; i+4 <= len(extra); {
		headerID := binary.LittleEndian.Uint16(extra[i : i+2])
		dataSize := int(binary.LittleEndian.Uint16(extra[i+2 : i+4]))
		i += 4
		if i+dataSize > len(extra) {
			return 0, 0, false
		}
		if headerID != zip64ExtraHeaderID {
			i += dataSize
			continue
		}

		block := extra[i : i+dataSize]
		if len(block) >= 16 {
			return binary.LittleEndian.Uint64(block[0:8]), binary.LittleEndian.Uint64(block[8:16]), true
		}
		if len(block) >= 8 && (needUncomp != needComp) {
			val := binary.LittleEndian.Uint64(block[0:8])
			if needUncomp {
				return val, 0, true
			}
			return 0, val, true
		}
		return 0, 0, false
	}
	return 0, 0, false
}

func detectExactSpanOverlaps(spans []entrySpan) (scan.Finding, bool) {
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
		fmt.Sprintf("Detected %d overlapping ZIP entry span(s) after Local File Header sizing (e.g., %q overlaps %q); overlapping compressed payloads are a known non-recursive zip-bomb and parser-differential technique.", overlapCount, firstA, firstB),
	), true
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

func incompleteLFH(res LFHResult, reason string) LFHResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	return res
}
