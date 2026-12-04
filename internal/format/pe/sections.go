package pe

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	secMemDiscardable uint32 = 0x02000000
	secMemExecute     uint32 = 0x20000000
	secMemRead        uint32 = 0x40000000
	secMemWrite       uint32 = 0x80000000
)

const (
	CodeNoSections               = "pe.no_sections"
	CodeSectionBoundsInvalid     = "pe.section_bounds_invalid"
	CodeSectionRawOverlap        = "pe.section_raw_overlap"
	CodeSectionRWX               = "pe.section_rwx"
	CodeEntryPointOutsideSection = "pe.entry_point_outside_section"
	CodeEntryPointNonExec        = "pe.entry_point_non_executable"
	CodeSectionHighEntropy       = "pe.section_high_entropy"
	CodePolicyEntropyScanLimit   = "pe.policy_entropy_scan_limit"
)

// Section holds parsed metadata and computed entropy for one PE section header.
type Section struct {
	Index            int
	Name             string
	VirtualSize      uint32
	VirtualAddress   uint32
	SizeOfRawData    uint32
	PointerToRawData uint32
	Characteristics  uint32

	RawBoundsValid  bool
	Entropy         float64
	EntropyComputed bool
}

// SectionResult holds the parsed sections, highest valid on-disk section end
// (used by analyze.go for overlay detection), and all section-level findings.
type SectionResult struct {
	Sections     []Section
	MaxRawEnd    uint64
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// InspectSections reads the PE Section Table described by hdr and runs bounds,
// overlap, RWX, entry-point, and streaming Shannon entropy checks.
func InspectSections(ra io.ReaderAt, fileSize int64, hdr Headers) SectionResult {
	res := SectionResult{
		Status: scan.StatusComplete,
	}

	if hdr.NumberOfSections == 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeNoSections,
			"PE COFF header declares 0 sections; executable PE images require at least one section.",
		))
		return res
	}

	// headers.go already bounded NumberOfSections <= MaxSectionCount (96) and
	// proved SectionTableEnd <= fileSize.
	tableBytes := make([]byte, int(hdr.NumberOfSections)*sectionHeaderSize)
	if err := readExactAt(ra, tableBytes, hdr.SectionTableOffset); err != nil {
		return incompleteSections(res, fmt.Sprintf("reading PE Section Table: %v", err))
	}

	sections := make([]Section, 0, hdr.NumberOfSections)

	var (
		boundsErrCount int
		firstBoundsErr string

		rwxNames        []string
		highEntropyInfo []string
		maxRawEnd       uint64

		totalEntropyScanned int64
		entropyBudgetHit    bool
	)

	// Single reusable buffer for streaming Shannon entropy across all sections.
	scratch := make([]byte, scanBufSize)

	for i := 0; i < int(hdr.NumberOfSections); i++ {
		raw := tableBytes[i*sectionHeaderSize : (i+1)*sectionHeaderSize]

		sec := Section{
			Index:            i,
			Name:             cleanSectionName(raw[0:8]),
			VirtualSize:      binary.LittleEndian.Uint32(raw[8:12]),
			VirtualAddress:   binary.LittleEndian.Uint32(raw[12:16]),
			SizeOfRawData:    binary.LittleEndian.Uint32(raw[16:20]),
			PointerToRawData: binary.LittleEndian.Uint32(raw[20:24]),
			Characteristics:  binary.LittleEndian.Uint32(raw[36:40]),
		}

		// 1. Validate raw on-disk bounds for sections that carry raw data.
		if sec.SizeOfRawData > 0 {
			ptr := uint64(sec.PointerToRawData)
			size := uint64(sec.SizeOfRawData)
			switch {
			case ptr == 0 || ptr < uint64(hdr.SectionTableEnd):
				if boundsErrCount == 0 {
					firstBoundsErr = fmt.Sprintf("%q starts at raw offset %d, overlapping PE headers ending at %d", sec.Name, ptr, hdr.SectionTableEnd)
				}
				boundsErrCount++
			case ptr > uint64(fileSize) || size > uint64(fileSize)-ptr:
				if boundsErrCount == 0 {
					firstBoundsErr = fmt.Sprintf("%q raw range [offset=%d, size=%d] extends past EOF (%d bytes)", sec.Name, ptr, size, fileSize)
				}
				boundsErrCount++
			default:
				sec.RawBoundsValid = true
				end := ptr + size
				if end > maxRawEnd {
					maxRawEnd = end
				}
			}
		}

		// 2. Validate virtual bounds against SizeOfImage (when SizeOfImage is set).
		if hdr.SizeOfImage > 0 {
			vEnd := uint64(sec.VirtualAddress) + uint64(sec.VirtualSize)
			if uint64(sec.VirtualAddress) >= uint64(hdr.SizeOfImage) || vEnd > uint64(hdr.SizeOfImage) {
				if boundsErrCount == 0 {
					firstBoundsErr = fmt.Sprintf("%q virtual range [rva=0x%X, vsize=0x%X] exceeds SizeOfImage (0x%X)", sec.Name, sec.VirtualAddress, sec.VirtualSize, hdr.SizeOfImage)
				}
				boundsErrCount++
			}
		}

		// 3. Check for writable + executable (RWX) section permissions.
		if sec.Characteristics&(secMemWrite|secMemExecute) == (secMemWrite | secMemExecute) {
			rwxNames = append(rwxNames, sec.Name)
		}

		// 4. Stream Shannon entropy for valid raw sections >= MinSectionBytesForEntropy.
		// Skip non-executable discardable sections (e.g., compressed DWARF debug tables).
		isDiscardableNonExec := sec.Characteristics&secMemDiscardable != 0 && sec.Characteristics&secMemExecute == 0
		if !isDiscardableNonExec && sec.RawBoundsValid && uint64(sec.SizeOfRawData) >= MinSectionBytesForEntropy && !entropyBudgetHit {
			toScan := int64(sec.SizeOfRawData)
			if toScan > MaxEntropyScanPerSection {
				toScan = MaxEntropyScanPerSection
			}
			if totalEntropyScanned+toScan > MaxTotalEntropyScanBytes {
				entropyBudgetHit = true
				res.Findings = append(res.Findings, policyFinding(
					CodePolicyEntropyScanLimit,
					fmt.Sprintf("Cumulative PE section bytes queued for entropy inspection exceeded HexHound's %d-byte limit at section %q.", MaxTotalEntropyScanBytes, sec.Name),
				))
				res.Status = scan.StatusIncomplete
				res.StatusReason = fmt.Sprintf("PE entropy scan exceeded %d-byte policy cap", MaxTotalEntropyScanBytes)
			} else {
				ent, err := streamShannonEntropy(ra, int64(sec.PointerToRawData), toScan, scratch)
				if err != nil {
					res.Sections = sections
					res.MaxRawEnd = maxRawEnd
					return incompleteSections(res, fmt.Sprintf("computing entropy for section %q: %v", sec.Name, err))
				}
				totalEntropyScanned += toScan
				sec.Entropy = ent
				sec.EntropyComputed = true
				if ent > HighEntropyThreshold {
					highEntropyInfo = append(highEntropyInfo, fmt.Sprintf("%q (%.2f bits/byte, %d bytes)", sec.Name, ent, sec.SizeOfRawData))
				}
			}
		}

		sections = append(sections, sec)
	}

	res.Sections = sections
	res.MaxRawEnd = maxRawEnd

	if boundsErrCount > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeSectionBoundsInvalid,
			fmt.Sprintf("Detected %d PE section bound violation(s) (e.g., %s).", boundsErrCount, firstBoundsErr),
		))
	}

	if overlapFinding, found := detectRawSectionOverlaps(sections); found {
		res.Findings = append(res.Findings, overlapFinding)
	}

	if len(rwxNames) > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeSectionRWX,
			fmt.Sprintf("Detected %d writable-and-executable (RWX) section(s): %s; RWX sections are commonly used by packers, runtime decryptors, and self-modifying code.", len(rwxNames), formatSampleList(rwxNames, 5)),
		))
	}

	// 5. Entry-point sanity checks (AddressOfEntryPoint == 0 is permitted for resource-only DLLs).
	if hdr.AddressOfEntryPoint != 0 {
		epSec, found := findSectionContainingRVA(sections, hdr.AddressOfEntryPoint)
		if !found {
			res.Findings = append(res.Findings, policyFinding(
				CodeEntryPointOutsideSection,
				fmt.Sprintf("AddressOfEntryPoint (0x%X) does not fall within any declared PE section.", hdr.AddressOfEntryPoint),
			))
		} else if epSec.Characteristics&secMemExecute == 0 {
			res.Findings = append(res.Findings, policyFinding(
				CodeEntryPointNonExec,
				fmt.Sprintf("AddressOfEntryPoint (0x%X) points into section %q, which lacks the IMAGE_SCN_MEM_EXECUTE flag.", hdr.AddressOfEntryPoint, epSec.Name),
			))
		}
	}

	if len(highEntropyInfo) > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodeSectionHighEntropy,
			fmt.Sprintf("Detected %d high-entropy PE section(s) exceeding %.1f bits/byte: %s; elevated entropy can indicate packing, compression, or encrypted payloads.", len(highEntropyInfo), HighEntropyThreshold, formatSampleList(highEntropyInfo, 5)),
		))
	}

	return res
}

type rawSpan struct {
	index int
	name  string
	start uint64
	end   uint64
}

func detectRawSectionOverlaps(sections []Section) (scan.Finding, bool) {
	spans := make([]rawSpan, 0, len(sections))
	for _, s := range sections {
		if !s.RawBoundsValid || s.SizeOfRawData == 0 {
			continue
		}
		spans = append(spans, rawSpan{
			index: s.Index,
			name:  s.Name,
			start: uint64(s.PointerToRawData),
			end:   uint64(s.PointerToRawData) + uint64(s.SizeOfRawData),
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
		if cur.start < maxSpan.end {
			if overlapCount == 0 {
				firstA = maxSpan.name
				firstB = cur.name
			}
			overlapCount++
		}
		if cur.end > maxSpan.end {
			maxSpan = cur
		}
	}

	if overlapCount == 0 {
		return scan.Finding{}, false
	}

	return policyFinding(
		CodeSectionRawOverlap,
		fmt.Sprintf("Detected %d overlapping raw PE section span(s) on disk (e.g., %q overlaps %q); overlapping raw sections are a known packing and parser-differential technique.", overlapCount, firstA, firstB),
	), true
}

func findSectionContainingRVA(sections []Section, rva uint32) (Section, bool) {
	target := uint64(rva)
	for _, s := range sections {
		span := uint64(s.VirtualSize)
		if span == 0 {
			span = uint64(s.SizeOfRawData)
		}
		if span == 0 {
			continue
		}
		start := uint64(s.VirtualAddress)
		if target >= start && target < start+span {
			return s, true
		}
	}
	return Section{}, false
}

// streamShannonEntropy computes Shannon entropy (0.0..8.0 bits/byte) across
// length bytes starting at offset using the caller-provided scratch buffer.
func streamShannonEntropy(ra io.ReaderAt, offset, length int64, buf []byte) (float64, error) {
	if length <= 0 {
		return 0, nil
	}

	var freq [256]uint64
	remaining := length
	pos := offset

	for remaining > 0 {
		chunk := int64(len(buf))
		if chunk > remaining {
			chunk = remaining
		}
		if err := readExactAt(ra, buf[:chunk], pos); err != nil {
			return 0, err
		}
		for _, b := range buf[:chunk] {
			freq[b]++
		}
		pos += chunk
		remaining -= chunk
	}

	total := float64(length)
	var entropy float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy, nil
}

func cleanSectionName(raw []byte) string {
	trimmed := strings.TrimRight(string(raw), "\x00")
	if trimmed == "" {
		return "<unnamed>"
	}
	return trimmed
}

func formatSampleList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(items[:limit], ", "), len(items)-limit)
}

func incompleteSections(res SectionResult, reason string) SectionResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	return res
}
