package elf

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	// Program header types (p_type).
	ptNull     uint32 = 0
	ptLoad     uint32 = 1
	ptDynamic  uint32 = 2
	ptInterp   uint32 = 3
	ptNote     uint32 = 4
	ptShlib    uint32 = 5
	ptPhdr     uint32 = 6
	ptTLS      uint32 = 7
	ptGNUStack uint32 = 0x6474e551

	// Program header permission flags (p_flags).
	pfX uint32 = 0x1
	pfW uint32 = 0x2
	pfR uint32 = 0x4

	// Section header types (sh_type).
	shtNull     uint32 = 0
	shtProgbits uint32 = 1
	shtSymtab   uint32 = 2
	shtStrtab   uint32 = 3
	shtNobits   uint32 = 8

	// Section header flags (sh_flags).
	shfWrite     uint64 = 0x1
	shfAlloc     uint64 = 0x2
	shfExecInstr uint64 = 0x4
)

const (
	CodeSegmentBoundsInvalid     = "elf.segment_bounds_invalid"
	CodeSegmentRWX               = "elf.segment_rwx"
	CodeExecutableStack          = "elf.executable_stack"
	CodeEntryPointOutsideSegment = "elf.entry_point_outside_segment"
	CodeEntryPointNonExec        = "elf.entry_point_non_executable"
	CodeSectionBoundsInvalid     = "elf.section_bounds_invalid"
	CodeSectionRWX               = "elf.section_rwx"
	CodeSectionHighEntropy       = "elf.section_high_entropy"
	CodePolicyEntropyScanLimit   = "elf.policy_entropy_scan_limit"
)

// ProgramHeader holds normalized 64-bit fields for one ELF Program Header entry.
type ProgramHeader struct {
	Index  int
	Type   uint32
	Flags  uint32
	Offset uint64
	VAddr  uint64
	PAddr  uint64
	FileSz uint64
	MemSz  uint64
	Align  uint64

	RawBoundsValid bool
}

// SectionHeader holds normalized 64-bit fields and entropy results for one ELF section.
type SectionHeader struct {
	Index     int
	NameIndex uint32
	Name      string
	Type      uint32
	Flags     uint64
	Addr      uint64
	Offset    uint64
	Size      uint64
	Link      uint32
	Info      uint32
	AddrAlign uint64
	EntSize   uint64

	RawBoundsValid  bool
	Entropy         float64
	EntropyComputed bool
}

// TablesResult holds parsed program/section headers, highest valid on-disk
// image end (used by analyze.go for overlay detection), and table findings.
type TablesResult struct {
	Segments     []ProgramHeader
	Sections     []SectionHeader
	MaxRawEnd    uint64
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// InspectTables reads the ELF Program Header Table and Section Header Table
// described by hdr and runs bounds, RWX, stack, entry-point, and streaming
// Shannon entropy checks.
func InspectTables(ra io.ReaderAt, fileSize int64, hdr Header) TablesResult {
	res := TablesResult{
		Status: scan.StatusComplete,
	}

	var maxRawEnd uint64
	if hdr.ProgramTableEnd > maxRawEnd {
		maxRawEnd = hdr.ProgramTableEnd
	}
	if hdr.SectionTableEnd > maxRawEnd {
		maxRawEnd = hdr.SectionTableEnd
	}

	// 1. Inspect Program Header Table (PT_* segments).
	if hdr.ProgramTableValid && hdr.PhNum > 0 {
		phBytes := make([]byte, int(hdr.PhNum)*int(hdr.PhEntSize))
		if err := readExactAt(ra, phBytes, int64(hdr.PhOff)); err != nil {
			res.MaxRawEnd = maxRawEnd
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("reading ELF Program Header Table: %v", err)
			return res
		}

		segments := make([]ProgramHeader, 0, hdr.PhNum)
		var (
			segBoundsErrs int
			firstSegErr   string
			rwxSegments   []string
			hasExecStack  bool
			loadSegments  []ProgramHeader
		)

		for i := 0; i < int(hdr.PhNum); i++ {
			raw := phBytes[i*int(hdr.PhEntSize) : (i+1)*int(hdr.PhEntSize)]
			seg := decodeProgramHeader(i, raw, hdr)

			if seg.FileSz > 0 {
				end := seg.Offset + seg.FileSz
				if end < seg.Offset || end > uint64(fileSize) {
					if segBoundsErrs == 0 {
						firstSegErr = fmt.Sprintf("segment #%d (type 0x%X) range [offset=%d, filesz=%d] extends past EOF (%d bytes)", i, seg.Type, seg.Offset, seg.FileSz, fileSize)
					}
					segBoundsErrs++
				} else {
					seg.RawBoundsValid = true
					if end > maxRawEnd {
						maxRawEnd = end
					}
				}
			}

			if seg.Type == ptLoad {
				loadSegments = append(loadSegments, seg)
				if seg.Flags&(pfW|pfX) == (pfW | pfX) {
					rwxSegments = append(rwxSegments, fmt.Sprintf("PT_LOAD#%d (vaddr=0x%X)", i, seg.VAddr))
				}
			}
			if seg.Type == ptGNUStack && (seg.Flags&pfX != 0) {
				hasExecStack = true
			}

			segments = append(segments, seg)
		}

		res.Segments = segments

		if segBoundsErrs > 0 {
			res.Findings = append(res.Findings, specFinding(
				CodeSegmentBoundsInvalid,
				fmt.Sprintf("Detected %d ELF program segment bound violation(s) (e.g., %s).", segBoundsErrs, firstSegErr),
			))
		}
		if len(rwxSegments) > 0 {
			res.Findings = append(res.Findings, policyFinding(
				CodeSegmentRWX,
				fmt.Sprintf("Detected %d writable-and-executable (RWX) PT_LOAD segment(s): %s; RWX memory segments allow runtime code injection and self-modifying packers.", len(rwxSegments), formatSampleList(rwxSegments, MaxSampleItems)),
			))
		}
		if hasExecStack {
			res.Findings = append(res.Findings, policyFinding(
				CodeExecutableStack,
				"ELF PT_GNU_STACK segment requests executable stack permissions (PF_X); executable stacks weaken stack-execution mitigations.",
			))
		}

		// Entry-point sanity checks for executables (ET_EXEC) and PIE/shared objects (ET_DYN).
		if hdr.Entry != 0 && (hdr.Type == etExec || hdr.Type == etDyn) && len(loadSegments) > 0 {
			epSeg, found := findLoadSegmentForVAddr(loadSegments, hdr.Entry)
			if !found {
				res.Findings = append(res.Findings, policyFinding(
					CodeEntryPointOutsideSegment,
					fmt.Sprintf("ELF entry point e_entry (0x%X) does not fall within any PT_LOAD segment.", hdr.Entry),
				))
			} else if epSeg.Flags&pfX == 0 {
				res.Findings = append(res.Findings, policyFinding(
					CodeEntryPointNonExec,
					fmt.Sprintf("ELF entry point e_entry (0x%X) points into PT_LOAD#%d, which lacks the PF_X execute flag.", hdr.Entry, epSeg.Index),
				))
			}
		}
	}

	// 2. Inspect Section Header Table (SHT_* sections) when present.
	if hdr.SectionTableValid && hdr.ShNum > 0 {
		shBytes := make([]byte, int(hdr.ShNum)*int(hdr.ShEntSize))
		if err := readExactAt(ra, shBytes, int64(hdr.ShOff)); err != nil {
			res.MaxRawEnd = maxRawEnd
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("reading ELF Section Header Table: %v", err)
			return res
		}

		sections := make([]SectionHeader, 0, hdr.ShNum)
		var (
			secBoundsErrs int
			firstSecErr   string
		)

		for i := 0; i < int(hdr.ShNum); i++ {
			raw := shBytes[i*int(hdr.ShEntSize) : (i+1)*int(hdr.ShEntSize)]
			sec := decodeSectionHeader(i, raw, hdr)

			if sec.Type != shtNull && sec.Type != shtNobits && sec.Size > 0 {
				end := sec.Offset + sec.Size
				switch {
				case sec.Offset == 0 || sec.Offset < uint64(hdr.EhSize):
					if secBoundsErrs == 0 {
						firstSecErr = fmt.Sprintf("section #%d starts at offset %d, overlapping ELF header (%d bytes)", i, sec.Offset, hdr.EhSize)
					}
					secBoundsErrs++
				case end < sec.Offset || end > uint64(fileSize):
					if secBoundsErrs == 0 {
						firstSecErr = fmt.Sprintf("section #%d range [offset=%d, size=%d] extends past EOF (%d bytes)", i, sec.Offset, sec.Size, fileSize)
					}
					secBoundsErrs++
				default:
					sec.RawBoundsValid = true
					if end > maxRawEnd {
						maxRawEnd = end
					}
				}
			}

			sections = append(sections, sec)
		}

		// Resolve section names from .shstrtab if valid and within MaxSectionNameTableBytes.
		strtab := loadSectionNameTable(ra, hdr, sections)
		for i := range sections {
			sections[i].Name = resolveSectionName(strtab, sections[i].NameIndex, i)
		}

		var (
			rwxSections         []string
			highEntropyInfo     []string
			totalEntropyScanned int64
			entropyBudgetHit    bool
			scratch             = make([]byte, scanBufSize)
		)

		for i := range sections {
			sec := &sections[i]
			if sec.Type == shtNull {
				continue
			}

			if sec.Flags&(shfWrite|shfExecInstr) == (shfWrite | shfExecInstr) {
				rwxSections = append(rwxSections, sec.Name)
			}

			// Skip SHT_NOBITS (.bss) and non-allocatable DWARF debug sections (.debug_*, .zdebug_*).
			isDebugSection := (sec.Flags&shfAlloc == 0) &&
				(strings.HasPrefix(sec.Name, ".debug") || strings.HasPrefix(sec.Name, ".zdebug"))

			if sec.Type != shtNobits && !isDebugSection && sec.RawBoundsValid && sec.Size >= MinSectionBytesForEntropy && !entropyBudgetHit {
				toScan := int64(sec.Size)
				if toScan > MaxEntropyScanPerSection {
					toScan = MaxEntropyScanPerSection
				}
				if totalEntropyScanned+toScan > MaxTotalEntropyScanBytes {
					entropyBudgetHit = true
					res.Findings = append(res.Findings, policyFinding(
						CodePolicyEntropyScanLimit,
						fmt.Sprintf("Cumulative ELF section bytes queued for entropy inspection exceeded HexHound's %d-byte limit at section %q.", MaxTotalEntropyScanBytes, sec.Name),
					))
					res.Status = scan.StatusIncomplete
					res.StatusReason = fmt.Sprintf("ELF entropy scan exceeded %d-byte policy cap", MaxTotalEntropyScanBytes)
				} else {
					ent, err := streamShannonEntropy(ra, int64(sec.Offset), toScan, scratch)
					if err != nil {
						res.Sections = sections
						res.MaxRawEnd = maxRawEnd
						res.Status = scan.StatusIncomplete
						res.StatusReason = fmt.Sprintf("computing entropy for ELF section %q: %v", sec.Name, err)
						return res
					}
					totalEntropyScanned += toScan
					sec.Entropy = ent
					sec.EntropyComputed = true
					if ent > HighEntropyThreshold {
						highEntropyInfo = append(highEntropyInfo, fmt.Sprintf("%q (%.2f bits/byte, %d bytes)", sec.Name, ent, sec.Size))
					}
				}
			}
		}

		res.Sections = sections

		if secBoundsErrs > 0 {
			res.Findings = append(res.Findings, specFinding(
				CodeSectionBoundsInvalid,
				fmt.Sprintf("Detected %d ELF section bound violation(s) (e.g., %s).", secBoundsErrs, firstSecErr),
			))
		}
		if len(rwxSections) > 0 {
			res.Findings = append(res.Findings, policyFinding(
				CodeSectionRWX,
				fmt.Sprintf("Detected %d writable-and-executable (RWX) ELF section(s): %s.", len(rwxSections), formatSampleList(rwxSections, MaxSampleItems)),
			))
		}
		if len(highEntropyInfo) > 0 {
			res.Findings = append(res.Findings, policyFinding(
				CodeSectionHighEntropy,
				fmt.Sprintf("Detected %d high-entropy ELF section(s) exceeding %.1f bits/byte: %s; elevated entropy can indicate UPX packing, encryption, or embedded payloads.", len(highEntropyInfo), HighEntropyThreshold, formatSampleList(highEntropyInfo, MaxSampleItems)),
			))
		}
	}

	res.MaxRawEnd = maxRawEnd
	return res
}

func decodeProgramHeader(idx int, raw []byte, hdr Header) ProgramHeader {
	bo := hdr.ByteOrder
	if hdr.Is64Bit {
		return ProgramHeader{
			Index:  idx,
			Type:   bo.Uint32(raw[0:4]),
			Flags:  bo.Uint32(raw[4:8]),
			Offset: bo.Uint64(raw[8:16]),
			VAddr:  bo.Uint64(raw[16:24]),
			PAddr:  bo.Uint64(raw[24:32]),
			FileSz: bo.Uint64(raw[32:40]),
			MemSz:  bo.Uint64(raw[40:48]),
			Align:  bo.Uint64(raw[48:56]),
		}
	}
	return ProgramHeader{
		Index:  idx,
		Type:   bo.Uint32(raw[0:4]),
		Offset: uint64(bo.Uint32(raw[4:8])),
		VAddr:  uint64(bo.Uint32(raw[8:12])),
		PAddr:  uint64(bo.Uint32(raw[12:16])),
		FileSz: uint64(bo.Uint32(raw[16:20])),
		MemSz:  uint64(bo.Uint32(raw[20:24])),
		Flags:  bo.Uint32(raw[24:28]),
		Align:  uint64(bo.Uint32(raw[28:32])),
	}
}

func decodeSectionHeader(idx int, raw []byte, hdr Header) SectionHeader {
	bo := hdr.ByteOrder
	if hdr.Is64Bit {
		return SectionHeader{
			Index:     idx,
			NameIndex: bo.Uint32(raw[0:4]),
			Type:      bo.Uint32(raw[4:8]),
			Flags:     bo.Uint64(raw[8:16]),
			Addr:      bo.Uint64(raw[16:24]),
			Offset:    bo.Uint64(raw[24:32]),
			Size:      bo.Uint64(raw[32:40]),
			Link:      bo.Uint32(raw[40:44]),
			Info:      bo.Uint32(raw[44:48]),
			AddrAlign: bo.Uint64(raw[48:56]),
			EntSize:   bo.Uint64(raw[56:64]),
		}
	}
	return SectionHeader{
		Index:     idx,
		NameIndex: bo.Uint32(raw[0:4]),
		Type:      bo.Uint32(raw[4:8]),
		Flags:     uint64(bo.Uint32(raw[8:12])),
		Addr:      uint64(bo.Uint32(raw[12:16])),
		Offset:    uint64(bo.Uint32(raw[16:20])),
		Size:      uint64(bo.Uint32(raw[20:24])),
		Link:      bo.Uint32(raw[24:28]),
		Info:      bo.Uint32(raw[28:32]),
		AddrAlign: uint64(bo.Uint32(raw[32:36])),
		EntSize:   uint64(bo.Uint32(raw[36:40])),
	}
}

func loadSectionNameTable(ra io.ReaderAt, hdr Header, sections []SectionHeader) []byte {
	if hdr.ShStrNdx == shnUndef || hdr.ShStrNdx == shnXIndex || int(hdr.ShStrNdx) >= len(sections) {
		return nil
	}
	strSec := sections[hdr.ShStrNdx]
	if strSec.Type != shtStrtab || !strSec.RawBoundsValid || strSec.Size == 0 || strSec.Size > MaxSectionNameTableBytes {
		return nil
	}
	buf := make([]byte, strSec.Size)
	if err := readExactAt(ra, buf, int64(strSec.Offset)); err != nil {
		return nil
	}
	return buf
}

func resolveSectionName(strtab []byte, nameIdx uint32, secIdx int) string {
	if strtab == nil || uint64(nameIdx) >= uint64(len(strtab)) {
		return fmt.Sprintf("section#%d", secIdx)
	}
	sub := strtab[nameIdx:]
	nul := bytes.IndexByte(sub, 0)
	if nul < 0 {
		return fmt.Sprintf("section#%d", secIdx)
	}
	if nul == 0 {
		return "<unnamed>"
	}
	return string(sub[:nul])
}

func findLoadSegmentForVAddr(loads []ProgramHeader, vaddr uint64) (ProgramHeader, bool) {
	for _, s := range loads {
		span := s.MemSz
		if span == 0 {
			span = s.FileSz
		}
		if span == 0 {
			continue
		}
		end := s.VAddr + span
		if end < s.VAddr {
			continue
		}
		if vaddr >= s.VAddr && vaddr < end {
			return s, true
		}
	}
	return ProgramHeader{}, false
}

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

func formatSampleList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(items[:limit], ", "), len(items)-limit)
}
