package elf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	elfClass32 uint8 = 1
	elfClass64 uint8 = 2

	elfData2LSB uint8 = 1
	elfData2MSB uint8 = 2

	evCurrent uint8 = 1

	etNone uint16 = 0
	etRel  uint16 = 1
	etExec uint16 = 2
	etDyn  uint16 = 3
	etCore uint16 = 4

	elf32PhdrSize uint16 = 32
	elf64PhdrSize uint16 = 56
	elf32ShdrSize uint16 = 40
	elf64ShdrSize uint16 = 64

	shnUndef  uint16 = 0
	shnXIndex uint16 = 0xFFFF
)

const (
	CodeSignatureInvalid         = "elf.signature_invalid"
	CodeHeaderInvalid            = "elf.header_invalid"
	CodeProgramTableInvalid      = "elf.program_table_invalid"
	CodeSectionTableInvalid      = "elf.section_table_invalid"
	CodePolicyProgramHeaderLimit = "elf.policy_program_header_limit"
	CodePolicySectionHeaderLimit = "elf.policy_section_header_limit"
)

var sigELF = []byte{0x7F, 'E', 'L', 'F'}

// Header holds normalized 64-bit metadata parsed from either a 32-bit (52B)
// or 64-bit (64B) ELF header, supporting both little-endian and big-endian files.
type Header struct {
	Is64Bit      bool
	LittleEndian bool
	ByteOrder    binary.ByteOrder

	OSABI      uint8
	ABIVersion uint8
	Type       uint16
	Machine    uint16
	Version    uint32
	Entry      uint64
	PhOff      uint64
	ShOff      uint64
	Flags      uint32
	EhSize     uint16
	PhEntSize  uint16
	PhNum      uint16
	ShEntSize  uint16
	ShNum      uint16
	ShStrNdx   uint16

	ProgramTableValid bool
	ProgramTableEnd   uint64
	SectionTableValid bool
	SectionTableEnd   uint64
}

// HeaderResult is the outcome of parsing and validating the ELF file header
// and table bounds. CanInspectTables is true when the ELF header and policy
// caps are valid so segment/section inspection can proceed.
type HeaderResult struct {
	Header           Header
	Findings         []scan.Finding
	Status           scan.AnalysisStatus
	StatusReason     string
	CanInspectTables bool
}

// ParseHeader reads and validates the ELF header at offset 0.
func ParseHeader(ra io.ReaderAt, fileSize int64) HeaderResult {
	res := HeaderResult{
		Status: scan.StatusComplete,
	}

	if fileSize < MinELFHeaderSize {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("File is only %d byte(s); a valid ELF binary requires at least a %d-byte header.", fileSize, MinELFHeaderSize),
		))
		return res
	}

	var raw [ELF64HeaderSize]byte
	if err := readExactAt(ra, raw[:MinELFHeaderSize], 0); err != nil {
		return incompleteHeader(res, fmt.Sprintf("reading ELF header: %v", err))
	}

	if !bytes.Equal(raw[0:4], sigELF) {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			"Missing ELF magic signature (expected 7F 45 4C 46 at offset 0).",
		))
		return res
	}

	var hdr Header
	switch raw[4] {
	case elfClass32:
		hdr.Is64Bit = false
	case elfClass64:
		hdr.Is64Bit = true
	default:
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("Invalid ELF EI_CLASS value 0x%02X (expected 1 for ELF32 or 2 for ELF64).", raw[4]),
		))
		return res
	}

	switch raw[5] {
	case elfData2LSB:
		hdr.LittleEndian = true
		hdr.ByteOrder = binary.LittleEndian
	case elfData2MSB:
		hdr.LittleEndian = false
		hdr.ByteOrder = binary.BigEndian
	default:
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("Invalid ELF EI_DATA byte-order value 0x%02X (expected 1 for LSB or 2 for MSB).", raw[5]),
		))
		return res
	}

	if raw[6] != evCurrent {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("Invalid ELF EI_VERSION value %d (expected %d).", raw[6], evCurrent),
		))
		return res
	}

	hdr.OSABI = raw[7]
	hdr.ABIVersion = raw[8]

	if hdr.Is64Bit {
		if fileSize < int64(ELF64HeaderSize) {
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderInvalid,
				fmt.Sprintf("64-bit ELF file is only %d byte(s); requires a %d-byte header.", fileSize, ELF64HeaderSize),
			))
			return res
		}
		if err := readExactAt(ra, raw[MinELFHeaderSize:ELF64HeaderSize], MinELFHeaderSize); err != nil {
			return incompleteHeader(res, fmt.Sprintf("reading 64-bit ELF header extension: %v", err))
		}
	}

	bo := hdr.ByteOrder
	hdr.Type = bo.Uint16(raw[16:18])
	hdr.Machine = bo.Uint16(raw[18:20])
	hdr.Version = bo.Uint32(raw[20:24])

	if hdr.Is64Bit {
		hdr.Entry = bo.Uint64(raw[24:32])
		hdr.PhOff = bo.Uint64(raw[32:40])
		hdr.ShOff = bo.Uint64(raw[40:48])
		hdr.Flags = bo.Uint32(raw[48:52])
		hdr.EhSize = bo.Uint16(raw[52:54])
		hdr.PhEntSize = bo.Uint16(raw[54:56])
		hdr.PhNum = bo.Uint16(raw[56:58])
		hdr.ShEntSize = bo.Uint16(raw[58:60])
		hdr.ShNum = bo.Uint16(raw[60:62])
		hdr.ShStrNdx = bo.Uint16(raw[62:64])
	} else {
		hdr.Entry = uint64(bo.Uint32(raw[24:28]))
		hdr.PhOff = uint64(bo.Uint32(raw[28:32]))
		hdr.ShOff = uint64(bo.Uint32(raw[32:36]))
		hdr.Flags = bo.Uint32(raw[36:40])
		hdr.EhSize = bo.Uint16(raw[40:42])
		hdr.PhEntSize = bo.Uint16(raw[42:44])
		hdr.PhNum = bo.Uint16(raw[44:46])
		hdr.ShEntSize = bo.Uint16(raw[46:48])
		hdr.ShNum = bo.Uint16(raw[48:50])
		hdr.ShStrNdx = bo.Uint16(raw[50:52])
	}

	res.Header = hdr

	expectedEhSize := ELF32HeaderSize
	expectedPhEntSize := elf32PhdrSize
	expectedShEntSize := elf32ShdrSize
	if hdr.Is64Bit {
		expectedEhSize = ELF64HeaderSize
		expectedPhEntSize = elf64PhdrSize
		expectedShEntSize = elf64ShdrSize
	}

	if hdr.EhSize != expectedEhSize {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("ELF header declares e_ehsize=%d (expected %d).", hdr.EhSize, expectedEhSize),
		))
		return res
	}

	// Enforce HexHound policy caps before validating or reading table arrays.
	if hdr.PhNum > MaxProgramHeaders {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyProgramHeaderLimit,
			fmt.Sprintf("ELF header declares %d program headers, exceeding HexHound's %d-header limit.", hdr.PhNum, MaxProgramHeaders),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("ELF program header count exceeded %d-header policy cap", MaxProgramHeaders)
		return res
	}

	if hdr.ShNum > MaxSectionHeaders {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicySectionHeaderLimit,
			fmt.Sprintf("ELF header declares %d section headers, exceeding HexHound's %d-header limit.", hdr.ShNum, MaxSectionHeaders),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("ELF section header count exceeded %d-header policy cap", MaxSectionHeaders)
		return res
	}

	if hdr.PhNum == 0 && hdr.ShNum == 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			"ELF header declares 0 program headers and 0 section headers.",
		))
		return res
	}

	// Validate Program Header Table bounds when present.
	if hdr.PhNum > 0 {
		phBytes := uint64(hdr.PhNum) * uint64(hdr.PhEntSize)
		phEnd := hdr.PhOff + phBytes
		switch {
		case hdr.PhEntSize != expectedPhEntSize:
			res.Findings = append(res.Findings, specFinding(
				CodeProgramTableInvalid,
				fmt.Sprintf("ELF header declares e_phentsize=%d (expected %d).", hdr.PhEntSize, expectedPhEntSize),
			))
		case hdr.PhOff == 0 || hdr.PhOff < uint64(hdr.EhSize):
			res.Findings = append(res.Findings, specFinding(
				CodeProgramTableInvalid,
				fmt.Sprintf("ELF Program Header Table offset %d overlaps the %d-byte ELF header.", hdr.PhOff, hdr.EhSize),
			))
		case phEnd < hdr.PhOff || phEnd > uint64(fileSize):
			res.Findings = append(res.Findings, specFinding(
				CodeProgramTableInvalid,
				fmt.Sprintf("ELF Program Header Table [offset=%d, size=%d] extends past EOF (%d bytes).", hdr.PhOff, phBytes, fileSize),
			))
		default:
			hdr.ProgramTableValid = true
			hdr.ProgramTableEnd = phEnd
		}
	}

	// Validate Section Header Table bounds when present (e_shnum == 0 is normal for stripped ELFs).
	if hdr.ShNum > 0 {
		shBytes := uint64(hdr.ShNum) * uint64(hdr.ShEntSize)
		shEnd := hdr.ShOff + shBytes
		switch {
		case hdr.ShEntSize != expectedShEntSize:
			res.Findings = append(res.Findings, specFinding(
				CodeSectionTableInvalid,
				fmt.Sprintf("ELF header declares e_shentsize=%d (expected %d).", hdr.ShEntSize, expectedShEntSize),
			))
		case hdr.ShOff == 0 || hdr.ShOff < uint64(hdr.EhSize):
			res.Findings = append(res.Findings, specFinding(
				CodeSectionTableInvalid,
				fmt.Sprintf("ELF Section Header Table offset %d overlaps the %d-byte ELF header.", hdr.ShOff, hdr.EhSize),
			))
		case shEnd < hdr.ShOff || shEnd > uint64(fileSize):
			res.Findings = append(res.Findings, specFinding(
				CodeSectionTableInvalid,
				fmt.Sprintf("ELF Section Header Table [offset=%d, size=%d] extends past EOF (%d bytes).", hdr.ShOff, shBytes, fileSize),
			))
		default:
			hdr.SectionTableValid = true
			hdr.SectionTableEnd = shEnd
			if hdr.ShStrNdx != shnUndef && hdr.ShStrNdx != shnXIndex && hdr.ShStrNdx >= hdr.ShNum {
				res.Findings = append(res.Findings, specFinding(
					CodeSectionTableInvalid,
					fmt.Sprintf("ELF e_shstrndx=%d exceeds section count %d.", hdr.ShStrNdx, hdr.ShNum),
				))
			}
		}
	}

	res.Header = hdr
	res.CanInspectTables = hdr.ProgramTableValid || hdr.SectionTableValid
	return res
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
		Explanation: detail + " This is an ELF file-format specification violation, not proof that the file is malicious or merely corrupted.",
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
	res.CanInspectTables = false
	return res
}
