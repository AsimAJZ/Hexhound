package pe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	dosHeaderSize      = 64
	peSigSize          = 4
	coffHeaderSize     = 20
	sectionHeaderSize  = 40
	pe32MinOptSize     = 96
	pe32PlusMinOptSize = 112

	pe32Magic     uint16 = 0x010B
	pe32PlusMagic uint16 = 0x020B

	maxDataDirectories uint32 = 16
	dirEntrySecurity   uint32 = 4

	charDLL uint16 = 0x2000
)

var (
	sigMZ = []byte{'M', 'Z'}
	sigPE = []byte{'P', 'E', 0x00, 0x00}
)

const (
	CodeDOSHeaderInvalid     = "pe.dos_header_invalid"
	CodeELFANewInvalid       = "pe.e_lfanew_invalid"
	CodeSignatureInvalid     = "pe.signature_invalid"
	CodeHeaderTruncated      = "pe.header_truncated"
	CodeOptionalHeaderBad    = "pe.optional_header_invalid"
	CodeAlignmentInvalid     = "pe.alignment_invalid"
	CodeSizeOfHeadersInvalid = "pe.size_of_headers_invalid"
	CodeDataDirectoryInvalid = "pe.data_directory_invalid"
	CodeSecurityDirInvalid   = "pe.security_directory_invalid"
	CodePolicySectionCount   = "pe.policy_section_count"
	CodePolicyOptHeaderSize  = "pe.policy_optional_header_size"
)

// Headers holds the parsed DOS, COFF, and Optional Header metadata needed by
// section inspection and overlay analysis.
type Headers struct {
	ELFANew              uint32
	Machine              uint16
	NumberOfSections     uint16
	TimeDateStamp        uint32
	SizeOfOptionalHeader uint16
	Characteristics      uint16

	IsPE32Plus          bool
	AddressOfEntryPoint uint32
	ImageBase           uint64
	SectionAlignment    uint32
	FileAlignment       uint32
	SizeOfImage         uint32
	SizeOfHeaders       uint32
	Subsystem           uint16
	DllCharacteristics  uint16

	SectionTableOffset int64
	SectionTableEnd    int64

	HasSecurityDir    bool
	SecurityDirValid  bool
	SecurityDirOffset uint64
	SecurityDirSize   uint64
}

// IsDLL reports whether the COFF Characteristics mark this image as a DLL.
func (h Headers) IsDLL() bool {
	return h.Characteristics&charDLL != 0
}

// HeaderResult is the outcome of parsing and validating the PE header stack.
// CanWalkSections is true only when the Section Table is safely readable.
type HeaderResult struct {
	Headers         Headers
	Findings        []scan.Finding
	Status          scan.AnalysisStatus
	StatusReason    string
	CanWalkSections bool
}

// ParseHeaders reads and validates the DOS header, PE\0\0 signature, COFF header,
// and PE32/PE32+ Optional Header from ra.
func ParseHeaders(ra io.ReaderAt, fileSize int64) HeaderResult {
	res := HeaderResult{
		Status: scan.StatusComplete,
	}

	if fileSize < dosHeaderSize {
		res.Findings = append(res.Findings, specFinding(
			CodeDOSHeaderInvalid,
			fmt.Sprintf("File is %d bytes; a valid PE file requires at least a %d-byte DOS header.", fileSize, dosHeaderSize),
		))
		return res
	}

	var dosHdr [dosHeaderSize]byte
	if err := readExactAt(ra, dosHdr[:], 0); err != nil {
		return incompleteHeaders(res, fmt.Sprintf("reading DOS header: %v", err))
	}

	if !bytes.Equal(dosHdr[0:2], sigMZ) {
		res.Findings = append(res.Findings, specFinding(
			CodeDOSHeaderInvalid,
			fmt.Sprintf("Leading 2 bytes (0x%02X%02X) do not match the required DOS MZ signature (0x4D5A).", dosHdr[0], dosHdr[1]),
		))
		return res
	}

	eLfanew := binary.LittleEndian.Uint32(dosHdr[60:64])
	if int64(eLfanew) < dosHeaderSize || int64(eLfanew) > fileSize-(peSigSize+coffHeaderSize) {
		res.Findings = append(res.Findings, specFinding(
			CodeELFANewInvalid,
			fmt.Sprintf("DOS e_lfanew offset (%d) falls outside valid bounds (%d..%d) for a %d-byte file.", eLfanew, dosHeaderSize, fileSize-(peSigSize+coffHeaderSize), fileSize),
		))
		return res
	}

	// Read PE\0\0 signature (4 bytes) + COFF header (20 bytes).
	var peAndCoff [peSigSize + coffHeaderSize]byte
	if err := readExactAt(ra, peAndCoff[:], int64(eLfanew)); err != nil {
		return incompleteHeaders(res, fmt.Sprintf("reading PE/COFF header: %v", err))
	}

	if !bytes.Equal(peAndCoff[0:4], sigPE) {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("Bytes at e_lfanew offset %d (0x%02X%02X%02X%02X) do not match required PE\\x00\\x00 signature.", eLfanew, peAndCoff[0], peAndCoff[1], peAndCoff[2], peAndCoff[3]),
		))
		return res
	}

	coff := peAndCoff[4:]
	hdr := Headers{
		ELFANew:              eLfanew,
		Machine:              binary.LittleEndian.Uint16(coff[0:2]),
		NumberOfSections:     binary.LittleEndian.Uint16(coff[2:4]),
		TimeDateStamp:        binary.LittleEndian.Uint32(coff[4:8]),
		SizeOfOptionalHeader: binary.LittleEndian.Uint16(coff[16:18]),
		Characteristics:      binary.LittleEndian.Uint16(coff[18:20]),
	}
	res.Headers = hdr

	// Enforce HexHound policy caps before allocating or walking sections.
	if hdr.NumberOfSections > MaxSectionCount {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicySectionCount,
			fmt.Sprintf("PE COFF header declares %d sections, exceeding HexHound's %d-section limit.", hdr.NumberOfSections, MaxSectionCount),
		))
		return incompleteHeaders(res, fmt.Sprintf("section count %d exceeded %d-section policy cap", hdr.NumberOfSections, MaxSectionCount))
	}

	if hdr.SizeOfOptionalHeader > MaxOptionalHeaderSize {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyOptHeaderSize,
			fmt.Sprintf("PE SizeOfOptionalHeader (%d bytes) exceeds HexHound's %d-byte limit.", hdr.SizeOfOptionalHeader, MaxOptionalHeaderSize),
		))
		return incompleteHeaders(res, fmt.Sprintf("optional header size %d exceeded %d-byte policy cap", hdr.SizeOfOptionalHeader, MaxOptionalHeaderSize))
	}

	if hdr.SizeOfOptionalHeader < 2 {
		res.Findings = append(res.Findings, specFinding(
			CodeOptionalHeaderBad,
			fmt.Sprintf("PE SizeOfOptionalHeader is %d bytes; executable PE images require a PE32 or PE32+ Optional Header.", hdr.SizeOfOptionalHeader),
		))
		return res
	}

	optOffset := int64(eLfanew) + peSigSize + coffHeaderSize
	secTableOffset := optOffset + int64(hdr.SizeOfOptionalHeader)
	secTableEnd := secTableOffset + int64(hdr.NumberOfSections)*sectionHeaderSize

	if secTableOffset > fileSize {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderTruncated,
			fmt.Sprintf("Optional Header (offset %d, size %d) extends past EOF (%d bytes).", optOffset, hdr.SizeOfOptionalHeader, fileSize),
		))
		return res
	}

	if secTableEnd > fileSize {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderTruncated,
			fmt.Sprintf("Section Table (%d sections at offset %d, ending at %d) extends past EOF (%d bytes).", hdr.NumberOfSections, secTableOffset, secTableEnd, fileSize),
		))
		return res
	}

	hdr.SectionTableOffset = secTableOffset
	hdr.SectionTableEnd = secTableEnd

	optBuf := make([]byte, hdr.SizeOfOptionalHeader)
	if err := readExactAt(ra, optBuf, optOffset); err != nil {
		return incompleteHeaders(res, fmt.Sprintf("reading PE Optional Header: %v", err))
	}

	magic := binary.LittleEndian.Uint16(optBuf[0:2])
	var (
		minOptSize    int
		numDirsOffset int
		dataDirOffset int
	)

	switch magic {
	case pe32Magic:
		hdr.IsPE32Plus = false
		minOptSize = pe32MinOptSize
		numDirsOffset = 92
		dataDirOffset = 96
	case pe32PlusMagic:
		hdr.IsPE32Plus = true
		minOptSize = pe32PlusMinOptSize
		numDirsOffset = 108
		dataDirOffset = 112
	default:
		res.Findings = append(res.Findings, specFinding(
			CodeOptionalHeaderBad,
			fmt.Sprintf("Optional Header magic 0x%04X is not PE32 (0x010B) or PE32+ (0x020B).", magic),
		))
		res.Headers = hdr
		return res
	}

	if len(optBuf) < minOptSize {
		res.Findings = append(res.Findings, specFinding(
			CodeOptionalHeaderBad,
			fmt.Sprintf("Optional Header size is %d bytes; minimum size for magic 0x%04X is %d bytes.", len(optBuf), magic, minOptSize),
		))
		res.Headers = hdr
		return res
	}

	hdr.AddressOfEntryPoint = binary.LittleEndian.Uint32(optBuf[16:20])
	if hdr.IsPE32Plus {
		hdr.ImageBase = binary.LittleEndian.Uint64(optBuf[24:32])
	} else {
		hdr.ImageBase = uint64(binary.LittleEndian.Uint32(optBuf[28:32]))
	}
	hdr.SectionAlignment = binary.LittleEndian.Uint32(optBuf[32:36])
	hdr.FileAlignment = binary.LittleEndian.Uint32(optBuf[36:40])
	hdr.SizeOfImage = binary.LittleEndian.Uint32(optBuf[56:60])
	hdr.SizeOfHeaders = binary.LittleEndian.Uint32(optBuf[60:64])
	hdr.Subsystem = binary.LittleEndian.Uint16(optBuf[68:70])
	hdr.DllCharacteristics = binary.LittleEndian.Uint16(optBuf[70:72])

	// Validate SectionAlignment and FileAlignment per PE/COFF spec.
	if !validAlignments(hdr.SectionAlignment, hdr.FileAlignment) {
		res.Findings = append(res.Findings, specFinding(
			CodeAlignmentInvalid,
			fmt.Sprintf("Invalid PE alignments (SectionAlignment=%d, FileAlignment=%d); alignments must be powers of 2 with FileAlignment <= SectionAlignment.", hdr.SectionAlignment, hdr.FileAlignment),
		))
	}

	// Validate SizeOfHeaders covers the actual header stack and stays inside the file/image.
	if uint64(hdr.SizeOfHeaders) < uint64(hdr.SectionTableEnd) ||
		uint64(hdr.SizeOfHeaders) > uint64(fileSize) ||
		(hdr.SizeOfImage > 0 && hdr.SizeOfHeaders > hdr.SizeOfImage) {
		res.Findings = append(res.Findings, specFinding(
			CodeSizeOfHeadersInvalid,
			fmt.Sprintf("SizeOfHeaders (%d) is inconsistent with header stack end (%d), file size (%d), or SizeOfImage (%d).", hdr.SizeOfHeaders, hdr.SectionTableEnd, fileSize, hdr.SizeOfImage),
		))
	}

	// Validate Data Directory count and inspect Security Directory (index 4).
	numDirs := binary.LittleEndian.Uint32(optBuf[numDirsOffset : numDirsOffset+4])
	availDirSlots := uint32((len(optBuf) - dataDirOffset) / 8)
	if numDirs > maxDataDirectories || numDirs > availDirSlots {
		res.Findings = append(res.Findings, specFinding(
			CodeDataDirectoryInvalid,
			fmt.Sprintf("Optional Header declares %d data directories, exceeding standard maximum (%d) or available header space (%d slots).", numDirs, maxDataDirectories, availDirSlots),
		))
	}

	effectiveDirs := numDirs
	if effectiveDirs > availDirSlots {
		effectiveDirs = availDirSlots
	}

	if effectiveDirs > dirEntrySecurity {
		secPos := dataDirOffset + int(dirEntrySecurity)*8
		secOff := uint64(binary.LittleEndian.Uint32(optBuf[secPos : secPos+4]))
		secSize := uint64(binary.LittleEndian.Uint32(optBuf[secPos+4 : secPos+8]))

		if secOff != 0 || secSize != 0 {
			hdr.HasSecurityDir = true
			if secOff == 0 || secSize == 0 ||
				secOff < uint64(hdr.SectionTableEnd) ||
				secOff > uint64(fileSize) ||
				secSize > uint64(fileSize)-secOff {
				res.Findings = append(res.Findings, specFinding(
					CodeSecurityDirInvalid,
					fmt.Sprintf("Security Directory (Authenticode table) range [offset=%d, size=%d] falls outside valid file bounds (%d..%d).", secOff, secSize, hdr.SectionTableEnd, fileSize),
				))
			} else {
				hdr.SecurityDirValid = true
				hdr.SecurityDirOffset = secOff
				hdr.SecurityDirSize = secSize
			}
		}
	}

	res.Headers = hdr
	res.CanWalkSections = true
	return res
}

func validAlignments(sectionAlign, fileAlign uint32) bool {
	if !isPowerOfTwo(sectionAlign) || !isPowerOfTwo(fileAlign) {
		return false
	}
	if fileAlign > sectionAlign {
		return false
	}
	if sectionAlign >= 4096 {
		return fileAlign >= 512 && fileAlign <= 65536
	}
	return fileAlign == sectionAlign
}

func isPowerOfTwo(v uint32) bool {
	return v != 0 && (v&(v-1)) == 0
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
		Explanation: detail + " This is a PE file-format specification violation, not proof that the file is malicious or merely corrupted.",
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

func incompleteHeaders(res HeaderResult, reason string) HeaderResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanWalkSections = false
	return res
}
