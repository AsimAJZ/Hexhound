package ole2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	// MS-CFB special sector sentinel values (MS-CFB section 2.1).
	MaxRegSect uint32 = 0xFFFFFFFA // Maximum regular sector index
	DIFSect    uint32 = 0xFFFFFFFC // DIFAT sector marker in FAT
	FATSect    uint32 = 0xFFFFFFFD // FAT sector marker in FAT
	EndOfChain uint32 = 0xFFFFFFFE // End of linked sector chain
	FreeSect   uint32 = 0xFFFFFFFF // Unallocated sector

	headerDIFATCount   = 109
	expectedByteOrder  = 0xFFFE
	expectedMiniShift  = 6    // 2^6 = 64 bytes
	expectedMiniCutoff = 4096 // 0x1000 bytes
	cfbVersion3        = 3
	cfbVersion4        = 4
	sectorShiftV3      = 9  // 2^9 = 512 bytes
	sectorShiftV4      = 12 // 2^12 = 4096 bytes
)

const (
	CodeSignatureInvalid = "ole2.signature_invalid"
	CodeHeaderInvalid    = "ole2.header_invalid"
	CodePolicyFATLimit   = "ole2.policy_fat_limit"
	CodePolicyDIFATLimit = "ole2.policy_difat_limit"
)

var sigOLE2 = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// Header holds parsed metadata from the 512-byte MS-CFB header.
type Header struct {
	MinorVersion        uint16
	MajorVersion        uint16
	ByteOrder           uint16
	SectorShift         uint16
	SectorSize          uint32
	MiniSectorShift     uint16
	MiniSectorSize      uint32
	NumDirectorySectors uint32
	NumFATSectors       uint32
	FirstDirSector      uint32
	MiniStreamCutoff    uint32
	FirstMiniFATSector  uint32
	NumMiniFATSectors   uint32
	FirstDIFATSector    uint32
	NumDIFATSectors     uint32
	HeaderDIFAT         [headerDIFATCount]uint32
}

// SectorOffset returns the byte offset of regular sector secID in the file,
// reporting false if secID is a special sentinel or cannot be represented.
func (h Header) SectorOffset(secID uint32) (int64, bool) {
	if secID > MaxRegSect || h.SectorSize == 0 {
		return 0, false
	}
	// Sector 0 always begins immediately after the header sector (offset = SectorSize).
	off := (uint64(secID) + 1) * uint64(h.SectorSize)
	if off > math.MaxInt64 {
		return 0, false
	}
	return int64(off), true
}

// SectorInBounds returns the byte offset of secID if the full sector fits within fileSize.
func (h Header) SectorInBounds(secID uint32, fileSize int64) (int64, bool) {
	off, ok := h.SectorOffset(secID)
	if !ok || fileSize < int64(h.SectorSize) {
		return 0, false
	}
	if off > fileSize-int64(h.SectorSize) {
		return 0, false
	}
	return off, true
}

// HeaderResult is the outcome of parsing and validating the MS-CFB header.
// CanWalkFAT is true only when sector geometry and FAT/DIFAT policy caps are valid.
type HeaderResult struct {
	Header       Header
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
	CanWalkFAT   bool
}

// ParseHeader reads and validates the 512-byte MS-CFB header at offset 0.
func ParseHeader(ra io.ReaderAt, fileSize int64) HeaderResult {
	res := HeaderResult{
		Status: scan.StatusComplete,
	}

	if fileSize < HeaderSize {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("File is only %d byte(s); a valid OLE2/CFB file requires at least a %d-byte header.", fileSize, HeaderSize),
		))
		return res
	}

	var raw [HeaderSize]byte
	if err := readExactAt(ra, raw[:], 0); err != nil {
		return incompleteHeader(res, fmt.Sprintf("reading OLE2 header: %v", err))
	}

	if !bytes.Equal(raw[0:8], sigOLE2) {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			"Missing OLE2/CFB magic signature (expected D0 CF 11 E0 A1 B1 1A E1 at offset 0).",
		))
		return res
	}

	hdr := Header{
		MinorVersion:        binary.LittleEndian.Uint16(raw[24:26]),
		MajorVersion:        binary.LittleEndian.Uint16(raw[26:28]),
		ByteOrder:           binary.LittleEndian.Uint16(raw[28:30]),
		SectorShift:         binary.LittleEndian.Uint16(raw[30:32]),
		MiniSectorShift:     binary.LittleEndian.Uint16(raw[32:34]),
		NumDirectorySectors: binary.LittleEndian.Uint32(raw[40:44]),
		NumFATSectors:       binary.LittleEndian.Uint32(raw[44:48]),
		FirstDirSector:      binary.LittleEndian.Uint32(raw[48:52]),
		MiniStreamCutoff:    binary.LittleEndian.Uint32(raw[56:60]),
		FirstMiniFATSector:  binary.LittleEndian.Uint32(raw[60:64]),
		NumMiniFATSectors:   binary.LittleEndian.Uint32(raw[64:68]),
		FirstDIFATSector:    binary.LittleEndian.Uint32(raw[68:72]),
		NumDIFATSectors:     binary.LittleEndian.Uint32(raw[72:76]),
	}

	for i := 0; i < headerDIFATCount; i++ {
		off := 76 + i*4
		hdr.HeaderDIFAT[i] = binary.LittleEndian.Uint32(raw[off : off+4])
	}

	// 1. Validate byte order (MS-CFB requires little-endian 0xFFFE).
	if hdr.ByteOrder != expectedByteOrder {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("Invalid OLE2 byte-order marker 0x%04X (expected 0x%04X).", hdr.ByteOrder, expectedByteOrder),
		))
		res.Header = hdr
		return res
	}

	// 2. Validate CFB version and matching sector shift.
	switch hdr.MajorVersion {
	case cfbVersion3:
		if hdr.SectorShift != sectorShiftV3 {
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderInvalid,
				fmt.Sprintf("OLE2 v3 header declares SectorShift=%d (expected %d for 512-byte sectors).", hdr.SectorShift, sectorShiftV3),
			))
			res.Header = hdr
			return res
		}
		hdr.SectorSize = 1 << sectorShiftV3
	case cfbVersion4:
		if hdr.SectorShift != sectorShiftV4 {
			res.Findings = append(res.Findings, specFinding(
				CodeHeaderInvalid,
				fmt.Sprintf("OLE2 v4 header declares SectorShift=%d (expected %d for 4096-byte sectors).", hdr.SectorShift, sectorShiftV4),
			))
			res.Header = hdr
			return res
		}
		hdr.SectorSize = 1 << sectorShiftV4
	default:
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("Unsupported OLE2 major version %d (expected 3 or 4).", hdr.MajorVersion),
		))
		res.Header = hdr
		return res
	}

	if fileSize < int64(hdr.SectorSize) {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 v%d file (%d bytes) is smaller than one full %d-byte header sector.", hdr.MajorVersion, fileSize, hdr.SectorSize),
		))
		res.Header = hdr
		return res
	}

	// 3. Validate non-fatal structural fields (collect findings, keep walking).
	if hdr.MiniSectorShift != expectedMiniShift {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 header declares MiniSectorShift=%d (expected %d for 64-byte mini-sectors).", hdr.MiniSectorShift, expectedMiniShift),
		))
	} else {
		hdr.MiniSectorSize = 1 << expectedMiniShift
	}

	if hdr.MiniStreamCutoff != expectedMiniCutoff {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 header declares MiniStreamCutoffSize=%d (expected %d).", hdr.MiniStreamCutoff, expectedMiniCutoff),
		))
	}

	if hdr.MajorVersion == cfbVersion3 && hdr.NumDirectorySectors != 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 v3 header declares NumDirectorySectors=%d (specification requires 0 for v3).", hdr.NumDirectorySectors),
		))
	}

	res.Header = hdr

	// 4. Enforce HexHound policy caps before loading FAT/DIFAT tables.
	if hdr.NumFATSectors > MaxFATSectors || int64(hdr.NumFATSectors)*int64(hdr.SectorSize) > MaxFATTableBytes {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyFATLimit,
			fmt.Sprintf("OLE2 header declares %d FAT sectors (%d bytes), exceeding HexHound's limit (%d sectors / %d bytes).", hdr.NumFATSectors, int64(hdr.NumFATSectors)*int64(hdr.SectorSize), MaxFATSectors, MaxFATTableBytes),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = "OLE2 FAT sector count exceeded policy cap"
		return res
	}

	if hdr.NumDIFATSectors > MaxDIFATSectors {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyDIFATLimit,
			fmt.Sprintf("OLE2 header declares %d DIFAT sectors, exceeding HexHound's %d-sector limit.", hdr.NumDIFATSectors, MaxDIFATSectors),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = "OLE2 DIFAT sector count exceeded policy cap"
		return res
	}

	// 5. Validate mandatory FAT and Directory entry pointers.
	if hdr.NumFATSectors == 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			"OLE2 header declares 0 FAT sectors; a valid compound file requires at least one FAT sector.",
		))
		return res
	}

	if hdr.FirstDirSector > MaxRegSect {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 header declares invalid FirstDirectorySectorLocation 0x%08X.", hdr.FirstDirSector),
		))
		return res
	}

	if hdr.NumDIFATSectors > 0 && hdr.FirstDIFATSector > MaxRegSect {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderInvalid,
			fmt.Sprintf("OLE2 header declares %d DIFAT sector(s) but FirstDIFATSectorLocation is 0x%08X.", hdr.NumDIFATSectors, hdr.FirstDIFATSector),
		))
		return res
	}

	res.CanWalkFAT = true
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
		Explanation: detail + " This is an OLE2/CFB file-format specification violation, not proof that the file is malicious or merely corrupted.",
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
	res.CanWalkFAT = false
	return res
}
