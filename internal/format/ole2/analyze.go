package ole2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	dirEntrySize = 128

	objTypeUnknown uint8 = 0x00
	objTypeStorage uint8 = 0x01
	objTypeStream  uint8 = 0x02
	objTypeRoot    uint8 = 0x05
)

const (
	CodeRootEntryMissing    = "ole2.root_entry_missing"
	CodeDirEntryInvalid     = "ole2.dir_entry_invalid"
	CodeStreamBoundsInvalid = "ole2.stream_bounds_invalid"
	CodePolicyDirEntryLimit = "ole2.policy_dir_entry_limit"
	CodeVBAMacro            = "ole2.vba_macro"
	CodeEmbeddedPackage     = "ole2.embedded_package"
	CodeEquationEditor      = "ole2.equation_editor"
	CodeEncrypted           = "ole2.encrypted"
)

// clsidEquation3 is the MS-CFB mixed-endian binary encoding of
// Microsoft Equation Editor 3.0 CLSID {0002CE02-0000-0000-C000-000000000046}.
var clsidEquation3 = []byte{
	0x02, 0xCE, 0x02, 0x00,
	0x00, 0x00,
	0x00, 0x00,
	0xC0, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

// Result is the complete output of the OLE2/CFB format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

type dirStats struct {
	invalidEntries   int
	firstInvalidDesc string

	boundsErrors    int
	firstBoundsDesc string

	vbaSamples      []string
	vbaSeen         map[string]struct{}
	packageSamples  []string
	packageSeen     map[string]struct{}
	equationSamples []string
	equationSeen    map[string]struct{}
	encryptSamples  []string
	encryptSeen     map[string]struct{}
}

// AnalyzeFile opens path read-only and runs the full static OLE2/CFB analyzer
// (header validation, bounded DIFAT/FAT traversal, directory walk, and Office indicators).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening OLE2 file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat OLE2 file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects an OLE2/CFB byte stream from ra up to fileSize bytes without executing it.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	hdrRes := ParseHeader(ra, fileSize)
	res := Result{
		Findings:     hdrRes.Findings,
		Status:       hdrRes.Status,
		StatusReason: hdrRes.StatusReason,
	}
	if !hdrRes.CanWalkFAT {
		return res
	}

	hdr := hdrRes.Header
	fatRes := LoadFAT(ra, fileSize, hdr)
	res.Findings = append(res.Findings, fatRes.Findings...)
	if fatRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = fatRes.StatusReason
	}
	if !fatRes.CanWalkDir {
		return res
	}

	entriesPerSector := int(hdr.SectorSize / dirEntrySize)
	maxDirSectors := MaxDirectoryEntries / entriesPerSector
	if maxDirSectors < 1 {
		maxDirSectors = 1
	}

	// Allow one sector past maxDirSectors so we can distinguish an exact-limit
	// directory from one that exceeds MaxDirectoryEntries.
	dirChain := fatRes.FAT.FollowChain(hdr.FirstDirSector, hdr, fileSize, maxDirSectors+1, "directory")
	res.Findings = append(res.Findings, dirChain.Findings...)
	if dirChain.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = dirChain.StatusReason
	}

	if len(dirChain.Sectors) == 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeRootEntryMissing,
			"OLE2 Directory stream contains no readable sectors; a valid compound file requires a Root Storage entry.",
		))
		return res
	}

	stats := &dirStats{
		vbaSeen:      make(map[string]struct{}),
		packageSeen:  make(map[string]struct{}),
		equationSeen: make(map[string]struct{}),
		encryptSeen:  make(map[string]struct{}),
	}

	secBuf := make([]byte, hdr.SectorSize)
	inspectedEntries := 0
	rootValid := false
	entryCapHit := false

	for _, secID := range dirChain.Sectors {
		off, ok := hdr.SectorInBounds(secID, fileSize)
		if !ok {
			continue
		}
		if err := readExactAt(ra, secBuf, off); err != nil {
			res.Findings = append(res.Findings, stats.buildFindings(rootValid)...)
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("reading OLE2 directory sector %d at offset %d: %v", secID, off, err)
			return res
		}

		for slot := 0; slot < entriesPerSector; slot++ {
			if inspectedEntries >= MaxDirectoryEntries {
				entryCapHit = true
				break
			}

			raw := secBuf[slot*dirEntrySize : (slot+1)*dirEntrySize]
			entryIdx := inspectedEntries
			inspectedEntries++

			objType := raw[66]
			if entryIdx == 0 {
				if objType == objTypeRoot {
					rootValid = true
				}
			}

			if objType == objTypeUnknown {
				continue
			}

			switch objType {
			case objTypeStorage, objTypeStream, objTypeRoot:
				if entryIdx > 0 && objType == objTypeRoot {
					stats.recordInvalid(fmt.Sprintf("duplicate Root Storage at directory entry %d", entryIdx))
				}
			default:
				stats.recordInvalid(fmt.Sprintf("directory entry %d has invalid object type 0x%02X", entryIdx, objType))
				continue
			}

			nameByteLen := binary.LittleEndian.Uint16(raw[64:66])
			name, ok := decodeDirName(raw[0:64], nameByteLen)
			if !ok {
				stats.recordInvalid(fmt.Sprintf("directory entry %d has invalid UTF-16LE name byte length %d", entryIdx, nameByteLen))
				continue
			}

			startSec := binary.LittleEndian.Uint32(raw[116:120])
			var streamSize uint64
			if hdr.MajorVersion == cfbVersion3 {
				// MS-CFB section 2.6.1: v3 readers must use only the low 32 bits.
				streamSize = uint64(binary.LittleEndian.Uint32(raw[120:124]))
			} else {
				streamSize = binary.LittleEndian.Uint64(raw[120:128])
			}

			// Validate stream bounds for non-empty streams and the Root mini-stream container.
			if (objType == objTypeStream || objType == objTypeRoot) && streamSize > 0 {
				if streamSize > uint64(fileSize) {
					stats.recordBounds(fmt.Sprintf("%q declares %d bytes, exceeding file size (%d bytes)", displayDirName(name), streamSize, fileSize))
				} else if objType == objTypeRoot || streamSize >= uint64(hdr.MiniStreamCutoff) {
					if _, inBounds := hdr.SectorInBounds(startSec, fileSize); !inBounds {
						stats.recordBounds(fmt.Sprintf("%q starts at out-of-bounds sector 0x%08X", displayDirName(name), startSec))
					}
				}
			}

			clsid := raw[80:96]
			stats.classifyEntry(objType, name, clsid)
		}

		if entryCapHit {
			break
		}
	}

	res.Findings = append(res.Findings, stats.buildFindings(rootValid)...)

	if entryCapHit {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyDirEntryLimit,
			fmt.Sprintf("OLE2 Directory stream exceeded HexHound's %d-entry inspection limit.", MaxDirectoryEntries),
		))
		if res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("OLE2 directory exceeded %d-entry policy cap", MaxDirectoryEntries)
		}
	}

	return res
}

func (s *dirStats) recordInvalid(desc string) {
	if s.invalidEntries == 0 {
		s.firstInvalidDesc = desc
	}
	s.invalidEntries++
}

func (s *dirStats) recordBounds(desc string) {
	if s.boundsErrors == 0 {
		s.firstBoundsDesc = desc
	}
	s.boundsErrors++
}

func (s *dirStats) classifyEntry(objType uint8, name string, clsid []byte) {
	norm := normalizeDirName(name)
	disp := displayDirName(name)

	switch norm {
	case "vba", "macros", "_vba_project", "vba_project", "_vba_project_cur", "projectwm":
		addUniqueSample(&s.vbaSamples, s.vbaSeen, disp)
	case "ole10native", "package", "objectpool":
		addUniqueSample(&s.packageSamples, s.packageSeen, disp)
	case "equation native":
		addUniqueSample(&s.equationSamples, s.equationSeen, disp)
	case "encryptedpackage", "encryptioninfo":
		addUniqueSample(&s.encryptSamples, s.encryptSeen, disp)
	}

	if objType == objTypeStorage && bytes.Equal(clsid, clsidEquation3) {
		addUniqueSample(&s.equationSamples, s.equationSeen, disp+" (Equation 3.0 CLSID)")
	}
}

func (s *dirStats) buildFindings(rootValid bool) []scan.Finding {
	var findings []scan.Finding

	if !rootValid {
		findings = append(findings, specFinding(
			CodeRootEntryMissing,
			"OLE2 Directory entry 0 is not a valid Root Storage (object type 0x05).",
		))
	}
	if s.invalidEntries > 0 {
		findings = append(findings, specFinding(
			CodeDirEntryInvalid,
			fmt.Sprintf("Detected %d malformed OLE2 directory entry violation(s) (e.g., %s).", s.invalidEntries, s.firstInvalidDesc),
		))
	}
	if s.boundsErrors > 0 {
		findings = append(findings, specFinding(
			CodeStreamBoundsInvalid,
			fmt.Sprintf("Detected %d OLE2 stream size or sector-bound violation(s) (e.g., %s).", s.boundsErrors, s.firstBoundsDesc),
		))
	}
	if len(s.vbaSamples) > 0 {
		findings = append(findings, policyFinding(
			CodeVBAMacro,
			fmt.Sprintf("Detected OLE2 VBA macro storage/stream indicator(s): %s; embedded macros are a primary Office malware execution vector.", formatSamples(s.vbaSamples, len(s.vbaSeen))),
		))
	}
	if len(s.packageSamples) > 0 {
		findings = append(findings, policyFinding(
			CodeEmbeddedPackage,
			fmt.Sprintf("Detected embedded OLE package/native payload indicator(s): %s; Ole10Native and Package streams are commonly used to drop executables or scripts.", formatSamples(s.packageSamples, len(s.packageSeen))),
		))
	}
	if len(s.equationSamples) > 0 {
		findings = append(findings, policyFinding(
			CodeEquationEditor,
			fmt.Sprintf("Detected Microsoft Equation Editor indicator(s): %s; legacy Equation Editor objects are a high-risk Office exploit surface.", formatSamples(s.equationSamples, len(s.equationSeen))),
		))
	}
	if len(s.encryptSamples) > 0 {
		findings = append(findings, policyFinding(
			CodeEncrypted,
			fmt.Sprintf("Detected Office encryption stream(s): %s; encrypted container payloads cannot be inspected statically without credentials.", formatSamples(s.encryptSamples, len(s.encryptSeen))),
		))
	}

	return findings
}

func decodeDirName(rawName []byte, nameByteLen uint16) (string, bool) {
	if nameByteLen == 0 {
		return "", true
	}
	if nameByteLen > 64 || nameByteLen%2 != 0 {
		return "", false
	}
	u16Len := int(nameByteLen / 2)
	u16 := make([]uint16, u16Len)
	for i := 0; i < u16Len; i++ {
		u16[i] = binary.LittleEndian.Uint16(rawName[i*2 : i*2+2])
	}
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return string(utf16.Decode(u16)), true
}

func normalizeDirName(name string) string {
	trimmed := strings.TrimLeftFunc(name, func(r rune) bool {
		return r < 0x20
	})
	return strings.ToLower(strings.TrimSpace(trimmed))
}

func displayDirName(name string) string {
	cleaned := strings.TrimLeftFunc(name, func(r rune) bool {
		return r < 0x20
	})
	if cleaned == "" {
		return fmt.Sprintf("%q", name)
	}
	return cleaned
}

func addUniqueSample(samples *[]string, seen map[string]struct{}, label string) {
	if _, dup := seen[label]; dup {
		return
	}
	seen[label] = struct{}{}
	if len(*samples) < MaxSampleNames {
		*samples = append(*samples, label)
	}
}

func formatSamples(samples []string, total int) string {
	quoted := make([]string, len(samples))
	for i, s := range samples {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	if total > len(samples) {
		return fmt.Sprintf("%s (+%d more)", strings.Join(quoted, ", "), total-len(samples))
	}
	return strings.Join(quoted, ", ")
}
