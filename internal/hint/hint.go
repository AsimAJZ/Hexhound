package hint

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const prefixLimit = 512

const CodeCrossFamilyConflict = "hint.cross_family_conflict"

var (
	magicPNG  = []byte{137, 80, 78, 71, 13, 10, 26, 10}
	magicJPEG = []byte{255, 216, 255}
	magicZIP  = []byte{80, 75, 3, 4}
	magicPDF  = []byte{'%', 'P', 'D', 'F'}
	magicPE   = []byte{'M', 'Z'}
	magicOLE2 = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	magic7Z   = []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}
	magicELF  = []byte{0x7F, 'E', 'L', 'F'}
)

// Result is prefix sniff plus hint-layer hypotheses and findings.
type Result struct {
	Path       string
	Size       int64
	Ext        string
	Prefix     []byte
	Hypotheses []scan.FormatHypothesis
	Findings   []scan.Finding
}

// SniffFile reads up to prefixLimit bytes actually present in the file
// and runs the hint layer. It does not use MIME sniffing.
func SniffFile(path string) (Result, error) {
	out := Result{Path: path, Ext: strings.ToLower(filepath.Ext(path))}

	file, err := os.Open(path)
	if err != nil {
		return out, fmt.Errorf("opening %s: %w", path, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return out, fmt.Errorf("stat %s: %w", path, err)
	}
	out.Size = info.Size()

	buf := make([]byte, prefixLimit)
	n, err := io.ReadFull(file, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return out, fmt.Errorf("reading prefix %s: %w", path, err)
	}
	out.Prefix = buf[:n]
	out.Hypotheses, out.Findings = Analyze(out.Ext, out.Prefix)
	return out, nil
}

// Analyze derives format hypotheses and hint-layer Indicators from an
// extension and the bytes actually read from the file prefix.
func Analyze(ext string, prefix []byte) ([]scan.FormatHypothesis, []scan.Finding) {
	ext = strings.ToLower(ext)
	extFamily, hasExtFamily := familyFromExtension(ext)
	magicFamilies := familiesFromMagic(prefix)

	var hyps []scan.FormatHypothesis
	if hasExtFamily {
		hyps = append(hyps, scan.FormatHypothesis{Format: extFamily, Source: scan.SourceExtension})
	}
	for _, m := range magicFamilies {
		hyps = append(hyps, scan.FormatHypothesis{Format: m, Source: scan.SourceMagic})
	}

	var findings []scan.Finding
	if hasExtFamily {
		for _, m := range magicFamilies {
			if !compatible(extFamily, m) {
				findings = append(findings, crossFamilyFinding(ext, extFamily, magicFamilies))
				break
			}
		}
	}
	if len(magicFamilies) > 1 {
		if !hasMagicConflict(findings) {
			findings = append(findings, crossFamilyFinding(ext, extFamily, magicFamilies))
		}
	}
	return hyps, findings
}

func hasMagicConflict(findings []scan.Finding) bool {
	for _, f := range findings {
		if f.Code == CodeCrossFamilyConflict {
			return true
		}
	}
	return false
}

func crossFamilyFinding(ext string, extFamily scan.FormatID, magics []scan.FormatID) scan.Finding {
	return scan.Finding{
		Kind: scan.FindingKindIndicator,
		Code: CodeCrossFamilyConflict,
		Rule: scan.RuleHexHoundPolicy,
		Explanation: fmt.Sprintf(
			"Extension %q claims format family %q; prefix magic indicates %v. This is a HexHound identification-policy Indicator (cross-family conflict), not a file-format specification violation, and not a claim that the file is malware.",
			ext, extFamily, magics,
		),
	}
}

func familyFromExtension(ext string) (scan.FormatID, bool) {
	switch ext {
	case ".png":
		return scan.FormatPNG, true
	case ".jpg", ".jpeg":
		return scan.FormatJPEG, true
	case ".zip", ".docx", ".xlsx", ".pptx", ".jar":
		return scan.FormatZIP, true
	case ".pdf":
		return scan.FormatPDF, true
	case ".exe", ".dll":
		return scan.FormatPE, true
	case ".doc", ".xls", ".ppt", ".dot", ".xlt", ".pps", ".msi", ".msg":
		return scan.FormatOLE2, true
	case ".7z":
		return scan.Format7Z, true
	case ".elf", ".so", ".o", ".ko", ".appimage":
		return scan.FormatELF, true
	default:
		return "", false
	}
}

func familiesFromMagic(prefix []byte) []scan.FormatID {
	var out []scan.FormatID
	if bytes.HasPrefix(prefix, magicPNG) {
		out = append(out, scan.FormatPNG)
	}
	if bytes.HasPrefix(prefix, magicJPEG) {
		out = append(out, scan.FormatJPEG)
	}
	if bytes.HasPrefix(prefix, magicZIP) {
		out = append(out, scan.FormatZIP)
	}
	if bytes.HasPrefix(prefix, magicPDF) {
		out = append(out, scan.FormatPDF)
	}
	if bytes.HasPrefix(prefix, magicPE) {
		out = append(out, scan.FormatPE)
	}
	if bytes.HasPrefix(prefix, magicOLE2) {
		out = append(out, scan.FormatOLE2)
	}
	if bytes.HasPrefix(prefix, magic7Z) {
		out = append(out, scan.Format7Z)
	}
	if bytes.HasPrefix(prefix, magicELF) {
		out = append(out, scan.FormatELF)
	}
	return out
}

func compatible(extFamily, magicFamily scan.FormatID) bool {
	return extFamily == magicFamily
}
