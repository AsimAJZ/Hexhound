package pdf

import (
	"bytes"
	"fmt"
	"io"
	"strconv"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeHeaderMissing        = "pdf.header_missing"
	CodePrependedData        = "pdf.prepended_data"
	CodeVersionInvalid       = "pdf.version_invalid"
	CodeEOFMissing           = "pdf.eof_missing"
	CodeTrailingDataAfterEOF = "pdf.trailing_data_after_eof"
	CodeStartXRefMissing     = "pdf.startxref_missing"
	CodeStartXRefInvalid     = "pdf.startxref_invalid"
	CodeXRefInvalid          = "pdf.xref_invalid"
)

var (
	sigPDFHeader = []byte("%PDF-")
	sigEOF       = []byte("%%EOF")
	kwStartXRef  = []byte("startxref")
	kwXRef       = []byte("xref")
	kwObj        = []byte("obj")
)

// Framing holds validated outer-structure metadata for a PDF file.
type Framing struct {
	HeaderOffset     int64
	VersionMajor     byte
	VersionMinor     byte
	HasEOF           bool
	EOFOffset        int64
	StartXRefOffset  int64
	HasStartXRef     bool
	XRefTargetOffset int64
}

// FramingResult is the outcome of PDF header, trailer, and xref-target checks.
// CanScanBody is true whenever a %PDF- header was found and I/O succeeded.
type FramingResult struct {
	Framing      Framing
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
	CanScanBody  bool
}

// ParseFraming validates the leading %PDF-X.Y header, final %%EOF marker,
// trailing bytes, startxref offset, and target xref/XRef object header.
func ParseFraming(ra io.ReaderAt, fileSize int64) FramingResult {
	res := FramingResult{
		Status: scan.StatusComplete,
	}

	if fileSize <= 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderMissing,
			"File is empty; a valid PDF requires a leading %PDF-X.Y header.",
		))
		return res
	}

	// 1. Search leading window for "%PDF-".
	hdrWin := fileSize
	if hdrWin > HeaderSearchWindow {
		hdrWin = HeaderSearchWindow
	}
	hdrBuf := make([]byte, hdrWin)
	if err := readExactAt(ra, hdrBuf, 0); err != nil {
		return incompleteFraming(res, fmt.Sprintf("reading PDF header window: %v", err))
	}

	hdrIdx := bytes.Index(hdrBuf, sigPDFHeader)
	if hdrIdx < 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeHeaderMissing,
			fmt.Sprintf("No %%PDF- header found within the first %d byte(s) of the file.", hdrWin),
		))
		return res
	}

	res.Framing.HeaderOffset = int64(hdrIdx)
	res.CanScanBody = true

	if hdrIdx > 0 {
		res.Findings = append(res.Findings, policyFinding(
			CodePrependedData,
			fmt.Sprintf("Found %d prepended byte(s) before the %%PDF- header; leading data before %%PDF- is commonly used in polyglot files.", hdrIdx),
		))
	}

	// Validate version token immediately following "%PDF-" (e.g., 1.0..1.7 or 2.0).
	verStart := hdrIdx + len(sigPDFHeader)
	if major, minor, ok := parsePDFVersion(hdrBuf[verStart:]); ok {
		res.Framing.VersionMajor = major
		res.Framing.VersionMinor = minor
	} else {
		res.Findings = append(res.Findings, specFinding(
			CodeVersionInvalid,
			"PDF header does not declare a valid PDF specification version (expected 1.0..1.7 or 2.0 immediately after %PDF-).",
		))
	}

	// 2. Read trailing window and locate the final "%%EOF" marker.
	tailLen := fileSize
	if tailLen > TrailerSearchWindow {
		tailLen = TrailerSearchWindow
	}
	tailStart := fileSize - tailLen
	tailBuf := make([]byte, tailLen)
	if err := readExactAt(ra, tailBuf, tailStart); err != nil {
		return incompleteFraming(res, fmt.Sprintf("reading PDF trailer window: %v", err))
	}

	eofRel := bytes.LastIndex(tailBuf, sigEOF)
	if eofRel < 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeEOFMissing,
			fmt.Sprintf("No %%%%EOF trailer marker found within the final %d byte(s) of the file.", tailLen),
		))
		return res
	}

	res.Framing.HasEOF = true
	res.Framing.EOFOffset = tailStart + int64(eofRel)

	// Check for non-whitespace trailing payload after "%%EOF".
	afterEOF := tailBuf[eofRel+len(sigEOF):]
	trimmedTrailing := trimLeadingPDFWhitespace(afterEOF)
	if len(trimmedTrailing) > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeTrailingDataAfterEOF,
			fmt.Sprintf("Found %d non-whitespace trailing byte(s) after the final %%%%EOF marker.", len(trimmedTrailing)),
		))
	}

	// 3. Locate the final "startxref" keyword before "%%EOF" and parse its offset.
	sxrefRel := findLastKeyword(tailBuf[:eofRel], kwStartXRef)
	if sxrefRel < 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeStartXRefMissing,
			"No startxref keyword found preceding the final %%EOF marker.",
		))
		return res
	}

	sxrefAbs := tailStart + int64(sxrefRel)
	between := tailBuf[sxrefRel+len(kwStartXRef) : eofRel]
	xrefOff, ok := parseStartXRefOffset(between)
	if !ok {
		res.Findings = append(res.Findings, specFinding(
			CodeStartXRefInvalid,
			"startxref is not followed by a valid non-negative decimal byte offset before %%EOF.",
		))
		return res
	}

	res.Framing.HasStartXRef = true
	res.Framing.StartXRefOffset = sxrefAbs
	res.Framing.XRefTargetOffset = xrefOff

	// Verify startxref points inside the file and strictly before the startxref keyword.
	// When prepended bytes exist, viewers resolve startxref relative to HeaderOffset
	// (or occasionally as an absolute file offset).
	candidateOffsets := make([]int64, 0, 2)
	if res.Framing.HeaderOffset > 0 {
		relTarget := res.Framing.HeaderOffset + xrefOff
		if relTarget >= res.Framing.HeaderOffset && relTarget < sxrefAbs {
			candidateOffsets = append(candidateOffsets, relTarget)
		}
	}
	if xrefOff >= 0 && xrefOff < sxrefAbs && (len(candidateOffsets) == 0 || candidateOffsets[0] != xrefOff) {
		candidateOffsets = append(candidateOffsets, xrefOff)
	}

	if len(candidateOffsets) == 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeStartXRefInvalid,
			fmt.Sprintf("startxref offset (%d) falls outside valid bounds (must precede startxref at byte offset %d).", xrefOff, sxrefAbs),
		))
		return res
	}

	// 4. Probe the target offset for a classic "xref" table or PDF 1.5+ indirect XRef stream.
	validTarget := false
	for _, target := range candidateOffsets {
		probeLen := int64(256)
		if rem := sxrefAbs - target; rem < probeLen {
			probeLen = rem
		}
		if probeLen <= 0 {
			continue
		}
		probe := make([]byte, probeLen)
		if err := readExactAt(ra, probe, target); err != nil {
			return incompleteFraming(res, fmt.Sprintf("probing PDF xref target at offset %d: %v", target, err))
		}
		if isValidXRefTarget(probe) {
			validTarget = true
			break
		}
	}

	if !validTarget {
		res.Findings = append(res.Findings, specFinding(
			CodeXRefInvalid,
			fmt.Sprintf("startxref target offset (%d) does not begin with a classic xref table or an indirect XRef stream object.", xrefOff),
		))
	}

	return res
}

func parsePDFVersion(afterHeader []byte) (byte, byte, bool) {
	if len(afterHeader) < 3 {
		return 0, 0, false
	}
	major, dot, minor := afterHeader[0], afterHeader[1], afterHeader[2]
	if dot != '.' {
		return 0, 0, false
	}
	validVersion := (major == '1' && minor >= '0' && minor <= '7') || (major == '2' && minor == '0')
	if !validVersion {
		return 0, 0, false
	}
	if len(afterHeader) > 3 {
		next := afterHeader[3]
		if !isPDFWhitespace(next) && next != '%' {
			return 0, 0, false
		}
	}
	return major, minor, true
}

func findLastKeyword(buf, kw []byte) int {
	end := len(buf)
	for end >= len(kw) {
		idx := bytes.LastIndex(buf[:end], kw)
		if idx < 0 {
			return -1
		}
		leftOK := idx == 0 || isPDFWhitespace(buf[idx-1]) || isPDFDelimiter(buf[idx-1])
		rightIdx := idx + len(kw)
		rightOK := rightIdx == len(buf) || isPDFWhitespace(buf[rightIdx]) || isPDFDelimiter(buf[rightIdx])
		if leftOK && rightOK {
			return idx
		}
		end = idx
	}
	return -1
}

// parseStartXRefOffset extracts the single non-negative decimal integer between
// "startxref" and "%%EOF", ignoring PDF whitespace and "%" line comments.
func parseStartXRefOffset(between []byte) (int64, bool) {
	var tokens []string
	i := 0
	for i < len(between) {
		b := between[i]
		if isPDFWhitespace(b) {
			i++
			continue
		}
		if b == '%' {
			for i < len(between) && between[i] != '\n' && between[i] != '\r' {
				i++
			}
			continue
		}
		start := i
		for i < len(between) && !isPDFWhitespace(between[i]) && between[i] != '%' {
			i++
		}
		tokens = append(tokens, string(between[start:i]))
		if len(tokens) > 1 {
			return 0, false
		}
	}

	if len(tokens) != 1 || len(tokens[0]) == 0 {
		return 0, false
	}
	tok := tokens[0]
	for j := 0; j < len(tok); j++ {
		if tok[j] < '0' || tok[j] > '9' {
			return 0, false
		}
	}
	val, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || val < 0 {
		return 0, false
	}
	return val, true
}

// isValidXRefTarget reports whether probe begins (after optional whitespace) with
// either "xref" (classic table) or "<objNum> <genNum> obj <<" (PDF 1.5+ XRef stream).
func isValidXRefTarget(probe []byte) bool {
	s := trimLeadingPDFWhitespace(probe)
	if len(s) == 0 {
		return false
	}

	// Classic cross-reference table: "xref" followed by whitespace or EOF.
	if bytes.HasPrefix(s, kwXRef) {
		if len(s) == len(kwXRef) || isPDFWhitespace(s[len(kwXRef)]) {
			return true
		}
	}

	// PDF 1.5+ cross-reference stream object: "<uint> <uint> obj <<".
	i := 0
	n1 := consumeDigits(s, i)
	if n1 == 0 {
		return false
	}
	i += n1

	ws1 := consumeWhitespace(s, i)
	if ws1 == 0 {
		return false
	}
	i += ws1

	n2 := consumeDigits(s, i)
	if n2 == 0 {
		return false
	}
	i += n2

	ws2 := consumeWhitespace(s, i)
	if ws2 == 0 {
		return false
	}
	i += ws2

	if !bytes.HasPrefix(s[i:], kwObj) {
		return false
	}
	i += len(kwObj)
	if i < len(s) && !isPDFWhitespace(s[i]) && !isPDFDelimiter(s[i]) {
		return false
	}

	// Skip whitespace and any optional PDF comments before checking for "<<" dictionary start.
	for i < len(s) {
		if isPDFWhitespace(s[i]) {
			i++
			continue
		}
		if s[i] == '%' {
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
			continue
		}
		break
	}

	return bytes.HasPrefix(s[i:], []byte("<<"))
}

func consumeDigits(b []byte, start int) int {
	i := start
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i - start
}

func consumeWhitespace(b []byte, start int) int {
	i := start
	for i < len(b) && isPDFWhitespace(b[i]) {
		i++
	}
	return i - start
}

func trimLeadingPDFWhitespace(b []byte) []byte {
	i := 0
	for i < len(b) && isPDFWhitespace(b[i]) {
		i++
	}
	return b[i:]
}

func isPDFWhitespace(b byte) bool {
	switch b {
	case 0x00, '\t', '\n', '\f', '\r', ' ':
		return true
	default:
		return false
	}
}

func isPDFDelimiter(b byte) bool {
	switch b {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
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
		Explanation: detail + " This is a PDF file-format specification violation, not proof that the file is malicious or merely corrupted.",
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

func incompleteFraming(res FramingResult, reason string) FramingResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanScanBody = false
	return res
}
