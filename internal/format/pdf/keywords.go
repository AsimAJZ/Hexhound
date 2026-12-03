package pdf

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeJavaScript          = "pdf.javascript"
	CodeAutoAction          = "pdf.auto_action"
	CodeLaunchAction        = "pdf.launch_action"
	CodeEmbeddedFile        = "pdf.embedded_file"
	CodeXFAOrRichMedia      = "pdf.xfa_or_richmedia"
	CodeObfuscatedKeyword   = "pdf.obfuscated_keyword"
	CodeEncrypted           = "pdf.encrypted"
	CodeURIAction           = "pdf.uri_action"
	CodeIncrementalFlood    = "pdf.incremental_update_flood"
	CodePolicyScanSizeLimit = "pdf.policy_scan_size"

	maxPDFNameRawLen = 128
	maxURIExtractLen = 256
)

// BodyResult holds all active-content, obfuscation, URI, and policy findings
// collected while streaming the PDF body.
type BodyResult struct {
	EOFCount     int
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

type bodyStats struct {
	jsCount         int
	autoActionCount int
	launchCount     int
	embeddedCount   int
	xfaRichCount    int
	encryptCount    int
	uriCount        int
	eofCount        int

	obfuscated map[string]struct{}
	uriSeen    map[string]struct{}
	uriSamples []string
}

// ScanBody streams PDF bytes starting at startOffset up to MaxScanBytes,
// decoding #XX hex-escaped PDF names and tracking active-content indicators.
func ScanBody(ra io.ReaderAt, fileSize, startOffset int64) BodyResult {
	res := BodyResult{
		Status: scan.StatusComplete,
	}

	if startOffset < 0 {
		startOffset = 0
	}
	if startOffset >= fileSize {
		return res
	}

	totalToScan := fileSize - startOffset
	truncatedByPolicy := false
	if totalToScan > MaxScanBytes {
		totalToScan = MaxScanBytes
		truncatedByPolicy = true
	}

	stats := &bodyStats{
		obfuscated: make(map[string]struct{}),
		uriSeen:    make(map[string]struct{}),
	}

	buf := make([]byte, scanOverlapBytes+scanBufSize)
	carryLen := 0
	remaining := totalToScan
	readPos := startOffset
	hasPrev := false
	var prevByte byte

	for remaining > 0 {
		toRead := int64(scanBufSize)
		if toRead > remaining {
			toRead = remaining
		}

		if err := readExactAt(ra, buf[carryLen:carryLen+int(toRead)], readPos); err != nil {
			res.EOFCount = stats.eofCount
			res.Findings = stats.buildFindings()
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("streaming PDF body at offset %d: %v", readPos, err)
			return res
		}

		readPos += toRead
		remaining -= toRead
		hasMore := remaining > 0

		window := buf[:carryLen+int(toRead)]
		scanLimit := len(window)
		if hasMore {
			scanLimit = len(window) - scanOverlapBytes
		}

		scanWindow(window, scanLimit, hasPrev, prevByte, hasMore, stats)

		if hasMore {
			prevByte = window[scanLimit-1]
			hasPrev = true
			copy(buf[:scanOverlapBytes], window[scanLimit:])
			carryLen = scanOverlapBytes
		}
	}

	res.EOFCount = stats.eofCount
	res.Findings = stats.buildFindings()

	if truncatedByPolicy {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyScanSizeLimit,
			fmt.Sprintf("PDF body size (%d bytes) exceeded HexHound's %d-byte streaming inspection limit; only the first %d bytes were scanned.", fileSize-startOffset, MaxScanBytes, MaxScanBytes),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("PDF body scan exceeded %d-byte policy cap", MaxScanBytes)
	}

	return res
}

func scanWindow(window []byte, scanLimit int, hasPrev bool, prevByte byte, hasMore bool, stats *bodyStats) {
	for i := 0; i < scanLimit; i++ {
		switch window[i] {
		case '/':
			name, endIdx, usedHex := decodePDFName(window, i)
			if name == "" {
				continue
			}
			stats.recordKeyword(name, usedHex, window, endIdx)

		case '%':
			if !bytes.HasPrefix(window[i:], sigEOF) {
				continue
			}
			// Require %%EOF to begin on a fresh line (or start of scanned body).
			var left byte
			leftPresent := false
			if i > 0 {
				left = window[i-1]
				leftPresent = true
			} else if hasPrev {
				left = prevByte
				leftPresent = true
			}
			if leftPresent && left != '\n' && left != '\r' {
				continue
			}

			after := i + len(sigEOF)
			if after < len(window) {
				if !isPDFWhitespace(window[after]) && window[after] != '%' {
					continue
				}
			} else if hasMore {
				continue
			}
			stats.eofCount++
		}
	}
}

func (s *bodyStats) recordKeyword(name string, usedHex bool, window []byte, endIdx int) {
	tracked := true
	switch name {
	case "JavaScript", "JS":
		s.jsCount++
	case "OpenAction", "AA":
		s.autoActionCount++
	case "Launch":
		s.launchCount++
	case "EmbeddedFile", "EmbeddedFiles":
		s.embeddedCount++
	case "XFA", "RichMedia":
		s.xfaRichCount++
	case "Encrypt":
		s.encryptCount++
	case "URI":
		s.uriCount++
		if target, ok := extractPDFStringAfter(window, endIdx); ok && target != "" {
			if _, dup := s.uriSeen[target]; !dup {
				s.uriSeen[target] = struct{}{}
				if len(s.uriSamples) < MaxSampleURLs {
					s.uriSamples = append(s.uriSamples, target)
				}
			}
		}
	default:
		tracked = false
	}

	if tracked && usedHex {
		s.obfuscated["/"+name] = struct{}{}
	}
}

func (s *bodyStats) buildFindings() []scan.Finding {
	var findings []scan.Finding

	if s.jsCount > 0 {
		findings = append(findings, policyFinding(
			CodeJavaScript,
			fmt.Sprintf("Detected %d PDF JavaScript keyword reference(s) (/JavaScript or /JS); embedded scripts are a primary PDF attack surface.", s.jsCount),
		))
	}
	if s.autoActionCount > 0 {
		findings = append(findings, policyFinding(
			CodeAutoAction,
			fmt.Sprintf("Detected %d PDF automatic-action trigger(s) (/OpenAction or /AA); these trigger actions automatically when a document or page is opened.", s.autoActionCount),
		))
	}
	if s.launchCount > 0 {
		findings = append(findings, policyFinding(
			CodeLaunchAction,
			fmt.Sprintf("Detected %d PDF /Launch action reference(s); /Launch actions can invoke external applications or operating-system commands.", s.launchCount),
		))
	}
	if s.embeddedCount > 0 {
		findings = append(findings, policyFinding(
			CodeEmbeddedFile,
			fmt.Sprintf("Detected %d PDF embedded-file reference(s) (/EmbeddedFile or /EmbeddedFiles); PDFs can carry attached executables or scripts inside embedded streams.", s.embeddedCount),
		))
	}
	if s.xfaRichCount > 0 {
		findings = append(findings, policyFinding(
			CodeXFAOrRichMedia,
			fmt.Sprintf("Detected %d PDF active-form or rich-media reference(s) (/XFA or /RichMedia); these features expose complex parser and scripting attack surfaces.", s.xfaRichCount),
		))
	}
	if len(s.obfuscated) > 0 {
		names := make([]string, 0, len(s.obfuscated))
		for k := range s.obfuscated {
			names = append(names, k)
		}
		sort.Strings(names)
		findings = append(findings, policyFinding(
			CodeObfuscatedKeyword,
			fmt.Sprintf("Detected hex-escaped (#XX) obfuscation on tracked PDF keyword(s): %s; legitimate PDF generators rarely hex-escape standard ASCII dictionary keys.", strings.Join(names, ", ")),
		))
	}
	if s.encryptCount > 0 {
		findings = append(findings, policyFinding(
			CodeEncrypted,
			fmt.Sprintf("Detected %d PDF /Encrypt dictionary reference(s); encrypted PDF streams cannot be inspected statically without decryption credentials.", s.encryptCount),
		))
	}
	if s.uriCount > 0 {
		var detail string
		if len(s.uriSamples) > 0 {
			quoted := make([]string, len(s.uriSamples))
			for i, u := range s.uriSamples {
				quoted[i] = fmt.Sprintf("%q", u)
			}
			extra := ""
			if len(s.uriSeen) > len(s.uriSamples) {
				extra = fmt.Sprintf(" (+%d more unique)", len(s.uriSeen)-len(s.uriSamples))
			}
			detail = fmt.Sprintf("Detected %d PDF /URI external-link action(s) (%d unique inline target(s), e.g., %s%s).", s.uriCount, len(s.uriSeen), strings.Join(quoted, ", "), extra)
		} else {
			detail = fmt.Sprintf("Detected %d PDF /URI external-link action reference(s).", s.uriCount)
		}
		findings = append(findings, policyFinding(CodeURIAction, detail))
	}
	if s.eofCount > MaxEOFMarkers {
		findings = append(findings, policyFinding(
			CodeIncrementalFlood,
			fmt.Sprintf("Detected %d %%%%EOF incremental-update markers, exceeding HexHound's %d-marker threshold; excessive incremental updates can obscure overridden objects.", s.eofCount, MaxEOFMarkers),
		))
	}

	return findings
}

// decodePDFName parses a PDF Name object starting at window[start] == '/',
// decoding #XX hex escapes per ISO 32000-1 section 7.3.5.
func decodePDFName(window []byte, start int) (string, int, bool) {
	i := start + 1
	limit := start + 1 + maxPDFNameRawLen
	if limit > len(window) {
		limit = len(window)
	}

	var (
		out     [maxPDFNameRawLen]byte
		outLen  int
		usedHex bool
	)

	for i < limit {
		b := window[i]
		if isPDFWhitespace(b) || isPDFDelimiter(b) {
			break
		}
		if b == '#' && i+2 < limit {
			hi, ok1 := parseHexNibble(window[i+1])
			lo, ok2 := parseHexNibble(window[i+2])
			if ok1 && ok2 {
				decoded := (hi << 4) | lo
				if decoded != 0x00 {
					out[outLen] = decoded
					outLen++
					usedHex = true
					i += 3
					continue
				}
			}
		}
		out[outLen] = b
		outLen++
		i++
	}

	if outLen == 0 {
		return "", i, false
	}
	return string(out[:outLen]), i, usedHex
}

// extractPDFStringAfter reads a PDF literal string "(...)" or hex string "<...>"
// immediately following optional whitespace/comments after a /URI name.
func extractPDFStringAfter(window []byte, pos int) (string, bool) {
	i := pos
	for i < len(window) {
		if isPDFWhitespace(window[i]) {
			i++
			continue
		}
		if window[i] == '%' {
			for i < len(window) && window[i] != '\n' && window[i] != '\r' {
				i++
			}
			continue
		}
		break
	}
	if i >= len(window) {
		return "", false
	}

	switch window[i] {
	case '(':
		return parseLiteralPDFString(window, i+1)
	case '<':
		// Distinguish a hex string "<...>" from a dictionary opener "<<".
		if i+1 < len(window) && window[i+1] == '<' {
			return "", false
		}
		return parseHexPDFString(window, i+1)
	default:
		return "", false
	}
}

func parseLiteralPDFString(window []byte, start int) (string, bool) {
	var out strings.Builder
	depth := 1
	limit := start + maxURIExtractLen
	if limit > len(window) {
		limit = len(window)
	}

	for i := start; i < limit; i++ {
		b := window[i]
		if b == '\\' {
			if i+1 >= limit {
				break
			}
			i++
			next := window[i]
			switch next {
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case '(', ')', '\\':
				out.WriteByte(next)
			case '\r':
				if i+1 < limit && window[i+1] == '\n' {
					i++
				}
			case '\n':
				// Escaped line continuation inside a literal string.
			default:
				if next >= '0' && next <= '7' {
					val := next - '0'
					for k := 0; k < 2 && i+1 < limit && window[i+1] >= '0' && window[i+1] <= '7'; k++ {
						i++
						val = (val << 3) | (window[i] - '0')
					}
					if val >= 0x20 && val <= 0x7E {
						out.WriteByte(val)
					}
				} else {
					out.WriteByte(next)
				}
			}
			continue
		}

		if b == '(' {
			depth++
			out.WriteByte(b)
			continue
		}
		if b == ')' {
			depth--
			if depth == 0 {
				return strings.TrimSpace(out.String()), true
			}
			out.WriteByte(b)
			continue
		}
		if b >= 0x20 && b <= 0x7E {
			out.WriteByte(b)
		}
	}

	return "", false
}

func parseHexPDFString(window []byte, start int) (string, bool) {
	var out strings.Builder
	limit := start + maxURIExtractLen*2
	if limit > len(window) {
		limit = len(window)
	}

	var (
		hasHigh bool
		high    byte
	)

	for i := start; i < limit; i++ {
		b := window[i]
		if b == '>' {
			if hasHigh {
				// Per PDF spec, an odd trailing hex digit is padded with a low 0 nibble.
				if ch := high << 4; ch >= 0x20 && ch <= 0x7E {
					out.WriteByte(ch)
				}
			}
			return strings.TrimSpace(out.String()), true
		}
		if isPDFWhitespace(b) {
			continue
		}
		nib, ok := parseHexNibble(b)
		if !ok {
			return "", false
		}
		if !hasHigh {
			high = nib
			hasHigh = true
		} else {
			ch := (high << 4) | nib
			if ch >= 0x20 && ch <= 0x7E {
				out.WriteByte(ch)
			}
			hasHigh = false
		}
	}

	return "", false
}

func parseHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}
