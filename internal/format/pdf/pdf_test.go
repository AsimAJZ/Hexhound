package pdf

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func hasPDFFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

// buildClassicPDF constructs a minimal valid PDF with a classic xref table.
func buildClassicPDF(version, body string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%%PDF-%s\n", version)
	if body != "" {
		buf.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			buf.WriteByte('\n')
		}
	}
	xrefOffset := buf.Len()
	buf.WriteString("xref\n0 1\n0000000000 65535 f \n")
	buf.WriteString("trailer\n<< /Size 1 >>\n")
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xrefOffset)
	return buf.Bytes()
}

// buildXRefStreamPDF constructs a minimal valid PDF 1.7 using an indirect /XRef stream.
func buildXRefStreamPDF(body string) []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n")
	if body != "" {
		buf.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			buf.WriteByte('\n')
		}
	}
	xrefOffset := buf.Len()
	buf.WriteString("1 0 obj\n<< /Type /XRef /Size 2 >>\nstream\n\nendstream\nendobj\n")
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xrefOffset)
	return buf.Bytes()
}

// prefixSuffixReaderAt serves a fixed prefix, zero-filled middle, and fixed suffix
// up to totalSize without allocating a multi-megabyte slice in memory.
type prefixSuffixReaderAt struct {
	prefix    []byte
	suffix    []byte
	totalSize int64
}

func (r *prefixSuffixReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.totalSize {
		return 0, io.EOF
	}
	avail := r.totalSize - off
	toRead := len(p)
	eof := false
	if int64(toRead) > avail {
		toRead = int(avail)
		eof = true
	}

	suffixStart := r.totalSize - int64(len(r.suffix))
	for i := 0; i < toRead; i++ {
		pos := off + int64(i)
		switch {
		case pos < int64(len(r.prefix)):
			p[i] = r.prefix[pos]
		case pos >= suffixStart:
			p[i] = r.suffix[pos-suffixStart]
		default:
			p[i] = ' '
		}
	}

	if eof {
		return toRead, io.EOF
	}
	return toRead, nil
}

func TestAnalyzeValidPDFs(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "valid classic PDF 1.4",
			data: buildClassicPDF("1.4", "1 0 obj\n<< /Type /Catalog >>\nendobj"),
		},
		{
			name: "valid PDF 1.7 with indirect XRef stream",
			data: buildXRefStreamPDF("2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj"),
		},
		{
			name: "valid PDF 2.0 with trailing whitespace after %%EOF",
			data: append(buildClassicPDF("2.0", ""), []byte("   \r\n\t\n")...),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
		})
	}
}

func TestAnalyzeFramingViolations(t *testing.T) {
	valid := buildClassicPDF("1.7", "1 0 obj\n<< /Type /Catalog >>\nendobj")

	tests := []struct {
		name     string
		data     []byte
		wantCode string
	}{
		{
			name:     "empty file",
			data:     nil,
			wantCode: CodeHeaderMissing,
		},
		{
			name:     "missing %PDF- header",
			data:     []byte("NOT A PDF FILE AT ALL"),
			wantCode: CodeHeaderMissing,
		},
		{
			name:     "prepended polyglot bytes before %PDF-",
			data:     append([]byte("MZ-POLYGLOT-STUB"), valid...),
			wantCode: CodePrependedData,
		},
		{
			name:     "invalid PDF version 9.9",
			data:     buildClassicPDF("9.9", ""),
			wantCode: CodeVersionInvalid,
		},
		{
			name:     "missing %%EOF marker",
			data:     []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"),
			wantCode: CodeEOFMissing,
		},
		{
			name:     "trailing payload after %%EOF",
			data:     append(append([]byte(nil), valid...), []byte("HIDDEN_TRAILING_PAYLOAD")...),
			wantCode: CodeTrailingDataAfterEOF,
		},
		{
			name:     "missing startxref keyword",
			data:     []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"),
			wantCode: CodeStartXRefMissing,
		},
		{
			name:     "non-numeric startxref offset",
			data:     []byte("%PDF-1.7\nstartxref\nabc\n%%EOF\n"),
			wantCode: CodeStartXRefInvalid,
		},
		{
			name:     "out-of-bounds startxref offset",
			data:     []byte("%PDF-1.7\nstartxref\n999999\n%%EOF\n"),
			wantCode: CodeStartXRefInvalid,
		},
		{
			name:     "startxref points to non-xref content",
			data:     []byte("%PDF-1.7\nGARBAGE_NOT_XREF\nstartxref\n9\n%%EOF\n"),
			wantCode: CodeXRefInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasPDFFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeKeywordsObfuscationAndURIs(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantCode string
	}{
		{
			name:     "JavaScript action",
			body:     "1 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj",
			wantCode: CodeJavaScript,
		},
		{
			name:     "OpenAction auto-trigger",
			body:     "1 0 obj\n<< /OpenAction 2 0 R >>\nendobj",
			wantCode: CodeAutoAction,
		},
		{
			name:     "Launch external command",
			body:     "1 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj",
			wantCode: CodeLaunchAction,
		},
		{
			name:     "EmbeddedFile attachment",
			body:     "1 0 obj\n<< /Type /EmbeddedFile >>\nendobj",
			wantCode: CodeEmbeddedFile,
		},
		{
			name:     "XFA active form",
			body:     "1 0 obj\n<< /XFA 2 0 R >>\nendobj",
			wantCode: CodeXFAOrRichMedia,
		},
		{
			name:     "Encrypted PDF dictionary",
			body:     "1 0 obj\n<< /Encrypt 2 0 R >>\nendobj",
			wantCode: CodeEncrypted,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildClassicPDF("1.7", tt.body)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s, want complete", res.Status)
			}
			if !hasPDFFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}

	t.Run("hex-escaped keyword triggers both capability and obfuscation", func(t *testing.T) {
		data := buildClassicPDF("1.7", "1 0 obj\n<< /S /J#61vaScript /O#70enAction 2 0 R >>\nendobj")
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		for _, want := range []string{CodeJavaScript, CodeAutoAction, CodeObfuscatedKeyword} {
			if !hasPDFFindingCode(res.Findings, want) {
				t.Fatalf("expected %s, got %+v", want, res.Findings)
			}
		}
	})

	t.Run("extracts literal and hex /URI targets and deduplicates", func(t *testing.T) {
		// "https://hex.example" in hex = 68747470733a2f2f6865782e6578616d706c65
		body := strings.Join([]string{
			"1 0 obj << /S /URI /URI (https://literal.example/a) >> endobj",
			"2 0 obj << /S /URI /URI (https://literal.example/a) >> endobj",
			"3 0 obj << /S /URI /URI <68747470733a2f2f6865782e6578616d706c65> >> endobj",
		}, "\n")
		data := buildClassicPDF("1.7", body)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if len(res.Findings) != 1 || res.Findings[0].Code != CodeURIAction {
			t.Fatalf("expected single %s finding, got %+v", CodeURIAction, res.Findings)
		}
		exp := res.Findings[0].Explanation
		if !strings.Contains(exp, "https://literal.example/a") || !strings.Contains(exp, "https://hex.example") {
			t.Fatalf("URI explanation missing expected targets: %s", exp)
		}
		if !strings.Contains(exp, "2 unique inline target(s)") {
			t.Fatalf("expected 2 unique targets in explanation, got: %s", exp)
		}
	})

	t.Run("detects obfuscated keyword and URI straddling 32 KiB chunk boundary", func(t *testing.T) {
		// Position tokens right across scanBufSize (32768) so scanOverlapBytes is exercised.
		pad := strings.Repeat(" ", scanBufSize-15)
		body := pad + "/J#61vaScript /URI (https://boundary.example/hit)"
		data := buildClassicPDF("1.7", body)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		for _, want := range []string{CodeJavaScript, CodeObfuscatedKeyword, CodeURIAction} {
			if !hasPDFFindingCode(res.Findings, want) {
				t.Fatalf("expected %s across chunk boundary, got %+v", want, res.Findings)
			}
		}
	})

	t.Run("incremental update flood exceeds MaxEOFMarkers", func(t *testing.T) {
		var body strings.Builder
		for i := 0; i < MaxEOFMarkers+2; i++ {
			body.WriteString("%%EOF\n")
		}
		data := buildClassicPDF("1.7", body.String())
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPDFFindingCode(res.Findings, CodeIncrementalFlood) {
			t.Fatalf("expected %s, got %+v", CodeIncrementalFlood, res.Findings)
		}
	})
}

func TestAnalyzePolicyCapAndMultiFindingCollection(t *testing.T) {
	t.Run("body exceeding MaxScanBytes fails closed", func(t *testing.T) {
		prefix := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n")
		suffix := []byte("\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n10\n%%EOF\n")
		ra := &prefixSuffixReaderAt{
			prefix:    prefix,
			suffix:    suffix,
			totalSize: MaxScanBytes + 4096,
		}

		res := Analyze(ra, ra.totalSize)
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasPDFFindingCode(res.Findings, CodePolicyScanSizeLimit) {
			t.Fatalf("expected %s, got %+v", CodePolicyScanSizeLimit, res.Findings)
		}
	})

	t.Run("collects multiple findings on one hostile PDF", func(t *testing.T) {
		core := buildClassicPDF("1.7", "1 0 obj\n<< /OpenAction << /S /J#61vaScript >> /Launch (calc.exe) /URI (https://evil.example) >>\nendobj")
		hostile := append([]byte("POLYGLOT"), core...)
		hostile = append(hostile, []byte("TRAILING")...)

		res := Analyze(bytes.NewReader(hostile), int64(len(hostile)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		for _, want := range []string{
			CodePrependedData,
			CodeTrailingDataAfterEOF,
			CodeJavaScript,
			CodeAutoAction,
			CodeLaunchAction,
			CodeObfuscatedKeyword,
			CodeURIAction,
		} {
			if !hasPDFFindingCode(res.Findings, want) {
				t.Fatalf("expected %s in multi-finding scan, got %+v", want, res.Findings)
			}
		}
	})
}
