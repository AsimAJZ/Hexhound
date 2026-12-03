package jpeg

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	stdjpeg "image/jpeg"
	"io"
	"strings"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func hasJPEGFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func makeSegment(marker byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0xFF)
	buf.WriteByte(marker)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)+2))
	buf.Write(lenBuf[:])
	buf.Write(payload)
	return buf.Bytes()
}

func makeSOF0Payload(width, height uint16) []byte {
	payload := make([]byte, 9) // 1 grayscale component
	payload[0] = 8             // 8-bit precision
	binary.BigEndian.PutUint16(payload[1:3], height)
	binary.BigEndian.PutUint16(payload[3:5], width)
	payload[5] = 1    // 1 component
	payload[6] = 1    // component ID = 1
	payload[7] = 0x11 // H=1, V=1
	payload[8] = 0    // Tq=0
	return payload
}

func makeSOS1Payload() []byte {
	return []byte{
		1,    // Ns = 1 component
		1,    // Cs = 1
		0x00, // Td=0, Ta=0
		0,    // Ss = 0
		63,   // Se = 63
		0x00, // Ah=0, Al=0
	}
}

func buildJPEG(parts ...[]byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xFF, markerSOI})
	for _, p := range parts {
		buf.Write(p)
	}
	return buf.Bytes()
}

func buildStdJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 30), G: uint8(y * 30), B: 120, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := stdjpeg.Encode(&buf, img, &stdjpeg.Options{Quality: 85}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// prefixZeroReaderAt serves a fixed prefix followed by zero bytes up to totalSize
// without allocating a multi-megabyte slice in memory.
type prefixZeroReaderAt struct {
	prefix    []byte
	totalSize int64
}

func (r *prefixZeroReaderAt) ReadAt(p []byte, off int64) (int, error) {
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

	// Copy any portion overlapping prefix, then zero-fill the remainder.
	copied := 0
	if off < int64(len(r.prefix)) {
		copied = copy(p[:toRead], r.prefix[off:])
	}
	for i := copied; i < toRead; i++ {
		p[i] = 0
	}

	if eof {
		return toRead, io.EOF
	}
	return toRead, nil
}

func TestAnalyzeValidJPEGs(t *testing.T) {
	validJFIF := []byte{'J', 'F', 'I', 'F', 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0}
	validEXIF := []byte{'E', 'x', 'i', 'f', 0x00, 0x00, 'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00}
	cleanXMP := append([]byte("http://ns.adobe.com/xap/1.0/\x00"), []byte("<x:xmpmeta>clean</x:xmpmeta>")...)

	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "stdlib baseline JPEG",
			data: buildStdJPEG(t),
		},
		{
			name: "hand-built JPEG with JFIF, EXIF, clean XMP, COM, DRI, byte-stuffing, and RST0",
			data: buildJPEG(
				makeSegment(markerAPP0, validJFIF),
				makeSegment(markerAPP1, validEXIF),
				makeSegment(markerAPP1, cleanXMP),
				makeSegment(markerCOM, []byte("Created by HexHound test suite")),
				makeSegment(markerDRI, []byte{0x00, 0x04}),
				makeSegment(markerSOF0, makeSOF0Payload(16, 16)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0x12, 0xFF, 0x00, 0x34, 0xFF, markerRST0, 0x56}, // entropy data with stuffing + restart
				[]byte{0xFF, markerEOI},
			),
		},
		{
			name: "valid height=0 in SOF resolved by DNL after first scan",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(16, 0)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0xAA, 0xBB},
				makeSegment(markerDNL, []byte{0x00, 0x10}), // height = 16
				[]byte{0xFF, markerEOI},
			),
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

func TestAnalyzeFramingAndTrailingData(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		wantCode string
	}{
		{
			name:     "invalid leading signature",
			data:     []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A},
			wantCode: CodeSignatureInvalid,
		},
		{
			name: "missing EOI after entropy data",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0x01, 0x02, 0x03},
			),
			wantCode: CodeEOIMissing,
		},
		{
			name: "trailing payload after EOI",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0x01, 0x02},
				[]byte{0xFF, markerEOI},
				[]byte("HIDDEN_TRAILING_PAYLOAD"),
			),
			wantCode: CodeTrailingDataAfterEOI,
		},
		{
			name: "segment length less than 2",
			data: buildJPEG(
				[]byte{0xFF, markerCOM, 0x00, 0x01},
			),
			wantCode: CodeSegmentInvalidLength,
		},
		{
			name: "truncated segment payload",
			data: buildJPEG(
				[]byte{0xFF, markerCOM, 0x00, 0x20, 'A', 'B'},
			),
			wantCode: CodeSegmentTruncated,
		},
		{
			name: "unexpected duplicate SOI",
			data: buildJPEG(
				[]byte{0xFF, markerSOI},
			),
			wantCode: CodeUnexpectedSOI,
		},
		{
			name: "unexpected RST marker outside entropy scan",
			data: buildJPEG(
				[]byte{0xFF, markerRST0},
			),
			wantCode: CodeUnexpectedRST,
		},
		{
			name: "invalid padded 0xFF 0xFF 0x00 inside entropy scan",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0x12, 0xFF, 0xFF, 0x00, 0x34},
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeMarkerInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasJPEGFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeSOFAndSOSValidation(t *testing.T) {
	badSamplingSOF := makeSOF0Payload(8, 8)
	badSamplingSOF[7] = 0x01 // H=0, V=1 (illegal divide-by-zero vector)

	unknownCompSOS := makeSOS1Payload()
	unknownCompSOS[1] = 99 // component ID 99 not in SOF

	tests := []struct {
		name     string
		data     []byte
		wantCode string
	}{
		{
			name: "SOF width 0",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(0, 8)),
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOFInvalidDimensions,
		},
		{
			name: "SOF height 0 without DNL before EOI",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 0)),
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0x01},
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOFInvalidDimensions,
		},
		{
			name: "duplicate SOF marker",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOFDuplicate,
		},
		{
			name: "SOF invalid component sampling factor H=0",
			data: buildJPEG(
				makeSegment(markerSOF0, badSamplingSOF),
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOFInvalidComponents,
		},
		{
			name: "SOS before SOF",
			data: buildJPEG(
				makeSegment(markerSOS, makeSOS1Payload()),
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOSBeforeSOF,
		},
		{
			name: "SOS references unknown component selector",
			data: buildJPEG(
				makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
				makeSegment(markerSOS, unknownCompSOS),
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOSInvalid,
		},
		{
			name: "EOI without SOF or SOS",
			data: buildJPEG(
				[]byte{0xFF, markerEOI},
			),
			wantCode: CodeSOFMissing,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasJPEGFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeMetadataAndURLs(t *testing.T) {
	t.Run("extracts URL from COM and deduplicates across APP1", func(t *testing.T) {
		validEXIFWithURL := append(
			[]byte{'E', 'x', 'i', 'f', 0x00, 0x00, 'M', 'M', 0x00, 0x2A},
			[]byte("https://example.com/beacon.")...,
		)
		data := buildJPEG(
			makeSegment(markerCOM, []byte("Visit (https://example.com/beacon) now")),
			makeSegment(markerAPP1, validEXIFWithURL),
			makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
			makeSegment(markerSOS, makeSOS1Payload()),
			[]byte{0x11},
			[]byte{0xFF, markerEOI},
		)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 deduplicated URL finding, got %d: %+v", len(res.Findings), res.Findings)
		}
		f := res.Findings[0]
		if f.Code != CodeMetadataURL || f.Rule != scan.RuleHexHoundPolicy || !strings.Contains(f.Explanation, "https://example.com/beacon") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("malformed EXIF TIFF header still extracts hidden URL", func(t *testing.T) {
		badEXIF := append([]byte("Exif\x00\x00BAD!"), []byte("http://tracker.example/x")...)
		data := buildJPEG(
			makeSegment(markerAPP1, badEXIF),
			makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
			makeSegment(markerSOS, makeSOS1Payload()),
			[]byte{0x11},
			[]byte{0xFF, markerEOI},
		)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasJPEGFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
		if !hasJPEGFindingCode(res.Findings, CodeMetadataURL) {
			t.Fatalf("expected %s, got %+v", CodeMetadataURL, res.Findings)
		}
	})

	t.Run("truncated JFIF thumbnail flagged as malformed", func(t *testing.T) {
		badJFIF := []byte{'J', 'F', 'I', 'F', 0x00, 1, 1, 0, 0, 1, 0, 1, 10, 10} // claims 10x10x3=300B thumbnail, 0B present
		data := buildJPEG(
			makeSegment(markerAPP0, badJFIF),
			makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
			makeSegment(markerSOS, makeSOS1Payload()),
			[]byte{0x11},
			[]byte{0xFF, markerEOI},
		)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasJPEGFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
	})
}

func TestAnalyzePolicyCaps(t *testing.T) {
	t.Run("pixel bomb in SOF fails closed", func(t *testing.T) {
		data := buildJPEG(
			makeSegment(markerSOF0, makeSOF0Payload(65535, 65535)),
			[]byte{0xFF, markerEOI},
		)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicyPixelCount) {
			t.Fatalf("expected %s, got %+v", CodePolicyPixelCount, res.Findings)
		}
	})

	t.Run("pixel bomb via DNL fails closed", func(t *testing.T) {
		data := buildJPEG(
			makeSegment(markerSOF0, makeSOF0Payload(50000, 0)),
			makeSegment(markerSOS, makeSOS1Payload()),
			[]byte{0x01},
			makeSegment(markerDNL, []byte{0x13, 0x88}), // 5000 lines -> 250M pixels
			[]byte{0xFF, markerEOI},
		)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicyPixelCount) {
			t.Fatalf("expected %s, got %+v", CodePolicyPixelCount, res.Findings)
		}
	})

	t.Run("segment flood exceeds MaxSegmentCount", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write([]byte{0xFF, markerSOI})
		for i := 0; i < MaxSegmentCount+2; i++ {
			buf.Write([]byte{0xFF, markerTEM})
		}
		res := Analyze(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicySegmentCount) {
			t.Fatalf("expected %s, got %+v", CodePolicySegmentCount, res.Findings)
		}
	})

	t.Run("scan flood exceeds MaxScanCount", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write([]byte{0xFF, markerSOI})
		buf.Write(makeSegment(markerSOF2, makeSOF0Payload(8, 8)))
		sos := makeSegment(markerSOS, makeSOS1Payload())
		for i := 0; i < MaxScanCount+1; i++ {
			buf.Write(sos)
			buf.WriteByte(0x01)
		}
		buf.Write([]byte{0xFF, markerEOI})

		res := Analyze(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicyScanCount) {
			t.Fatalf("expected %s, got %+v", CodePolicyScanCount, res.Findings)
		}
	})

	t.Run("cumulative metadata exceeds MaxMetadataTotalBytes", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write([]byte{0xFF, markerSOI})
		chunk := makeSegment(markerCOM, bytes.Repeat([]byte("A"), 60000))
		// 70 * 60,000 = 4,200,000 bytes > 4 MiB (4,194,304)
		for i := 0; i < 70; i++ {
			buf.Write(chunk)
		}
		res := Analyze(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicyMetadataSize) {
			t.Fatalf("expected %s, got %+v", CodePolicyMetadataSize, res.Findings)
		}
	})

	t.Run("entropy scan stream exceeds MaxEntropyScanBytes", func(t *testing.T) {
		prefix := buildJPEG(
			makeSegment(markerSOF0, makeSOF0Payload(8, 8)),
			makeSegment(markerSOS, makeSOS1Payload()),
		)
		ra := &prefixZeroReaderAt{
			prefix:    prefix,
			totalSize: int64(len(prefix)) + MaxEntropyScanBytes + 1024,
		}
		res := Analyze(ra, ra.totalSize)
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasJPEGFindingCode(res.Findings, CodePolicyEntropySize) {
			t.Fatalf("expected %s, got %+v", CodePolicyEntropySize, res.Findings)
		}
	})
}
