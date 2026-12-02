package png

import (
	"bytes"
	"compress/zlib"
	"strings"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func buildValid1x1PNGWithMetadata(t *testing.T, metaChunk []byte) []byte {
	t.Helper()
	ihdr := makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0))
	idat := makeChunk("IDAT", compressZlib(t, []byte{0, 0, 0, 0}))
	iend := makeChunk("IEND", nil)
	return buildPNG(ihdr, metaChunk, idat, iend)
}

func makeZTXTData(t *testing.T, keyword string, text []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(keyword)
	buf.WriteByte(0) // null separator
	buf.WriteByte(0) // compression method 0 (zlib)
	buf.Write(compressZlib(t, text))
	return buf.Bytes()
}

func makeITXTData(t *testing.T, keyword string, compressed bool, langTag, transKeyword string, text []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(keyword)
	buf.WriteByte(0)
	if compressed {
		buf.WriteByte(1) // compression flag = compressed
	} else {
		buf.WriteByte(0) // compression flag = uncompressed
	}
	buf.WriteByte(0) // compression method = zlib
	buf.WriteString(langTag)
	buf.WriteByte(0)
	buf.WriteString(transKeyword)
	buf.WriteByte(0)
	if compressed {
		buf.Write(compressZlib(t, text))
	} else {
		buf.Write(text)
	}
	return buf.Bytes()
}

func TestMetadataCleanNoURLs(t *testing.T) {
	tests := []struct {
		name  string
		chunk []byte
	}{
		{
			name:  "clean tEXt",
			chunk: makeChunk("tEXt", []byte("Comment\x00Created with HexHound test suite")),
		},
		{
			name:  "clean zTXt",
			chunk: makeChunk("zTXt", makeZTXTData(t, "Description", []byte("Compressed benign text"))),
		},
		{
			name:  "clean uncompressed iTXt",
			chunk: makeChunk("iTXt", makeITXTData(t, "Author", false, "en", "Author", []byte("Asim"))),
		},
		{
			name:  "clean compressed iTXt",
			chunk: makeChunk("iTXt", makeITXTData(t, "Title", true, "en", "Title", []byte("Sample sprite"))),
		},
		{
			name:  "clean eXIf with little-endian TIFF header",
			chunk: makeChunk("eXIf", []byte{'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildValid1x1PNGWithMetadata(t, tt.chunk)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
			if scan.FileRating(res.Findings) != scan.RatingLow {
				t.Fatalf("rating = %s, want low", scan.FileRating(res.Findings))
			}
		})
	}
}

func TestMetadataURLExtractionAcrossChunkTypes(t *testing.T) {
	tests := []struct {
		name      string
		chunk     []byte
		wantURLs  []string
		wantCount int
	}{
		{
			name:      "tEXt with https URL",
			chunk:     makeChunk("tEXt", []byte("Author\x00https://example.com/beacon")),
			wantURLs:  []string{"https://example.com/beacon"},
			wantCount: 1,
		},
		{
			name:      "zTXt with compressed http URL",
			chunk:     makeChunk("zTXt", makeZTXTData(t, "Source", []byte("See http://tracker.example/pixel.png for details."))),
			wantURLs:  []string{"http://tracker.example/pixel.png"},
			wantCount: 1,
		},
		{
			name:      "uncompressed iTXt with trailing punctuation and duplicate URL",
			chunk:     makeChunk("iTXt", makeITXTData(t, "Comment", false, "en", "", []byte("(https://example.org/a.) and again https://example.org/a"))),
			wantURLs:  []string{"https://example.org/a"},
			wantCount: 1,
		},
		{
			name:      "compressed iTXt with file URI",
			chunk:     makeChunk("iTXt", makeITXTData(t, "Link", true, "en", "Link", []byte("file:///C:/Users/public/payload.exe"))),
			wantURLs:  []string{"file:///C:/Users/public/payload.exe"},
			wantCount: 1,
		},
		{
			name:      "eXIf with valid big-endian TIFF header and embedded URL",
			chunk:     makeChunk("eXIf", append([]byte{'M', 'M', 0x00, 0x2A}, []byte("xmp:https://ns.example.com/schema")...)),
			wantURLs:  []string{"https://ns.example.com/schema"},
			wantCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildValid1x1PNGWithMetadata(t, tt.chunk)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != tt.wantCount {
				t.Fatalf("findings count = %d, want %d (%+v)", len(res.Findings), tt.wantCount, res.Findings)
			}
			for _, wantURL := range tt.wantURLs {
				found := false
				for _, f := range res.Findings {
					if f.Code == CodeMetadataURL && f.Rule == scan.RuleHexHoundPolicy && strings.Contains(f.Explanation, wantURL) {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected %s finding mentioning %q, got %+v", CodeMetadataURL, wantURL, res.Findings)
				}
			}
			// Verify rating.go calibrates metadata URLs to Medium (not High).
			if scan.FileRating(res.Findings) != scan.RatingMedium {
				t.Fatalf("rating = %s, want medium", scan.FileRating(res.Findings))
			}
		})
	}
}

func TestMetadataMalformedAndFailClosed(t *testing.T) {
	t.Run("tEXt missing null separator still extracts hidden URL", func(t *testing.T) {
		data := buildValid1x1PNGWithMetadata(t, makeChunk("tEXt", []byte("NoNullSeparator https://example.com/hidden")))
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !hasFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
		if !hasFindingCode(res.Findings, CodeMetadataURL) {
			t.Fatalf("expected %s even when tEXt header is malformed, got %+v", CodeMetadataURL, res.Findings)
		}
	})

	t.Run("zTXt bad CRC fails closed without inflating corrupt bytes", func(t *testing.T) {
		badZTXT := makeChunk("zTXt", []byte("Note\x00\x00\xFF\xFF\xFF"))
		badZTXT[len(badZTXT)-1] ^= 0xFF // corrupt CRC
		data := buildValid1x1PNGWithMetadata(t, badZTXT)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !hasFindingCode(res.Findings, CodeChunkCRCMismatch) {
			t.Fatalf("expected %s, got %+v", CodeChunkCRCMismatch, res.Findings)
		}
		if hasFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("zTXt with bad CRC must not attempt zlib decompression: %+v", res.Findings)
		}
	})

	t.Run("zTXt invalid compression method", func(t *testing.T) {
		data := buildValid1x1PNGWithMetadata(t, makeChunk("zTXt", []byte("Note\x00\x01abc")))
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
	})

	t.Run("iTXt invalid compression flag", func(t *testing.T) {
		data := buildValid1x1PNGWithMetadata(t, makeChunk("iTXt", []byte("Key\x00\x02\x00en\x00\x00hello")))
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
	})

	t.Run("eXIf invalid TIFF header still extracts URL", func(t *testing.T) {
		data := buildValid1x1PNGWithMetadata(t, makeChunk("eXIf", []byte("BAD!https://example.com/exif")))
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasFindingCode(res.Findings, CodeMetadataMalformed) {
			t.Fatalf("expected %s, got %+v", CodeMetadataMalformed, res.Findings)
		}
		if !hasFindingCode(res.Findings, CodeMetadataURL) {
			t.Fatalf("expected %s, got %+v", CodeMetadataURL, res.Findings)
		}
	})
}

func TestMetadataPolicyOversizedChunkCap(t *testing.T) {
	oversized := MaxMetadataChunkSize + 1
	sr := newSegmentedReader(
		segment{data: pngSignature},
		segment{data: makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0))},
		segment{data: makeChunkHeader("tEXt", oversized)},
		segment{zeroLen: int64(oversized) + 4}, // payload + CRC
	)

	res := InspectStream(sr, sr.size)
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if res.CanInflate {
		t.Fatalf("CanInflate = true, want false")
	}
	if !hasFindingCode(res.Findings, CodePolicyMetadataChunkSize) {
		t.Fatalf("expected %s, got %+v", CodePolicyMetadataChunkSize, res.Findings)
	}
	if scan.FileRating(res.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high", scan.FileRating(res.Findings))
	}
}

func TestMetadataPolicyDecompressionBombs(t *testing.T) {
	// Synthesize a small compressed stream that expands past MaxMetadataDecompressedSize (2 MiB).
	var bombBuf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&bombBuf, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 64*1024)
	target := int(MaxMetadataDecompressedSize) + 4096
	for written := 0; written < target; {
		n := len(zeros)
		if target-written < n {
			n = target - written
		}
		if _, err := zw.Write(zeros[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	bombPayload := bombBuf.Bytes()

	tests := []struct {
		name  string
		chunk []byte
	}{
		{
			name:  "zTXt decompression bomb",
			chunk: makeChunk("zTXt", append([]byte("Bomb\x00\x00"), bombPayload...)),
		},
		{
			name:  "compressed iTXt decompression bomb",
			chunk: makeChunk("iTXt", append([]byte("Bomb\x00\x01\x00en\x00\x00"), bombPayload...)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildValid1x1PNGWithMetadata(t, tt.chunk)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusIncomplete {
				t.Fatalf("status = %s, want incomplete", res.Status)
			}
			if !hasFindingCode(res.Findings, CodePolicyMetadataDecompressed) {
				t.Fatalf("expected %s, got %+v", CodePolicyMetadataDecompressed, res.Findings)
			}
			if scan.FileRating(res.Findings) != scan.RatingHigh {
				t.Fatalf("rating = %s, want high", scan.FileRating(res.Findings))
			}
		})
	}
}
