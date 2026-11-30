package png

import (
	"bytes"
	"compress/zlib"
	"image"
	"image/color"
	stdpng "image/png"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func compressZlib(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func applyFilterRow(filterType byte, raw, prev []byte, bpp int) []byte {
	out := make([]byte, len(raw))
	switch filterType {
	case filterNone:
		copy(out, raw)
	case filterSub:
		for i := range raw {
			var a uint8
			if i >= bpp {
				a = raw[i-bpp]
			}
			out[i] = raw[i] - a
		}
	case filterUp:
		for i := range raw {
			out[i] = raw[i] - prev[i]
		}
	case filterAverage:
		for i := range raw {
			var a int
			if i >= bpp {
				a = int(raw[i-bpp])
			}
			out[i] = raw[i] - uint8((a+int(prev[i]))>>1)
		}
	case filterPaeth:
		for i := range raw {
			var a, c uint8
			if i >= bpp {
				a = raw[i-bpp]
				c = prev[i-bpp]
			}
			out[i] = raw[i] - paethPredictor(a, prev[i], c)
		}
	}
	return out
}

// buildFilteredStream synthesizes valid PNG scanlines (non-interlaced or Adam7),
// cycling across all 5 filter types (0..4) for every row.
func buildFilteredStream(hdr IHDR) []byte {
	passes, bpp, _ := buildPassLayouts(hdr)
	var out bytes.Buffer
	rowCounter := 0

	for _, pass := range passes {
		if pass.Empty() {
			continue
		}
		rowLen := int(pass.RowBytes)
		prev := make([]byte, rowLen)
		for y := uint64(0); y < pass.Height; y++ {
			raw := make([]byte, rowLen)
			for i := range raw {
				raw[i] = byte((int(y)*31 + i*17 + pass.PassIndex*7) & 0xFF)
			}
			ft := byte(rowCounter % 5)
			out.WriteByte(ft)
			out.Write(applyFilterRow(ft, raw, prev, bpp))
			prev = raw
			rowCounter++
		}
	}
	return out.Bytes()
}

func buildTestPNGFromIHDR(t *testing.T, hdr IHDR, rawScanlines []byte, splitIDATs int) []byte {
	t.Helper()
	compressed := compressZlib(t, rawScanlines)

	var chunks [][]byte
	chunks = append(chunks, makeChunk("IHDR", makeIHDRData(
		hdr.Width, hdr.Height, hdr.BitDepth, hdr.ColorType, hdr.Compression, hdr.Filter, hdr.Interlace,
	)))
	if hdr.ColorType == 3 {
		entries := 1 << hdr.BitDepth
		if entries > 256 {
			entries = 256
		}
		chunks = append(chunks, makeChunk("PLTE", make([]byte, entries*3)))
	}

	if splitIDATs <= 1 || len(compressed) < splitIDATs {
		chunks = append(chunks, makeChunk("IDAT", compressed))
	} else {
		part := len(compressed) / splitIDATs
		for i := 0; i < splitIDATs; i++ {
			start := i * part
			end := start + part
			if i == splitIDATs-1 {
				end = len(compressed)
			}
			chunks = append(chunks, makeChunk("IDAT", compressed[start:end]))
		}
	}

	chunks = append(chunks, makeChunk("IEND", nil))
	return buildPNG(chunks...)
}

func TestUnfilterRowRoundTripAllFilters(t *testing.T) {
	for _, bpp := range []int{1, 2, 3, 4, 6, 8} {
		raw := make([]byte, 29)
		prev := make([]byte, 29)
		for i := range raw {
			raw[i] = byte((i*37 + bpp*11) & 0xFF)
			prev[i] = byte((i*53 + 9) & 0xFF)
		}
		for ft := byte(0); ft <= 4; ft++ {
			filtered := applyFilterRow(ft, raw, prev, bpp)
			if !unfilterRow(ft, filtered, prev, bpp) {
				t.Fatalf("unfilterRow(ft=%d, bpp=%d) returned false", ft, bpp)
			}
			if !bytes.Equal(filtered, raw) {
				t.Fatalf("round-trip mismatch for ft=%d bpp=%d", ft, bpp)
			}
		}
		if unfilterRow(5, make([]byte, 4), make([]byte, 4), bpp) {
			t.Fatalf("filter byte 5 should fail")
		}
	}
}

func TestAnalyzeStdlibEncodedPNGs(t *testing.T) {
	imgs := []struct {
		name string
		img  image.Image
	}{
		{
			name: "RGBA 17x13",
			img: func() image.Image {
				m := image.NewNRGBA(image.Rect(0, 0, 17, 13))
				for y := 0; y < 13; y++ {
					for x := 0; x < 17; x++ {
						m.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 15), G: uint8(y * 19), B: uint8(x + y), A: 255})
					}
				}
				return m
			}(),
		},
		{
			name: "Gray16 9x5",
			img: func() image.Image {
				m := image.NewGray16(image.Rect(0, 0, 9, 5))
				m.SetGray16(4, 2, color.Gray16{Y: 0xABCD})
				return m
			}(),
		},
		{
			name: "Paletted 5x7",
			img: func() image.Image {
				pal := color.Palette{color.Black, color.White, color.RGBA{R: 255, A: 255}}
				m := image.NewPaletted(image.Rect(0, 0, 5, 7), pal)
				m.SetColorIndex(2, 3, 2)
				return m
			}(),
		},
	}

	for _, tt := range imgs {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := stdpng.Encode(&buf, tt.img); err != nil {
				t.Fatal(err)
			}
			data := buf.Bytes()
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
		})
	}
}

func TestAnalyzeValidNonInterlacedAndAdam7Matrix(t *testing.T) {
	dims := [][2]uint32{
		{1, 1},   // Adam7: only pass 1 non-empty
		{2, 2},   // Adam7: passes 1, 6, 7
		{3, 3},   // odd small dimensions
		{4, 4},   // boundary dimensions
		{7, 7},   // just under 8x8
		{8, 8},   // exact 8x8 tile
		{17, 13}, // multi-tile odd dimensions
	}

	modes := []struct {
		name      string
		colorType uint8
		bitDepth  uint8
	}{
		{"gray1", 0, 1},
		{"gray2", 0, 2},
		{"gray4", 0, 4},
		{"gray8", 0, 8},
		{"gray16", 0, 16},
		{"rgb8", 2, 8},
		{"rgb16", 2, 16},
		{"indexed1", 3, 1},
		{"indexed4", 3, 4},
		{"indexed8", 3, 8},
		{"grayAlpha8", 4, 8},
		{"rgba8", 6, 8},
		{"rgba16", 6, 16},
	}

	for _, interlace := range []uint8{0, 1} {
		for _, d := range dims {
			for _, m := range modes {
				hdr := IHDR{
					Width:     d[0],
					Height:    d[1],
					BitDepth:  m.bitDepth,
					ColorType: m.colorType,
					Interlace: interlace,
				}
				raw := buildFilteredStream(hdr)
				pngBytes := buildTestPNGFromIHDR(t, hdr, raw, 3)

				res := Analyze(bytes.NewReader(pngBytes), int64(len(pngBytes)))
				if res.Status != scan.StatusComplete {
					t.Fatalf("interlace=%d %dx%d %s: status=%s (%s)", interlace, d[0], d[1], m.name, res.Status, res.StatusReason)
				}
				if len(res.Findings) != 0 {
					t.Fatalf("interlace=%d %dx%d %s: unexpected findings=%+v", interlace, d[0], d[1], m.name, res.Findings)
				}
			}
		}
	}
}

func TestAnalyzeIDATSpecViolations(t *testing.T) {
	validNonInterlaced := IHDR{Width: 5, Height: 5, BitDepth: 8, ColorType: 2, Interlace: 0}
	validAdam7 := IHDR{Width: 9, Height: 7, BitDepth: 8, ColorType: 6, Interlace: 1}

	raw0 := buildFilteredStream(validNonInterlaced)
	raw1 := buildFilteredStream(validAdam7)

	badFilter0 := append([]byte(nil), raw0...)
	badFilter0[0] = 5 // invalid filter byte on row 0

	// Corrupt filter byte on the final scanline of Adam7 pass 7.
	badFilter1 := append([]byte(nil), raw1...)
	pass7RowBytes := int(rowByteWidth(9, 32))
	badFilter1[len(badFilter1)-(1+pass7RowBytes)] = 9

	corruptZlib := buildPNG(
		makeChunk("IHDR", makeIHDRData(5, 5, 8, 2, 0, 0, 0)),
		makeChunk("IDAT", []byte{0x00, 0x01, 0x02, 0x03}),
		makeChunk("IEND", nil),
	)

	// Corrupt the Adler-32 checksum at the end of an otherwise valid zlib stream.
	badAdlerCompressed := compressZlib(t, raw0)
	badAdlerCompressed[len(badAdlerCompressed)-1] ^= 0xFF
	badAdlerPNG := buildPNG(
		makeChunk("IHDR", makeIHDRData(5, 5, 8, 2, 0, 0, 0)),
		makeChunk("IDAT", badAdlerCompressed),
		makeChunk("IEND", nil),
	)

	tests := []struct {
		name     string
		data     []byte
		wantCode string
	}{
		{
			name:     "non-interlaced invalid filter byte",
			data:     buildTestPNGFromIHDR(t, validNonInterlaced, badFilter0, 1),
			wantCode: CodeIDATInvalidFilterByte,
		},
		{
			name:     "Adam7 invalid filter byte in pass 7",
			data:     buildTestPNGFromIHDR(t, validAdam7, badFilter1, 2),
			wantCode: CodeIDATInvalidFilterByte,
		},
		{
			name:     "non-interlaced truncated decompressed data",
			data:     buildTestPNGFromIHDR(t, validNonInterlaced, raw0[:len(raw0)-1], 1),
			wantCode: CodeIDATDataTruncated,
		},
		{
			name:     "Adam7 truncated decompressed data",
			data:     buildTestPNGFromIHDR(t, validAdam7, raw1[:len(raw1)-1], 1),
			wantCode: CodeIDATDataTruncated,
		},
		{
			name:     "non-interlaced extra trailing decompressed byte",
			data:     buildTestPNGFromIHDR(t, validNonInterlaced, append(append([]byte(nil), raw0...), 0x00), 1),
			wantCode: CodeIDATDataTrailing,
		},
		{
			name:     "Adam7 extra trailing decompressed byte",
			data:     buildTestPNGFromIHDR(t, validAdam7, append(append([]byte(nil), raw1...), 0x00), 1),
			wantCode: CodeIDATDataTrailing,
		},
		{
			name:     "corrupt zlib header",
			data:     corruptZlib,
			wantCode: CodeIDATZlibInvalid,
		},
		{
			name:     "corrupt zlib adler32 checksum",
			data:     badAdlerPNG,
			wantCode: CodeIDATZlibInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("findings = %+v, want %s", res.Findings, tt.wantCode)
			}
			if scan.FileRating(res.Findings) != scan.RatingMedium {
				t.Fatalf("rating = %s, want medium", scan.FileRating(res.Findings))
			}
		})
	}
}

func TestAnalyzePolicyScanlineCapBlocksHugeAllocation(t *testing.T) {
	// RGBA 8-bit with width 10,000,000 -> 1 scanline = 40,000,001 bytes (> 16 MiB cap).
	data := buildPNG(
		makeChunk("IHDR", makeIHDRData(10_000_000, 1, 8, 6, 0, 0, 0)),
		makeChunk("IDAT", compressZlib(t, []byte{0})),
		makeChunk("IEND", nil),
	)

	res := Analyze(bytes.NewReader(data), int64(len(data)))
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if !hasFindingCode(res.Findings, CodePolicyScanlineSize) {
		t.Fatalf("findings = %+v, want %s", res.Findings, CodePolicyScanlineSize)
	}
	if scan.FileRating(res.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high", scan.FileRating(res.Findings))
	}
}

func TestAnalyzePolicyDecompressedBombCap(t *testing.T) {
	// Build a zlib bomb: 64 MiB + 4 KiB of zero bytes compresses down to ~65 KiB.
	// Dimensions 16384 x 4097 (gray 8-bit): scanline = 16385 bytes (well under 16 MiB),
	// total expected decompressed > 64 MiB.
	var compressed bytes.Buffer
	zw, err := zlib.NewWriterLevel(&compressed, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 64*1024)
	target := int(MaxDecompressedIDATSize) + 4096
	for written := 0; written < target; {
		n := len(chunk)
		if target-written < n {
			n = target - written
		}
		if _, err := zw.Write(chunk[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	data := buildPNG(
		makeChunk("IHDR", makeIHDRData(16384, 4097, 8, 0, 0, 0, 0)),
		makeChunk("IDAT", compressed.Bytes()),
		makeChunk("IEND", nil),
	)

	res := Analyze(bytes.NewReader(data), int64(len(data)))
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if !hasFindingCode(res.Findings, CodePolicyDecompressedSize) {
		t.Fatalf("findings = %+v, want %s", res.Findings, CodePolicyDecompressedSize)
	}
	if scan.FileRating(res.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high", scan.FileRating(res.Findings))
	}
}

func TestAnalyzeFailClosedDoesNotInflateAfterBrokenIHDR(t *testing.T) {
	// Broken IHDR (width 0) paired with corrupt zlib IDAT: must stop at IHDR and
	// never emit an IDAT zlib finding.
	data := buildPNG(
		makeChunk("IHDR", makeIHDRData(0, 1, 8, 2, 0, 0, 0)),
		makeChunk("IDAT", []byte{0xFF, 0xFF, 0xFF}),
		makeChunk("IEND", nil),
	)

	res := Analyze(bytes.NewReader(data), int64(len(data)))
	if res.Status != scan.StatusComplete {
		t.Fatalf("status = %s, want complete", res.Status)
	}
	if !hasFindingCode(res.Findings, CodeIHDRInvalidWidth) {
		t.Fatalf("expected %s, got %+v", CodeIHDRInvalidWidth, res.Findings)
	}
	if hasFindingCode(res.Findings, CodeIDATZlibInvalid) {
		t.Fatalf("must not inflate IDAT after failed IHDR: %+v", res.Findings)
	}
}
