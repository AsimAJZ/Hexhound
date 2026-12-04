package png

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func makeChunk(chunkType string, data []byte) []byte {
	var buf bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	buf.Write(lenBuf[:])
	buf.WriteString(chunkType)
	buf.Write(data)

	h := crc32.NewIEEE()
	_, _ = h.Write([]byte(chunkType))
	_, _ = h.Write(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], h.Sum32())
	buf.Write(crcBuf[:])
	return buf.Bytes()
}

func makeIHDRData(w, h uint32, bitDepth, colorType, comp, filter, interlace uint8) []byte {
	var b [13]byte
	binary.BigEndian.PutUint32(b[0:4], w)
	binary.BigEndian.PutUint32(b[4:8], h)
	b[8] = bitDepth
	b[9] = colorType
	b[10] = comp
	b[11] = filter
	b[12] = interlace
	return b[:]
}

func buildPNG(chunks ...[]byte) []byte {
	var buf bytes.Buffer
	buf.Write(pngSignature)
	for _, c := range chunks {
		buf.Write(c)
	}
	return buf.Bytes()
}

func hasFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestInspectStreamValidCases(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		wantSpans int
	}{
		{
			name: "valid 1x1 RGB non-interlaced",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01}),
				makeChunk("IEND", nil),
			),
			wantSpans: 1,
		},
		{
			name: "valid Adam7 interlaced",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(8, 8, 8, 6, 0, 0, 1)),
				makeChunk("IDAT", []byte{1, 2, 3}),
				makeChunk("IDAT", []byte{4, 5}),
				makeChunk("IEND", nil),
			),
			wantSpans: 2,
		},
		{
			name: "valid indexed color type 3 with PLTE and tRNS",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(2, 2, 2, 3, 0, 0, 0)),
				makeChunk("PLTE", []byte{0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255}),
				makeChunk("tRNS", []byte{0, 128}),
				makeChunk("IDAT", []byte{1, 2}),
				makeChunk("IEND", nil),
			),
			wantSpans: 1,
		},
		{
			name: "valid color type 0 with 2-byte tRNS and large ancillary chunk",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(4, 4, 4, 0, 0, 0, 0)),
				makeChunk("tRNS", []byte{0x00, 0x0F}),
				makeChunk("tEXt", append([]byte("Comment\x00"), bytes.Repeat([]byte("A"), 100*1024)...)),
				makeChunk("IDAT", []byte{9, 9}),
				makeChunk("IEND", nil),
			),
			wantSpans: 1,
		},
		{
			name: "valid color type 2 with 6-byte tRNS",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(4, 4, 8, 2, 0, 0, 0)),
				makeChunk("tRNS", []byte{0, 255, 0, 128, 0, 0}),
				makeChunk("IDAT", []byte{9}),
				makeChunk("IEND", nil),
			),
			wantSpans: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := InspectStream(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
			if !res.CanInflate {
				t.Fatalf("CanInflate = false, want true")
			}
			if len(res.IDATSpans) != tt.wantSpans {
				t.Fatalf("IDATSpans = %d, want %d", len(res.IDATSpans), tt.wantSpans)
			}
		})
	}
}

func TestInspectStreamSpecViolations(t *testing.T) {
	badCRCChunk := func(typ string, data []byte) []byte {
		c := makeChunk(typ, data)
		c[len(c)-1] ^= 0xFF
		return c
	}

	tests := []struct {
		name           string
		data           []byte
		wantCode       string
		wantCanInflate bool
	}{
		{
			name:           "truncated signature",
			data:           []byte{137, 80, 78},
			wantCode:       CodeSignatureInvalid,
			wantCanInflate: false,
		},
		{
			name:           "wrong signature",
			data:           []byte("NOTAPNG!00000000"),
			wantCode:       CodeSignatureInvalid,
			wantCanInflate: false,
		},
		{
			name:           "first chunk is not IHDR",
			data:           buildPNG(makeChunk("IDAT", []byte{1}), makeChunk("IEND", nil)),
			wantCode:       CodeIHDRNotFirst,
			wantCanInflate: false,
		},
		{
			name:           "IHDR wrong length honored without fixed-offset crash",
			data:           buildPNG(makeChunk("IHDR", make([]byte, 12)), makeChunk("IEND", nil)),
			wantCode:       CodeIHDRLengthInvalid,
			wantCanInflate: false,
		},
		{
			name: "IHDR bad CRC fails closed",
			data: buildPNG(
				badCRCChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeChunkCRCMismatch,
			wantCanInflate: false,
		},
		{
			name: "IHDR invalid width 0",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(0, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeIHDRInvalidWidth,
			wantCanInflate: false,
		},
		{
			name: "IHDR invalid bit depth for color type",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 4, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeIHDRInvalidBitDepth,
			wantCanInflate: false,
		},
		{
			name: "IHDR invalid interlace method",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 2)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeIHDRInvalidInterlace,
			wantCanInflate: false,
		},
		{
			name: "duplicate IHDR",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeIHDRDuplicate,
			wantCanInflate: false,
		},
		{
			name: "unknown critical chunk stops before inflate",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("ABCD", []byte{1, 2, 3}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeUnknownCriticalChunk,
			wantCanInflate: false,
		},
		{
			name: "ancillary chunk bad CRC reported",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				badCRCChunk("tEXt", []byte("hi")),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeChunkCRCMismatch,
			wantCanInflate: true,
		},
		{
			name: "PLTE missing for color type 3",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 3, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodePLTEMissing,
			wantCanInflate: false,
		},
		{
			name: "PLTE forbidden for color type 0",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 0, 0, 0, 0)),
				makeChunk("PLTE", []byte{0, 0, 0}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodePLTEForbidden,
			wantCanInflate: true,
		},
		{
			name: "PLTE length not divisible by 3",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 3, 0, 0, 0)),
				makeChunk("PLTE", []byte{0, 0, 0, 1}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodePLTELengthInvalid,
			wantCanInflate: false,
		},
		{
			name: "PLTE exceeds 2^bitDepth entries for color type 3",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 1, 3, 0, 0, 0)),
				makeChunk("PLTE", make([]byte, 9)), // 3 entries > 2^1
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodePLTEExceedsBitDepth,
			wantCanInflate: false,
		},
		{
			name: "tRNS forbidden on color type 6",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 6, 0, 0, 0)),
				makeChunk("tRNS", []byte{0, 0}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeTRNSForbidden,
			wantCanInflate: true,
		},
		{
			name: "tRNS exceeds PLTE entry count on color type 3",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 3, 0, 0, 0)),
				makeChunk("PLTE", []byte{0, 0, 0, 255, 255, 255}),
				makeChunk("tRNS", []byte{0, 128, 255}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeTRNSLengthInvalid,
			wantCanInflate: true,
		},
		{
			name: "tRNS before PLTE on color type 3",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 3, 0, 0, 0)),
				makeChunk("tRNS", []byte{0}),
				makeChunk("PLTE", []byte{0, 0, 0}),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeTRNSBeforePLTE,
			wantCanInflate: true,
		},
		{
			name: "tRNS grayscale sample out of range for 4-bit depth",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 4, 0, 0, 0, 0)),
				makeChunk("tRNS", []byte{0x00, 0x10}), // 16 > 15
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeTRNSSampleOutOfRange,
			wantCanInflate: true,
		},
		{
			name: "non-consecutive IDAT chunks",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("tEXt", []byte("gap")),
				makeChunk("IDAT", []byte{2}),
				makeChunk("IEND", nil),
			),
			wantCode:       CodeIDATNonConsecutive,
			wantCanInflate: false,
		},
		{
			name: "IEND non-zero length",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				makeChunk("IEND", []byte{0x42}),
			),
			wantCode:       CodeIENDLengthNonZero,
			wantCanInflate: false,
		},
		{
			name: "IEND bad CRC",
			data: buildPNG(
				makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
				makeChunk("IDAT", []byte{1}),
				badCRCChunk("IEND", nil),
			),
			wantCode:       CodeChunkCRCMismatch,
			wantCanInflate: false,
		},
		{
			name: "trailing data after IEND",
			data: append(
				buildPNG(
					makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0)),
					makeChunk("IDAT", []byte{1}),
					makeChunk("IEND", nil),
				),
				[]byte("MZtrailing")...,
			),
			wantCode:       CodeTrailingDataAfterIEND,
			wantCanInflate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := InspectStream(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("findings = %+v, want code %s", res.Findings, tt.wantCode)
			}
			if res.CanInflate != tt.wantCanInflate {
				t.Fatalf("CanInflate = %v, want %v", res.CanInflate, tt.wantCanInflate)
			}
			wantRating := scan.RatingMedium
			if len(res.Findings) >= 2 {
				wantRating = scan.RatingHigh
			}
			if got := scan.FileRating(res.Findings); got != wantRating {
				t.Fatalf("rating = %s, want %s for %d spec violation(s)", got, wantRating, len(res.Findings))
			}
		})
	}
}

// segmentedReader simulates huge chunks without allocating their payloads in RAM.
type segment struct {
	data    []byte
	zeroLen int64
}

func (s segment) length() int64 {
	if s.data != nil {
		return int64(len(s.data))
	}
	return s.zeroLen
}

type segmentedReader struct {
	segs []segment
	size int64
	pos  int64
}

func newSegmentedReader(segs ...segment) *segmentedReader {
	var total int64
	for _, s := range segs {
		total += s.length()
	}
	return &segmentedReader{segs: segs, size: total}
}

func (r *segmentedReader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	var offset int64
	for _, s := range r.segs {
		sLen := s.length()
		if r.pos < offset+sLen {
			rel := r.pos - offset
			avail := sLen - rel
			n := int64(len(p))
			if n > avail {
				n = avail
			}
			if s.data != nil {
				copy(p[:n], s.data[rel:rel+n])
			} else {
				clear(p[:n])
			}
			r.pos += n
			return int(n), nil
		}
		offset += sLen
	}
	return 0, io.EOF
}

func (r *segmentedReader) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = r.pos + offset
	case io.SeekEnd:
		next = r.size + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if next < 0 {
		return 0, errors.New("negative position")
	}
	r.pos = next
	return r.pos, nil
}

func makeChunkHeader(typ string, length uint32) []byte {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], length)
	copy(b[4:8], typ)
	return b[:]
}

func TestInspectStreamPolicyIDATChunkCap(t *testing.T) {
	oversized := MaxIDATChunkSize + 1
	sr := newSegmentedReader(
		segment{data: pngSignature},
		segment{data: makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0))},
		segment{data: makeChunkHeader("IDAT", oversized)},
		segment{zeroLen: int64(oversized) + 4}, // payload + CRC
	)

	res := InspectStream(sr, sr.size)
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if res.CanInflate {
		t.Fatalf("CanInflate = true, want false")
	}
	if !hasFindingCode(res.Findings, CodePolicyIDATChunkSize) {
		t.Fatalf("findings = %+v, want %s", res.Findings, CodePolicyIDATChunkSize)
	}
	if scan.FileRating(res.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high for policy cap", scan.FileRating(res.Findings))
	}
}

func TestInspectStreamPolicyTotalCompressedIDATCap(t *testing.T) {
	// 4 x 16 MiB IDATs = 64 MiB (allowed), then a 5th 1-byte IDAT trips the 64 MiB total cap.
	var segs []segment
	segs = append(segs,
		segment{data: pngSignature},
		segment{data: makeChunk("IHDR", makeIHDRData(1, 1, 8, 2, 0, 0, 0))},
	)

	// Precompute CRC of an all-zero 16 MiB IDAT once using a 32 KiB buffer.
	h := crc32.NewIEEE()
	_, _ = h.Write([]byte("IDAT"))
	zeros := make([]byte, 32*1024)
	for rem := int(MaxIDATChunkSize); rem > 0; rem -= len(zeros) {
		_, _ = h.Write(zeros)
	}
	var validCRC [4]byte
	binary.BigEndian.PutUint32(validCRC[:], h.Sum32())

	for i := 0; i < 4; i++ {
		segs = append(segs,
			segment{data: makeChunkHeader("IDAT", MaxIDATChunkSize)},
			segment{zeroLen: int64(MaxIDATChunkSize)},
			segment{data: validCRC[:]},
		)
	}
	segs = append(segs, segment{data: makeChunk("IDAT", []byte{0x00})})

	sr := newSegmentedReader(segs...)
	res := InspectStream(sr, sr.size)
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if res.CanInflate {
		t.Fatalf("CanInflate = true, want false")
	}
	if !hasFindingCode(res.Findings, CodePolicyIDATTotalCompressed) {
		t.Fatalf("findings = %+v, want %s", res.Findings, CodePolicyIDATTotalCompressed)
	}
	if scan.FileRating(res.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high for policy cap", scan.FileRating(res.Findings))
	}
}
