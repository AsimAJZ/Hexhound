package sevenzip

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func has7zFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func append7zNumber(dst []byte, v uint64) []byte {
	for i := 0; i < 8; i++ {
		limit := uint64(1) << (7 * (i + 1))
		if v < limit {
			prefix := byte(0xFF << (8 - i))
			high := byte(v >> (8 * i))
			dst = append(dst, prefix|high)
			for k := 0; k < i; k++ {
				dst = append(dst, byte(v>>(8*k)))
			}
			return dst
		}
	}
	dst = append(dst, 0xFF)
	for k := 0; k < 8; k++ {
		dst = append(dst, byte(v>>(8*k)))
	}
	return dst
}

// build7zArchive wraps packedData and nextHeader inside a valid 32-byte
// 7z SignatureHeader with computed StartHeaderCRC and NextHeaderCRC.
func build7zArchive(packedData, nextHeader []byte) []byte {
	nextOffset := uint64(len(packedData))
	nextSize := uint64(len(nextHeader))
	nextCRC := crc32.ChecksumIEEE(nextHeader)

	var startHdr [20]byte
	binary.LittleEndian.PutUint64(startHdr[0:8], nextOffset)
	binary.LittleEndian.PutUint64(startHdr[8:16], nextSize)
	binary.LittleEndian.PutUint32(startHdr[16:20], nextCRC)
	startCRC := crc32.ChecksumIEEE(startHdr[:])

	out := make([]byte, 0, int(SignatureHeaderSize)+len(packedData)+len(nextHeader))
	out = append(out, sig7Z...)
	out = append(out, 0x00, 0x04) // version 0.4
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], startCRC)
	out = append(out, crcBuf[:]...)
	out = append(out, startHdr[:]...)
	out = append(out, packedData...)
	out = append(out, nextHeader...)
	return out
}

type raw7zSpec struct {
	packedSize   uint64
	unpackedSize uint64
	codecID      []byte
	names        []string
	winAttrs     []uint32
}

// buildRaw7zNextHeader builds a valid 0x01 kHeader metadata block.
func buildRaw7zNextHeader(spec raw7zSpec) []byte {
	var b []byte
	b = append(b, nidHeader)

	// MainStreamsInfo
	b = append(b, nidMainStreamsInfo)

	// PackInfo: packPos=0, numPackStreams=1
	b = append(b, nidPackInfo)
	b = append7zNumber(b, 0)
	b = append7zNumber(b, 1)
	b = append(b, nidSize)
	b = append7zNumber(b, spec.packedSize)
	b = append(b, nidEnd)

	// UnpackInfo: 1 folder, 1 simple coder
	codec := spec.codecID
	if len(codec) == 0 {
		codec = []byte{0x21} // LZMA2
	}
	b = append(b, nidUnpackInfo)
	b = append(b, nidFolder)
	b = append7zNumber(b, 1) // numFolders = 1
	b = append(b, 0x00)      // external = 0
	b = append7zNumber(b, 1) // numCoders = 1
	b = append(b, byte(len(codec)))
	b = append(b, codec...)
	b = append(b, nidCodersUnPackSize)
	b = append7zNumber(b, spec.unpackedSize)
	b = append(b, nidEnd)

	b = append(b, nidEnd) // end MainStreamsInfo

	// FilesInfo
	if len(spec.names) > 0 {
		b = append(b, nidFilesInfo)
		b = append7zNumber(b, uint64(len(spec.names)))

		var namePayload []byte
		namePayload = append(namePayload, 0x00) // external = 0
		for _, name := range spec.names {
			for _, cp := range utf16.Encode([]rune(name)) {
				var u [2]byte
				binary.LittleEndian.PutUint16(u[:], cp)
				namePayload = append(namePayload, u[:]...)
			}
			namePayload = append(namePayload, 0x00, 0x00)
		}
		b = append(b, nidName)
		b = append7zNumber(b, uint64(len(namePayload)))
		b = append(b, namePayload...)

		if len(spec.winAttrs) == len(spec.names) {
			var attrPayload []byte
			attrPayload = append(attrPayload, 0x01) // allDefined = 1
			attrPayload = append(attrPayload, 0x00) // external = 0
			for _, attr := range spec.winAttrs {
				var ab [4]byte
				binary.LittleEndian.PutUint32(ab[:], attr)
				attrPayload = append(attrPayload, ab[:]...)
			}
			b = append(b, nidWinAttributes)
			b = append7zNumber(b, uint64(len(attrPayload)))
			b = append(b, attrPayload...)
		}

		b = append(b, nidEnd) // end FilesInfo
	}

	b = append(b, nidEnd) // end kHeader
	return b
}

func Test7zNumberRoundTrip(t *testing.T) {
	values := []uint64{
		0,
		1,
		0x7F,
		0x80,
		0x3FFF,
		0x4000,
		0x1FFFFF,
		0x200000,
		1<<32 + 12345,
		1<<56 - 1,
		1 << 56,
		^uint64(0),
	}

	var encoded []byte
	for _, v := range values {
		encoded = append7zNumber(encoded, v)
	}

	cur := &byteCursor{buf: encoded}
	for i, want := range values {
		got, err := cur.readNumber()
		if err != nil {
			t.Fatalf("value[%d] (%d) readNumber error: %v", i, want, err)
		}
		if got != want {
			t.Fatalf("value[%d] = %d, want %d", i, got, want)
		}
	}
	if cur.pos != len(encoded) {
		t.Fatalf("cursor stopped at %d, want %d", cur.pos, len(encoded))
	}
}

func TestAnalyzeValid7zArchives(t *testing.T) {
	t.Run("empty 7z archive with zero-length NextHeader", func(t *testing.T) {
		data := build7zArchive(nil, nil)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("unexpected findings: %+v", res.Findings)
		}
	})

	t.Run("valid raw kHeader archive with benign files", func(t *testing.T) {
		packed := make([]byte, 2048)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   2048,
			unpackedSize: 8192,
			names:        []string{"docs/readme.txt", "assets/logo.png"},
			winAttrs:     []uint32{0x20, 0x20},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("unexpected findings: %+v", res.Findings)
		}
	})
}

func TestAnalyzeHeaderAndCRCViolations(t *testing.T) {
	validNH := buildRaw7zNextHeader(raw7zSpec{
		packedSize:   64,
		unpackedSize: 128,
		names:        []string{"notes.txt"},
	})
	validArchive := build7zArchive(make([]byte, 64), validNH)

	tests := []struct {
		name       string
		data       []byte
		wantCode   string
		wantStatus scan.AnalysisStatus
	}{
		{
			name:       "truncated under 32-byte SignatureHeader",
			data:       []byte{0x37, 0x7A, 0xBC, 0xAF},
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name:       "invalid magic signature",
			data:       make([]byte, 32),
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "unsupported major version 1",
			data: func() []byte {
				cp := append([]byte(nil), validArchive...)
				cp[6] = 1
				return cp
			}(),
			wantCode:   CodeVersionUnsupported,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "StartHeaderCRC mismatch",
			data: func() []byte {
				cp := append([]byte(nil), validArchive...)
				cp[8] ^= 0xFF
				return cp
			}(),
			wantCode:   CodeStartHeaderCRCMismatch,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "NextHeader extends past EOF",
			data: func() []byte {
				cp := append([]byte(nil), validArchive...)
				// Truncate 4 bytes off the end without updating StartHeader.
				return cp[:len(cp)-4]
			}(),
			wantCode:   CodeNextHeaderBoundsInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name:       "trailing payload bytes after NextHeader",
			data:       append(append([]byte(nil), validArchive...), []byte("APPENDED_PAYLOAD")...),
			wantCode:   CodeTrailingData,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "NextHeaderCRC mismatch",
			data: func() []byte {
				cp := append([]byte(nil), validArchive...)
				cp[len(cp)-1] ^= 0xFF
				return cp
			}(),
			wantCode:   CodeNextHeaderCRCMismatch,
			wantStatus: scan.StatusComplete,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != tt.wantStatus {
				t.Fatalf("status = %s (%s), want %s", res.Status, res.StatusReason, tt.wantStatus)
			}
			if !has7zFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeNextHeaderIndicatorsAndCaps(t *testing.T) {
	t.Run("compression ratio bomb triggers policy indicator", func(t *testing.T) {
		packed := make([]byte, 2048)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   2048,
			unpackedSize: 500 * 1024, // ~244x ratio > 100x
			names:        []string{"bomb.bin"},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !has7zFindingCode(res.Findings, CodePolicyCompressionRatio) {
			t.Fatalf("expected %s, got %+v", CodePolicyCompressionRatio, res.Findings)
		}
	})

	t.Run("uncompressed size exceeding 2 GiB fails closed", func(t *testing.T) {
		packed := make([]byte, 2048)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   2048,
			unpackedSize: MaxUncompressedBytes + 1024,
			names:        []string{"huge.iso"},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !has7zFindingCode(res.Findings, CodePolicyUncompressedSize) {
			t.Fatalf("expected %s, got %+v", CodePolicyUncompressedSize, res.Findings)
		}
	})

	t.Run("AES-256 encrypted stream detected", func(t *testing.T) {
		packed := make([]byte, 128)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   128,
			unpackedSize: 128,
			codecID:      codec7zAES,
			names:        []string{"secret.txt"},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !has7zFindingCode(res.Findings, CodeEncrypted) {
			t.Fatalf("expected %s, got %+v", CodeEncrypted, res.Findings)
		}
	})

	t.Run("EncodedHeader (0x17) reported cleanly without decompression", func(t *testing.T) {
		var encNH []byte
		encNH = append(encNH, nidEncodedHeader)
		encNH = append(encNH, nidPackInfo)
		encNH = append7zNumber(encNH, 0)
		encNH = append7zNumber(encNH, 1)
		encNH = append(encNH, nidSize)
		encNH = append7zNumber(encNH, 64)
		encNH = append(encNH, nidEnd)
		encNH = append(encNH, nidUnpackInfo, nidFolder)
		encNH = append7zNumber(encNH, 1)
		encNH = append(encNH, 0x00)
		encNH = append7zNumber(encNH, 1)
		encNH = append(encNH, 0x01, 0x21) // LZMA2
		encNH = append(encNH, nidCodersUnPackSize)
		encNH = append7zNumber(encNH, 256)
		encNH = append(encNH, nidEnd, nidEnd)

		data := build7zArchive(make([]byte, 64), encNH)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !has7zFindingCode(res.Findings, CodeEncodedHeader) {
			t.Fatalf("expected %s, got %+v", CodeEncodedHeader, res.Findings)
		}
	})

	t.Run("path traversal, symlinks, and risky executable entries detected", func(t *testing.T) {
		packed := make([]byte, 256)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   256,
			unpackedSize: 512,
			names: []string{
				"../escape.txt",
				`C:\Windows\System32\evil.dll`,
				"link_out",
				"installer.exe",
			},
			winAttrs: []uint32{
				0x20,
				0x20,
				0x00000400, // FILE_ATTRIBUTE_REPARSE_POINT (symlink)
				0x20,
			},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		for _, want := range []string{CodePathTraversal, CodeSymlinkEntry, CodeRiskyEntry} {
			if !has7zFindingCode(res.Findings, want) {
				t.Fatalf("expected %s, got %+v", want, res.Findings)
			}
		}
		for _, f := range res.Findings {
			if f.Code == CodePathTraversal && !strings.Contains(f.Explanation, "../escape.txt") {
				t.Fatalf("traversal finding missing filename: %s", f.Explanation)
			}
		}
	})

	t.Run("packed stream bounds violation detected", func(t *testing.T) {
		packed := make([]byte, 64)
		nh := buildRaw7zNextHeader(raw7zSpec{
			packedSize:   5000, // exceeds 64-byte packed region before NextHeader
			unpackedSize: 5000,
			names:        []string{"badpack.bin"},
		})
		data := build7zArchive(packed, nh)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !has7zFindingCode(res.Findings, CodePackBoundsInvalid) {
			t.Fatalf("expected %s, got %+v", CodePackBoundsInvalid, res.Findings)
		}
	})

	t.Run("file count exceeding MaxFiles fails closed", func(t *testing.T) {
		var nh []byte
		nh = append(nh, nidHeader, nidFilesInfo)
		nh = append7zNumber(nh, MaxFiles+1)
		nh = append(nh, nidEnd, nidEnd)

		data := build7zArchive(nil, nh)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !has7zFindingCode(res.Findings, CodePolicyFilesLimit) {
			t.Fatalf("expected %s, got %+v", CodePolicyFilesLimit, res.Findings)
		}
	})
}
