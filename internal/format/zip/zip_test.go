package zip

import (
	stdzip "archive/zip"
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// buildStdZIP creates a compliant archive using Go's standard archive/zip writer.
func buildStdZIP(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type rawEntry struct {
	cdName         string
	lfhName        string // defaults to cdName
	flags          uint16
	method         uint16
	crc32          uint32
	lfhCRC32       *uint32 // defaults to crc32
	compSize       uint32
	uncompSize     uint32
	payload        []byte
	versionMadeBy  uint16
	externalAttr   uint32
	overrideLFHOff *uint32 // when non-nil, writes no LFH and points CD entry here
	corruptLFHSig  bool
}

// buildRawZIP constructs a raw ZIP byte stream for adversarial parser-differential
// and zip-bomb tests that archive/zip will not emit.
func buildRawZIP(prepend []byte, entries []rawEntry, trailing []byte) []byte {
	var buf bytes.Buffer
	buf.Write(prepend)

	lfhOffsets := make([]uint32, len(entries))
	compSizes := make([]uint32, len(entries))

	for i, e := range entries {
		compSize := e.compSize
		if compSize == 0 && len(e.payload) > 0 {
			compSize = uint32(len(e.payload))
		}
		compSizes[i] = compSize

		if e.overrideLFHOff != nil {
			lfhOffsets[i] = *e.overrideLFHOff
			continue
		}

		lfhOffsets[i] = uint32(buf.Len())
		lfhName := e.lfhName
		if lfhName == "" {
			lfhName = e.cdName
		}
		lfhCRC := e.crc32
		if e.lfhCRC32 != nil {
			lfhCRC = *e.lfhCRC32
		}

		var lfh [lfhMinSize]byte
		if e.corruptLFHSig {
			copy(lfh[0:4], []byte{'X', 'X', 0x03, 0x04})
		} else {
			copy(lfh[0:4], sigLFH)
		}
		binary.LittleEndian.PutUint16(lfh[4:6], 20)
		binary.LittleEndian.PutUint16(lfh[6:8], e.flags)
		binary.LittleEndian.PutUint16(lfh[8:10], e.method)
		binary.LittleEndian.PutUint32(lfh[14:18], lfhCRC)
		binary.LittleEndian.PutUint32(lfh[18:22], compSize)
		binary.LittleEndian.PutUint32(lfh[22:26], e.uncompSize)
		binary.LittleEndian.PutUint16(lfh[26:28], uint16(len(lfhName)))
		binary.LittleEndian.PutUint16(lfh[28:30], 0)

		buf.Write(lfh[:])
		buf.WriteString(lfhName)
		if len(e.payload) > 0 {
			buf.Write(e.payload)
		} else if compSize > 0 {
			buf.Write(make([]byte, compSize))
		}
	}

	cdOffset := uint32(buf.Len())
	for i, e := range entries {
		madeBy := e.versionMadeBy
		if madeBy == 0 {
			madeBy = 20
		}
		var cd [cdfhMinSize]byte
		copy(cd[0:4], sigCDFH)
		binary.LittleEndian.PutUint16(cd[4:6], madeBy)
		binary.LittleEndian.PutUint16(cd[6:8], 20)
		binary.LittleEndian.PutUint16(cd[8:10], e.flags)
		binary.LittleEndian.PutUint16(cd[10:12], e.method)
		binary.LittleEndian.PutUint32(cd[16:20], e.crc32)
		binary.LittleEndian.PutUint32(cd[20:24], compSizes[i])
		binary.LittleEndian.PutUint32(cd[24:28], e.uncompSize)
		binary.LittleEndian.PutUint16(cd[28:30], uint16(len(e.cdName)))
		binary.LittleEndian.PutUint32(cd[38:42], e.externalAttr)
		binary.LittleEndian.PutUint32(cd[42:46], lfhOffsets[i])

		buf.Write(cd[:])
		buf.WriteString(e.cdName)
	}
	cdSize := uint32(buf.Len()) - cdOffset

	var eocd [eocdMinSize]byte
	copy(eocd[0:4], sigEOCD)
	binary.LittleEndian.PutUint16(eocd[8:10], uint16(len(entries)))
	binary.LittleEndian.PutUint16(eocd[10:12], uint16(len(entries)))
	binary.LittleEndian.PutUint32(eocd[12:16], cdSize)
	binary.LittleEndian.PutUint32(eocd[16:20], cdOffset)
	buf.Write(eocd[:])

	buf.Write(trailing)
	return buf.Bytes()
}

func u32Ptr(v uint32) *uint32 { return &v }

func TestAnalyzeValidArchives(t *testing.T) {
	tests := []struct {
		name     string
		fileName string
		data     []byte
	}{
		{
			name:     "valid plain zip",
			fileName: "archive.zip",
			data:     buildStdZIP(t, map[string]string{"readme.txt": "hello hexhound", "dir/a.txt": "nested"}),
		},
		{
			name:     "valid empty zip",
			fileName: "empty.zip",
			data:     buildStdZIP(t, map[string]string{}),
		},
		{
			name:     "valid docx container",
			fileName: "report.docx",
			data: buildStdZIP(t, map[string]string{
				"[Content_Types].xml": "<Types/>",
				"word/document.xml":   "<w:document/>",
			}),
		},
		{
			name:     "valid xlsx container",
			fileName: "sheet.xlsx",
			data: buildStdZIP(t, map[string]string{
				"[Content_Types].xml": "<Types/>",
				"xl/workbook.xml":     "<workbook/>",
			}),
		},
		{
			name:     "valid pptx container",
			fileName: "deck.pptx",
			data: buildStdZIP(t, map[string]string{
				"[Content_Types].xml":  "<Types/>",
				"ppt/presentation.xml": "<p:presentation/>",
			}),
		},
		{
			name:     "valid jar container",
			fileName: "app.jar",
			data: buildStdZIP(t, map[string]string{
				"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n",
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)), tt.fileName)
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
		})
	}
}

func TestAnalyzeEOCDAndPolicyCaps(t *testing.T) {
	t.Run("file too small for EOCD", func(t *testing.T) {
		data := []byte{0x50, 0x4B, 0x03, 0x04, 0x00}
		res := Analyze(bytes.NewReader(data), int64(len(data)), "tiny.zip")
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !hasZIPFindingCode(res.Findings, CodeEOCDMissing) {
			t.Fatalf("expected %s, got %+v", CodeEOCDMissing, res.Findings)
		}
	})

	t.Run("trailing data after EOCD", func(t *testing.T) {
		data := buildRawZIP(nil, []rawEntry{
			{cdName: "a.txt", payload: []byte("ok"), uncompSize: 2},
		}, []byte("HIDDEN_TRAILING_PAYLOAD"))

		res := Analyze(bytes.NewReader(data), int64(len(data)), "trailing.zip")
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !hasZIPFindingCode(res.Findings, CodeTrailingData) {
			t.Fatalf("expected %s, got %+v", CodeTrailingData, res.Findings)
		}
	})

	t.Run("ZIP64 sentinel without locator fails closed", func(t *testing.T) {
		var eocd [eocdMinSize]byte
		copy(eocd[0:4], sigEOCD)
		binary.LittleEndian.PutUint16(eocd[8:10], sentinel16)
		binary.LittleEndian.PutUint16(eocd[10:12], sentinel16)

		res := Analyze(bytes.NewReader(eocd[:]), int64(len(eocd)), "bad64.zip")
		if !hasZIPFindingCode(res.Findings, CodeZIP64Invalid) {
			t.Fatalf("expected %s, got %+v", CodeZIP64Invalid, res.Findings)
		}
	})

	t.Run("multi-disk archive marked incomplete", func(t *testing.T) {
		var eocd [eocdMinSize]byte
		copy(eocd[0:4], sigEOCD)
		binary.LittleEndian.PutUint16(eocd[4:6], 1) // disk number = 1

		res := Analyze(bytes.NewReader(eocd[:]), int64(len(eocd)), "split.zip")
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasZIPFindingCode(res.Findings, CodeMultiDiskUnsupported) {
			t.Fatalf("expected %s, got %+v", CodeMultiDiskUnsupported, res.Findings)
		}
	})

	t.Run("entry count exceeds policy cap", func(t *testing.T) {
		var eocd [eocdMinSize]byte
		copy(eocd[0:4], sigEOCD)
		overCap := uint16(MaxEntryCount + 1)
		binary.LittleEndian.PutUint16(eocd[8:10], overCap)
		binary.LittleEndian.PutUint16(eocd[10:12], overCap)

		res := Analyze(bytes.NewReader(eocd[:]), int64(len(eocd)), "many.zip")
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasZIPFindingCode(res.Findings, CodePolicyEntryCount) {
			t.Fatalf("expected %s, got %+v", CodePolicyEntryCount, res.Findings)
		}
	})
}

func TestAnalyzeCentralDirectorySecurityIndicators(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		wantCode string
	}{
		{
			name: "prepended polyglot bytes before first LFH",
			data: buildRawZIP([]byte("MZ-SFX-STUB"), []rawEntry{
				{cdName: "doc.txt", payload: []byte("hi"), uncompSize: 2},
			}, nil),
			wantCode: CodePrependedData,
		},
		{
			name: "Zip Slip path traversal",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "../../Windows/System32/evil.dll", payload: []byte("x"), uncompSize: 1},
			}, nil),
			wantCode: CodePathTraversal,
		},
		{
			name: "Unix symlink entry",
			data: buildRawZIP(nil, []rawEntry{
				{
					cdName:        "escape_link",
					payload:       []byte("/etc/passwd"),
					uncompSize:    11,
					versionMadeBy: uint16(madeByUnix)<<8 | 20,
					externalAttr:  (posixSymlinkType | 0o777) << 16,
				},
			}, nil),
			wantCode: CodeSymlinkEntry,
		},
		{
			name: "duplicate normalized entry names",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "Report.txt", payload: []byte("a"), uncompSize: 1},
				{cdName: "report.txt", payload: []byte("b"), uncompSize: 1},
			}, nil),
			wantCode: CodeDuplicateEntryName,
		},
		{
			name: "encrypted entry",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "secret.bin", flags: flagEncrypted, payload: []byte("cipher"), uncompSize: 6},
			}, nil),
			wantCode: CodeEncryptedEntries,
		},
		{
			name: "overlapping spans (non-recursive zip bomb)",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "part1.bin", payload: []byte("shared-compressed-bytes"), uncompSize: 23},
				{cdName: "part2.bin", compSize: 23, uncompSize: 23, overrideLFHOff: u32Ptr(0)},
			}, nil),
			wantCode: CodeOverlappingEntries,
		},
		{
			name: "extreme compression ratio (> 100:1 on >= 1 MiB entry)",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "bomb.xml", method: 8, compSize: 100, uncompSize: 20 * 1024 * 1024},
			}, nil),
			wantCode: CodePolicyCompressionRatio,
		},
		{
			name: "combined declared uncompressed size > 1 GiB",
			data: buildRawZIP(nil, []rawEntry{
				{cdName: "giant.bin", method: 8, compSize: 100, uncompSize: 1500 * 1024 * 1024},
			}, nil),
			wantCode: CodePolicyTotalUncompressed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)), "test.zip")
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasZIPFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeLFHParserDifferentials(t *testing.T) {
	t.Run("LFH vs CD filename mismatch", func(t *testing.T) {
		data := buildRawZIP(nil, []rawEntry{
			{cdName: "safe.txt", lfhName: "evil.exe", payload: []byte("abc"), uncompSize: 3},
		}, nil)
		res := Analyze(bytes.NewReader(data), int64(len(data)), "diff.zip")
		if !hasZIPFindingCode(res.Findings, CodeLFHFilenameMismatch) {
			t.Fatalf("expected %s, got %+v", CodeLFHFilenameMismatch, res.Findings)
		}
	})

	t.Run("LFH vs CD CRC-32 mismatch", func(t *testing.T) {
		data := buildRawZIP(nil, []rawEntry{
			{cdName: "data.bin", crc32: 0x11223344, lfhCRC32: u32Ptr(0xDEADBEEF), payload: []byte("abc"), uncompSize: 3},
		}, nil)
		res := Analyze(bytes.NewReader(data), int64(len(data)), "crcdiff.zip")
		if !hasZIPFindingCode(res.Findings, CodeLFHMetadataMismatch) {
			t.Fatalf("expected %s, got %+v", CodeLFHMetadataMismatch, res.Findings)
		}
	})

	t.Run("corrupt LFH signature", func(t *testing.T) {
		data := buildRawZIP(nil, []rawEntry{
			{cdName: "broken.txt", payload: []byte("abc"), uncompSize: 3, corruptLFHSig: true},
		}, nil)
		res := Analyze(bytes.NewReader(data), int64(len(data)), "badsig.zip")
		if !hasZIPFindingCode(res.Findings, CodeLFHInvalidSignature) {
			t.Fatalf("expected %s, got %+v", CodeLFHInvalidSignature, res.Findings)
		}
	})
}

func TestAnalyzeSubtypesAndMultiFindingCollection(t *testing.T) {
	t.Run("spoofed docx missing OOXML structure", func(t *testing.T) {
		data := buildStdZIP(t, map[string]string{"payload.exe": "not-a-doc"})
		res := Analyze(bytes.NewReader(data), int64(len(data)), "invoice.docx")
		if !hasZIPFindingCode(res.Findings, CodeSubtypeMismatch) {
			t.Fatalf("expected %s, got %+v", CodeSubtypeMismatch, res.Findings)
		}
	})

	t.Run("spoofed jar without manifest or class files", func(t *testing.T) {
		data := buildStdZIP(t, map[string]string{"readme.txt": "plain text"})
		res := Analyze(bytes.NewReader(data), int64(len(data)), "tool.jar")
		if !hasZIPFindingCode(res.Findings, CodeSubtypeMismatch) {
			t.Fatalf("expected %s, got %+v", CodeSubtypeMismatch, res.Findings)
		}
	})

	t.Run("macro binary inside macro-free docx", func(t *testing.T) {
		data := buildStdZIP(t, map[string]string{
			"[Content_Types].xml": "<Types/>",
			"word/document.xml":   "<w:document/>",
			"word/vbaProject.bin": "VBA",
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)), "resume.docx")
		if !hasZIPFindingCode(res.Findings, CodeOOXMLMacroPresent) {
			t.Fatalf("expected %s, got %+v", CodeOOXMLMacroPresent, res.Findings)
		}
	})

	t.Run("embedded object inside docx", func(t *testing.T) {
		data := buildStdZIP(t, map[string]string{
			"[Content_Types].xml":            "<Types/>",
			"word/document.xml":              "<w:document/>",
			"word/embeddings/oleObject1.bin": "OLE",
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)), "proposal.docx")
		if !hasZIPFindingCode(res.Findings, CodeOOXMLEmbeddedObject) {
			t.Fatalf("expected %s, got %+v", CodeOOXMLEmbeddedObject, res.Findings)
		}
	})

	t.Run("renamed macro OOXML disguised as .zip still detected", func(t *testing.T) {
		data := buildStdZIP(t, map[string]string{
			"[Content_Types].xml": "<Types/>",
			"word/vbaProject.bin": "VBA",
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)), "renamed.zip")
		if !hasZIPFindingCode(res.Findings, CodeOOXMLMacroPresent) {
			t.Fatalf("expected %s, got %+v", CodeOOXMLMacroPresent, res.Findings)
		}
	})

	t.Run("collects multiple findings on one hostile file", func(t *testing.T) {
		data := buildRawZIP(nil, []rawEntry{
			{cdName: "[Content_Types].xml", payload: []byte("<Types/>"), uncompSize: 8},
			{cdName: "word/document.xml", payload: []byte("<w:doc/>"), uncompSize: 8},
			{cdName: "word/vbaProject.bin", payload: []byte("VBA"), uncompSize: 3},
			{cdName: "../../evil.bat", payload: []byte("calc"), uncompSize: 4},
		}, []byte("TRAILING"))

		res := Analyze(bytes.NewReader(data), int64(len(data)), "multi.docx")
		for _, want := range []string{CodeTrailingData, CodePathTraversal, CodeOOXMLMacroPresent} {
			if !hasZIPFindingCode(res.Findings, want) {
				t.Fatalf("expected %s in multi-finding scan, got %+v", want, res.Findings)
			}
		}
	})
}
