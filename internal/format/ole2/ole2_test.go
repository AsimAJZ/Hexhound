package ole2

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

type dirEntrySpec struct {
	name                string
	objType             uint8
	clsid               []byte
	startSec            uint32
	streamSize          uint64
	overrideNameByteLen uint16
}

func hasOLE2FindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

// buildOLE2 constructs a minimal valid CFB v3 (512B sectors) or v4 (4096B sectors)
// file in memory: Header + Sector 0 (FAT) + Directory sectors + optional data sectors.
func buildOLE2(version uint16, entries []dirEntrySpec, extraDataSectors int) []byte {
	secSize := 512
	secShift := uint16(sectorShiftV3)
	if version == cfbVersion4 {
		secSize = 4096
		secShift = sectorShiftV4
	}

	entriesPerSec := secSize / dirEntrySize
	dirSectors := (len(entries) + entriesPerSec - 1) / entriesPerSec
	if dirSectors < 1 {
		dirSectors = 1
	}

	totalSectors := 1 + dirSectors + extraDataSectors // sector 0 = FAT
	buf := make([]byte, (1+totalSectors)*secSize)

	// 1. Header (sector -1, offset 0)
	copy(buf[0:8], sigOLE2)
	binary.LittleEndian.PutUint16(buf[24:26], 0x003E)
	binary.LittleEndian.PutUint16(buf[26:28], version)
	binary.LittleEndian.PutUint16(buf[28:30], expectedByteOrder)
	binary.LittleEndian.PutUint16(buf[30:32], secShift)
	binary.LittleEndian.PutUint16(buf[32:34], expectedMiniShift)
	if version == cfbVersion4 {
		binary.LittleEndian.PutUint32(buf[40:44], uint32(dirSectors))
	}
	binary.LittleEndian.PutUint32(buf[44:48], 1) // NumFATSectors
	binary.LittleEndian.PutUint32(buf[48:52], 1) // FirstDirSector = sector 1
	binary.LittleEndian.PutUint32(buf[56:60], expectedMiniCutoff)
	binary.LittleEndian.PutUint32(buf[60:64], EndOfChain) // FirstMiniFATSector
	binary.LittleEndian.PutUint32(buf[64:68], 0)          // NumMiniFATSectors
	binary.LittleEndian.PutUint32(buf[68:72], EndOfChain) // FirstDIFATSector
	binary.LittleEndian.PutUint32(buf[72:76], 0)          // NumDIFATSectors

	binary.LittleEndian.PutUint32(buf[76:80], 0) // HeaderDIFAT[0] = sector 0 (FAT)
	for i := 1; i < headerDIFATCount; i++ {
		off := 76 + i*4
		binary.LittleEndian.PutUint32(buf[off:off+4], FreeSect)
	}

	// 2. FAT (sector 0, offset secSize)
	fatOff := secSize
	fatSlots := secSize / 4
	for i := 0; i < fatSlots; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*4:fatOff+(i+1)*4], FreeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff:fatOff+4], FATSect) // sector 0 = FAT

	// Chain directory sectors 1 .. dirSectors.
	for i := 0; i < dirSectors; i++ {
		secID := uint32(1 + i)
		next := EndOfChain
		if i+1 < dirSectors {
			next = secID + 1
		}
		binary.LittleEndian.PutUint32(buf[fatOff+int(secID)*4:fatOff+(int(secID)+1)*4], next)
	}

	// 3. Directory entries (starting at sector 1, offset 2*secSize)
	dirBase := 2 * secSize
	for i, e := range entries {
		off := dirBase + i*dirEntrySize
		raw := buf[off : off+dirEntrySize]

		if e.name != "" {
			u16 := append(utf16.Encode([]rune(e.name)), 0)
			for j, cp := range u16 {
				if j*2+2 > 64 {
					break
				}
				binary.LittleEndian.PutUint16(raw[j*2:j*2+2], cp)
			}
			nameLen := uint16(len(u16) * 2)
			if nameLen > 64 {
				nameLen = 64
			}
			binary.LittleEndian.PutUint16(raw[64:66], nameLen)
		}
		if e.overrideNameByteLen != 0 {
			binary.LittleEndian.PutUint16(raw[64:66], e.overrideNameByteLen)
		}

		raw[66] = e.objType
		raw[67] = 1
		binary.LittleEndian.PutUint32(raw[68:72], FreeSect)
		binary.LittleEndian.PutUint32(raw[72:76], FreeSect)
		binary.LittleEndian.PutUint32(raw[76:80], FreeSect)
		if len(e.clsid) == 16 {
			copy(raw[80:96], e.clsid)
		}
		binary.LittleEndian.PutUint32(raw[116:120], e.startSec)
		binary.LittleEndian.PutUint64(raw[120:128], e.streamSize)
	}

	return buf
}

func TestAnalyzeValidOLE2(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "valid CFB v3 with mini-stream and regular stream",
			data: buildOLE2(cfbVersion3, []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain, streamSize: 0},
				{name: "WordDocument", objType: objTypeStream, startSec: 2, streamSize: 4096},
				{name: "\x05SummaryInformation", objType: objTypeStream, startSec: 0, streamSize: 256},
			}, 8),
		},
		{
			name: "valid CFB v4 with 4096-byte sectors",
			data: buildOLE2(cfbVersion4, []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain, streamSize: 0},
				{name: "Workbook", objType: objTypeStream, startSec: 2, streamSize: 4096},
			}, 2),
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

func TestAnalyzeHeaderViolationsAndCaps(t *testing.T) {
	validV3 := buildOLE2(cfbVersion3, []dirEntrySpec{
		{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
	}, 0)

	cloneMut := func(mut func(b []byte)) []byte {
		cp := append([]byte(nil), validV3...)
		mut(cp)
		return cp
	}

	tests := []struct {
		name       string
		data       []byte
		wantCode   string
		wantStatus scan.AnalysisStatus
	}{
		{
			name:       "truncated header under 512 bytes",
			data:       []byte{0xD0, 0xCF, 0x11, 0xE0},
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name:       "invalid magic signature",
			data:       make([]byte, 512),
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "invalid byte order",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[28:30], 0xFEFF)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "unsupported major version",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[26:28], 5)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "v3 mismatched SectorShift",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[30:32], 12)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "v4 truncated below 4096-byte header sector",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[26:28], cfbVersion4)
				binary.LittleEndian.PutUint16(b[30:32], sectorShiftV4)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "NumFATSectors exceeds policy cap",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint32(b[44:48], MaxFATSectors+1)
			}),
			wantCode:   CodePolicyFATLimit,
			wantStatus: scan.StatusIncomplete,
		},
		{
			name: "NumDIFATSectors exceeds policy cap",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint32(b[72:76], MaxDIFATSectors+1)
			}),
			wantCode:   CodePolicyDIFATLimit,
			wantStatus: scan.StatusIncomplete,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != tt.wantStatus {
				t.Fatalf("status = %s (%s), want %s", res.Status, res.StatusReason, tt.wantStatus)
			}
			if !hasOLE2FindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeFATAndDIFATAnomalies(t *testing.T) {
	t.Run("circular DIFAT chain detected", func(t *testing.T) {
		data := buildOLE2(cfbVersion3, []dirEntrySpec{
			{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
		}, 1) // sector 2 available for DIFAT

		binary.LittleEndian.PutUint32(data[68:72], 2) // FirstDIFATSector = 2
		binary.LittleEndian.PutUint32(data[72:76], 2) // NumDIFATSectors = 2

		difatOff := (2 + 1) * 512
		for i := 0; i < 127; i++ {
			binary.LittleEndian.PutUint32(data[difatOff+i*4:difatOff+(i+1)*4], FreeSect)
		}
		// Final uint32 points back to sector 2, creating a self-loop.
		binary.LittleEndian.PutUint32(data[difatOff+127*4:difatOff+128*4], 2)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasOLE2FindingCode(res.Findings, CodeDIFATLoop) {
			t.Fatalf("expected %s, got %+v", CodeDIFATLoop, res.Findings)
		}
	})

	t.Run("out-of-bounds FAT sector reference", func(t *testing.T) {
		data := buildOLE2(cfbVersion3, []dirEntrySpec{
			{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
		}, 0)
		binary.LittleEndian.PutUint32(data[76:80], 999)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasOLE2FindingCode(res.Findings, CodeFATBoundsInvalid) {
			t.Fatalf("expected %s, got %+v", CodeFATBoundsInvalid, res.Findings)
		}
	})

	t.Run("circular Directory FAT chain detected", func(t *testing.T) {
		data := buildOLE2(cfbVersion3, []dirEntrySpec{
			{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
		}, 0)
		// Sector 0 = FAT at offset 512; point FAT[1] back to sector 1.
		binary.LittleEndian.PutUint32(data[512+4:512+8], 1)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasOLE2FindingCode(res.Findings, CodeFATChainLoop) {
			t.Fatalf("expected %s, got %+v", CodeFATChainLoop, res.Findings)
		}
	})

	t.Run("out-of-bounds FAT chain target detected", func(t *testing.T) {
		data := buildOLE2(cfbVersion3, []dirEntrySpec{
			{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
		}, 0)
		// Point FAT[1] to non-existent sector 999.
		binary.LittleEndian.PutUint32(data[512+4:512+8], 999)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasOLE2FindingCode(res.Findings, CodeFATChainInvalid) {
			t.Fatalf("expected %s, got %+v", CodeFATChainInvalid, res.Findings)
		}
	})
}

func TestAnalyzeDirectoryAndIndicators(t *testing.T) {
	tests := []struct {
		name     string
		entries  []dirEntrySpec
		wantCode string
		wantText string
	}{
		{
			name: "missing Root Storage at entry 0",
			entries: []dirEntrySpec{
				{name: "NotRoot", objType: objTypeStream, startSec: EndOfChain},
			},
			wantCode: CodeRootEntryMissing,
		},
		{
			name: "malformed directory entry object type and odd name length",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "Weird", objType: 0x09},
				{name: "OddLen", objType: objTypeStream, overrideNameByteLen: 7},
			},
			wantCode: CodeDirEntryInvalid,
		},
		{
			name: "stream size exceeds file size",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "HugeStream", objType: objTypeStream, startSec: 2, streamSize: 999999},
			},
			wantCode: CodeStreamBoundsInvalid,
		},
		{
			name: "regular stream starts at out-of-bounds sector",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "WordDocument", objType: objTypeStream, startSec: 500, streamSize: 4096},
			},
			wantCode: CodeStreamBoundsInvalid,
		},
		{
			name: "VBA macro storage detected",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "Macros", objType: objTypeStorage, startSec: EndOfChain},
				{name: "VBA", objType: objTypeStorage, startSec: EndOfChain},
			},
			wantCode: CodeVBAMacro,
			wantText: "VBA",
		},
		{
			name: "Ole10Native embedded package detected",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "\x01Ole10Native", objType: objTypeStream, startSec: 0, streamSize: 512},
			},
			wantCode: CodeEmbeddedPackage,
			wantText: "Ole10Native",
		},
		{
			name: "Equation Editor stream detected",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "Equation Native", objType: objTypeStream, startSec: 0, streamSize: 128},
			},
			wantCode: CodeEquationEditor,
			wantText: "Equation Native",
		},
		{
			name: "Equation Editor 3.0 CLSID detected on storage",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "_1549201", objType: objTypeStorage, clsid: clsidEquation3, startSec: EndOfChain},
			},
			wantCode: CodeEquationEditor,
			wantText: "Equation 3.0 CLSID",
		},
		{
			name: "Encrypted Office container detected",
			entries: []dirEntrySpec{
				{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
				{name: "EncryptionInfo", objType: objTypeStream, startSec: 0, streamSize: 256},
				{name: "EncryptedPackage", objType: objTypeStream, startSec: 0, streamSize: 512},
			},
			wantCode: CodeEncrypted,
			wantText: "EncryptedPackage",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildOLE2(cfbVersion3, tt.entries, 8)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			var matched *scan.Finding
			for i := range res.Findings {
				if res.Findings[i].Code == tt.wantCode {
					matched = &res.Findings[i]
					break
				}
			}
			if matched == nil {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
			if tt.wantText != "" && !strings.Contains(matched.Explanation, tt.wantText) {
				t.Fatalf("explanation %q missing expected text %q", matched.Explanation, tt.wantText)
			}
		})
	}

	t.Run("collects multiple indicators in one hostile document", func(t *testing.T) {
		data := buildOLE2(cfbVersion3, []dirEntrySpec{
			{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain},
			{name: "VBA", objType: objTypeStorage, startSec: EndOfChain},
			{name: "\x01Ole10Native", objType: objTypeStream, startSec: 0, streamSize: 256},
			{name: "Obj1", objType: objTypeStorage, clsid: clsidEquation3, startSec: EndOfChain},
			{name: "Overflow", objType: objTypeStream, startSec: 2, streamSize: 999999},
		}, 2)

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		for _, want := range []string{
			CodeVBAMacro,
			CodeEmbeddedPackage,
			CodeEquationEditor,
			CodeStreamBoundsInvalid,
		} {
			if !hasOLE2FindingCode(res.Findings, want) {
				t.Fatalf("expected %s in multi-finding scan, got %+v", want, res.Findings)
			}
		}
	})
}

func TestAnalyzeDirectoryEntryPolicyCap(t *testing.T) {
	// CFB v4 holds 32 directory entries per 4096-byte sector.
	// 8192 + 1 entries forces 257 directory sectors (~1.01 MiB), tripping MaxDirectoryEntries.
	entries := make([]dirEntrySpec, MaxDirectoryEntries+1)
	entries[0] = dirEntrySpec{name: "Root Entry", objType: objTypeRoot, startSec: EndOfChain}

	data := buildOLE2(cfbVersion4, entries, 0)
	res := Analyze(bytes.NewReader(data), int64(len(data)))
	if res.Status != scan.StatusIncomplete {
		t.Fatalf("status = %s, want incomplete", res.Status)
	}
	if !hasOLE2FindingCode(res.Findings, CodePolicyDirEntryLimit) {
		t.Fatalf("expected %s, got %+v", CodePolicyDirEntryLimit, res.Findings)
	}
}
