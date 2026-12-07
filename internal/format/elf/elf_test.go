package elf

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"strings"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

type testPhdr struct {
	pType  uint32
	flags  uint32
	vaddr  uint64
	paddr  uint64
	memSz  uint64
	align  uint64
	data   []byte
	rawOff uint64 // optional explicit override
	rawSz  uint64 // optional explicit override
}

type testShdr struct {
	name     string
	sType    uint32
	flags    uint64
	addr     uint64
	link     uint32
	info     uint32
	align    uint64
	entSize  uint64
	data     []byte
	nobitsSz uint64
	rawOff   uint64 // optional explicit override
	rawSz    uint64 // optional explicit override
}

type elfBuildSpec struct {
	is64Bit      bool
	littleEndian bool
	eType        uint16
	entry        uint64
	phdrs        []testPhdr
	shdrs        []testShdr
	overlay      []byte
}

func hasELFFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func highEntropyBytes(n int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(rng.Intn(256))
	}
	return out
}

// buildELF constructs a valid 32-bit or 64-bit, little-endian or big-endian ELF
// image in memory, automatically laying out headers, segment/section payloads,
// .shstrtab, and optional trailing overlay bytes.
func buildELF(spec elfBuildSpec) []byte {
	var bo binary.ByteOrder = binary.LittleEndian
	dataEncoding := elfData2LSB
	if !spec.littleEndian {
		bo = binary.BigEndian
		dataEncoding = elfData2MSB
	}

	classByte := elfClass32
	ehSize := int(ELF32HeaderSize)
	phEntSize := int(elf32PhdrSize)
	shEntSize := int(elf32ShdrSize)
	if spec.is64Bit {
		classByte = elfClass64
		ehSize = int(ELF64HeaderSize)
		phEntSize = int(elf64PhdrSize)
		shEntSize = int(elf64ShdrSize)
	}

	eType := spec.eType
	if eType == 0 {
		eType = etExec
	}

	phOff := 0
	if len(spec.phdrs) > 0 {
		phOff = ehSize
	}
	cursor := ehSize + len(spec.phdrs)*phEntSize

	// Build segment payloads.
	type placedSeg struct {
		offset uint64
		fileSz uint64
	}
	placedSegs := make([]placedSeg, len(spec.phdrs))
	var payloadBuf bytes.Buffer

	for i, p := range spec.phdrs {
		if p.rawOff != 0 || p.rawSz != 0 {
			placedSegs[i] = placedSeg{offset: p.rawOff, fileSz: p.rawSz}
			continue
		}
		if len(p.data) > 0 {
			off := uint64(cursor + payloadBuf.Len())
			payloadBuf.Write(p.data)
			placedSegs[i] = placedSeg{offset: off, fileSz: uint64(len(p.data))}
		}
	}

	// Build section payloads + .shstrtab if sections are present.
	shdrs := append([]testShdr(nil), spec.shdrs...)
	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0) // index 0 = empty string
	nameOffsets := make([]uint32, len(shdrs))

	if len(shdrs) > 0 {
		for i := range shdrs {
			if shdrs[i].name != "" {
				nameOffsets[i] = uint32(shstrtab.Len())
				shstrtab.WriteString(shdrs[i].name)
				shstrtab.WriteByte(0)
			}
		}
		shstrIdx := uint32(shstrtab.Len())
		shstrtab.WriteString(".shstrtab")
		shstrtab.WriteByte(0)

		shdrs = append(shdrs, testShdr{
			name:  ".shstrtab",
			sType: shtStrtab,
			align: 1,
			data:  shstrtab.Bytes(),
		})
		nameOffsets = append(nameOffsets, shstrIdx)
	}

	type placedSec struct {
		offset uint64
		size   uint64
	}
	placedSecs := make([]placedSec, len(shdrs))

	for i, s := range shdrs {
		if s.rawOff != 0 || s.rawSz != 0 {
			placedSecs[i] = placedSec{offset: s.rawOff, size: s.rawSz}
			continue
		}
		if s.sType == shtNobits {
			placedSecs[i] = placedSec{offset: uint64(cursor + payloadBuf.Len()), size: s.nobitsSz}
			continue
		}
		if len(s.data) > 0 {
			off := uint64(cursor + payloadBuf.Len())
			payloadBuf.Write(s.data)
			placedSecs[i] = placedSec{offset: off, size: uint64(len(s.data))}
		}
	}

	shOff := 0
	shStrNdx := uint16(0)
	if len(shdrs) > 0 {
		shOff = cursor + payloadBuf.Len()
		shStrNdx = uint16(len(shdrs) - 1)
	}

	totalLen := cursor + payloadBuf.Len() + len(shdrs)*shEntSize + len(spec.overlay)
	out := make([]byte, totalLen)

	// 1. Write ELF Header.
	copy(out[0:4], sigELF)
	out[4] = classByte
	out[5] = dataEncoding
	out[6] = evCurrent
	bo.PutUint16(out[16:18], eType)
	bo.PutUint16(out[18:20], 0x3E) // EM_X86_64
	bo.PutUint32(out[20:24], 1)

	if spec.is64Bit {
		bo.PutUint64(out[24:32], spec.entry)
		bo.PutUint64(out[32:40], uint64(phOff))
		bo.PutUint64(out[40:48], uint64(shOff))
		bo.PutUint16(out[52:54], uint16(ehSize))
		bo.PutUint16(out[54:56], uint16(phEntSize))
		bo.PutUint16(out[56:58], uint16(len(spec.phdrs)))
		bo.PutUint16(out[58:60], uint16(shEntSize))
		bo.PutUint16(out[60:62], uint16(len(shdrs)))
		bo.PutUint16(out[62:64], shStrNdx)
	} else {
		bo.PutUint32(out[24:28], uint32(spec.entry))
		bo.PutUint32(out[28:32], uint32(phOff))
		bo.PutUint32(out[32:36], uint32(shOff))
		bo.PutUint16(out[40:42], uint16(ehSize))
		bo.PutUint16(out[42:44], uint16(phEntSize))
		bo.PutUint16(out[44:46], uint16(len(spec.phdrs)))
		bo.PutUint16(out[46:48], uint16(shEntSize))
		bo.PutUint16(out[48:50], uint16(len(shdrs)))
		bo.PutUint16(out[50:52], shStrNdx)
	}

	// 2. Write Program Header Table.
	for i, p := range spec.phdrs {
		raw := out[phOff+i*phEntSize : phOff+(i+1)*phEntSize]
		memSz := p.memSz
		if memSz == 0 {
			memSz = placedSegs[i].fileSz
		}
		if spec.is64Bit {
			bo.PutUint32(raw[0:4], p.pType)
			bo.PutUint32(raw[4:8], p.flags)
			bo.PutUint64(raw[8:16], placedSegs[i].offset)
			bo.PutUint64(raw[16:24], p.vaddr)
			bo.PutUint64(raw[24:32], p.paddr)
			bo.PutUint64(raw[32:40], placedSegs[i].fileSz)
			bo.PutUint64(raw[40:48], memSz)
			bo.PutUint64(raw[48:56], p.align)
		} else {
			bo.PutUint32(raw[0:4], p.pType)
			bo.PutUint32(raw[4:8], uint32(placedSegs[i].offset))
			bo.PutUint32(raw[8:12], uint32(p.vaddr))
			bo.PutUint32(raw[12:16], uint32(p.paddr))
			bo.PutUint32(raw[16:20], uint32(placedSegs[i].fileSz))
			bo.PutUint32(raw[20:24], uint32(memSz))
			bo.PutUint32(raw[24:28], p.flags)
			bo.PutUint32(raw[28:32], uint32(p.align))
		}
	}

	// 3. Write Payloads.
	copy(out[cursor:cursor+payloadBuf.Len()], payloadBuf.Bytes())

	// 4. Write Section Header Table.
	for i, s := range shdrs {
		raw := out[shOff+i*shEntSize : shOff+(i+1)*shEntSize]
		if spec.is64Bit {
			bo.PutUint32(raw[0:4], nameOffsets[i])
			bo.PutUint32(raw[4:8], s.sType)
			bo.PutUint64(raw[8:16], s.flags)
			bo.PutUint64(raw[16:24], s.addr)
			bo.PutUint64(raw[24:32], placedSecs[i].offset)
			bo.PutUint64(raw[32:40], placedSecs[i].size)
			bo.PutUint32(raw[40:44], s.link)
			bo.PutUint32(raw[44:48], s.info)
			bo.PutUint64(raw[48:56], s.align)
			bo.PutUint64(raw[56:64], s.entSize)
		} else {
			bo.PutUint32(raw[0:4], nameOffsets[i])
			bo.PutUint32(raw[4:8], s.sType)
			bo.PutUint32(raw[8:12], uint32(s.flags))
			bo.PutUint32(raw[12:16], uint32(s.addr))
			bo.PutUint32(raw[16:20], uint32(placedSecs[i].offset))
			bo.PutUint32(raw[20:24], uint32(placedSecs[i].size))
			bo.PutUint32(raw[24:28], s.link)
			bo.PutUint32(raw[28:32], s.info)
			bo.PutUint32(raw[32:36], uint32(s.align))
			bo.PutUint32(raw[36:40], uint32(s.entSize))
		}
	}

	// 5. Write optional trailing overlay.
	if len(spec.overlay) > 0 {
		copy(out[len(out)-len(spec.overlay):], spec.overlay)
	}

	return out
}

func TestAnalyzeValidELFs(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "64-bit LSB executable with .text, .bss, non-exec stack, and compressed .debug_info",
			data: buildELF(elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x401000,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, memSz: 0x3000, data: make([]byte, 2048)},
					{pType: ptLoad, flags: pfR | pfW, vaddr: 0x600000, memSz: 0x2000, data: make([]byte, 1024)},
					{pType: ptGNUStack, flags: pfR | pfW},
				},
				shdrs: []testShdr{
					{sType: shtNull},
					{name: ".text", sType: shtProgbits, flags: shfAlloc | shfExecInstr, addr: 0x401000, data: bytes.Repeat([]byte{0x90, 0xC3}, 1024)},
					{name: ".bss", sType: shtNobits, flags: shfAlloc | shfWrite, addr: 0x601000, nobitsSz: 0x100000},
					// Non-allocatable compressed DWARF debug section must not trigger high-entropy false positives.
					{name: ".debug_info", sType: shtProgbits, flags: 0, data: highEntropyBytes(4096, 42)},
				},
			}),
		},
		{
			name: "32-bit MSB shared object (big-endian)",
			data: buildELF(elfBuildSpec{
				is64Bit:      false,
				littleEndian: false,
				eType:        etDyn,
				entry:        0x1000,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x0, memSz: 0x4000, data: make([]byte, 2048)},
				},
				shdrs: []testShdr{
					{sType: shtNull},
					{name: ".text", sType: shtProgbits, flags: shfAlloc | shfExecInstr, addr: 0x1000, data: bytes.Repeat([]byte{0x00, 0x00, 0x00, 0x00}, 512)},
				},
			}),
		},
		{
			name: "stripped 64-bit ELF with zero sections (e_shnum == 0)",
			data: buildELF(elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x400100,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, memSz: 0x2000, data: make([]byte, 1024)},
				},
			}),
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
	base := buildELF(elfBuildSpec{
		is64Bit:      true,
		littleEndian: true,
		eType:        etExec,
		entry:        0x400100,
		phdrs: []testPhdr{
			{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, data: make([]byte, 256)},
		},
		shdrs: []testShdr{
			{sType: shtNull},
			{name: ".text", sType: shtProgbits, flags: shfAlloc | shfExecInstr, data: make([]byte, 256)},
		},
	})

	cloneMut := func(mut func(b []byte)) []byte {
		cp := append([]byte(nil), base...)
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
			name:       "truncated under 52-byte minimum header",
			data:       []byte{0x7F, 'E', 'L', 'F', 2, 1, 1},
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name:       "invalid magic signature",
			data:       make([]byte, 64),
			wantCode:   CodeSignatureInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "invalid EI_CLASS",
			data: cloneMut(func(b []byte) {
				b[4] = 9
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "invalid EI_DATA byte order",
			data: cloneMut(func(b []byte) {
				b[5] = 7
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "invalid EI_VERSION",
			data: cloneMut(func(b []byte) {
				b[6] = 0
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "mismatched e_ehsize",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[52:54], 52)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "zero program headers and zero section headers",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[56:58], 0)
				binary.LittleEndian.PutUint16(b[60:62], 0)
			}),
			wantCode:   CodeHeaderInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "e_phnum exceeds MaxProgramHeaders cap",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[56:58], MaxProgramHeaders+1)
			}),
			wantCode:   CodePolicyProgramHeaderLimit,
			wantStatus: scan.StatusIncomplete,
		},
		{
			name: "e_shnum exceeds MaxSectionHeaders cap",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[60:62], MaxSectionHeaders+1)
			}),
			wantCode:   CodePolicySectionHeaderLimit,
			wantStatus: scan.StatusIncomplete,
		},
		{
			name: "Program Header Table extends past EOF",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint64(b[32:40], uint64(len(b)))
			}),
			wantCode:   CodeProgramTableInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "Section Header Table overlaps ELF header",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint64(b[40:48], 16)
			}),
			wantCode:   CodeSectionTableInvalid,
			wantStatus: scan.StatusComplete,
		},
		{
			name: "e_shstrndx out of bounds",
			data: cloneMut(func(b []byte) {
				binary.LittleEndian.PutUint16(b[62:64], 99)
			}),
			wantCode:   CodeSectionTableInvalid,
			wantStatus: scan.StatusComplete,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Analyze(bytes.NewReader(tt.data), int64(len(tt.data)))
			if res.Status != tt.wantStatus {
				t.Fatalf("status = %s (%s), want %s", res.Status, res.StatusReason, tt.wantStatus)
			}
			if !hasELFFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeSegmentsAndEntryPoints(t *testing.T) {
	tests := []struct {
		name     string
		spec     elfBuildSpec
		wantCode string
	}{
		{
			name: "segment file range extends past EOF",
			spec: elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x400100,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, rawOff: 64, rawSz: 999999},
				},
			},
			wantCode: CodeSegmentBoundsInvalid,
		},
		{
			name: "writable and executable PT_LOAD segment (RWX)",
			spec: elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x400100,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfW | pfX, vaddr: 0x400000, memSz: 0x2000, data: make([]byte, 512)},
				},
			},
			wantCode: CodeSegmentRWX,
		},
		{
			name: "executable PT_GNU_STACK",
			spec: elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x400100,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, memSz: 0x2000, data: make([]byte, 512)},
					{pType: ptGNUStack, flags: pfR | pfW | pfX},
				},
			},
			wantCode: CodeExecutableStack,
		},
		{
			name: "entry point outside all PT_LOAD segments",
			spec: elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x999999,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfX, vaddr: 0x400000, memSz: 0x2000, data: make([]byte, 512)},
				},
			},
			wantCode: CodeEntryPointOutsideSegment,
		},
		{
			name: "entry point inside non-executable PT_LOAD segment",
			spec: elfBuildSpec{
				is64Bit:      true,
				littleEndian: true,
				eType:        etExec,
				entry:        0x400100,
				phdrs: []testPhdr{
					{pType: ptLoad, flags: pfR | pfW, vaddr: 0x400000, memSz: 0x2000, data: make([]byte, 512)},
				},
			},
			wantCode: CodeEntryPointNonExec,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildELF(tt.spec)
			res := Analyze(bytes.NewReader(data), int64(len(data)))
			if res.Status != scan.StatusComplete {
				t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
			}
			if !hasELFFindingCode(res.Findings, tt.wantCode) {
				t.Fatalf("expected %s, got %+v", tt.wantCode, res.Findings)
			}
		})
	}
}

func TestAnalyzeSectionsEntropyAndOverlay(t *testing.T) {
	t.Run("section range extends past EOF", func(t *testing.T) {
		data := buildELF(elfBuildSpec{
			is64Bit:      true,
			littleEndian: true,
			eType:        etDyn,
			shdrs: []testShdr{
				{sType: shtNull},
				{name: ".bad", sType: shtProgbits, flags: shfAlloc, rawOff: 128, rawSz: 999999},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasELFFindingCode(res.Findings, CodeSectionBoundsInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSectionBoundsInvalid, res.Findings)
		}
	})

	t.Run("writable and executable section (RWX)", func(t *testing.T) {
		data := buildELF(elfBuildSpec{
			is64Bit:      true,
			littleEndian: true,
			eType:        etDyn,
			shdrs: []testShdr{
				{sType: shtNull},
				{name: ".shellcode", sType: shtProgbits, flags: shfAlloc | shfWrite | shfExecInstr, data: make([]byte, 256)},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasELFFindingCode(res.Findings, CodeSectionRWX) {
			t.Fatalf("expected %s, got %+v", CodeSectionRWX, res.Findings)
		}
	})

	t.Run("high-entropy packed section and trailing overlay detected", func(t *testing.T) {
		data := buildELF(elfBuildSpec{
			is64Bit:      true,
			littleEndian: true,
			eType:        etExec,
			entry:        0x401000,
			phdrs: []testPhdr{
				{pType: ptLoad, flags: pfR | pfW | pfX, vaddr: 0x400000, memSz: 0x4000, data: make([]byte, 512)},
				{pType: ptGNUStack, flags: pfR | pfW | pfX},
			},
			shdrs: []testShdr{
				{sType: shtNull},
				{name: ".upx0", sType: shtProgbits, flags: shfAlloc | shfExecInstr, addr: 0x401000, data: highEntropyBytes(4096, 99)},
			},
			overlay: []byte("APPENDED_DROPPER_PAYLOAD_BYTES"),
		})

		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s (%s), want complete", res.Status, res.StatusReason)
		}
		for _, want := range []string{
			CodeSegmentRWX,
			CodeExecutableStack,
			CodeSectionHighEntropy,
			CodeOverlayPresent,
		} {
			if !hasELFFindingCode(res.Findings, want) {
				t.Fatalf("expected %s in multi-finding scan, got %+v", want, res.Findings)
			}
		}
		for _, f := range res.Findings {
			if f.Code == CodeSectionHighEntropy && !strings.Contains(f.Explanation, ".upx0") {
				t.Fatalf("high-entropy finding missing section name: %s", f.Explanation)
			}
		}
	})

	t.Run("trivial trailing alignment under MinOverlayBytes ignored", func(t *testing.T) {
		data := buildELF(elfBuildSpec{
			is64Bit:      true,
			littleEndian: true,
			eType:        etDyn,
			shdrs: []testShdr{
				{sType: shtNull},
				{name: ".text", sType: shtProgbits, flags: shfAlloc | shfExecInstr, data: make([]byte, 256)},
			},
			overlay: make([]byte, 8),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if len(res.Findings) != 0 {
			t.Fatalf("unexpected findings for 8-byte padding: %+v", res.Findings)
		}
	})
}
