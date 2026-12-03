package pe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

type testSection struct {
	name            string
	virtualSize     uint32
	virtualAddress  uint32
	rawSize         uint32
	rawPtr          uint32 // 0 -> auto-placed sequentially after headers (unless forceZeroRawPtr is true)
	forceZeroRawPtr bool
	characteristics uint32
	payload         []byte
}

type peSpec struct {
	isPE32Plus        bool
	characteristics   uint16
	entryPoint        uint32
	setZeroEntryPoint bool
	sectionAlignment  uint32
	fileAlignment     uint32
	sizeOfHeaders     uint32 // 0 -> auto-computed
	numDataDirs       uint32 // 0 -> defaults to 16
	sections          []testSection

	// Optional Authenticode Security Directory configuration.
	securityData      []byte
	securityGap       int    // extra bytes placed between last section and Security Directory
	overrideSecDirOff uint32 // non-zero overrides Security Directory offset directly
	overrideSecDirLen uint32 // non-zero overrides Security Directory size directly

	// Unexplained bytes appended at EOF (after last section or after Security Directory).
	overlay []byte
}

func alignUp32(v, align uint32) uint32 {
	if align == 0 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

// buildPE constructs a raw PE32 or PE32+ binary from spec for deterministic testing.
func buildPE(spec peSpec) []byte {
	secAlign := spec.sectionAlignment
	if secAlign == 0 {
		secAlign = 0x1000
	}
	fileAlign := spec.fileAlignment
	if fileAlign == 0 {
		fileAlign = 0x200
	}

	numDirs := spec.numDataDirs
	if numDirs == 0 {
		numDirs = maxDataDirectories
	}

	optBase := pe32MinOptSize
	magic := pe32Magic
	numDirsOff := 92
	dataDirOff := 96
	if spec.isPE32Plus {
		optBase = pe32PlusMinOptSize
		magic = pe32PlusMagic
		numDirsOff = 108
		dataDirOff = 112
	}
	optSize := optBase + int(maxDataDirectories)*8

	const eLfanew = 0x80
	optOffset := eLfanew + peSigSize + coffHeaderSize
	secTableOffset := optOffset + optSize
	secTableEnd := secTableOffset + len(spec.sections)*sectionHeaderSize

	sizeOfHeaders := spec.sizeOfHeaders
	if sizeOfHeaders == 0 {
		sizeOfHeaders = alignUp32(uint32(secTableEnd), fileAlign)
	}

	// Lay out section raw offsets and compute SizeOfImage.
	resolved := make([]testSection, len(spec.sections))
	cursor := sizeOfHeaders
	maxRawEnd := uint64(sizeOfHeaders)
	sizeOfImage := alignUp32(sizeOfHeaders, secAlign)

	for i, s := range spec.sections {
		if s.rawSize == 0 && len(s.payload) > 0 {
			s.rawSize = uint32(len(s.payload))
		}
		if s.rawSize > 0 && s.rawPtr == 0 && !s.forceZeroRawPtr {
			s.rawPtr = cursor
			cursor = alignUp32(cursor+s.rawSize, fileAlign)
		}
		if s.rawSize > 0 {
			end := uint64(s.rawPtr) + uint64(s.rawSize)
			if end > maxRawEnd {
				maxRawEnd = end
			}
		}
		vSpan := s.virtualSize
		if vSpan == 0 {
			vSpan = s.rawSize
		}
		if vEnd := alignUp32(s.virtualAddress+vSpan, secAlign); vEnd > sizeOfImage {
			sizeOfImage = vEnd
		}
		resolved[i] = s
	}

	// Compute Security Directory placement (if any) and final file size.
	var (
		secDirOff  uint32
		secDirSize uint32
		certStart  uint64
		totalSize  = maxRawEnd
	)

	if len(spec.securityData) > 0 {
		certStart = alignUp8(maxRawEnd) + uint64(spec.securityGap)
		secDirOff = uint32(certStart)
		secDirSize = uint32(len(spec.securityData))
		if certEnd := certStart + uint64(len(spec.securityData)); certEnd > totalSize {
			totalSize = certEnd
		}
	}
	if spec.overrideSecDirOff != 0 {
		secDirOff = spec.overrideSecDirOff
	}
	if spec.overrideSecDirLen != 0 {
		secDirSize = spec.overrideSecDirLen
	}

	overlayOffset := totalSize
	totalSize += uint64(len(spec.overlay))

	buf := make([]byte, totalSize)

	// 1. DOS header.
	copy(buf[0:2], sigMZ)
	binary.LittleEndian.PutUint32(buf[60:64], eLfanew)

	// 2. PE\0\0 signature + COFF header.
	copy(buf[eLfanew:eLfanew+4], sigPE)
	coff := buf[eLfanew+4 : eLfanew+24]
	if spec.isPE32Plus {
		binary.LittleEndian.PutUint16(coff[0:2], 0x8664) // AMD64
	} else {
		binary.LittleEndian.PutUint16(coff[0:2], 0x014C) // I386
	}
	binary.LittleEndian.PutUint16(coff[2:4], uint16(len(resolved)))
	binary.LittleEndian.PutUint16(coff[16:18], uint16(optSize))
	chars := spec.characteristics
	if chars == 0 {
		chars = 0x0002 // IMAGE_FILE_EXECUTABLE_IMAGE
	}
	binary.LittleEndian.PutUint16(coff[18:20], chars)

	// 3. Optional Header.
	opt := buf[optOffset : optOffset+optSize]
	binary.LittleEndian.PutUint16(opt[0:2], magic)
	ep := spec.entryPoint
	if ep == 0 && !spec.setZeroEntryPoint && len(resolved) > 0 {
		ep = resolved[0].virtualAddress
	}
	binary.LittleEndian.PutUint32(opt[16:20], ep)
	if spec.isPE32Plus {
		binary.LittleEndian.PutUint64(opt[24:32], 0x140000000)
	} else {
		binary.LittleEndian.PutUint32(opt[28:32], 0x00400000)
	}
	binary.LittleEndian.PutUint32(opt[32:36], secAlign)
	binary.LittleEndian.PutUint32(opt[36:40], fileAlign)
	binary.LittleEndian.PutUint32(opt[56:60], sizeOfImage)
	binary.LittleEndian.PutUint32(opt[60:64], sizeOfHeaders)
	binary.LittleEndian.PutUint16(opt[68:70], 3) // IMAGE_SUBSYSTEM_WINDOWS_CUI
	binary.LittleEndian.PutUint32(opt[numDirsOff:numDirsOff+4], numDirs)

	if secDirOff != 0 || secDirSize != 0 {
		secPos := dataDirOff + int(dirEntrySecurity)*8
		binary.LittleEndian.PutUint32(opt[secPos:secPos+4], secDirOff)
		binary.LittleEndian.PutUint32(opt[secPos+4:secPos+8], secDirSize)
	}

	// 4. Section Table + raw section payloads.
	for i, s := range resolved {
		hdr := buf[secTableOffset+i*sectionHeaderSize : secTableOffset+(i+1)*sectionHeaderSize]
		copy(hdr[0:8], []byte(s.name))
		binary.LittleEndian.PutUint32(hdr[8:12], s.virtualSize)
		binary.LittleEndian.PutUint32(hdr[12:16], s.virtualAddress)
		binary.LittleEndian.PutUint32(hdr[16:20], s.rawSize)
		binary.LittleEndian.PutUint32(hdr[20:24], s.rawPtr)
		binary.LittleEndian.PutUint32(hdr[36:40], s.characteristics)

		if len(s.payload) > 0 && uint64(s.rawPtr)+uint64(len(s.payload)) <= uint64(len(buf)) {
			copy(buf[s.rawPtr:], s.payload)
		}
	}

	// 5. Security Directory bytes and trailing overlay.
	if len(spec.securityData) > 0 {
		copy(buf[certStart:], spec.securityData)
	}
	if len(spec.overlay) > 0 {
		copy(buf[overlayOffset:], spec.overlay)
	}

	return buf
}

// makeHighEntropyBytes generates deterministic pseudo-random bytes (> 7.9 bits/byte).
func makeHighEntropyBytes(n int) []byte {
	out := make([]byte, 0, n)
	var counter [8]byte
	for i := uint64(0); len(out) < n; i++ {
		binary.LittleEndian.PutUint64(counter[:], i)
		sum := sha256.Sum256(counter[:])
		rem := n - len(out)
		if rem < len(sum) {
			out = append(out, sum[:rem]...)
		} else {
			out = append(out, sum[:]...)
		}
	}
	return out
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

func TestAnalyzeValidPEs(t *testing.T) {
	lowEntropyCode := bytes.Repeat([]byte{0x90, 0xC3}, 256) // 512 B (1.0 bit/byte)
	lowEntropyData := bytes.Repeat([]byte("hello hexhound\x00"), 32)

	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "clean PE32 executable",
			data: buildPE(peSpec{
				isPE32Plus: false,
				sections: []testSection{
					{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute, payload: lowEntropyCode},
					{name: ".data", virtualSize: 0x200, virtualAddress: 0x2000, rawSize: 0x200, characteristics: secMemRead | secMemWrite, payload: lowEntropyData},
				},
			}),
		},
		{
			name: "clean PE32+ executable with uninitialized .bss section",
			data: buildPE(peSpec{
				isPE32Plus: true,
				sections: []testSection{
					{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute, payload: lowEntropyCode},
					{name: ".bss", virtualSize: 0x1000, virtualAddress: 0x2000, rawSize: 0, forceZeroRawPtr: true, characteristics: secMemRead | secMemWrite},
				},
			}),
		},
		{
			name: "clean resource-only PE32+ DLL with zero entry point",
			data: buildPE(peSpec{
				isPE32Plus:        true,
				characteristics:   0x0002 | charDLL,
				setZeroEntryPoint: true,
				sections: []testSection{
					{name: ".rsrc", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead, payload: lowEntropyData},
				},
			}),
		},
		{
			name: "clean signed PE32+ with 8-byte alignment pad before Security Directory",
			data: buildPE(peSpec{
				isPE32Plus: true,
				sections: []testSection{
					// rawSize 516 -> ends at 1028 -> alignUp8(1028) = 1032 (4 bytes of legal padding)
					{name: ".text", virtualSize: 0x204, virtualAddress: 0x1000, rawSize: 516, characteristics: secMemRead | secMemExecute, payload: lowEntropyCode},
				},
				securityData: bytes.Repeat([]byte{0x30, 0x82}, 128),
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

func TestAnalyzeHeaderValidationAndCaps(t *testing.T) {
	basePE := func() []byte {
		return buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
	}

	t.Run("truncated DOS header", func(t *testing.T) {
		data := []byte{'M', 'Z', 0x90, 0x00}
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeDOSHeaderInvalid) {
			t.Fatalf("expected %s, got %+v", CodeDOSHeaderInvalid, res.Findings)
		}
	})

	t.Run("invalid MZ signature", func(t *testing.T) {
		data := basePE()
		data[0] = 'X'
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeDOSHeaderInvalid) {
			t.Fatalf("expected %s, got %+v", CodeDOSHeaderInvalid, res.Findings)
		}
	})

	t.Run("out-of-bounds e_lfanew", func(t *testing.T) {
		data := basePE()
		binary.LittleEndian.PutUint32(data[60:64], 0x00FFFFFF)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeELFANewInvalid) {
			t.Fatalf("expected %s, got %+v", CodeELFANewInvalid, res.Findings)
		}
	})

	t.Run("invalid PE signature at e_lfanew", func(t *testing.T) {
		data := basePE()
		data[0x80] = 'X'
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSignatureInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSignatureInvalid, res.Findings)
		}
	})

	t.Run("invalid Optional Header magic", func(t *testing.T) {
		data := basePE()
		optOff := 0x80 + peSigSize + coffHeaderSize
		binary.LittleEndian.PutUint16(data[optOff:optOff+2], 0x9999)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeOptionalHeaderBad) {
			t.Fatalf("expected %s, got %+v", CodeOptionalHeaderBad, res.Findings)
		}
	})

	t.Run("non-power-of-two FileAlignment", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus:       true,
			sectionAlignment: 0x1000,
			fileAlignment:    0x200,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		optOff := 0x80 + peSigSize + coffHeaderSize
		binary.LittleEndian.PutUint32(data[optOff+36:optOff+40], 300)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeAlignmentInvalid) {
			t.Fatalf("expected %s, got %+v", CodeAlignmentInvalid, res.Findings)
		}
	})

	t.Run("SizeOfHeaders smaller than SectionTableEnd", func(t *testing.T) {
		data := basePE()
		optOff := 0x80 + peSigSize + coffHeaderSize
		binary.LittleEndian.PutUint32(data[optOff+60:optOff+64], 64)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSizeOfHeadersInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSizeOfHeadersInvalid, res.Findings)
		}
	})

	t.Run("NumberOfRvaAndSizes exceeds 16", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus:  true,
			numDataDirs: 99,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeDataDirectoryInvalid) {
			t.Fatalf("expected %s, got %+v", CodeDataDirectoryInvalid, res.Findings)
		}
	})

	t.Run("Security Directory extends past EOF", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus:        true,
			overrideSecDirOff: 0x400,
			overrideSecDirLen: 0xFFFF,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSecurityDirInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSecurityDirInvalid, res.Findings)
		}
	})

	t.Run("section count exceeds MaxSectionCount policy cap", func(t *testing.T) {
		data := basePE()
		coffOff := 0x80 + peSigSize
		binary.LittleEndian.PutUint16(data[coffOff+2:coffOff+4], MaxSectionCount+1)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasPEFindingCode(res.Findings, CodePolicySectionCount) {
			t.Fatalf("expected %s, got %+v", CodePolicySectionCount, res.Findings)
		}
	})

	t.Run("optional header size exceeds MaxOptionalHeaderSize policy cap", func(t *testing.T) {
		data := basePE()
		coffOff := 0x80 + peSigSize
		binary.LittleEndian.PutUint16(data[coffOff+16:coffOff+18], MaxOptionalHeaderSize+1)
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasPEFindingCode(res.Findings, CodePolicyOptHeaderSize) {
			t.Fatalf("expected %s, got %+v", CodePolicyOptHeaderSize, res.Findings)
		}
	})
}

func TestAnalyzeSectionSecurityChecks(t *testing.T) {
	t.Run("zero sections flagged", func(t *testing.T) {
		data := buildPE(peSpec{isPE32Plus: true, setZeroEntryPoint: true})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeNoSections) {
			t.Fatalf("expected %s, got %+v", CodeNoSections, res.Findings)
		}
	})

	t.Run("section raw range past EOF", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		// Truncate 64 bytes off the end so .text raw span exceeds EOF.
		truncated := data[:len(data)-64]
		res := Analyze(bytes.NewReader(truncated), int64(len(truncated)))
		if !hasPEFindingCode(res.Findings, CodeSectionBoundsInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSectionBoundsInvalid, res.Findings)
		}
	})

	t.Run("overlapping raw sections", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x400, virtualAddress: 0x1000, rawSize: 0x400, rawPtr: 0x200, characteristics: secMemRead | secMemExecute},
				{name: ".dup", virtualSize: 0x400, virtualAddress: 0x2000, rawSize: 0x400, rawPtr: 0x300, characteristics: secMemRead},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSectionRawOverlap) {
			t.Fatalf("expected %s, got %+v", CodeSectionRawOverlap, res.Findings)
		}
	})

	t.Run("RWX section detected", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: "UPX0", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemWrite | secMemExecute},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSectionRWX) {
			t.Fatalf("expected %s, got %+v", CodeSectionRWX, res.Findings)
		}
	})

	t.Run("entry point outside all sections", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			entryPoint: 0x9999,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeEntryPointOutsideSection) {
			t.Fatalf("expected %s, got %+v", CodeEntryPointOutsideSection, res.Findings)
		}
	})

	t.Run("entry point inside non-executable section", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			entryPoint: 0x1000,
			sections: []testSection{
				{name: ".data", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemWrite},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeEntryPointNonExec) {
			t.Fatalf("expected %s, got %+v", CodeEntryPointNonExec, res.Findings)
		}
	})

	t.Run("high-entropy packed section flagged", func(t *testing.T) {
		packed := makeHighEntropyBytes(8192)
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".packed", virtualSize: 0x2000, virtualAddress: 0x1000, rawSize: uint32(len(packed)), characteristics: secMemRead | secMemExecute, payload: packed},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		if !hasPEFindingCode(res.Findings, CodeSectionHighEntropy) {
			t.Fatalf("expected %s, got %+v", CodeSectionHighEntropy, res.Findings)
		}
	})

	t.Run("cumulative entropy scan exceeding 64 MiB fails closed", func(t *testing.T) {
		// Build a compact 1 KiB header declaring 5 non-overlapping 16 MiB sections (80 MiB total)
		// backed by a zero-allocation io.ReaderAt.
		const headerLen = 0x400
		secRawSize := uint32(MaxEntropyScanPerSection) // 16 MiB each

		// Construct the headers manually inside a 1 KiB prefix.
		prefix := make([]byte, headerLen)
		copy(prefix[0:2], sigMZ)
		const eLfanew = 0x80
		binary.LittleEndian.PutUint32(prefix[60:64], eLfanew)
		copy(prefix[eLfanew:eLfanew+4], sigPE)

		coff := prefix[eLfanew+4 : eLfanew+24]
		binary.LittleEndian.PutUint16(coff[0:2], 0x8664)
		binary.LittleEndian.PutUint16(coff[2:4], 5)
		optSize := pe32PlusMinOptSize + int(maxDataDirectories)*8
		binary.LittleEndian.PutUint16(coff[16:18], uint16(optSize))
		binary.LittleEndian.PutUint16(coff[18:20], 0x0002)

		optOff := eLfanew + peSigSize + coffHeaderSize
		opt := prefix[optOff : optOff+optSize]
		binary.LittleEndian.PutUint16(opt[0:2], pe32PlusMagic)
		binary.LittleEndian.PutUint32(opt[16:20], 0x1000)
		binary.LittleEndian.PutUint32(opt[32:36], 0x1000)
		binary.LittleEndian.PutUint32(opt[36:40], 0x200)
		binary.LittleEndian.PutUint32(opt[56:60], 0x10000)
		binary.LittleEndian.PutUint32(opt[60:64], headerLen)
		binary.LittleEndian.PutUint32(opt[108:112], maxDataDirectories)

		secTableOff := optOff + optSize
		for i := 0; i < 5; i++ {
			hdr := prefix[secTableOff+i*sectionHeaderSize : secTableOff+(i+1)*sectionHeaderSize]
			copy(hdr[0:8], []byte{'.', 's', byte('0' + i)})
			binary.LittleEndian.PutUint32(hdr[8:12], 0x1000)
			binary.LittleEndian.PutUint32(hdr[12:16], uint32(0x1000*(i+1)))
			binary.LittleEndian.PutUint32(hdr[16:20], secRawSize)
			binary.LittleEndian.PutUint32(hdr[20:24], uint32(headerLen)+uint32(i)*secRawSize)
			binary.LittleEndian.PutUint32(hdr[36:40], secMemRead|secMemExecute)
		}

		ra := &prefixZeroReaderAt{
			prefix:    prefix,
			totalSize: int64(headerLen) + 5*MaxEntropyScanPerSection,
		}
		res := Analyze(ra, ra.totalSize)
		if res.Status != scan.StatusIncomplete {
			t.Fatalf("status = %s, want incomplete", res.Status)
		}
		if !hasPEFindingCode(res.Findings, CodePolicyEntropyScanLimit) {
			t.Fatalf("expected %s, got %+v", CodePolicyEntropyScanLimit, res.Findings)
		}
	})
}

func TestAnalyzeOverlaysAndMultiFindingCollection(t *testing.T) {
	t.Run("unsigned PE with small low-entropy overlay", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
			overlay: []byte("APPENDED_CONFIG_DATA"),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeOverlayPresent) {
			t.Fatalf("expected %s, got %+v", CodeOverlayPresent, res.Findings)
		}
		if hasPEFindingCode(res.Findings, CodeOverlayHighEntropy) {
			t.Fatalf("did not expect %s for small low-entropy overlay: %+v", CodeOverlayHighEntropy, res.Findings)
		}
	})

	t.Run("unsigned PE with high-entropy overlay flags both present and entropy", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
			overlay: makeHighEntropyBytes(8192),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeOverlayPresent) {
			t.Fatalf("expected %s, got %+v", CodeOverlayPresent, res.Findings)
		}
		if !hasPEFindingCode(res.Findings, CodeOverlayHighEntropy) {
			t.Fatalf("expected %s, got %+v", CodeOverlayHighEntropy, res.Findings)
		}
	})

	t.Run("signed PE with gap before Security Directory flags overlay", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
			securityGap:  256,
			securityData: bytes.Repeat([]byte{0x30, 0x82}, 64),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeOverlayPresent) {
			t.Fatalf("expected %s, got %+v", CodeOverlayPresent, res.Findings)
		}
	})

	t.Run("signed PE with trailing bytes after Security Directory flags overlay", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus: true,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
			securityData: bytes.Repeat([]byte{0x30, 0x82}, 64),
			overlay:      []byte("TRAILING_AFTER_CERT"),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeOverlayPresent) {
			t.Fatalf("expected %s, got %+v", CodeOverlayPresent, res.Findings)
		}
	})

	t.Run("Security Directory overlapping section data flagged as invalid", func(t *testing.T) {
		data := buildPE(peSpec{
			isPE32Plus:        true,
			overrideSecDirOff: 0x200, // overlaps .text starting at 0x200
			overrideSecDirLen: 0x100,
			sections: []testSection{
				{name: ".text", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemExecute},
			},
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if !hasPEFindingCode(res.Findings, CodeSecurityDirInvalid) {
			t.Fatalf("expected %s, got %+v", CodeSecurityDirInvalid, res.Findings)
		}
	})

	t.Run("collects multiple findings on one hostile PE", func(t *testing.T) {
		packed := makeHighEntropyBytes(8192)
		data := buildPE(peSpec{
			isPE32Plus: true,
			entryPoint: 0x1000, // points into non-executable .data
			sections: []testSection{
				{name: ".data", virtualSize: 0x200, virtualAddress: 0x1000, rawSize: 0x200, characteristics: secMemRead | secMemWrite},
				{name: ".pack", virtualSize: 0x2000, virtualAddress: 0x2000, rawSize: uint32(len(packed)), characteristics: secMemRead | secMemWrite | secMemExecute, payload: packed},
			},
			overlay: makeHighEntropyBytes(8192),
		})
		res := Analyze(bytes.NewReader(data), int64(len(data)))
		if res.Status != scan.StatusComplete {
			t.Fatalf("status = %s, want complete", res.Status)
		}
		for _, want := range []string{
			CodeEntryPointNonExec,
			CodeSectionRWX,
			CodeSectionHighEntropy,
			CodeOverlayPresent,
			CodeOverlayHighEntropy,
		} {
			if !hasPEFindingCode(res.Findings, want) {
				t.Fatalf("expected %s in multi-finding scan, got %+v", want, res.Findings)
			}
		}
	})
}
