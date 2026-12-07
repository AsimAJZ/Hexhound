package engine

import (
	stdzip "archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	stdjpeg "image/jpeg"
	stdpng "image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/format/elf"
	"github.com/AsimAJZ/hexhound/internal/format/jpeg"
	"github.com/AsimAJZ/hexhound/internal/format/ole2"
	"github.com/AsimAJZ/hexhound/internal/format/pdf"
	"github.com/AsimAJZ/hexhound/internal/format/pe"
	"github.com/AsimAJZ/hexhound/internal/format/png"
	"github.com/AsimAJZ/hexhound/internal/format/sevenzip"
	"github.com/AsimAJZ/hexhound/internal/format/zip"
	"github.com/AsimAJZ/hexhound/internal/hint"
	"github.com/AsimAJZ/hexhound/internal/scan"
)

func makeValidPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 4, 4))
	img.SetNRGBA(1, 2, color.NRGBA{R: 100, G: 150, B: 200, A: 255})
	var buf bytes.Buffer
	if err := stdpng.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeValidDOCXBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)
	for name, content := range map[string]string{
		"[Content_Types].xml": "<Types/>",
		"word/document.xml":   "<w:document/>",
	} {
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

func makeValidJPEGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := 0; y < 4; y++ {
		for x := 0; x < 4; x++ {
			img.Set(x, y, color.RGBA{R: 100, G: 150, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := stdjpeg.Encode(&buf, img, &stdjpeg.Options{Quality: 80}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeValidPEBytes(rwx bool) []byte {
	const (
		eLfanew      = 0x80
		optSize      = 240 // 112-byte PE32+ base + 16 * 8-byte data directories
		optOffset    = eLfanew + 4 + 20
		secTableOff  = optOffset + optSize // 0x188
		headerAlign  = 0x200
		rawSecOffset = 0x200
		rawSecSize   = 0x200
	)

	buf := make([]byte, rawSecOffset+rawSecSize) // 1024 bytes, zero overlay

	// DOS header
	copy(buf[0:2], []byte{'M', 'Z'})
	binary.LittleEndian.PutUint32(buf[60:64], eLfanew)

	// PE\0\0 + COFF header
	copy(buf[eLfanew:eLfanew+4], []byte{'P', 'E', 0, 0})
	coff := buf[eLfanew+4 : eLfanew+24]
	binary.LittleEndian.PutUint16(coff[0:2], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(coff[2:4], 1)      // 1 section
	binary.LittleEndian.PutUint16(coff[16:18], optSize)
	binary.LittleEndian.PutUint16(coff[18:20], 0x0002) // IMAGE_FILE_EXECUTABLE_IMAGE

	// PE32+ Optional Header
	opt := buf[optOffset : optOffset+optSize]
	binary.LittleEndian.PutUint16(opt[0:2], 0x020B)
	binary.LittleEndian.PutUint32(opt[16:20], 0x1000) // AddressOfEntryPoint
	binary.LittleEndian.PutUint64(opt[24:32], 0x140000000)
	binary.LittleEndian.PutUint32(opt[32:36], 0x1000)      // SectionAlignment
	binary.LittleEndian.PutUint32(opt[36:40], headerAlign) // FileAlignment
	binary.LittleEndian.PutUint32(opt[56:60], 0x2000)      // SizeOfImage
	binary.LittleEndian.PutUint32(opt[60:64], headerAlign) // SizeOfHeaders
	binary.LittleEndian.PutUint16(opt[68:70], 3)           // Windows CUI
	binary.LittleEndian.PutUint32(opt[108:112], 16)        // NumberOfRvaAndSizes

	// Single .text section
	sec := buf[secTableOff : secTableOff+40]
	copy(sec[0:8], []byte(".text"))
	binary.LittleEndian.PutUint32(sec[8:12], rawSecSize)
	binary.LittleEndian.PutUint32(sec[12:16], 0x1000)
	binary.LittleEndian.PutUint32(sec[16:20], rawSecSize)
	binary.LittleEndian.PutUint32(sec[20:24], rawSecOffset)

	chars := uint32(0x60000020) // Read | Execute | Code
	if rwx {
		chars |= 0x80000000 // + Write (RWX)
	}
	binary.LittleEndian.PutUint32(sec[36:40], chars)

	return buf
}

func makeValidPDFBytes() []byte {
	const body = "1 0 obj\n<< /Type /Catalog >>\nendobj\n"
	xrefOff := len("%PDF-1.7\n") + len(body)
	return []byte("%PDF-1.7\n" + body + "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n" +
		string(rune('0'+xrefOff/10)) + string(rune('0'+xrefOff%10)) + "\n%%EOF\n")
}

func findFileResult(t *testing.T, files []scan.FileResult, name string) scan.FileResult {
	t.Helper()
	for _, f := range files {
		if filepath.Base(f.Path) == name {
			return f
		}
	}
	t.Fatalf("file %q not found in scan results: %+v", name, files)
	return scan.FileResult{}
}

func hasCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestScanMixedDirectoryAndHostileSibling(t *testing.T) {
	root := t.TempDir()
	subDir := filepath.Join(root, "nested")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Valid PNG
	write(filepath.Join(root, "good.png"), makeValidPNGBytes(t))
	// 2. Hostile / malformed PNG that must not abort sibling scanning
	write(filepath.Join(root, "broken.png"), []byte{137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 1})
	// 3. Spoofed .png containing PE magic (triggers cross-family conflict + PNG signature violation)
	write(filepath.Join(root, "spoofed.png"), []byte("MZthis-is-not-a-png"))
	// 4. Valid .docx container (ZIP magic + required OOXML members -> Low / 0 findings)
	write(filepath.Join(subDir, "report.docx"), makeValidDOCXBytes(t))
	// 5. Plain text file (no hypotheses; PNG analyzer must NOT run)
	write(filepath.Join(subDir, "notes.txt"), []byte("just plain text"))
	// 6. Valid PNG placed after broken.png alphabetically to prove walk continued
	write(filepath.Join(root, "zzz_valid.png"), makeValidPNGBytes(t))

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(res.Files) != 6 {
		t.Fatalf("scanned files = %d, want 6", len(res.Files))
	}
	if res.IncompleteCount != 0 {
		t.Fatalf("IncompleteCount = %d, want 0", res.IncompleteCount)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	good := findFileResult(t, res.Files, "good.png")
	if good.Status != scan.StatusComplete || good.Rating != scan.RatingLow || len(good.Findings) != 0 {
		t.Fatalf("good.png = %+v, want complete/low/no findings", good)
	}

	broken := findFileResult(t, res.Files, "broken.png")
	if broken.Status != scan.StatusComplete || broken.Rating != scan.RatingMedium {
		t.Fatalf("broken.png = %+v, want complete/medium", broken)
	}
	if !hasCode(broken.Findings, png.CodeChunkTruncated) {
		t.Fatalf("broken.png findings = %+v, want %s", broken.Findings, png.CodeChunkTruncated)
	}

	spoofed := findFileResult(t, res.Files, "spoofed.png")
	if spoofed.Rating != scan.RatingHigh {
		t.Fatalf("spoofed.png rating = %s, want high", spoofed.Rating)
	}
	if !hasCode(spoofed.Findings, hint.CodeCrossFamilyConflict) {
		t.Fatalf("spoofed.png missing cross-family conflict: %+v", spoofed.Findings)
	}
	if !hasCode(spoofed.Findings, png.CodeSignatureInvalid) {
		t.Fatalf("spoofed.png missing PNG signature indicator: %+v", spoofed.Findings)
	}

	docx := findFileResult(t, res.Files, "report.docx")
	if docx.Status != scan.StatusComplete || docx.Rating != scan.RatingLow || len(docx.Findings) != 0 {
		t.Fatalf("report.docx = %+v, want complete/low/no findings", docx)
	}

	txt := findFileResult(t, res.Files, "notes.txt")
	if txt.Status != scan.StatusComplete || txt.Rating != scan.RatingLow || len(txt.Findings) != 0 {
		t.Fatalf("notes.txt = %+v, want complete/low/no findings", txt)
	}

	zzz := findFileResult(t, res.Files, "zzz_valid.png")
	if zzz.Status != scan.StatusComplete || zzz.Rating != scan.RatingLow || len(zzz.Findings) != 0 {
		t.Fatalf("zzz_valid.png = %+v, want complete/low/no findings", zzz)
	}
}

func TestScanSkipsSymlinks(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.png")
	if err := os.WriteFile(outsideFile, makeValidPNGBytes(t), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	linkFile := filepath.Join(root, "link.png")
	if err := os.Symlink(outsideFile, linkFile); err != nil {
		t.Skipf("skipping symlink test (OS requires elevated privileges or Developer Mode): %v", err)
	}
	linkDir := filepath.Join(root, "linkdir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Skipf("skipping directory symlink test: %v", err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(res.Files) != 0 {
		t.Fatalf("symlinks must not be scanned as files: %+v", res.Files)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("Skipped count = %d, want 2 (%+v)", len(res.Skipped), res.Skipped)
	}
	if res.IncompleteCount != 0 {
		t.Fatalf("skipped symlinks must not increment IncompleteCount, got %d", res.IncompleteCount)
	}
	if res.OverallRating != scan.RatingLow {
		t.Fatalf("OverallRating = %s, want low", res.OverallRating)
	}
}

func TestScanRejectsInvalidRoot(t *testing.T) {
	if _, err := Scan(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for non-existent root directory")
	}
}

func TestScanDispatchesZIPAndDetectsSpoofedDOCX(t *testing.T) {
	root := t.TempDir()

	// Build a valid ZIP archive lacking OOXML members, disguised as a .docx.
	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)
	w, err := zw.Create("payload.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("not-a-word-doc")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "invoice.docx"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	doc := findFileResult(t, res.Files, "invoice.docx")
	if !hasCode(doc.Findings, zip.CodeSubtypeMismatch) {
		t.Fatalf("invoice.docx findings = %+v, want %s", doc.Findings, zip.CodeSubtypeMismatch)
	}
}

func TestScanDispatchesJPEGAndDetectsTrailingData(t *testing.T) {
	root := t.TempDir()

	// Append trailing payload bytes after a real JPEG's EOI marker.
	withTrailing := append(makeValidJPEGBytes(t), []byte("HIDDEN_TRAILING_PAYLOAD")...)
	if err := os.WriteFile(filepath.Join(root, "photo.jpg"), withTrailing, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingMedium {
		t.Fatalf("OverallRating = %s, want medium", res.OverallRating)
	}

	photo := findFileResult(t, res.Files, "photo.jpg")
	if !hasCode(photo.Findings, jpeg.CodeTrailingDataAfterEOI) {
		t.Fatalf("photo.jpg findings = %+v, want %s", photo.Findings, jpeg.CodeTrailingDataAfterEOI)
	}
}

func TestScanDispatchesPEAndDetectsRWX(t *testing.T) {
	root := t.TempDir()

	if err := os.WriteFile(filepath.Join(root, "packer.exe"), makeValidPEBytes(true), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	bin := findFileResult(t, res.Files, "packer.exe")
	if !hasCode(bin.Findings, pe.CodeSectionRWX) {
		t.Fatalf("packer.exe findings = %+v, want %s", bin.Findings, pe.CodeSectionRWX)
	}
}

func TestScanDispatchesPDFAndDetectsJavaScript(t *testing.T) {
	root := t.TempDir()

	body := "1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n"
	xrefOff := len("%PDF-1.7\n") + len(body)
	hostilePDF := fmt.Appendf(
		nil,
		"%%PDF-1.7\n%sxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n%d\n%%%%EOF\n",
		body, xrefOff,
	)

	if err := os.WriteFile(filepath.Join(root, "invoice.pdf"), hostilePDF, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	doc := findFileResult(t, res.Files, "invoice.pdf")
	if !hasCode(doc.Findings, pdf.CodeJavaScript) {
		t.Fatalf("invoice.pdf findings = %+v, want %s", doc.Findings, pdf.CodeJavaScript)
	}
}

func TestScanSingleFile(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "packer.exe")

	if err := os.WriteFile(filePath, makeValidPEBytes(true), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(filePath)
	if err != nil {
		t.Fatalf("Scan(single file) error = %v", err)
	}
	if len(res.Files) != 1 {
		t.Fatalf("len(res.Files) = %d, want 1", len(res.Files))
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}
	if !hasCode(res.Files[0].Findings, pe.CodeSectionRWX) {
		t.Fatalf("findings = %+v, want %s", res.Files[0].Findings, pe.CodeSectionRWX)
	}
}

func makeOLE2WithVBABytes() []byte {
	const (
		secSize    = 512
		fatSect    = uint32(0xFFFFFFFD)
		endOfChain = uint32(0xFFFFFFFE)
		freeSect   = uint32(0xFFFFFFFF)
	)

	// Header (512B) + Sector 0 FAT (512B) + Sector 1 Directory (512B).
	buf := make([]byte, 3*secSize)

	// Header
	copy(buf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(buf[24:26], 0x003E)
	binary.LittleEndian.PutUint16(buf[26:28], 3)      // CFB v3
	binary.LittleEndian.PutUint16(buf[28:30], 0xFFFE) // Little-endian
	binary.LittleEndian.PutUint16(buf[30:32], 9)      // 512-byte sectors
	binary.LittleEndian.PutUint16(buf[32:34], 6)      // 64-byte mini-sectors
	binary.LittleEndian.PutUint32(buf[44:48], 1)      // NumFATSectors
	binary.LittleEndian.PutUint32(buf[48:52], 1)      // FirstDirSector = sector 1
	binary.LittleEndian.PutUint32(buf[56:60], 4096)   // MiniStreamCutoff
	binary.LittleEndian.PutUint32(buf[60:64], endOfChain)
	binary.LittleEndian.PutUint32(buf[68:72], endOfChain)
	binary.LittleEndian.PutUint32(buf[76:80], 0) // HeaderDIFAT[0] = sector 0
	for i := 1; i < 109; i++ {
		off := 76 + i*4
		binary.LittleEndian.PutUint32(buf[off:off+4], freeSect)
	}

	// Sector 0: FAT (offset 512)
	for i := 0; i < secSize/4; i++ {
		binary.LittleEndian.PutUint32(buf[secSize+i*4:secSize+(i+1)*4], freeSect)
	}
	binary.LittleEndian.PutUint32(buf[secSize:secSize+4], fatSect)
	binary.LittleEndian.PutUint32(buf[secSize+4:secSize+8], endOfChain)

	// Sector 1: Directory (offset 1024)
	writeEntry := func(slot int, name string, objType byte) {
		raw := buf[2*secSize+slot*128 : 2*secSize+(slot+1)*128]
		for i := 0; i < len(name); i++ {
			raw[i*2] = name[i]
		}
		binary.LittleEndian.PutUint16(raw[64:66], uint16((len(name)+1)*2))
		raw[66] = objType
		binary.LittleEndian.PutUint32(raw[68:72], freeSect)
		binary.LittleEndian.PutUint32(raw[72:76], freeSect)
		binary.LittleEndian.PutUint32(raw[76:80], freeSect)
		binary.LittleEndian.PutUint32(raw[116:120], endOfChain)
	}

	writeEntry(0, "Root Entry", 0x05)
	writeEntry(1, "VBA", 0x01)

	return buf
}

func TestScanDispatchesOLE2AndDetectsVBAMacro(t *testing.T) {
	root := t.TempDir()

	if err := os.WriteFile(filepath.Join(root, "invoice.doc"), makeOLE2WithVBABytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	doc := findFileResult(t, res.Files, "invoice.doc")
	if !hasCode(doc.Findings, ole2.CodeVBAMacro) {
		t.Fatalf("invoice.doc findings = %+v, want %s", doc.Findings, ole2.CodeVBAMacro)
	}
}

func make7zWithRiskyEntryBytes() []byte {
	const entryName = "../payload.exe"

	var namePayload []byte
	namePayload = append(namePayload, 0x00) // external = 0
	for i := 0; i < len(entryName); i++ {
		namePayload = append(namePayload, entryName[i], 0x00)
	}
	namePayload = append(namePayload, 0x00, 0x00)

	nh := []byte{
		0x01, // nidHeader
		0x05, // nidFilesInfo
		0x01, // numFiles = 1
		0x11, // nidName
		byte(len(namePayload)),
	}
	nh = append(nh, namePayload...)
	nh = append(nh, 0x00, 0x00) // end FilesInfo, end kHeader

	var startHdr [20]byte
	binary.LittleEndian.PutUint64(startHdr[0:8], 0)
	binary.LittleEndian.PutUint64(startHdr[8:16], uint64(len(nh)))
	binary.LittleEndian.PutUint32(startHdr[16:20], crc32.ChecksumIEEE(nh))
	startCRC := crc32.ChecksumIEEE(startHdr[:])

	out := make([]byte, 0, 32+len(nh))
	out = append(out, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04)
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], startCRC)
	out = append(out, crcBuf[:]...)
	out = append(out, startHdr[:]...)
	out = append(out, nh...)
	return out
}

func TestScanDispatches7zAndDetectsTraversalAndRiskyEntry(t *testing.T) {
	root := t.TempDir()

	if err := os.WriteFile(filepath.Join(root, "dropper.7z"), make7zWithRiskyEntryBytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	arc := findFileResult(t, res.Files, "dropper.7z")
	if !hasCode(arc.Findings, sevenzip.CodePathTraversal) {
		t.Fatalf("dropper.7z findings = %+v, want %s", arc.Findings, sevenzip.CodePathTraversal)
	}
	if !hasCode(arc.Findings, sevenzip.CodeRiskyEntry) {
		t.Fatalf("dropper.7z findings = %+v, want %s", arc.Findings, sevenzip.CodeRiskyEntry)
	}
}

func makeELFWithRWXSegmentBytes() []byte {
	// 64-byte ELF64 header + 56-byte PT_LOAD program header + 8-byte payload = 128 bytes.
	buf := make([]byte, 128)

	// ELF64 LSB header
	copy(buf[0:4], []byte{0x7F, 'E', 'L', 'F'})
	buf[4] = 2                                          // ELFCLASS64
	buf[5] = 1                                          // ELFDATA2LSB
	buf[6] = 1                                          // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)        // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 0x3E)     // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)        // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[24:32], 0x400078) // e_entry (offset 120)
	binary.LittleEndian.PutUint64(buf[32:40], 64)       // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], 64)       // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56)       // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)        // e_phnum
	binary.LittleEndian.PutUint16(buf[58:60], 64)       // e_shentsize

	// Program Header 0 at offset 64: PT_LOAD with PF_R | PF_W | PF_X (7)
	ph := buf[64:120]
	binary.LittleEndian.PutUint32(ph[0:4], 1)          // PT_LOAD
	binary.LittleEndian.PutUint32(ph[4:8], 7)          // PF_R | PF_W | PF_X
	binary.LittleEndian.PutUint64(ph[8:16], 0)         // p_offset
	binary.LittleEndian.PutUint64(ph[16:24], 0x400000) // p_vaddr
	binary.LittleEndian.PutUint64(ph[24:32], 0x400000) // p_paddr
	binary.LittleEndian.PutUint64(ph[32:40], 128)      // p_filesz
	binary.LittleEndian.PutUint64(ph[40:48], 128)      // p_memsz
	binary.LittleEndian.PutUint64(ph[48:56], 0x1000)   // p_align

	buf[120] = 0x90 // NOP
	buf[121] = 0xC3 // RET
	return buf
}

func TestScanDispatchesELFAndDetectsRWXSegment(t *testing.T) {
	root := t.TempDir()

	// Extensionless Linux binary detected purely by 7F 45 4C 46 prefix magic.
	if err := os.WriteFile(filepath.Join(root, "linux_payload"), makeELFWithRWXSegmentBytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if res.OverallRating != scan.RatingHigh {
		t.Fatalf("OverallRating = %s, want high", res.OverallRating)
	}

	bin := findFileResult(t, res.Files, "linux_payload")
	if !hasCode(bin.Findings, elf.CodeSegmentRWX) {
		t.Fatalf("linux_payload findings = %+v, want %s", bin.Findings, elf.CodeSegmentRWX)
	}
}
