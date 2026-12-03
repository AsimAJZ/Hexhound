package engine

import (
	stdzip "archive/zip"
	"bytes"
	"image"
	"image/color"
	stdjpeg "image/jpeg"
	stdpng "image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/format/jpeg"
	"github.com/AsimAJZ/hexhound/internal/format/png"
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

	filePath := filepath.Join(t.TempDir(), "single.txt")
	if err := os.WriteFile(filePath, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(filePath); err == nil {
		t.Fatal("expected error when root path is a regular file instead of a directory")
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
