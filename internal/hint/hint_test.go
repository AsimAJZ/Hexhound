package hint

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func TestAnalyze(t *testing.T) {
	pngSig := []byte{137, 80, 78, 71, 13, 10, 26, 10}
	zipSig := []byte{80, 75, 3, 4}
	jpegSig := []byte{255, 216, 255}
	peSig := []byte{'M', 'Z'}

	tests := []struct {
		name         string
		ext          string
		prefix       []byte
		wantFormats  []scan.FormatID
		wantConflict bool
	}{
		{
			name:        "png extension and magic agree",
			ext:         ".png",
			prefix:      pngSig,
			wantFormats: []scan.FormatID{scan.FormatPNG, scan.FormatPNG},
		},
		{
			name:        "uppercase extension",
			ext:         ".PNG",
			prefix:      pngSig,
			wantFormats: []scan.FormatID{scan.FormatPNG, scan.FormatPNG},
		},
		{
			name:        "docx with zip magic is not a conflict",
			ext:         ".docx",
			prefix:      zipSig,
			wantFormats: []scan.FormatID{scan.FormatZIP, scan.FormatZIP},
		},
		{
			name:        "xlsx with zip magic is not a conflict",
			ext:         ".xlsx",
			prefix:      zipSig,
			wantFormats: []scan.FormatID{scan.FormatZIP, scan.FormatZIP},
		},
		{
			name:        "pptx with zip magic is not a conflict",
			ext:         ".pptx",
			prefix:      zipSig,
			wantFormats: []scan.FormatID{scan.FormatZIP, scan.FormatZIP},
		},
		{
			name:        "jar with zip magic is not a conflict",
			ext:         ".jar",
			prefix:      zipSig,
			wantFormats: []scan.FormatID{scan.FormatZIP, scan.FormatZIP},
		},
		{
			name:         "png extension with zip magic is a conflict",
			ext:          ".png",
			prefix:       zipSig,
			wantFormats:  []scan.FormatID{scan.FormatPNG, scan.FormatZIP},
			wantConflict: true,
		},
		{
			name:         "exe with png signature is a conflict",
			ext:          ".exe",
			prefix:       pngSig,
			wantFormats:  []scan.FormatID{scan.FormatPE, scan.FormatPNG},
			wantConflict: true,
		},
		{
			name:        "unknown extension and unrecognized magic is not a finding",
			ext:         ".txt",
			prefix:      []byte("hello"),
			wantFormats: nil,
		},
		{
			name:        "png magic with unknown extension is not a conflict",
			ext:         ".txt",
			prefix:      pngSig,
			wantFormats: []scan.FormatID{scan.FormatPNG},
		},
		{
			name:        "png extension without magic is a hypothesis not a conflict",
			ext:         ".png",
			prefix:      []byte{1, 2, 3},
			wantFormats: []scan.FormatID{scan.FormatPNG},
		},
		{
			name:        "short prefix does not claim png magic",
			ext:         ".bin",
			prefix:      pngSig[:4],
			wantFormats: nil,
		},
		{
			name:        "jpeg extension and magic agree",
			ext:         ".jpg",
			prefix:      jpegSig,
			wantFormats: []scan.FormatID{scan.FormatJPEG, scan.FormatJPEG},
		},
		{
			name:        "pe extension and magic agree",
			ext:         ".dll",
			prefix:      peSig,
			wantFormats: []scan.FormatID{scan.FormatPE, scan.FormatPE},
		},
		{
			name:        "unread padding is not passed in; zeros after real prefix are caller error",
			ext:         ".bin",
			prefix:      []byte("hi"),
			wantFormats: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hyps, findings := Analyze(tt.ext, tt.prefix)
			if len(hyps) != len(tt.wantFormats) {
				t.Fatalf("hypotheses count = %d, want %d (%v)", len(hyps), len(tt.wantFormats), hyps)
			}
			for i, h := range hyps {
				if h.Format != tt.wantFormats[i] {
					t.Fatalf("hypothesis[%d] = %s, want %s", i, h.Format, tt.wantFormats[i])
				}
			}
			gotConflict := false
			for _, f := range findings {
				if f.Code == CodeCrossFamilyConflict {
					gotConflict = true
					if f.Kind != scan.FindingKindIndicator {
						t.Fatalf("conflict kind = %s, want indicator", f.Kind)
					}
					if f.Rule != scan.RuleHexHoundPolicy {
						t.Fatalf("conflict rule = %s, want hexhound_policy", f.Rule)
					}
				}
			}
			if gotConflict != tt.wantConflict {
				t.Fatalf("conflict = %v, want %v (findings=%v)", gotConflict, tt.wantConflict, findings)
			}
			if !tt.wantConflict && len(findings) != 0 {
				t.Fatalf("unexpected findings: %v", findings)
			}
		})
	}
}

func TestSniffFileUsesOnlyBytesRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tiny.bin")
	payload := []byte("abcd")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SniffFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != int64(len(payload)) {
		t.Fatalf("size = %d, want %d", got.Size, len(payload))
	}
	if !bytes.Equal(got.Prefix, payload) {
		t.Fatalf("prefix = %q, want %q (must not include unread zero padding)", got.Prefix, payload)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("findings = %v, want none", got.Findings)
	}
}

func TestSniffFilePNGPrefix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.png")
	sig := []byte{137, 80, 78, 71, 13, 10, 26, 10}
	if err := os.WriteFile(path, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SniffFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Prefix) != len(sig) {
		t.Fatalf("prefix len = %d, want %d", len(got.Prefix), len(sig))
	}
	if len(got.Findings) != 0 {
		t.Fatalf("agreeing png must not conflict: %v", got.Findings)
	}
	if scan.FileRating(got.Findings) != scan.RatingLow {
		t.Fatalf("rating = %s, want low", scan.FileRating(got.Findings))
	}
}

func TestSniffFileAdversarialCrossFamily(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trap.png")
	if err := os.WriteFile(path, []byte{80, 75, 3, 4}, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SniffFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Code != CodeCrossFamilyConflict {
		t.Fatalf("findings = %v, want one cross-family conflict", got.Findings)
	}
	if scan.FileRating(got.Findings) != scan.RatingHigh {
		t.Fatalf("rating = %s, want high", scan.FileRating(got.Findings))
	}
}

func TestSniffFileMissing(t *testing.T) {
	_, err := SniffFile(filepath.Join(t.TempDir(), "nope.bin"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}
