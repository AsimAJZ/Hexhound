package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AsimAJZ/hexhound/internal/report"
	"github.com/AsimAJZ/hexhound/internal/scan"
)

func makeSampleHighRiskELF() []byte {
	buf := make([]byte, 128)
	copy(buf[0:4], []byte{0x7F, 'E', 'L', 'F'})
	buf[4] = 2                                          // ELFCLASS64
	buf[5] = 1                                          // ELFDATA2LSB
	buf[6] = 1                                          // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)        // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 0x3E)     // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)        // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[24:32], 0x400078) // e_entry
	binary.LittleEndian.PutUint64(buf[32:40], 64)       // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], 64)       // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56)       // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)        // e_phnum
	binary.LittleEndian.PutUint16(buf[58:60], 64)       // e_shentsize

	ph := buf[64:120]
	binary.LittleEndian.PutUint32(ph[0:4], 1)          // PT_LOAD
	binary.LittleEndian.PutUint32(ph[4:8], 7)          // PF_R | PF_W | PF_X
	binary.LittleEndian.PutUint64(ph[8:16], 0)         // p_offset
	binary.LittleEndian.PutUint64(ph[16:24], 0x400000) // p_vaddr
	binary.LittleEndian.PutUint64(ph[24:32], 0x400000) // p_paddr
	binary.LittleEndian.PutUint64(ph[32:40], 128)      // p_filesz
	binary.LittleEndian.PutUint64(ph[40:48], 128)      // p_memsz
	binary.LittleEndian.PutUint64(ph[48:56], 0x1000)   // p_align
	return buf
}

func TestRunVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("-version exit code = %d, want %d (stderr=%s)", code, exitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), Version) || !strings.Contains(out.String(), scan.SchemaVersion) {
		t.Fatalf("unexpected -version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("-help exit code = %d, want %d", code, exitOK)
	}
	if !strings.Contains(errBuf.String(), "Usage: hexhound") {
		t.Fatalf("expected usage in stderr, got: %q", errBuf.String())
	}
}

func TestRunCLIValidationErrors(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{name: "no arguments", args: nil},
		{name: "too many arguments", args: []string{dir, dir}},
		{name: "invalid format", args: []string{"-format", "xml", dir}},
		{name: "invalid min-rating", args: []string{"-min-rating", "clean", dir}},
		{name: "nonexistent target", args: []string{filepath.Join(dir, "missing")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := run(tc.args, &out, &errBuf); code != exitError {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, exitError, out.String(), errBuf.String())
			}
		})
	}
}

func TestRunLowRiskSingleFileAndDirectory(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(filePath, []byte("plain text file"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Single-file text scan -> exit 0
	var out, errBuf bytes.Buffer
	if code := run([]string{filePath}, &out, &errBuf); code != exitOK {
		t.Fatalf("single-file text exit code = %d, want %d (stderr=%s)", code, exitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), "Overall Risk Rating: low") {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}

	// Directory JSON scan -> exit 0
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "json", dir}, &out, &errBuf); code != exitOK {
		t.Fatalf("JSON scan exit code = %d, want %d (stderr=%s)", code, exitOK, errBuf.String())
	}

	var decoded scan.ScanResult
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal(stdout) error = %v\nstdout:\n%s", err, out.String())
	}
	if decoded.OverallRating != scan.RatingLow || decoded.Summary.TotalFiles != 1 {
		t.Fatalf("unexpected JSON result: %+v", decoded)
	}
}

func TestRunHighRiskJSONProgressFilterAndOutFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a_benign.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b_payload"), makeSampleHighRiskELF(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. JSON on stdout + NDJSON progress on stderr -> exit 2
	var out, errBuf bytes.Buffer
	code := run([]string{"-format", "json", "-progress", dir}, &out, &errBuf)
	if code != exitIndicators {
		t.Fatalf("exit code = %d, want %d (stderr=%s)", code, exitIndicators, errBuf.String())
	}

	var decoded scan.ScanResult
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("stdout is not pure JSON: %v\n%s", err, out.String())
	}
	if decoded.OverallRating != scan.RatingHigh || decoded.Summary.HighCount != 1 || decoded.Summary.LowCount != 1 {
		t.Fatalf("unexpected JSON summary: overall=%s summary=%+v", decoded.OverallRating, decoded.Summary)
	}

	progressLines := strings.Split(strings.TrimSpace(errBuf.String()), "\n")
	if len(progressLines) != 2 {
		t.Fatalf("expected 2 NDJSON progress lines on stderr, got %d: %q", len(progressLines), errBuf.String())
	}
	for i, line := range progressLines {
		var ev report.ProgressEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("progress line %d invalid JSON: %v (%q)", i, err, line)
		}
		if ev.Event != "file_scanned" || ev.Done != i+1 {
			t.Fatalf("unexpected progress event %d: %+v", i, ev)
		}
	}

	// 2. -min-rating high + -out <path> -> writes filtered JSON to disk, stdout empty, exit 2
	reportPath := filepath.Join(t.TempDir(), "report.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"-format", "json", "-min-rating", "high", "-out", reportPath, dir}, &out, &errBuf)
	if code != exitIndicators {
		t.Fatalf("-out exit code = %d, want %d (stderr=%s)", code, exitIndicators, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout when -out is used, got: %q", out.String())
	}

	rawReport, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("reading -out report: %v", err)
	}
	var filtered scan.ScanResult
	if err := json.Unmarshal(rawReport, &filtered); err != nil {
		t.Fatalf("unmarshaling -out report: %v", err)
	}
	if len(filtered.Files) != 1 || filepath.Base(filtered.Files[0].Path) != "b_payload" {
		t.Fatalf("filtered files = %+v, want only b_payload", filtered.Files)
	}
	if filtered.Summary.TotalFiles != 2 {
		t.Fatalf("filtered report lost full-scan summary count: %+v", filtered.Summary)
	}
}

func TestExitCodeForResult(t *testing.T) {
	tests := []struct {
		name string
		res  scan.ScanResult
		want int
	}{
		{
			name: "low and complete",
			res:  scan.ScanResult{OverallRating: scan.RatingLow, IncompleteCount: 0},
			want: exitOK,
		},
		{
			name: "low with incomplete file",
			res:  scan.ScanResult{OverallRating: scan.RatingLow, IncompleteCount: 1},
			want: exitIncomplete,
		},
		{
			name: "medium rating",
			res:  scan.ScanResult{OverallRating: scan.RatingMedium, IncompleteCount: 0},
			want: exitIndicators,
		},
		{
			name: "high rating with incomplete cap takes indicator precedence",
			res:  scan.ScanResult{OverallRating: scan.RatingHigh, IncompleteCount: 1},
			want: exitIndicators,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCodeForResult(tt.res); got != tt.want {
				t.Fatalf("exitCodeForResult() = %d, want %d", got, tt.want)
			}
		})
	}
}
