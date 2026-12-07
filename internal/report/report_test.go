package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

func sampleScanResult() scan.ScanResult {
	files := []scan.FileResult{
		{
			Path:       "samples/readme.txt",
			Size:       64,
			Hypotheses: []scan.FormatHypothesis{},
			Findings:   []scan.Finding{},
			Status:     scan.StatusComplete,
			Rating:     scan.RatingLow,
		},
		{
			Path: "samples/encrypted.pdf",
			Size: 512,
			Hypotheses: []scan.FormatHypothesis{
				{Format: scan.FormatPDF, Source: scan.SourceExtension},
				{Format: scan.FormatPDF, Source: scan.SourceMagic},
			},
			Findings: []scan.Finding{
				{
					Kind:        scan.FindingKindIndicator,
					Code:        "pdf.encrypted",
					Rule:        scan.RuleHexHoundPolicy,
					Explanation: "PDF declares /Encrypt dictionary (<encrypted>).",
				},
			},
			Status: scan.StatusComplete,
			Rating: scan.RatingMedium,
		},
		{
			Path: "samples/payload.elf",
			Size: 128,
			Hypotheses: []scan.FormatHypothesis{
				{Format: scan.FormatELF, Source: scan.SourceMagic},
			},
			Findings: []scan.Finding{
				{
					Kind:        scan.FindingKindIndicator,
					Code:        "elf.segment_rwx",
					Rule:        scan.RuleHexHoundPolicy,
					Explanation: "Writable & executable PT_LOAD segment.",
				},
			},
			Status: scan.StatusComplete,
			Rating: scan.RatingHigh,
		},
	}
	skipped := []scan.SkippedEntry{
		{Path: "samples/link", Reason: "symlink (HexHound does not follow symlinks)"},
	}
	sum := scan.ComputeSummary(files, skipped)
	return scan.ScanResult{
		SchemaVersion:   scan.SchemaVersion,
		Target:          "samples",
		StartedAt:       time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC),
		DurationMs:      19,
		Files:           files,
		Skipped:         skipped,
		OverallRating:   scan.RatingHigh,
		IncompleteCount: sum.IncompleteCount,
		Summary:         sum,
	}
}

func TestFilterByMinRating(t *testing.T) {
	orig := sampleScanResult()

	med := FilterByMinRating(orig, scan.RatingMedium)
	if len(med.Files) != 2 {
		t.Fatalf("medium filter len = %d, want 2", len(med.Files))
	}
	if med.Summary.TotalFiles != 3 || med.OverallRating != scan.RatingHigh {
		t.Fatalf("filter altered full-scan metadata: overall=%s summary=%+v", med.OverallRating, med.Summary)
	}

	crit := FilterByMinRating(orig, scan.RatingCritical)
	if crit.Files == nil || len(crit.Files) != 0 {
		t.Fatalf("critical filter files = %#v, want non-nil empty slice", crit.Files)
	}
}

func TestWriteText(t *testing.T) {
	orig := sampleScanResult()
	filtered := FilterByMinRating(orig, scan.RatingHigh)

	var buf bytes.Buffer
	if err := WriteText(&buf, filtered); err != nil {
		t.Fatalf("WriteText() error = %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		"HexHound Static Risk Scan",
		"Target: samples",
		"File: samples/payload.elf (128 bytes)",
		"elf.segment_rwx",
		"Skipped Entries (1):",
		"Overall Risk Rating: high",
		"Scanned Files:       3 (showing 1)",
		"Ratings Breakdown:   high=1, medium=1, low=1",
		"Duration:            19ms",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("WriteText output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "samples/readme.txt") {
		t.Fatalf("filtered text output should not list low-rated readme.txt")
	}
}

func TestWriteJSON(t *testing.T) {
	orig := sampleScanResult()

	var buf bytes.Buffer
	if err := WriteJSON(&buf, orig); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}

	raw := buf.String()
	if strings.Contains(raw, `\u003c`) || strings.Contains(raw, `\u0026`) {
		t.Fatalf("WriteJSON unexpectedly HTML-escaped output:\n%s", raw)
	}

	var decoded scan.ScanResult
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.SchemaVersion != scan.SchemaVersion || decoded.Summary != orig.Summary || len(decoded.Files) != 3 {
		t.Fatalf("JSON round-trip mismatch: %+v", decoded)
	}
}

func TestWriteProgress(t *testing.T) {
	file := sampleScanResult().Files[2]

	var buf bytes.Buffer
	if err := WriteProgress(&buf, 3, file); err != nil {
		t.Fatalf("WriteProgress() error = %v", err)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 NDJSON line, got %d: %q", len(lines), buf.String())
	}

	var ev ProgressEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("unmarshaling progress event: %v", err)
	}
	if ev.Event != "file_scanned" || ev.Done != 3 || ev.Path != "samples/payload.elf" || ev.Rating != scan.RatingHigh || ev.Status != scan.StatusComplete {
		t.Fatalf("unexpected progress event: %+v", ev)
	}
}
