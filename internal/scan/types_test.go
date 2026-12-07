package scan

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestScanResultJSONRoundTrip(t *testing.T) {
	started := time.Date(2026, 12, 7, 15, 30, 0, 0, time.UTC)

	files := []FileResult{
		{
			Path: "sample.elf",
			Size: 128,
			Hypotheses: []FormatHypothesis{
				{Format: FormatELF, Source: SourceExtension},
				{Format: FormatELF, Source: SourceMagic},
			},
			Findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "elf.segment_rwx",
					Rule:        RuleHexHoundPolicy,
					Explanation: "RWX segment detected.",
				},
			},
			Status: StatusComplete,
			Rating: RatingHigh,
		},
		{
			Path:         "huge.zip",
			Size:         999999,
			Hypotheses:   []FormatHypothesis{{Format: FormatZIP, Source: SourceMagic}},
			Findings:     []Finding{},
			Status:       StatusIncomplete,
			StatusReason: "entry cap reached",
			Rating:       RatingLow,
		},
	}
	skipped := []SkippedEntry{
		{Path: "link", Reason: "symlink"},
	}

	orig := ScanResult{
		SchemaVersion:   SchemaVersion,
		Target:          "/tmp/samples",
		StartedAt:       started,
		DurationMs:      42,
		Files:           files,
		Skipped:         skipped,
		OverallRating:   RatingHigh,
		IncompleteCount: 1,
		Summary:         ComputeSummary(files, skipped),
	}

	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	// Verify human-readable enum strings appear in JSON rather than raw integers.
	jsonStr := string(raw)
	for _, want := range []string{
		`"schema_version":"1.0"`,
		`"overall_rating":"high"`,
		`"source":"magic"`,
		`"kind":"indicator"`,
		`"rule":"hexhound_policy"`,
		`"status":"incomplete"`,
		`"high_count":1`,
		`"low_count":1`,
		`"incomplete_count":1`,
	} {
		if !strings.Contains(jsonStr, want) {
			t.Fatalf("marshaled JSON missing %s:\n%s", want, jsonStr)
		}
	}

	var decoded ScanResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if decoded.SchemaVersion != orig.SchemaVersion ||
		decoded.OverallRating != orig.OverallRating ||
		decoded.Summary != orig.Summary ||
		len(decoded.Files) != 2 ||
		decoded.Files[0].Findings[0].Rule != RuleHexHoundPolicy ||
		decoded.Files[1].Status != StatusIncomplete {
		t.Fatalf("decoded result mismatch:\ngot:  %+v\nwant: %+v", decoded, orig)
	}
}

func TestParseRiskRating(t *testing.T) {
	tests := []struct {
		in      string
		want    RiskRating
		wantErr bool
	}{
		{in: "low", want: RatingLow},
		{in: "MEDIUM", want: RatingMedium},
		{in: " High ", want: RatingHigh},
		{in: "critical", want: RatingCritical},
		{in: "clean", wantErr: true},
		{in: "", wantErr: true},
	}

	for _, tt := range tests {
		got, err := ParseRiskRating(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ParseRiskRating(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if !tt.wantErr && got != tt.want {
			t.Fatalf("ParseRiskRating(%q) = %s, want %s", tt.in, got, tt.want)
		}
	}
}
