package scan

import "testing"

func TestFileRatingAndScoring(t *testing.T) {
	tests := []struct {
		name       string
		findings   []Finding
		wantScore  int
		wantRating RiskRating
	}{
		{
			name:       "no findings stays low",
			findings:   nil,
			wantScore:  0,
			wantRating: RatingLow,
		},
		{
			name: "two benign ICC metadata URLs stay low",
			findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "jpeg.metadata_url",
					Rule:        RuleHexHoundPolicy,
					Explanation: `Embedded URL "http://ninedegreesbelow.com/" found in JPEG APP2 metadata segment.`,
				},
				{
					Kind:        FindingKindIndicator,
					Code:        "jpeg.metadata_url",
					Rule:        RuleHexHoundPolicy,
					Explanation: `Embedded URL "https://creativecommons.org/licenses/by-sa/3.0/legalcode" found in JPEG APP2 metadata segment.`,
				},
			},
			wantScore:  20,
			wantRating: RatingLow,
		},
		{
			name: "unknown metadata URL alone is medium",
			findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "jpeg.metadata_url",
					Rule:        RuleHexHoundPolicy,
					Explanation: `Embedded URL "https://unknown-tracker.example/ping" found in JPEG COM segment.`,
				},
			},
			wantScore:  35,
			wantRating: RatingMedium,
		},
		{
			name: "standalone PDF URI link stays low",
			findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "pdf.uri_action",
					Rule:        RuleHexHoundPolicy,
					Explanation: "Detected 2 PDF /URI external-link action(s).",
				},
			},
			wantScore:  15,
			wantRating: RatingLow,
		},
		{
			name: "two medium signals escalate to high",
			findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "jpeg.metadata_url",
					Rule:        RuleHexHoundPolicy,
					Explanation: `Embedded URL "https://unknown-host.example/drop" found in JPEG COM segment.`,
				},
				{
					Kind:        FindingKindIndicator,
					Code:        "jpeg.trailing_data_after_eoi",
					Rule:        RuleFormatSpec,
					Explanation: "Found trailing bytes after EOI.",
				},
			},
			wantScore:  70,
			wantRating: RatingHigh,
		},
		{
			name: "hard policy indicator immediately hits high",
			findings: []Finding{
				{
					Kind:        FindingKindIndicator,
					Code:        "pe.section_rwx",
					Rule:        RuleHexHoundPolicy,
					Explanation: "Detected 1 writable-and-executable (RWX) section(s).",
				},
			},
			wantScore:  70,
			wantRating: RatingHigh,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ScoreFindings(tt.findings); got != tt.wantScore {
				t.Fatalf("ScoreFindings() = %d, want %d", got, tt.wantScore)
			}
			if got := FileRating(tt.findings); got != tt.wantRating {
				t.Fatalf("FileRating() = %s, want %s", got, tt.wantRating)
			}
		})
	}
}

func TestOverallRating(t *testing.T) {
	files := []FileResult{
		{Path: "a.png", Rating: RatingLow},
		{Path: "b.jpg", Rating: RatingMedium},
		{Path: "c.exe", Rating: RatingHigh},
	}
	if got := OverallRating(files); got != RatingHigh {
		t.Fatalf("OverallRating() = %s, want high", got)
	}
	if got := OverallRating(files[:2]); got != RatingMedium {
		t.Fatalf("OverallRating() = %s, want medium", got)
	}
	if got := OverallRating(nil); got != RatingLow {
		t.Fatalf("OverallRating(nil) = %s, want low", got)
	}
}
