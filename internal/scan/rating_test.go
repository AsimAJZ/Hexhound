package scan

import "testing"

func TestFileRating(t *testing.T) {
	spec := Finding{Kind: FindingKindIndicator, Rule: RuleFormatSpec, Code: "png.ihdr"}
	policy := Finding{Kind: FindingKindIndicator, Rule: RuleHexHoundPolicy, Code: CodeHintConflict}
	match := Finding{Kind: FindingKindMatch, Rule: RuleHexHoundPolicy, Code: "hash.sha256"}

	tests := []struct {
		name     string
		findings []Finding
		want     RiskRating
	}{
		{name: "no findings is Low", want: RatingLow},
		{name: "format spec is Medium", findings: []Finding{spec}, want: RatingMedium},
		{name: "policy conflict is High", findings: []Finding{policy}, want: RatingHigh},
		{name: "max of spec and policy is High", findings: []Finding{spec, policy}, want: RatingHigh},
		{name: "Match unused in v1 stays Low", findings: []Finding{match}, want: RatingLow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FileRating(tt.findings); got != tt.want {
				t.Fatalf("FileRating() = %s, want %s", got, tt.want)
			}
		})
	}
}

// CodeHintConflict is a stand-in so rating tests do not import hint.
const CodeHintConflict = "hint.cross_family_conflict"

func TestOverallRating(t *testing.T) {
	tests := []struct {
		name  string
		files []FileResult
		want  RiskRating
	}{
		{name: "empty scan is Low", want: RatingLow},
		{
			name: "max among files",
			files: []FileResult{
				{Rating: RatingLow},
				{Rating: RatingMedium},
				{Rating: RatingHigh},
			},
			want: RatingHigh,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := OverallRating(tt.files); got != tt.want {
				t.Fatalf("OverallRating() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestUnusedEnumsExist(t *testing.T) {
	if FindingKindMatch.String() != "match" {
		t.Fatalf("Match kind missing from enum")
	}
	if RatingCritical.String() != "critical" {
		t.Fatalf("Critical rating missing from enum")
	}
}
