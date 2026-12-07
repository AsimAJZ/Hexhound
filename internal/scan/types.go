package scan

import (
	"fmt"
	"strings"
	"time"
)

// SchemaVersion identifies the JSON report schema produced by HexHound.
const SchemaVersion = "1.0"

// FindingKind is Indicator or Match. Match is unused in v1.
type FindingKind int

const (
	FindingKindIndicator FindingKind = iota
	FindingKindMatch
)

func (k FindingKind) String() string {
	switch k {
	case FindingKindIndicator:
		return "indicator"
	case FindingKindMatch:
		return "match"
	default:
		return "unknown"
	}
}

func (k FindingKind) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}

func (k *FindingKind) UnmarshalText(text []byte) error {
	switch strings.ToLower(strings.TrimSpace(string(text))) {
	case "indicator":
		*k = FindingKindIndicator
	case "match":
		*k = FindingKindMatch
	default:
		return fmt.Errorf("invalid finding kind %q", string(text))
	}
	return nil
}

// RuleKind is the rule an explanation cites.
type RuleKind int

const (
	RuleFormatSpec RuleKind = iota
	RuleHexHoundPolicy
)

func (k RuleKind) String() string {
	switch k {
	case RuleFormatSpec:
		return "format_spec"
	case RuleHexHoundPolicy:
		return "hexhound_policy"
	default:
		return "unknown"
	}
}

func (k RuleKind) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}

func (k *RuleKind) UnmarshalText(text []byte) error {
	switch strings.ToLower(strings.TrimSpace(string(text))) {
	case "format_spec":
		*k = RuleFormatSpec
	case "hexhound_policy":
		*k = RuleHexHoundPolicy
	default:
		return fmt.Errorf("invalid rule kind %q", string(text))
	}
	return nil
}

// AnalysisStatus is Complete or Incomplete. Incomplete is not a finding.
type AnalysisStatus int

const (
	StatusComplete AnalysisStatus = iota
	StatusIncomplete
)

func (s AnalysisStatus) String() string {
	switch s {
	case StatusComplete:
		return "complete"
	case StatusIncomplete:
		return "incomplete"
	default:
		return "unknown"
	}
}

func (s AnalysisStatus) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (s *AnalysisStatus) UnmarshalText(text []byte) error {
	switch strings.ToLower(strings.TrimSpace(string(text))) {
	case "complete":
		*s = StatusComplete
	case "incomplete":
		*s = StatusIncomplete
	default:
		return fmt.Errorf("invalid analysis status %q", string(text))
	}
	return nil
}

// RiskRating is Low, Medium, High, or Critical. Critical is unused in v1.
// Never use Clean, Safe, or Clear.
type RiskRating int

const (
	RatingLow RiskRating = iota
	RatingMedium
	RatingHigh
	RatingCritical
)

func (r RiskRating) String() string {
	switch r {
	case RatingLow:
		return "low"
	case RatingMedium:
		return "medium"
	case RatingHigh:
		return "high"
	case RatingCritical:
		return "critical"
	default:
		return "unknown"
	}
}

func (r RiskRating) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

func (r *RiskRating) UnmarshalText(text []byte) error {
	parsed, err := ParseRiskRating(string(text))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ParseRiskRating parses a case-insensitive risk rating name ("low", "medium", "high", "critical").
func ParseRiskRating(raw string) (RiskRating, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		return RatingLow, nil
	case "medium":
		return RatingMedium, nil
	case "high":
		return RatingHigh, nil
	case "critical":
		return RatingCritical, nil
	default:
		return RatingLow, fmt.Errorf("invalid risk rating %q (expected low, medium, high, or critical)", raw)
	}
}

// FormatID is a format family used in hypotheses.
type FormatID string

const (
	FormatPNG  FormatID = "png"
	FormatJPEG FormatID = "jpeg"
	FormatZIP  FormatID = "zip"
	FormatPDF  FormatID = "pdf"
	FormatPE   FormatID = "pe"
	FormatOLE2 FormatID = "ole2"
	Format7Z   FormatID = "7z"
	FormatELF  FormatID = "elf"
)

// HypothesisSource is how a format hypothesis was produced.
type HypothesisSource int

const (
	SourceExtension HypothesisSource = iota
	SourceMagic
)

func (s HypothesisSource) String() string {
	switch s {
	case SourceExtension:
		return "extension"
	case SourceMagic:
		return "magic"
	default:
		return "unknown"
	}
}

func (s HypothesisSource) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (s *HypothesisSource) UnmarshalText(text []byte) error {
	switch strings.ToLower(strings.TrimSpace(string(text))) {
	case "extension":
		*s = SourceExtension
	case "magic":
		*s = SourceMagic
	default:
		return fmt.Errorf("invalid hypothesis source %q", string(text))
	}
	return nil
}

// FormatHypothesis is a cheap, untrusted guess. It is not a finding.
type FormatHypothesis struct {
	Format FormatID         `json:"format"`
	Source HypothesisSource `json:"source"`
}

// Finding is an Indicator or Match with an explanation.
type Finding struct {
	Kind        FindingKind `json:"kind"`
	Code        string      `json:"code"`
	Explanation string      `json:"explanation"`
	Rule        RuleKind    `json:"rule"`
}

// FileResult is the engine result for one scanned file.
type FileResult struct {
	Path         string             `json:"path"`
	Size         int64              `json:"size"`
	Hypotheses   []FormatHypothesis `json:"hypotheses"`
	Findings     []Finding          `json:"findings"`
	Status       AnalysisStatus     `json:"status"`
	StatusReason string             `json:"status_reason,omitempty"`
	Rating       RiskRating         `json:"rating"`
}

// SkippedEntry is a tree entry that was not inspected.
type SkippedEntry struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// ScanSummary aggregates counts across one scan run for CLI and GUI display.
type ScanSummary struct {
	TotalFiles      int `json:"total_files"`
	SkippedCount    int `json:"skipped_count"`
	LowCount        int `json:"low_count"`
	MediumCount     int `json:"medium_count"`
	HighCount       int `json:"high_count"`
	CriticalCount   int `json:"critical_count"`
	IncompleteCount int `json:"incomplete_count"`
}

// ComputeSummary builds a ScanSummary from scanned files and skipped entries.
func ComputeSummary(files []FileResult, skipped []SkippedEntry) ScanSummary {
	sum := ScanSummary{
		TotalFiles:   len(files),
		SkippedCount: len(skipped),
	}
	for _, f := range files {
		switch f.Rating {
		case RatingLow:
			sum.LowCount++
		case RatingMedium:
			sum.MediumCount++
		case RatingHigh:
			sum.HighCount++
		case RatingCritical:
			sum.CriticalCount++
		}
		if f.Status == StatusIncomplete {
			sum.IncompleteCount++
		}
	}
	return sum
}

// ScanResult is one operator-initiated scan of a file or directory tree.
type ScanResult struct {
	SchemaVersion   string         `json:"schema_version"`
	Target          string         `json:"target"`
	StartedAt       time.Time      `json:"started_at"`
	DurationMs      int64          `json:"duration_ms"`
	Files           []FileResult   `json:"files"`
	Skipped         []SkippedEntry `json:"skipped"`
	OverallRating   RiskRating     `json:"overall_rating"`
	IncompleteCount int            `json:"incomplete_count"`
	Summary         ScanSummary    `json:"summary"`
}
