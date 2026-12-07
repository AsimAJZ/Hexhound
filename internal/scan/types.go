package scan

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

// FormatHypothesis is a cheap, untrusted guess. It is not a finding.
type FormatHypothesis struct {
	Format FormatID
	Source HypothesisSource
}

// Finding is an Indicator or Match with an explanation.
type Finding struct {
	Kind        FindingKind
	Code        string
	Explanation string
	Rule        RuleKind
}

// FileResult is the engine result for one scanned file.
type FileResult struct {
	Path         string
	Size         int64
	Hypotheses   []FormatHypothesis
	Findings     []Finding
	Status       AnalysisStatus
	StatusReason string
	Rating       RiskRating
}

// SkippedEntry is a tree entry that was not inspected.
type SkippedEntry struct {
	Path   string
	Reason string
}

// ScanResult is one operator-initiated scan of a directory tree.
type ScanResult struct {
	Files           []FileResult
	Skipped         []SkippedEntry
	OverallRating   RiskRating
	IncompleteCount int
}
