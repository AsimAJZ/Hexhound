package scan

import "strings"

const (
	scoreThresholdMedium = 30
	scoreThresholdHigh   = 70
)

// benignURLDomains lists well-known schema, license, and ICC color-profile
// domains that image editors (Krita, GIMP, Photoshop, etc.) embed routinely.
var benignURLDomains = []string{
	"creativecommons.org",
	"w3.org",
	"ns.adobe.com",
	"ninedegreesbelow.com",
	"color.org",
	"iec.ch",
	"iptc.org",
	"purl.org",
}

// FileRating computes the calibrated risk rating for a single scanned file
// using weighted additive scoring across all findings.
func FileRating(findings []Finding) RiskRating {
	return ratingFromScore(ScoreFindings(findings))
}

// OverallRating returns the highest risk rating across all scanned files.
func OverallRating(files []FileResult) RiskRating {
	overall := RatingLow
	for _, f := range files {
		if rank(f.Rating) > rank(overall) {
			overall = f.Rating
		}
	}
	return overall
}

// ScoreFindings returns the cumulative heuristic risk score for a slice of findings.
func ScoreFindings(findings []Finding) int {
	total := 0
	for _, f := range findings {
		total += weightForFinding(f)
	}
	return total
}

func weightForFinding(f Finding) int {
	if f.Kind != FindingKindIndicator {
		return 0
	}

	switch f.Code {
	// Benign-leaning metadata / routine document features:
	// Stay Low on their own, but contribute toward escalation when combined.
	case "png.metadata_url", "jpeg.metadata_url":
		if isBenignMetadataURL(f.Explanation) {
			return 10
		}
		return 35
	case "pdf.uri_action":
		return 15

	// Medium-severity indicators (35 pts each; 2+ on the same file escalate to High):
	case "zip.encrypted_entries",
		"zip.ooxml_embedded_object",
		"zip.multidisk_unsupported",
		"pe.overlay_present",
		"pdf.encrypted",
		"pdf.embedded_file",
		"ole2.encrypted",
		"sevenzip.encrypted",
		"sevenzip.encoded_header",
		"elf.overlay_present",
		"elf.executable_stack":
		return 35
	}

	switch f.Rule {
	case RuleHexHoundPolicy:
		return 70
	case RuleFormatSpec:
		return 35
	default:
		return 10
	}
}

func isBenignMetadataURL(explanation string) bool {
	lower := strings.ToLower(explanation)
	for _, domain := range benignURLDomains {
		if strings.Contains(lower, domain) {
			return true
		}
	}
	return false
}

func ratingFromScore(score int) RiskRating {
	switch {
	case score >= scoreThresholdHigh:
		return RatingHigh
	case score >= scoreThresholdMedium:
		return RatingMedium
	default:
		return RatingLow
	}
}

func rank(r RiskRating) int {
	switch r {
	case RatingHigh:
		return 3
	case RatingMedium:
		return 2
	default:
		return 1
	}
}
