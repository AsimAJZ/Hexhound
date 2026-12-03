package scan

// FileRating is the v1 mapping from a scanned file's findings to a rating.
// No findings is Low. FormatSpec Indicators are Medium. HexHoundPolicy
// Indicators (cross-family hint conflicts and resource-policy caps) are High.
// Critical and Match are unused in v1. Incomplete does not change the rating.
func FileRating(findings []Finding) RiskRating {
	if len(findings) == 0 {
		return RatingLow
	}
	rating := RatingLow
	for _, f := range findings {
		fr := ratingForFinding(f)
		if fr > rating {
			rating = fr
		}
	}
	return rating
}

func ratingForFinding(f Finding) RiskRating {
	if f.Kind != FindingKindIndicator {
		return RatingLow
	}
	switch f.Code {
	case "png.metadata_url",
		"jpeg.metadata_url",
		"zip.encrypted_entries",
		"zip.ooxml_embedded_object",
		"zip.multidisk_unsupported",
		"pe.overlay_present",
		"pdf.uri_action",
		"pdf.encrypted",
		"pdf.embedded_file":
		return RatingMedium
	}
	switch f.Rule {
	case RuleHexHoundPolicy:
		return RatingHigh
	case RuleFormatSpec:
		return RatingMedium
	default:
		return RatingLow
	}
}

// OverallRating is the maximum rating among scanned files.
// Skipped entries do not participate.
func OverallRating(files []FileResult) RiskRating {
	rating := RatingLow
	for _, file := range files {
		if file.Rating > rating {
			rating = file.Rating
		}
	}
	return rating
}
