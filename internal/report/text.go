package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// InScopeMethods documents the static analyzers active in this HexHound build.
const InScopeMethods = "hint layer (extension + prefix magic), PNG analyzer (including Adam7 & metadata URLs), ZIP analyzer (EOCD/CD/LFH & OOXML/JAR subtypes), JPEG analyzer (marker stream, SOF/SOS & metadata URLs), PE analyzer (headers, sections, entropy & overlays), PDF analyzer (framing/xref & active-content keywords), OLE2/CFB analyzer (header/FAT/directory & Office macro/payload indicators), 7z analyzer (SignatureHeader CRCs, NextHeader metadata, bomb ratios & entry triage), ELF analyzer (headers, segments/sections, entropy & overlays)"

// FilterByMinRating returns a shallow copy of res whose Files slice contains
// only files with Rating >= minRating. OverallRating, Summary, and Skipped
// continue to reflect the complete scan.
func FilterByMinRating(res scan.ScanResult, minRating scan.RiskRating) scan.ScanResult {
	filtered := res
	out := make([]scan.FileResult, 0, len(res.Files))
	for _, f := range res.Files {
		if f.Rating >= minRating {
			out = append(out, f)
		}
	}
	filtered.Files = out
	return filtered
}

// WriteText writes a human-readable static risk scan report to w.
func WriteText(w io.Writer, res scan.ScanResult) error {
	if _, err := fmt.Fprintf(w, "HexHound Static Risk Scan\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target: %s\n", res.Target); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "In-scope methods: %s\n\n", InScopeMethods); err != nil {
		return err
	}

	if len(res.Files) == 0 && res.Summary.TotalFiles > 0 {
		if _, err := fmt.Fprintf(w, "No files matched the minimum rating filter (%d scanned total).\n\n", res.Summary.TotalFiles); err != nil {
			return err
		}
	}

	for _, f := range res.Files {
		if _, err := fmt.Fprintf(w, "File: %s (%d bytes)\n", f.Path, f.Size); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  Hypotheses: %s\n", formatHypotheses(f.Hypotheses)); err != nil {
			return err
		}
		if f.Status == scan.StatusIncomplete {
			if _, err := fmt.Fprintf(w, "  Status:     %s (%s)\n", f.Status, f.StatusReason); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "  Status:     %s\n", f.Status); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "  Rating:     %s\n", f.Rating); err != nil {
			return err
		}

		if len(f.Findings) == 0 {
			if _, err := fmt.Fprintf(w, "  Findings:   none under current in-scope methods (empty findings do not prove absence of risk)\n"); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "  Findings (%d):\n", len(f.Findings)); err != nil {
				return err
			}
			for _, finding := range f.Findings {
				if _, err := fmt.Fprintf(w, "    - [%s | %s | %s] %s\n", finding.Kind, finding.Rule, finding.Code, finding.Explanation); err != nil {
					return err
				}
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	if len(res.Skipped) > 0 {
		if _, err := fmt.Fprintf(w, "Skipped Entries (%d):\n", len(res.Skipped)); err != nil {
			return err
		}
		for _, s := range res.Skipped {
			if _, err := fmt.Fprintf(w, "  - %s: %s\n", s.Path, s.Reason); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	totalFiles := res.Summary.TotalFiles
	if totalFiles == 0 && len(res.Files) > 0 {
		totalFiles = len(res.Files)
	}

	if _, err := fmt.Fprintf(w, "Scan Summary\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Overall Risk Rating: %s\n", res.OverallRating); err != nil {
		return err
	}
	if len(res.Files) != totalFiles {
		if _, err := fmt.Fprintf(w, "  Scanned Files:       %d (showing %d)\n", totalFiles, len(res.Files)); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "  Scanned Files:       %d\n", totalFiles); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "  Ratings Breakdown:   high=%d, medium=%d, low=%d\n", res.Summary.HighCount, res.Summary.MediumCount, res.Summary.LowCount); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Skipped Entries:     %d\n", len(res.Skipped)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Incomplete Analyses: %d\n", res.IncompleteCount); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "  Duration:            %dms\n", res.DurationMs)
	return err
}

func formatHypotheses(hyps []scan.FormatHypothesis) string {
	if len(hyps) == 0 {
		return "none"
	}
	parts := make([]string, len(hyps))
	for i, h := range hyps {
		parts[i] = fmt.Sprintf("%s(%s)", h.Format, h.Source)
	}
	return strings.Join(parts, ", ")
}
