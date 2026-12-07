package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/engine"
	"github.com/AsimAJZ/hexhound/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		fmt.Fprintln(stderr, "Usage: hexhound <directory>")
		return 2
	}

	targetDir := args[0]
	res, err := engine.Scan(targetDir)
	if err != nil {
		fmt.Fprintf(stderr, "Scan error: %v\n", err)
		return 1
	}

	printScanResult(stdout, targetDir, res)
	return 0
}

func printScanResult(w io.Writer, targetDir string, res scan.ScanResult) {
	fmt.Fprintf(w, "HexHound Static Risk Scan\n")
	fmt.Fprintf(w, "Target: %s\n", targetDir)
	fmt.Fprintf(w, "In-scope methods: hint layer (extension + prefix magic), PNG analyzer (including Adam7 & metadata URLs), ZIP analyzer (EOCD/CD/LFH & OOXML/JAR subtypes), JPEG analyzer (marker stream, SOF/SOS & metadata URLs), PE analyzer (headers, sections, entropy & overlays), PDF analyzer (framing/xref & active-content keywords), OLE2/CFB analyzer (header/FAT/directory & Office macro/payload indicators), 7z analyzer (SignatureHeader CRCs, NextHeader metadata, bomb ratios & entry triage), ELF analyzer (headers, segments/sections, entropy & overlays)\n\n")
	for _, f := range res.Files {
		fmt.Fprintf(w, "File: %s (%d bytes)\n", f.Path, f.Size)
		fmt.Fprintf(w, "  Hypotheses: %s\n", formatHypotheses(f.Hypotheses))
		if f.Status == scan.StatusIncomplete {
			fmt.Fprintf(w, "  Status:     %s (%s)\n", f.Status, f.StatusReason)
		} else {
			fmt.Fprintf(w, "  Status:     %s\n", f.Status)
		}
		fmt.Fprintf(w, "  Rating:     %s\n", f.Rating)

		if len(f.Findings) == 0 {
			fmt.Fprintf(w, "  Findings:   none under current in-scope methods (empty findings do not prove absence of risk)\n")
		} else {
			fmt.Fprintf(w, "  Findings (%d):\n", len(f.Findings))
			for _, finding := range f.Findings {
				fmt.Fprintf(w, "    - [%s | %s | %s] %s\n", finding.Kind, finding.Rule, finding.Code, finding.Explanation)
			}
		}
		fmt.Fprintln(w)
	}

	if len(res.Skipped) > 0 {
		fmt.Fprintf(w, "Skipped Entries (%d):\n", len(res.Skipped))
		for _, s := range res.Skipped {
			fmt.Fprintf(w, "  - %s: %s\n", s.Path, s.Reason)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "Scan Summary\n")
	fmt.Fprintf(w, "  Overall Risk Rating: %s\n", res.OverallRating)
	fmt.Fprintf(w, "  Scanned Files:       %d\n", len(res.Files))
	fmt.Fprintf(w, "  Skipped Entries:     %d\n", len(res.Skipped))
	fmt.Fprintf(w, "  Incomplete Analyses: %d\n", res.IncompleteCount)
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
