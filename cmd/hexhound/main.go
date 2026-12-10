package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/engine"
	"github.com/AsimAJZ/hexhound/internal/report"
	"github.com/AsimAJZ/hexhound/internal/scan"
)

// Version is the HexHound CLI version (overridable via -ldflags "-X main.Version=...").
var Version = "0.1.0"

const (
	exitOK         = 0
	exitError      = 1
	exitIndicators = 2
	exitIncomplete = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hexhound", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag    string
		minRatingFlag string
		outPath       string
		showProgress  bool
		showVersion   bool
	)

	fs.StringVar(&formatFlag, "format", "text", "Output format: text or json")
	fs.StringVar(&minRatingFlag, "min-rating", "low", "Minimum file rating to include: low, medium, high, or critical")
	fs.StringVar(&outPath, "out", "", "Write report to file path instead of stdout")
	fs.BoolVar(&showProgress, "progress", false, "Emit NDJSON scan progress events to stderr")
	fs.BoolVar(&showVersion, "version", false, "Print HexHound version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: hexhound [flags] <file-or-directory>\n\n")
		fmt.Fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit Codes:\n")
		fmt.Fprintf(stderr, "  0  Scan completed, overall rating low, no incomplete files\n")
		fmt.Fprintf(stderr, "  1  Invalid arguments, startup error, or output error\n")
		fmt.Fprintf(stderr, "  2  Scan completed with medium, high, or critical indicators\n")
		fmt.Fprintf(stderr, "  3  Scan completed with low rating, but one or more files were incomplete\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if showVersion {
		fmt.Fprintf(stdout, "hexhound %s (schema %s)\n", Version, scan.SchemaVersion)
		return exitOK
	}

	formatName := strings.ToLower(strings.TrimSpace(formatFlag))
	if formatName != "text" && formatName != "json" {
		fmt.Fprintf(stderr, "Invalid -format %q (expected text or json)\n", formatFlag)
		return exitError
	}

	minRating, err := scan.ParseRiskRating(minRatingFlag)
	if err != nil {
		fmt.Fprintf(stderr, "Invalid -min-rating: %v\n", err)
		return exitError
	}

	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		fs.Usage()
		return exitError
	}
	target := fs.Arg(0)

	var opts engine.ScanOptions
	if showProgress {
		opts.OnFileScanned = func(done int, file scan.FileResult) {
			_ = report.WriteProgress(stderr, done, file)
		}
	}

	res, err := engine.ScanWithOptions(target, opts)
	if err != nil {
		fmt.Fprintf(stderr, "Scan error: %v\n", err)
		return exitError
	}

	displayRes := res
	if minRating > scan.RatingLow {
		displayRes = report.FilterByMinRating(res, minRating)
	}

	if err := writeReport(displayRes, formatName, outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "Output error: %v\n", err)
		return exitError
	}

	return exitCodeForResult(res)
}

func writeReport(res scan.ScanResult, formatName, outPath string, stdout io.Writer) error {
	w := stdout
	if outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			return fmt.Errorf("creating %q: %w", outPath, err)
		}
		defer f.Close()
		w = f

		if err := renderReport(w, res, formatName); err != nil {
			return err
		}
		return f.Close()
	}
	return renderReport(w, res, formatName)
}

func renderReport(w io.Writer, res scan.ScanResult, formatName string) error {
	switch formatName {
	case "json":
		return report.WriteJSON(w, res)
	default:
		return report.WriteText(w, res)
	}
}

func exitCodeForResult(res scan.ScanResult) int {
	if res.OverallRating >= scan.RatingMedium {
		return exitIndicators
	}
	if res.IncompleteCount > 0 {
		return exitIncomplete
	}
	return exitOK
}
