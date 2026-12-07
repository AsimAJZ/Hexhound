package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/AsimAJZ/hexhound/internal/format/elf"
	"github.com/AsimAJZ/hexhound/internal/format/jpeg"
	"github.com/AsimAJZ/hexhound/internal/format/ole2"
	"github.com/AsimAJZ/hexhound/internal/format/pdf"
	"github.com/AsimAJZ/hexhound/internal/format/pe"
	"github.com/AsimAJZ/hexhound/internal/format/png"
	"github.com/AsimAJZ/hexhound/internal/format/sevenzip"
	"github.com/AsimAJZ/hexhound/internal/format/zip"
	"github.com/AsimAJZ/hexhound/internal/hint"
	"github.com/AsimAJZ/hexhound/internal/scan"
)

// ScanOptions configures optional runtime hooks for ScanWithOptions.
type ScanOptions struct {
	// OnFileScanned, if non-nil, is called after each regular file finishes
	// analysis with the 1-based scanned count and that file's result.
	OnFileScanned func(done int, file scan.FileResult)
}

// Scan walks target (a single regular file or directory tree) without following
// symlinks or opening non-regular files, runs the hint layer on every regular
// file, dispatches implemented format analyzers only when hypothesized, and
// returns structured results.
func Scan(target string) (scan.ScanResult, error) {
	return ScanWithOptions(target, ScanOptions{})
}

// ScanWithOptions behaves like Scan and invokes any callbacks set on opts.
func ScanWithOptions(target string, opts ScanOptions) (scan.ScanResult, error) {
	startedAt := time.Now().UTC()
	result := scan.ScanResult{
		SchemaVersion: scan.SchemaVersion,
		Target:        target,
		StartedAt:     startedAt,
		Files:         []scan.FileResult{},
		Skipped:       []scan.SkippedEntry{},
	}

	info, err := os.Lstat(target)
	if err != nil {
		return result, fmt.Errorf("inspecting target path %q: %w", target, err)
	}

	if info.Mode().IsRegular() {
		fileRes := scanFile(target)
		result.Files = append(result.Files, fileRes)
		if opts.OnFileScanned != nil {
			opts.OnFileScanned(len(result.Files), fileRes)
		}
		finalizeResult(&result, startedAt)
		return result, nil
	}

	if !info.IsDir() {
		return result, fmt.Errorf("target path %q must be a regular file or directory", target)
	}

	walkDir(target, &result, opts)
	finalizeResult(&result, startedAt)
	return result, nil
}

func finalizeResult(result *scan.ScanResult, startedAt time.Time) {
	result.DurationMs = time.Since(startedAt).Milliseconds()
	result.Summary = scan.ComputeSummary(result.Files, result.Skipped)
	result.IncompleteCount = result.Summary.IncompleteCount
	result.OverallRating = scan.OverallRating(result.Files)
}

func walkDir(dir string, result *scan.ScanResult, opts ScanOptions) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		result.Skipped = append(result.Skipped, scan.SkippedEntry{
			Path:   dir,
			Reason: fmt.Sprintf("unreadable directory: %v", err),
		})
		return
	}

	for _, entry := range entries {
		entryPath := filepath.Join(dir, entry.Name())

		info, err := os.Lstat(entryPath)
		if err != nil {
			result.Skipped = append(result.Skipped, scan.SkippedEntry{
				Path:   entryPath,
				Reason: fmt.Sprintf("unable to stat entry: %v", err),
			})
			continue
		}

		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			result.Skipped = append(result.Skipped, scan.SkippedEntry{
				Path:   entryPath,
				Reason: "symlink (HexHound does not follow symlinks)",
			})
			continue
		}

		if info.IsDir() {
			walkDir(entryPath, result, opts)
			continue
		}

		if !mode.IsRegular() {
			result.Skipped = append(result.Skipped, scan.SkippedEntry{
				Path:   entryPath,
				Reason: fmt.Sprintf("non-regular file (%s)", describeNonRegularMode(mode)),
			})
			continue
		}

		fileRes := scanFile(entryPath)
		result.Files = append(result.Files, fileRes)
		if opts.OnFileScanned != nil {
			opts.OnFileScanned(len(result.Files), fileRes)
		}
	}
}

func scanFile(path string) scan.FileResult {
	res := scan.FileResult{
		Path:       path,
		Hypotheses: []scan.FormatHypothesis{},
		Findings:   []scan.Finding{},
		Status:     scan.StatusComplete,
	}

	hintRes, err := hint.SniffFile(path)
	if err != nil {
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("reading file prefix: %v", err)
		res.Rating = scan.FileRating(res.Findings)
		return res
	}

	res.Size = hintRes.Size
	if len(hintRes.Hypotheses) > 0 {
		res.Hypotheses = hintRes.Hypotheses
	}
	res.Findings = append(res.Findings, hintRes.Findings...)

	if hasHypothesis(res.Hypotheses, scan.FormatPNG) {
		pngRes := png.AnalyzeFile(path)
		res.Findings = append(res.Findings, pngRes.Findings...)
		if pngRes.Status == scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = pngRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatZIP) {
		zipRes := zip.AnalyzeFile(path)
		res.Findings = append(res.Findings, zipRes.Findings...)
		if zipRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = zipRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatJPEG) {
		jpegRes := jpeg.AnalyzeFile(path)
		res.Findings = append(res.Findings, jpegRes.Findings...)
		if jpegRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = jpegRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatPE) {
		peRes := pe.AnalyzeFile(path)
		res.Findings = append(res.Findings, peRes.Findings...)
		if peRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = peRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatPDF) {
		pdfRes := pdf.AnalyzeFile(path)
		res.Findings = append(res.Findings, pdfRes.Findings...)
		if pdfRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = pdfRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatOLE2) {
		oleRes := ole2.AnalyzeFile(path)
		res.Findings = append(res.Findings, oleRes.Findings...)
		if oleRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = oleRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.Format7Z) {
		szRes := sevenzip.AnalyzeFile(path)
		res.Findings = append(res.Findings, szRes.Findings...)
		if szRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = szRes.StatusReason
		}
	}

	if hasHypothesis(res.Hypotheses, scan.FormatELF) {
		elfRes := elf.AnalyzeFile(path)
		res.Findings = append(res.Findings, elfRes.Findings...)
		if elfRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
			res.Status = scan.StatusIncomplete
			res.StatusReason = elfRes.StatusReason
		}
	}

	res.Rating = scan.FileRating(res.Findings)
	return res
}

func hasHypothesis(hyps []scan.FormatHypothesis, format scan.FormatID) bool {
	for _, h := range hyps {
		if h.Format == format {
			return true
		}
	}
	return false
}

func describeNonRegularMode(mode os.FileMode) string {
	switch {
	case mode&os.ModeNamedPipe != 0:
		return "named pipe / FIFO"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeCharDevice != 0:
		return "character device"
	case mode&os.ModeDevice != 0:
		return "device"
	case mode&os.ModeIrregular != 0:
		return "irregular file"
	default:
		return "special entry"
	}
}
