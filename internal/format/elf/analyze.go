package elf

import (
	"fmt"
	"io"
	"os"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const CodeOverlayPresent = "elf.overlay_present"

// Result is the complete output of the ELF format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path read-only and runs the full static ELF analyzer
// (header validation, program/section table bounds, RWX/stack/entry checks,
// streaming Shannon entropy, and trailing overlay detection).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening ELF file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat ELF file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects an ELF byte stream from ra up to fileSize bytes without executing it.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	hdrRes := ParseHeader(ra, fileSize)
	res := Result{
		Findings:     hdrRes.Findings,
		Status:       hdrRes.Status,
		StatusReason: hdrRes.StatusReason,
	}
	if !hdrRes.CanInspectTables {
		return res
	}

	tblRes := InspectTables(ra, fileSize, hdrRes.Header)
	res.Findings = append(res.Findings, tblRes.Findings...)
	if tblRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = tblRes.StatusReason
	}

	// Flag substantive trailing bytes appended past the highest ELF segment,
	// section, or header table boundary.
	if tblRes.Status == scan.StatusComplete && tblRes.MaxRawEnd > 0 && uint64(fileSize) > tblRes.MaxRawEnd {
		overlayBytes := fileSize - int64(tblRes.MaxRawEnd)
		if overlayBytes >= MinOverlayBytes {
			res.Findings = append(res.Findings, policyFinding(
				CodeOverlayPresent,
				fmt.Sprintf("Found %d trailing overlay byte(s) after the ELF image end (offset %d); appended overlays are commonly used by self-extracting droppers, AppImages, and payload carriers.", overlayBytes, tblRes.MaxRawEnd),
			))
		}
	}

	return res
}
