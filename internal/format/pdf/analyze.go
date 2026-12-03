package pdf

import (
	"fmt"
	"io"
	"os"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// Result is the complete output of the PDF format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path read-only and runs the full static PDF analyzer
// (header/trailer/xref framing and streaming active-content keyword inspection).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening PDF file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat PDF file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects a PDF byte stream from ra up to fileSize bytes without executing it.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	frameRes := ParseFraming(ra, fileSize)
	res := Result{
		Findings:     frameRes.Findings,
		Status:       frameRes.Status,
		StatusReason: frameRes.StatusReason,
	}
	if !frameRes.CanScanBody {
		return res
	}

	bodyRes := ScanBody(ra, fileSize, frameRes.Framing.HeaderOffset)
	res.Findings = append(res.Findings, bodyRes.Findings...)
	if bodyRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = bodyRes.StatusReason
	}

	return res
}
