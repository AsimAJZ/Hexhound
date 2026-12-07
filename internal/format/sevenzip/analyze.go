package sevenzip

import (
	"fmt"
	"io"
	"os"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// Result is the complete output of the 7z format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path read-only and runs the full static 7z analyzer
// (32-byte SignatureHeader CRC verification and NextHeader metadata inspection).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening 7z file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat 7z file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects a 7z byte stream from ra up to fileSize bytes without executing or decompressing it.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	hdrRes := ParseHeader(ra, fileSize)
	res := Result{
		Findings:     hdrRes.Findings,
		Status:       hdrRes.Status,
		StatusReason: hdrRes.StatusReason,
	}
	if !hdrRes.CanParseNextHeader {
		return res
	}

	nextRes := ParseNextHeader(ra, hdrRes.Header)
	res.Findings = append(res.Findings, nextRes.Findings...)
	if nextRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = nextRes.StatusReason
	}

	return res
}
