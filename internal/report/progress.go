package report

import (
	"encoding/json"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// ProgressEvent is one newline-delimited JSON (NDJSON) record emitted to stderr
// when --progress is enabled.
type ProgressEvent struct {
	Event  string              `json:"event"`
	Done   int                 `json:"done"`
	Path   string              `json:"path"`
	Rating scan.RiskRating     `json:"rating"`
	Status scan.AnalysisStatus `json:"status"`
}

// WriteProgress writes a single compact NDJSON progress line for a scanned file.
func WriteProgress(w io.Writer, done int, file scan.FileResult) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(ProgressEvent{
		Event:  "file_scanned",
		Done:   done,
		Path:   file.Path,
		Rating: file.Rating,
		Status: file.Status,
	})
}
