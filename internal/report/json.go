package report

import (
	"encoding/json"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// WriteJSON serializes res as indented, UTF-8 JSON to w without HTML-escaping
// angle brackets or ampersands in paths and explanations.
func WriteJSON(w io.Writer, res scan.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}
