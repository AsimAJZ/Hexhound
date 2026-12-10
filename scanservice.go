package main

import (
	"fmt"
	"sync"
	"time"

	"github.com/AsimAJZ/hexhound/internal/engine"
	"github.com/AsimAJZ/hexhound/internal/scan"
	"github.com/wailsapp/wails/v3/pkg/application"
)

type ScanService struct {
	app *application.App
	mu  sync.Mutex
}

type ScanProgressEvent struct {
	Done int    `json:"done"`
	Path string `json:"path"`
}

type FormatHypothesis struct {
	Format string `json:"format"`
	Source string `json:"source"`
}

type Finding struct {
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Explanation string `json:"explanation"`
	Rule        string `json:"rule"`
}

type FileResult struct {
	Path         string             `json:"path"`
	Size         int64              `json:"size"`
	Hypotheses   []FormatHypothesis `json:"hypotheses"`
	Findings     []Finding          `json:"findings"`
	Status       string             `json:"status"`
	StatusReason string             `json:"status_reason,omitempty"`
	Rating       string             `json:"rating"`
}

type SkippedEntry struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type ScanSummary struct {
	TotalFiles      int `json:"total_files"`
	SkippedCount    int `json:"skipped_count"`
	LowCount        int `json:"low_count"`
	MediumCount     int `json:"medium_count"`
	HighCount       int `json:"high_count"`
	CriticalCount   int `json:"critical_count"`
	IncompleteCount int `json:"incomplete_count"`
}

type ScanResult struct {
	SchemaVersion   string         `json:"schema_version"`
	Target          string         `json:"target"`
	StartedAt       string         `json:"started_at"`
	DurationMs      int64          `json:"duration_ms"`
	Files           []FileResult   `json:"files"`
	Skipped         []SkippedEntry `json:"skipped"`
	OverallRating   string         `json:"overall_rating"`
	IncompleteCount int            `json:"incomplete_count"`
	Summary         ScanSummary    `json:"summary"`
}

// PickFolder opens the native OS directory picker.
func (s *ScanService) PickFolder() (string, error) {
	return s.app.Dialog.OpenFile().
		SetTitle("Select a folder to scan").
		CanChooseDirectories(true).
		CanChooseFiles(false).
		PromptForSingleSelection()
}

// PickFile opens the native OS file picker.
func (s *ScanService) PickFile() (string, error) {
	return s.app.Dialog.OpenFile().
		SetTitle("Select a file to scan").
		CanChooseDirectories(false).
		CanChooseFiles(true).
		PromptForSingleSelection()
}

// ScanTarget runs HexHound's real static analysis engine on a file or directory
// and emits live "scan:progress" events to the frontend as each file completes.
func (s *ScanService) ScanTarget(target string) (ScanResult, error) {
	if !s.mu.TryLock() {
		return ScanResult{}, fmt.Errorf("a scan is already in progress")
	}
	defer s.mu.Unlock()

	raw, err := engine.ScanWithOptions(target, engine.ScanOptions{
		OnFileScanned: func(done int, file scan.FileResult) {
			if s.app != nil {
				s.app.Event.Emit("scan:progress", ScanProgressEvent{
					Done: done,
					Path: file.Path,
				})
			}
		},
	})
	if err != nil {
		return ScanResult{}, err
	}

	return toGUIResult(raw), nil
}

func toGUIResult(raw scan.ScanResult) ScanResult {
	files := make([]FileResult, len(raw.Files))
	for i, f := range raw.Files {
		hyps := make([]FormatHypothesis, len(f.Hypotheses))
		for j, h := range f.Hypotheses {
			hyps[j] = FormatHypothesis{
				Format: string(h.Format),
				Source: h.Source.String(),
			}
		}

		findings := make([]Finding, len(f.Findings))
		for j, fd := range f.Findings {
			findings[j] = Finding{
				Kind:        fd.Kind.String(),
				Code:        fd.Code,
				Explanation: fd.Explanation,
				Rule:        fd.Rule.String(),
			}
		}

		files[i] = FileResult{
			Path:         f.Path,
			Size:         f.Size,
			Hypotheses:   hyps,
			Findings:     findings,
			Status:       f.Status.String(),
			StatusReason: f.StatusReason,
			Rating:       f.Rating.String(),
		}
	}

	skipped := make([]SkippedEntry, len(raw.Skipped))
	for i, sk := range raw.Skipped {
		skipped[i] = SkippedEntry{
			Path:   sk.Path,
			Reason: sk.Reason,
		}
	}

	return ScanResult{
		SchemaVersion:   raw.SchemaVersion,
		Target:          raw.Target,
		StartedAt:       raw.StartedAt.Format(time.RFC3339),
		DurationMs:      raw.DurationMs,
		Files:           files,
		Skipped:         skipped,
		OverallRating:   raw.OverallRating.String(),
		IncompleteCount: raw.IncompleteCount,
		Summary: ScanSummary{
			TotalFiles:      raw.Summary.TotalFiles,
			SkippedCount:    raw.Summary.SkippedCount,
			LowCount:        raw.Summary.LowCount,
			MediumCount:     raw.Summary.MediumCount,
			HighCount:       raw.Summary.HighCount,
			CriticalCount:   raw.Summary.CriticalCount,
			IncompleteCount: raw.Summary.IncompleteCount,
		},
	}
}
