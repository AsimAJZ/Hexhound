package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("stderr = %q, want usage text", stderr.String())
	}
}

func TestRunPrintsStructuredSummaryWithoutProhibitedLabels(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sample.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{dir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}

	out := stdout.String()
	for _, required := range []string{
		"Overall Risk Rating: low",
		"Scanned Files:       1",
		"Incomplete Analyses: 0",
		"none under current in-scope methods",
	} {
		if !strings.Contains(out, required) {
			t.Fatalf("stdout missing %q:\n%s", required, out)
		}
	}

	lower := strings.ToLower(out)
	for _, forbidden := range []string{"clean", "safe", "clear"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("stdout must not contain prohibited label %q:\n%s", forbidden, out)
		}
	}
}
