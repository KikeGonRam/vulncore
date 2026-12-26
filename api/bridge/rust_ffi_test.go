package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunPackages_ReturnsScannerReason(t *testing.T) {
	script := filepath.Join(t.TempDir(), "scanner.sh")
	content := "#!/bin/sh\necho 'Scanner error: could not query OSV' >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	original := ScannerPath
	ScannerPath = script
	defer func() { ScannerPath = original }()

	_, err := RunPackages()
	if err == nil || !strings.Contains(err.Error(), "could not query OSV") {
		t.Errorf("Expected the scanner reason, got %v", err)
	}
}
