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

func TestValidateTarget(t *testing.T) {
	valid := []string{"127.0.0.1", "::1", "example.com", "segura", "web-01.internal"}
	for _, target := range valid {
		if err := ValidateTarget(target); err != nil {
			t.Errorf("expected target %q to be valid, got %v", target, err)
		}
	}
	invalid := []string{"", "--format=json", "-h", "127.0.0.1;id", "bad target", "a/b"}
	for _, target := range invalid {
		if err := ValidateTarget(target); err == nil {
			t.Errorf("expected target %q to be rejected", target)
		}
	}
}

func TestValidatePortRange(t *testing.T) {
	valid := []string{"80", "1-1024", "80,443,8080-8090"}
	for _, pr := range valid {
		if err := ValidatePortRange(pr); err != nil {
			t.Errorf("expected port range %q to be valid, got %v", pr, err)
		}
	}
	invalid := []string{"", "--target", "0-100", "100-50", "1-70000", "abc", "1-2-3"}
	for _, pr := range invalid {
		if err := ValidatePortRange(pr); err == nil {
			t.Errorf("expected port range %q to be rejected", pr)
		}
	}
}
