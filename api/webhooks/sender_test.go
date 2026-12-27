package webhooks

import (
	"strings"
	"testing"
)

func TestBuildMessage_ShortScanIDAndUnknown(t *testing.T) {
	msg := buildMessage(VulnSummary{
		ScanID:   "abc",
		Target:   "127.0.0.1",
		ScanType: "packages",
		Critical: 1,
		Unknown:  2,
		Total:    3,
	})
	if !strings.Contains(msg, "`abc`") {
		t.Errorf("expected short scan ID in message, got %q", msg)
	}
	if !strings.Contains(msg, "Unknown: 2") {
		t.Errorf("expected Unknown count in message, got %q", msg)
	}
}

func TestBuildMessage_TruncatesLongScanID(t *testing.T) {
	msg := buildMessage(VulnSummary{ScanID: "1234567890abcdef"})
	if !strings.Contains(msg, "`12345678`") {
		t.Errorf("expected truncated scan ID in message, got %q", msg)
	}
}
