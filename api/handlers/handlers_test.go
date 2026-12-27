package handlers_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/vulncore/api/db"
	"github.com/vulncore/api/handlers"
)

func setupTestDB(t *testing.T) *db.DB {
	t.Helper()
	database, err := db.Init(":memory:")
	if err != nil {
		t.Fatalf("Failed to create test DB: %v", err)
	}
	return database
}

func setupRouter(t *testing.T) (*gin.Engine, *db.DB) {
	gin.SetMode(gin.TestMode)
	database := setupTestDB(t)
	r := gin.New()

	scanHandler   := handlers.NewScanHandler(database)
	reportHandler := handlers.NewReportHandler(database)
	dashHandler   := handlers.NewDashboardHandler(database)

	api := r.Group("/api")
	api.POST("/scan/full",         scanHandler.RunFullScan)
	api.GET("/scan/:id/status",    scanHandler.GetScanStatus)
	api.GET("/vulnerabilities",    reportHandler.GetVulnerabilities)
	api.GET("/reports/last",       reportHandler.GetLastReport)
	api.GET("/reports",            reportHandler.GetAllReports)
	api.GET("/dashboard/stats",    dashHandler.GetStats)
	api.GET("/history",            dashHandler.GetHistory)

	return r, database
}

func TestGetDashboardStats_Empty(t *testing.T) {
	r, _ := setupRouter(t)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/dashboard/stats", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["total_scans"].(float64) != 0 {
		t.Errorf("Expected 0 scans, got %v", body["total_scans"])
	}
}

func TestGetVulnerabilities_Empty(t *testing.T) {
	r, _ := setupRouter(t)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/vulnerabilities", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["total"].(float64) != 0 {
		t.Errorf("Expected 0 vulns, got %v", body["total"])
	}
}

func TestRunFullScan_MissingTarget(t *testing.T) {
	r, _ := setupRouter(t)
	payload := `{}`
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/api/scan/full", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400, got %d", w.Code)
	}
}

func TestRunFullScan_CreatesRecord(t *testing.T) {
	if _, err := os.Stat("../dist/vulncore-scanner"); os.IsNotExist(err) {
		t.Skip("Scanner binary not found, skipping integration test")
	}
	r, database := setupRouter(t)
	payload := `{"target":"127.0.0.1","port_range":"80-80"}`
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/api/scan/full", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Errorf("Expected 202, got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	scanID := body["scan_id"].(string)
	var scan db.Scan
	database.First(&scan, "id = ?", scanID)
	if scan.ID == "" {
		t.Error("Scan record not created in DB")
	}
}

// GetScanStatus now always returns 200 with a status field (never 404)
// so the frontend can read status="error" and stop polling gracefully.
func TestGetScanStatus_UnknownID_Returns200(t *testing.T) {
	r, _ := setupRouter(t)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/scan/nonexistent-id/status", nil)
	r.ServeHTTP(w, req)

	// Must be 200 — the frontend polls this and needs a parseable body
	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["status"] != "error" {
		t.Errorf("Expected status=error for unknown ID, got %v", body["status"])
	}
}

func TestGetLastReport_Empty_Returns200(t *testing.T) {
	r, _ := setupRouter(t)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/reports/last", nil)
	r.ServeHTTP(w, req)
	// Should be 200 with empty payload, not 404
	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
}

func TestGetHistory_Empty(t *testing.T) {
	r, _ := setupRouter(t)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/history", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
}

func TestGetScanStatus_ReturnsFailureReason(t *testing.T) {
	r, database := setupRouter(t)
	reason := "scanner exited with code 1: could not query OSV"
	database.Create(&db.Scan{ID: "failed-scan", ScanType: "packages", Status: "error", Error: reason})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/scan/failed-scan/status", nil)
	r.ServeHTTP(w, req)

	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["status"] != "error" || body["message"] != reason {
		t.Errorf("Expected the failure reason, got %v", body)
	}
}

func TestGetDashboardStats_LatestScanAndMaxSeverity(t *testing.T) {
	r, database := setupRouter(t)
	now := "2026-12-27T00:00:00Z"
	database.Exec(`INSERT INTO scans (id, target, scan_type, status, started_at, finished_at, created_at, updated_at) VALUES (?, '127.0.0.1', 'packages', 'done', ?, '2026-12-26T00:00:00Z', ?, ?)`, "scan-old", now, now, now)
	database.Exec(`INSERT INTO scans (id, target, scan_type, status, started_at, finished_at, created_at, updated_at) VALUES (?, '127.0.0.1', 'packages', 'done', ?, '2026-12-27T00:00:00Z', ?, ?)`, "scan-new", now, now, now)

	database.Create(&db.Vulnerability{ScanID: "scan-old", CveID: "CVE-OLD-1", PackageName: "oldpkg", Severity: "HIGH"})
	database.Create(&db.Vulnerability{ScanID: "scan-new", CveID: "CVE-1", PackageName: "openssl", Severity: "LOW"})
	database.Create(&db.Vulnerability{ScanID: "scan-new", CveID: "CVE-2", PackageName: "openssl", Severity: "CRITICAL"})
	database.Create(&db.Vulnerability{ScanID: "scan-new", CveID: "CVE-3", PackageName: "openssl", Severity: "UNKNOWN"})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", w.Code)
	}
	var stats handlers.DashboardStats
	if err := json.NewDecoder(w.Body).Decode(&stats); err != nil {
		t.Fatalf("Decode error: %v", err)
	}
	if stats.TotalScans != 2 {
		t.Errorf("Expected total_scans=2, got %d", stats.TotalScans)
	}
	if stats.TotalVulnerabilities != 3 {
		t.Errorf("Expected latest-scan total_vulnerabilities=3, got %d", stats.TotalVulnerabilities)
	}
	if stats.SeverityBreakdown["UNKNOWN"] != 1 {
		t.Errorf("Expected UNKNOWN=1, got %v", stats.SeverityBreakdown)
	}
	if len(stats.TopVulnerablePackages) != 1 || stats.TopVulnerablePackages[0].MaxSeverity != "CRITICAL" {
		t.Errorf("Expected openssl max_severity=CRITICAL, got %+v", stats.TopVulnerablePackages)
	}
}

func TestRunFullScan_RejectsInvalidInputs(t *testing.T) {
	r, _ := setupRouter(t)
	cases := []string{
		`{"target":"--format=json","port_range":"1-100"}`,
		`{"target":"127.0.0.1","port_range":"100-10"}`,
		`{"target":"127.0.0.1","port_range":"1-100","scan_type":"invalid"}`,
	}
	for _, body := range cases {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/scan/full", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 for payload %s, got %d", body, w.Code)
		}
	}
}

func TestAuthLogin_RateLimitingAndSuccessReset(t *testing.T) {
	t.Setenv("VULNCORE_USERNAME", "admin")
	t.Setenv("VULNCORE_PASSWORD", "strong-test-pass")
	t.Setenv("VULNCORE_SECRET", "test-secret-value-at-least-32-bytes!!")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	authHandler := handlers.NewAuthHandler()
	r.POST("/api/auth/login", authHandler.Login)

	for i := 0; i < 10; i++ {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.10:1234"
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, w.Code)
		}
	}
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"strong-test-pass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:1234"
	r.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 10 failures, got %d", w.Code)
	}
}

func TestExportCSV_NeutralizesFormulaInjection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	database := setupTestDB(t)
	now := "2026-12-27T00:00:00Z"
	database.Exec(`INSERT INTO scans (id, target, scan_type, status, started_at, finished_at, created_at, updated_at) VALUES ('s1', '127.0.0.1', 'packages', 'done', ?, ?, ?, ?)`, now, now, now, now)
	database.Create(&db.Vulnerability{ScanID: "s1", CveID: "CVE-1", PackageName: "pkg", Severity: "UNKNOWN", Description: "=CMD|' /C calc'!A0"})

	r := gin.New()
	exportHandler := handlers.NewExportHandler(database)
	r.GET("/api/reports/last/export", exportHandler.ExportLastReport)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/api/reports/last/export?format=csv", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("'=CMD|")) {
		t.Errorf("expected CSV formula to be prefixed with apostrophe, got %q", w.Body.String())
	}
}
