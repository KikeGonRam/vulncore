package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/vulncore/api/bridge"
	"github.com/vulncore/api/db"
	"github.com/vulncore/api/webhooks"
	"gorm.io/gorm"
)

const maxConcurrentScans = 2

type ScanHandler struct {
	db  *db.DB
	sem chan struct{}
}

func NewScanHandler(database *db.DB) *ScanHandler {
	return &ScanHandler{
		db:  database,
		sem: make(chan struct{}, maxConcurrentScans),
	}
}

type FullScanRequest struct {
	Target    string `json:"target" binding:"required"`
	PortRange string `json:"port_range"`
	ScanType  string `json:"scan_type"` // "full" | "ports" | "packages"
}

func (h *ScanHandler) RunFullScan(c *gin.Context) {
	var req FullScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.PortRange == "" {
		req.PortRange = "1-1024"
	}
	if req.ScanType == "" {
		req.ScanType = "full"
	}
	if req.ScanType != "full" && req.ScanType != "ports" && req.ScanType != "packages" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan_type must be one of: full, ports, packages"})
		return
	}
	if req.ScanType != "packages" {
		if err := bridge.ValidateTarget(req.Target); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := bridge.ValidatePortRange(req.PortRange); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	select {
	case h.sem <- struct{}{}:
	default:
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Maximum concurrent scans reached, try again later"})
		return
	}

	scanID := uuid.New().String()
	now := time.Now()
	scan := db.Scan{
		ID:        scanID,
		Target:    strings.TrimSpace(req.Target),
		ScanType:  req.ScanType,
		Status:    "running",
		StartedAt: now,
	}
	if err := h.db.Create(&scan).Error; err != nil {
		<-h.sem
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create scan record: " + err.Error()})
		return
	}

	go func() {
		defer func() { <-h.sem }()
		h.executeScan(scanID, scan.Target, strings.TrimSpace(req.PortRange), req.ScanType)
	}()

	c.JSON(http.StatusAccepted, gin.H{
		"scan_id":   scanID,
		"status":    "running",
		"scan_type": req.ScanType,
		"message":   "Scan started, poll /api/scan/" + scanID + "/status for updates",
	})
}

func (h *ScanHandler) executeScan(scanID, target, portRange, scanType string) {
	var result *bridge.ScanOutput
	var err error

	switch scanType {
	case "ports":
		result, err = bridge.RunPorts(target, portRange, 500, 512)
	case "packages":
		result, err = bridge.RunPackages()
	default:
		result, err = bridge.RunFull(target, portRange)
	}

	finished := time.Now()
	if err != nil {
		if dbErr := h.db.Model(&db.Scan{}).Where("id = ?", scanID).Updates(map[string]interface{}{
			"status":      "error",
			"error":       err.Error(),
			"finished_at": &finished,
		}).Error; dbErr != nil {
			log.Printf("[scan %s] failed to persist error status: %v", scanID, dbErr)
		}
		return
	}

	raw, err := json.Marshal(result)
	if err != nil {
		log.Printf("[scan %s] failed to marshal scan output: %v", scanID, err)
	}

	txErr := h.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&db.Scan{}).Where("id = ?", scanID).Updates(map[string]interface{}{
			"status":      "done",
			"finished_at": &finished,
			"result_json": string(raw),
		}).Error; err != nil {
			return err
		}
		for _, p := range result.Ports {
			if err := tx.Create(&db.Port{
				ScanID: scanID, Port: p.Port, Protocol: p.Protocol,
				State: p.State, Service: p.Service, Banner: p.Banner, Version: p.Version,
			}).Error; err != nil {
				return err
			}
		}
		for _, pkg := range result.Packages {
			if err := tx.Create(&db.Package{
				ScanID: scanID, Name: pkg.Name, Version: pkg.Version,
				Arch: pkg.Arch, Manager: pkg.Manager,
			}).Error; err != nil {
				return err
			}
		}
		for _, v := range result.Vulnerabilities {
			refs, _ := json.Marshal(v.References)
			if err := tx.Create(&db.Vulnerability{
				ScanID: scanID, CveID: v.CveID, PackageName: v.PackageName,
				InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion,
				Severity: v.Severity, CvssScore: v.CvssScore, IsExploited: v.IsExploited,
				ExploitScore: v.ExploitScore, Description: v.Description, References: string(refs),
			}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		log.Printf("[scan %s] failed to persist results: %v", scanID, txErr)
		h.db.Model(&db.Scan{}).Where("id = ?", scanID).Updates(map[string]interface{}{
			"status":      "error",
			"error":       "Failed to save scan results: " + txErr.Error(),
			"finished_at": &finished,
		})
		return
	}

	crit, high, med, low, unknown := 0, 0, 0, 0, 0
	for _, v := range result.Vulnerabilities {
		switch v.Severity {
		case "CRITICAL":
			crit++
		case "HIGH":
			high++
		case "MEDIUM":
			med++
		case "LOW":
			low++
		default:
			unknown++
		}
	}
	go webhooks.Send(webhooks.VulnSummary{
		ScanID:   scanID,
		Target:   target,
		ScanType: scanType,
		Critical: crit,
		High:     high,
		Medium:   med,
		Low:      low,
		Unknown:  unknown,
		Total:    len(result.Vulnerabilities),
	})
}

func (h *ScanHandler) ScanPorts(c *gin.Context) {
	target := c.DefaultQuery("target", "127.0.0.1")
	portRange := c.DefaultQuery("range", "1-1024")
	if err := bridge.ValidateTarget(target); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := bridge.ValidatePortRange(portRange); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	result, err := bridge.RunPorts(target, portRange, 500, 256)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *ScanHandler) ScanPackages(c *gin.Context) {
	result, err := bridge.RunPackages()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *ScanHandler) GetScanStatus(c *gin.Context) {
	scanID := c.Param("id")
	var scans []db.Scan
	h.db.Where("id = ?", scanID).Limit(1).Find(&scans)

	if len(scans) == 0 {
		c.JSON(http.StatusOK, gin.H{"scan_id": scanID, "status": "error", "message": "Scan record not found"})
		return
	}

	scan := scans[0]
	resp := gin.H{
		"scan_id":    scan.ID,
		"status":     scan.Status,
		"scan_type":  scan.ScanType,
		"target":     scan.Target,
		"started_at": scan.StartedAt,
	}
	if scan.Error != "" {
		resp["message"] = scan.Error
	}
	if scan.FinishedAt != nil {
		resp["finished_at"] = scan.FinishedAt
		resp["duration_seconds"] = scan.FinishedAt.Sub(scan.StartedAt).Seconds()
	}
	if scan.Status == "done" && scan.ResultJSON != "" {
		var result bridge.ScanOutput
		if err := json.Unmarshal([]byte(scan.ResultJSON), &result); err == nil {
			resp["summary"] = result.Summary
		}
	}
	if strings.Contains(scan.ScanType, "port") || scan.ScanType == "full" {
		var ports []db.Port
		h.db.Where("scan_id = ? AND state = ?", scanID, "open").Find(&ports)
		resp["open_ports"] = len(ports)
	}
	c.JSON(http.StatusOK, resp)
}
