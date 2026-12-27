package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/vulncore/api/db"
	"github.com/vulncore/api/handlers"
	"github.com/vulncore/api/middleware"
	"github.com/vulncore/api/scheduler"
)

func dbPath() string {
	if p := os.Getenv("VULNCORE_DB_PATH"); p != "" {
		return p
	}
	cwd, _ := os.Getwd()
	if len(cwd) >= 6 && cwd[:6] == "/mnt/c" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "/tmp"
		}
		dir := filepath.Join(home, ".vulncore")
		os.MkdirAll(dir, 0755)
		log.Printf("WSL2 detected: DB at %s", dir)
		return filepath.Join(dir, "vulncore.db")
	}
	os.MkdirAll("./data", 0755)
	return "./data/vulncore.db"
}

func corsConfig() cors.Config {
	cfg := cors.Config{
		AllowMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders: []string{"Origin", "Content-Type", "Authorization"},
	}
	if origins := strings.TrimSpace(os.Getenv("VULNCORE_CORS_ORIGINS")); origins != "" {
		parts := strings.Split(origins, ",")
		allowed := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				allowed = append(allowed, p)
			}
		}
		cfg.AllowOrigins = allowed
		cfg.AllowCredentials = false
	} else {
		cfg.AllowOrigins = []string{"*"}
		cfg.AllowCredentials = false
	}
	return cfg
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := checkHealth("http://127.0.0.1:" + serverPort() + "/api/health"); err != nil {
			log.Fatal(err)
		}
		return
	}

	database, err := db.Init(dbPath())
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	if os.Getenv("VULNCORE_ENV") == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.Default()
	r.Use(middleware.SecurityHeaders())
	r.Use(cors.New(corsConfig()))

	// Web files
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	webDir := filepath.Join(exeDir, "..", "web")
	if _, err := os.Stat(webDir); os.IsNotExist(err) {
		webDir = "../web"
	}
	if _, err := os.Stat(webDir); os.IsNotExist(err) {
		webDir = "./web"
	}

	r.Static("/dashboard", webDir)
	r.StaticFile("/login", filepath.Join(webDir, "login.html"))

	// Redirect root → login if no token, else dashboard
	r.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusFound, "/dashboard/")
	})

	// ── Handlers ────────────────────────────────────
	authHandler := handlers.NewAuthHandler()
	scanHandler := handlers.NewScanHandler(database)
	reportHandler := handlers.NewReportHandler(database)
	dashHandler := handlers.NewDashboardHandler(database)
	exportHandler := handlers.NewExportHandler(database)

	// ── Public routes ────────────────────────────────
	r.GET("/api/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "version": "0.5.0"})
	})

	api := r.Group("/api")
	api.POST("/auth/login", authHandler.Login)

	// ── Protected routes ─────────────────────────────
	protected := r.Group("/api")
	protected.Use(middleware.RequireAuth())
	{
		protected.GET("/auth/me", authHandler.Me)

		protected.POST("/scan/full", scanHandler.RunFullScan)
		protected.GET("/scan/ports", scanHandler.ScanPorts)
		protected.GET("/scan/packages", scanHandler.ScanPackages)
		protected.GET("/scan/:id/status", scanHandler.GetScanStatus)

		protected.GET("/vulnerabilities", reportHandler.GetVulnerabilities)
		protected.GET("/vulnerabilities/:id", reportHandler.GetVulnerabilityDetail)
		protected.GET("/reports/last", reportHandler.GetLastReport)
		protected.GET("/reports", reportHandler.GetAllReports)

		protected.GET("/reports/last/export", exportHandler.ExportLastReport)

		protected.GET("/dashboard/stats", dashHandler.GetStats)
		protected.GET("/dashboard/timeline", dashHandler.GetTimeline)
		protected.GET("/history", dashHandler.GetHistory)
	}

	sched := scheduler.New(database)
	sched.Start()

	port := serverPort()
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      12 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("VulnCore running on http://0.0.0.0:%s", port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down VulnCore...")
	sched.Stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("Graceful shutdown error: %v", err)
	}
}