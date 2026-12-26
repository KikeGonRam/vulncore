package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

func serverPort() string {
	if port := os.Getenv("VULNCORE_PORT"); port != "" {
		return port
	}
	return "8080"
}

// checkHealth asks a running API for its status. The Docker image uses it
// ("vulncore-api healthcheck") so that it does not need curl.
func checkHealth(url string) error {
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check answered %s", resp.Status)
	}
	return nil
}
