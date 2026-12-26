package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckHealth(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))

	if err := checkHealth(server.URL); err != nil {
		t.Errorf("Expected a healthy API, got %v", err)
	}

	status = http.StatusInternalServerError
	if checkHealth(server.URL) == nil {
		t.Error("Expected an error when the API answers 500")
	}

	server.Close()
	if checkHealth(server.URL) == nil {
		t.Error("Expected an error when the API is down")
	}
}
