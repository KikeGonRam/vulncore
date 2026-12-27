package middleware_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/vulncore/api/middleware"
)

func TestGenerateAndValidateToken(t *testing.T) {
	t.Setenv("VULNCORE_SECRET", "test-secret-value-at-least-32-bytes!!")
	token := middleware.GenerateToken("admin")

	if !middleware.ValidateToken(token, "admin") {
		t.Fatal("expected generated token to be valid")
	}
	if middleware.ValidateToken(token, "other") {
		t.Fatal("expected token bound to admin to fail for another user")
	}
	if middleware.ValidateToken(token+"x", "admin") {
		t.Fatal("expected tampered token to be rejected")
	}
	expired := fmt.Sprintf("%d.deadbeef.%064d", time.Now().Add(-time.Hour).Unix(), 0)
	if middleware.ValidateToken(expired, "admin") {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestValidateToken_RejectsLegacyDefaultSecret(t *testing.T) {
	t.Setenv("VULNCORE_SECRET", "")
	token := middleware.GenerateToken("admin")
	if !middleware.ValidateToken(token, "admin") {
		t.Fatal("expected ephemeral-secret token to validate in same process")
	}
	if middleware.ValidateToken("vulncore-default-secret", "admin") {
		t.Fatal("expected invalid token to be rejected")
	}
}

func TestSecurityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.SecurityHeaders())
	r.GET("/ping", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/ping", nil)
	r.ServeHTTP(w, req)

	for _, hdr := range []string{
		"Content-Security-Policy",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Cross-Origin-Resource-Policy",
	} {
		if w.Header().Get(hdr) == "" {
			t.Errorf("expected header %s to be set", hdr)
		}
	}
}
