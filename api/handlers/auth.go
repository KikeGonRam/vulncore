package handlers

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/vulncore/api/middleware"
)

const (
	loginMaxFailures = 10
	loginWindow      = 1 * time.Minute
)

type failureWindow struct {
	count   int
	resetAt time.Time
}

type AuthHandler struct {
	mu       sync.Mutex
	failures map[string]*failureWindow
}

func NewAuthHandler() *AuthHandler {
	return &AuthHandler{failures: make(map[string]*failureWindow)}
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func (h *AuthHandler) isRateLimited(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	w, ok := h.failures[ip]
	if !ok {
		return false
	}
	if now.After(w.resetAt) {
		delete(h.failures, ip)
		return false
	}
	return w.count >= loginMaxFailures
}

func (h *AuthHandler) recordFailure(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if len(h.failures) > 1000 {
		for k, v := range h.failures {
			if now.After(v.resetAt) {
				delete(h.failures, k)
			}
		}
	}
	w, ok := h.failures[ip]
	if !ok || now.After(w.resetAt) {
		h.failures[ip] = &failureWindow{count: 1, resetAt: now.Add(loginWindow)}
		return
	}
	w.count++
}

func (h *AuthHandler) resetFailures(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.failures, ip)
}

type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// Login validates credentials and returns an expiring signed access token.
func (h *AuthHandler) Login(c *gin.Context) {
	ip := c.ClientIP()
	if h.isRateLimited(ip) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many failed login attempts, try again later"})
		return
	}

	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	expectedUser := os.Getenv("VULNCORE_USERNAME")
	if expectedUser == "" {
		expectedUser = "admin"
	}
	expectedPass := os.Getenv("VULNCORE_PASSWORD")
	if expectedPass == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "VULNCORE_PASSWORD not configured — set it in env or docker-compose",
		})
		return
	}

	userOK := constantTimeEqual(req.Username, expectedUser)
	passOK := constantTimeEqual(req.Password, expectedPass)
	if !userOK || !passOK {
		h.recordFailure(ip)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	h.resetFailures(ip)
	token := middleware.GenerateToken(req.Username)
	c.JSON(http.StatusOK, gin.H{
		"token":    token,
		"username": req.Username,
	})
}

// Me devuelve el usuario actual (para validar token desde el frontend).
func (h *AuthHandler) Me(c *gin.Context) {
	username := os.Getenv("VULNCORE_USERNAME")
	if username == "" {
		username = "admin"
	}
	c.JSON(http.StatusOK, gin.H{"username": username, "authenticated": true})
}