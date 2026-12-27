package middleware

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const tokenTTL = 24 * time.Hour

var (
	ephemeralSecretOnce sync.Once
	ephemeralSecret     string
)

func signingSecret() string {
	if secret := os.Getenv("VULNCORE_SECRET"); secret != "" {
		return secret
	}
	ephemeralSecretOnce.Do(func() {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("failed to generate random signing secret: %v", err)
		}
		ephemeralSecret = hex.EncodeToString(buf)
		log.Println("[auth] WARNING: VULNCORE_SECRET is not set; using an ephemeral random secret (tokens expire on restart)")
	})
	return ephemeralSecret
}

func computeMAC(payload, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// GenerateToken creates an expiring HMAC-SHA256 signed token bound to username.
// Format: <unix_exp>.<nonce_hex>.<signature_hex>
func GenerateToken(username string) string {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		log.Fatalf("failed to generate token nonce: %v", err)
	}
	exp := time.Now().Add(tokenTTL).Unix()
	nonce := hex.EncodeToString(nonceBytes)
	payload := fmt.Sprintf("%s.%d.%s", username, exp, nonce)
	sig := computeMAC(payload, signingSecret())
	return fmt.Sprintf("%d.%s.%s", exp, nonce, sig)
}

// TokenFromCredentials generates an expiring signed token for username.
func TokenFromCredentials(username string) string {
	return GenerateToken(username)
}

// ValidateToken verifies token structure, expiration, and HMAC signature in constant time.
func ValidateToken(token, username string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return false
	}
	if len(parts[1]) == 0 || len(parts[2]) != sha256.Size*2 {
		return false
	}
	payload := fmt.Sprintf("%s.%s.%s", username, parts[0], parts[1])
	expected := computeMAC(payload, signingSecret())
	return hmac.Equal([]byte(parts[2]), []byte(expected))
}

// SecurityHeaders attaches baseline HTTP security headers to all responses.
func SecurityHeaders() gin.HandlerFunc {
	const csp = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; " +
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; " +
		"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
	return func(c *gin.Context) {
		c.Header("Content-Security-Policy", csp)
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Cross-Origin-Resource-Policy", "same-origin")
		c.Header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		c.Next()
	}
}

// RequireAuth protects all /api/* routes except login and health.
func RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if path == "/api/auth/login" || path == "/api/health" {
			c.Next()
			return
		}

		auth := c.GetHeader("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Missing or invalid Authorization header",
			})
			return
		}

		token := strings.TrimPrefix(auth, "Bearer ")
		username := os.Getenv("VULNCORE_USERNAME")
		if username == "" {
			username = "admin"
		}

		if !ValidateToken(token, username) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid or expired token",
			})
			return
		}

		c.Next()
	}
}