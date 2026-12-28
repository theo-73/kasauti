package control

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
)

// GenerateOperatorToken creates a 256-bit random hex operator token printed once at hub startup.
func GenerateOperatorToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// VerifyOperatorToken performs a constant-time check against Authorization: Bearer <token>.
func VerifyOperatorToken(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	got := strings.TrimPrefix(auth, prefix)
	if len(got) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// RequireLocalhostAddr ensures the hub only ever listens on loopback (127.0.0.1).
func RequireLocalhostAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host != "127.0.0.1" {
		return errors.New("hub must listen on 127.0.0.1 only")
	}
	return nil
}

// RequireLocalhostHost blocks DNS-rebinding requests whose Host header is not loopback.
func RequireLocalhostHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
