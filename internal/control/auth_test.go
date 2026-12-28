package control

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthTokenAndLocalhostGuards(t *testing.T) {
	tok, err := GenerateOperatorToken()
	if err != nil || len(tok) != 64 {
		t.Fatalf("GenerateOperatorToken = (%d chars, %v)", len(tok), err)
	}
	req := httptest.NewRequest(http.MethodPost, "/stop", nil)
	if VerifyOperatorToken(req, tok) {
		t.Fatal("missing Authorization header should fail")
	}
	req.Header.Set("Authorization", "Bearer wrong")
	if VerifyOperatorToken(req, tok) {
		t.Fatal("wrong token should fail")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if !VerifyOperatorToken(req, tok) {
		t.Fatal("valid token should pass")
	}

	if err := RequireLocalhostAddr("0.0.0.0:8080"); err == nil {
		t.Fatal("0.0.0.0 should be rejected")
	}
	if err := RequireLocalhostAddr("127.0.0.1:0"); err != nil {
		t.Fatalf("127.0.0.1:0 should pass: %v", err)
	}

	guarded := RequireLocalhostHost(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, tc := range []struct {
		host string
		want int
	}{
		{"127.0.0.1:8080", http.StatusOK},
		{"localhost:8080", http.StatusOK},
		{"localhost", http.StatusOK},
		{"evil.example:8080", http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = tc.host
		rr := httptest.NewRecorder()
		guarded.ServeHTTP(rr, r)
		if rr.Code != tc.want {
			t.Fatalf("Host %q = %d, want %d", tc.host, rr.Code, tc.want)
		}
	}
}
