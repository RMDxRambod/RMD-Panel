package dns

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 61: a non-GET/POST device-link request must be refused
// before the bind moves the client's registered IP, and an
// oversized POST body gets an explicit 413, not truncation.
func TestRound61DoHMethodBeforeBind(t *testing.T) {
	h := &DoHHandler{}
	bound := false
	h.SetDeviceBinder(func(token, secret, ip string) error {
		bound = true
		return nil
	})
	req := httptest.NewRequest(http.MethodPut, "/dns-query/tok/sec", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT code = %d, want 405", rec.Code)
	}
	if bound {
		t.Fatal("device bind ran for a PUT request")
	}
}

func TestRound61DoHOversizedBody(t *testing.T) {
	h := newDoHHandler(t, &dummyAccess{})
	req := httptest.NewRequest(http.MethodPost, "/dns-query",
		strings.NewReader(strings.Repeat("A", 5000)))
	req.RemoteAddr = "127.0.0.1:51005"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized code = %d, want 413", rec.Code)
	}
}
