package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/service"
)

func portalReq(t *testing.T, h http.Handler, method, path, body, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// The panel portal had no rate limit at all: the register secret could
// be guessed at full speed. Failures now spend a per-source(/64) +
// per-source/token budget; successes spend nothing.
func TestPanelPortalFailureRateLimit(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	w := postJSON(t, h, "/api/clients/add", `{"name":"rl","days":30,"profile_plan":"gaming"}`, tok)
	created := decodeBody(t, w)
	token, _ := created["token"].(string)
	secret, _ := created["register_secret"].(string)
	if token == "" || secret == "" {
		t.Fatalf("created client missing token/secret: %v", created)
	}
	good := fmt.Sprintf(`{"secret":%q,"ip":"198.51.100.9"}`, secret)
	bad := `{"secret":"wrong-secret","ip":"198.51.100.9"}`

	// Successes never spend budget: far more good registrations than
	// the failure cap, all from one address, all succeed.
	for i := 0; i < service.PortalMaxFailuresPerToken+5; i++ {
		if w := portalReq(t, h, http.MethodPost, "/ip/"+token, good, "203.0.113.8:5555"); w.Code != http.StatusOK {
			t.Fatalf("good register %d = %d %s", i, w.Code, w.Body.String())
		}
	}

	// Wrong secrets: cap failures answer 401, the next attempt — even
	// with the right secret — is 429 from that source.
	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		if w := portalReq(t, h, http.MethodPost, "/ip/"+token, bad, "203.0.113.7:5555"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong secret %d = %d, want 401", i, w.Code)
		}
	}
	w = portalReq(t, h, http.MethodPost, "/ip/"+token, good, "203.0.113.7:5555")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt past cap = %d %s, want 429", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	// The subscriber themselves, from another address, is unaffected:
	// knowing the token does not let an attacker lock them out.
	if w := portalReq(t, h, http.MethodPost, "/ip/"+token, good, "203.0.113.9:5555"); w.Code != http.StatusOK {
		t.Fatalf("good register from other IP = %d %s", w.Code, w.Body.String())
	}
	// A successful read (token only) does not refund the register budget.
	if w := portalReq(t, h, http.MethodGet, "/api/sub/"+token, "", "203.0.113.7:5555"); w.Code != http.StatusOK {
		t.Fatalf("portal read = %d %s", w.Code, w.Body.String())
	}
	if w := portalReq(t, h, http.MethodPost, "/ip/"+token, good, "203.0.113.7:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("register after read success = %d, want still 429", w.Code)
	}

	// IPv6 rotation inside one /64 shares one bucket.
	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		addr := fmt.Sprintf("[2001:db8:1:2::%x]:5555", i+1)
		if w := portalReq(t, h, http.MethodPost, "/ip/"+token, bad, addr); w.Code != http.StatusUnauthorized {
			t.Fatalf("v6 wrong secret %d = %d, want 401", i, w.Code)
		}
	}
	if w := portalReq(t, h, http.MethodPost, "/ip/"+token, good, "[2001:db8:1:2:ffff::1]:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64 past cap = %d, want 429", w.Code)
	}
	if w := portalReq(t, h, http.MethodPost, "/ip/"+token, good, "[2001:db8:1:3::1]:5555"); w.Code != http.StatusOK {
		t.Fatalf("different /64 = %d %s, want 200", w.Code, w.Body.String())
	}

	// Unknown-token reads are failures too.
	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		if w := portalReq(t, h, http.MethodGet, "/api/sub/guessed-token", "", "203.0.113.20:5555"); w.Code != http.StatusNotFound {
			t.Fatalf("guessed token read %d = %d, want 404", i, w.Code)
		}
	}
	if w := portalReq(t, h, http.MethodGet, "/api/sub/guessed-token", "", "203.0.113.20:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("guessed token past cap = %d, want 429", w.Code)
	}
	if w := portalReq(t, h, http.MethodGet, "/sub/guessed-token", "", "203.0.113.20:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("guessed token page past cap = %d, want 429", w.Code)
	}
}
