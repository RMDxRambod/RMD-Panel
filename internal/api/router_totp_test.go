package api

// Round 13 item 1: POST /api/v1/api-key rotates the master key —
// the same credential change the dashboard gates behind the
// current password (always, TOTP on or off) plus the session
// owner's own TOTP, with guess lockout. The REST route used to
// consult only a TOTP predicate: with TOTP off a stolen session
// minted a durable key with no password at all, guesses were not
// locked out, and the secret checked was always the primary
// admin's. The route now delegates to the dashboard's
// requireSensitiveReauth through SetSensitiveReauthGate and
// fails closed when no gate is wired. GET only reveals the key
// and stays ungated.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIKeyRotationConsultsReauthGate(t *testing.T) {
	apiInst, _, _, cleanup := setupTestAPI(t)
	defer cleanup()

	gateCalls := 0
	var gotPassword, gotCode string
	apiInst.SetSensitiveReauthGate(func(w http.ResponseWriter, r *http.Request, password, code string) bool {
		gateCalls++
		gotPassword, gotCode = password, code
		if password != "current-pass" || code != "123456" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	})

	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	call := func(method, target, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-API-Key", "wpdns_live_testkey123")
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}

	// GET is a read: the gate must not be consulted.
	if w := call(http.MethodGet, "/api/v1/api-key", ""); w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/api-key = %d, want 200", w.Code)
	}
	if gateCalls != 0 {
		t.Fatalf("GET consulted the reauth gate %d time(s), want 0", gateCalls)
	}

	before := apiInst.settings.GetAPIKey()

	// POST with no credentials: refused, key unchanged. This is
	// the stolen-session case — even with TOTP off the dashboard
	// gate demands the current password.
	if w := call(http.MethodPost, "/api/v1/api-key", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("POST without credentials = %d, want 401", w.Code)
	}
	// Credentials in the query string are not accepted (they would
	// land in logs): the gate must see empty values.
	if w := call(http.MethodPost, "/api/v1/api-key?current_password=current-pass&code=123456", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("POST with query-string credentials = %d, want 401", w.Code)
	}
	if gotPassword != "" || gotCode != "" {
		t.Fatalf("gate saw query-string credentials %q/%q, want empty", gotPassword, gotCode)
	}
	// Wrong password with a right code: refused.
	if w := call(http.MethodPost, "/api/v1/api-key", `{"current_password":"wrong","code":"123456"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("POST with wrong password = %d, want 401", w.Code)
	}
	if after := apiInst.settings.GetAPIKey(); after != before {
		t.Fatal("a gated-out rotation must not change the key")
	}

	// Right password + right code in the body: through, rotated.
	if w := call(http.MethodPost, "/api/v1/api-key", `{"current_password":"current-pass","code":"123456"}`); w.Code != http.StatusOK {
		t.Fatalf("POST with valid reauth = %d, want 200 (%s)", w.Code, w.Body.String())
	}
	if gotPassword != "current-pass" || gotCode != "123456" {
		t.Fatalf("gate saw %q/%q, want the body credentials", gotPassword, gotCode)
	}
	if after := apiInst.settings.GetAPIKey(); after == before {
		t.Fatal("an accepted rotation must change the key")
	}
}

func TestAPIKeyRotationFailsClosedWithoutGate(t *testing.T) {
	// No gate wired (a harness that never injected the dashboard
	// reauth): rotation must fail closed, never silently proceed
	// the way the old nil TOTP predicate did.
	apiInst, _, _, cleanup := setupTestAPI(t)
	defer cleanup()

	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	before := apiInst.settings.GetAPIKey()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-key",
		strings.NewReader(`{"current_password":"current-pass","code":"123456"}`))
	req.Header.Set("X-API-Key", "wpdns_live_testkey123")
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST with no gate wired = %d, want 503 (%s)", w.Code, w.Body.String())
	}
	if after := apiInst.settings.GetAPIKey(); after != before {
		t.Fatal("rotation without a gate must not change the key")
	}
}
