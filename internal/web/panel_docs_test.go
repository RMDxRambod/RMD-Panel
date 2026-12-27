package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/service"
)

// With the default localhost API bind, a remote admin can read the
// API docs through the authenticated panel twins, while the
// public docs/openapi URLs stay bind-gated and non-admin sessions
// get nothing.
func TestPanelDocsTwinsLocalBind(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	adminTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "admin", Role: roleAdmin, Primary: true})
	viewerTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "view", Role: roleViewer})

	req := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "203.0.113.9:4321" // remote, not loopback
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Public surface unchanged: bind gate still refuses remote.
	if w := req("/api/v2/docs?lang=fa", ""); w.Code != http.StatusForbidden {
		t.Fatalf("public docs remote = %d, want 403", w.Code)
	}
	if w := req("/api/v1/openapi.json", ""); w.Code != http.StatusForbidden {
		t.Fatalf("public openapi remote = %d, want 403", w.Code)
	}
	// Panel twins need an admin session.
	if w := req("/api/public-api/docs?lang=fa", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("panel docs no auth = %d, want 401", w.Code)
	}
	if w := req("/api/public-api/docs?lang=fa", viewerTok); w.Code != http.StatusForbidden {
		t.Fatalf("panel docs viewer = %d, want 403", w.Code)
	}
	w := req("/api/public-api/docs?lang=fa", adminTok)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "API عمومی") {
		t.Fatalf("panel docs admin = %d %.200s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `href="openapi.json"`) {
		t.Fatal("panel docs carry a dead relative openapi link")
	}
	w = req("/api/public-api/openapi.json", adminTok)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"openapi"`) {
		t.Fatalf("panel openapi admin = %d %.200s", w.Code, w.Body.String())
	}
}
