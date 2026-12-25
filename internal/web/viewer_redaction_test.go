package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// loopbackGet is authedGet from 127.0.0.1, which the REST bind gate
// requires when the API is bound to localhost.
func loopbackGet(t *testing.T, h http.Handler, path, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:5555"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// A viewer is read-only, but the client record it could read carried
// every subscriber's portal token, register secret, UUID and the
// operator's private note — enough to impersonate each subscriber.
// Dashboard and REST v1/v2 must all redact those four fields for a
// viewer session, while admin/operator/master-key keep the full record
// they need to run subscribers. The backup-bot settings record is
// admin-only outright.
func TestViewerClientRedactionAndBackupBotAdminOnly(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	w := postJSON(t, h, "/api/clients/add",
		`{"name":"victim","days":30,"profile_plan":"gaming","note":"operator-private-note-xyz"}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("create client = %d %s", w.Code, w.Body.String())
	}
	created := decodeBody(t, w)
	id, _ := created["id"].(string)
	secrets := map[string]string{}
	for _, field := range []string{"token", "register_secret", "uuid", "note"} {
		v, _ := created[field].(string)
		if v == "" {
			t.Fatalf("created client has empty %s: %v", field, created)
		}
		secrets[field] = v
	}

	for _, acct := range []struct{ user, pass, role string }{
		{"op2", "Zx7-quiet-lantern-op2", "operator"},
		{"view2", "Zx7-quiet-lantern-view2", "viewer"},
	} {
		body := `{"username":"` + acct.user + `","password":"` + acct.pass + `","role":"` + acct.role + `","current_password":"` + testAdminPassword + `"}`
		if w := postJSON(t, h, "/api/admins", body, tok); w.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", acct.role, w.Code, w.Body.String())
		}
	}
	opTok, _ := decodeBody(t, login(t, h, "op2", "Zx7-quiet-lantern-op2"))["token"].(string)
	viewTok, _ := decodeBody(t, login(t, h, "view2", "Zx7-quiet-lantern-view2"))["token"].(string)
	if opTok == "" || viewTok == "" {
		t.Fatal("operator/viewer login failed")
	}

	assertRedacted := func(path string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("viewer GET %s = %d %s", path, w.Code, w.Body.String())
		}
		body := w.Body.String()
		for field, v := range secrets {
			if strings.Contains(body, v) {
				t.Errorf("viewer GET %s leaks %s", path, field)
			}
		}
		if !strings.Contains(body, "victim") {
			t.Errorf("viewer GET %s lost the display fields: %s", path, body)
		}
	}
	assertFull := func(who, path string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("%s GET %s = %d %s", who, path, w.Code, w.Body.String())
		}
		body := w.Body.String()
		for field, v := range secrets {
			// The v2 DTO carries no UUID by design.
			if strings.HasPrefix(path, "/api/v2/") && field == "uuid" {
				continue
			}
			if !strings.Contains(body, v) {
				t.Errorf("%s GET %s lost %s", who, path, field)
			}
		}
	}

	paths := []string{
		"/api/clients", "/api/clients/" + id, // dashboard
		"/api/v1/clients", "/api/v1/clients/" + id, // REST v1
		"/api/v2/clients", "/api/v2/clients/" + id, // REST v2
	}
	for _, path := range paths {
		assertRedacted(path, loopbackGet(t, h, path, viewTok))
		assertFull("operator", path, loopbackGet(t, h, path, opTok))
		assertFull("admin", path, loopbackGet(t, h, path, tok))
	}

	// The master API key keeps the full record (integrations depend on it).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+id, nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-API-Key", ws.settings.GetAPIKey())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertFull("master key", "/api/v1/clients/"+id, rec)

	// Backup-bot settings (masked token, recipient, schedule) and the
	// send action are admin-only for both non-admin roles.
	for _, who := range []struct{ name, token string }{
		{"viewer", viewTok}, {"operator", opTok},
	} {
		if w := loopbackGet(t, h, "/api/settings/backup-bot", who.token); w.Code != http.StatusForbidden {
			t.Errorf("%s GET backup-bot = %d, want 403", who.name, w.Code)
		}
		if w := postJSON(t, h, "/api/settings/backup-bot/send", `{}`, who.token); w.Code != http.StatusForbidden {
			t.Errorf("%s POST backup-bot/send = %d, want 403", who.name, w.Code)
		}
		if w := postJSON(t, h, "/api/settings/backup-bot", `{"enabled":false}`, who.token); w.Code != http.StatusForbidden {
			t.Errorf("%s POST backup-bot = %d, want 403", who.name, w.Code)
		}
	}
	if w := loopbackGet(t, h, "/api/settings/backup-bot", tok); w.Code != http.StatusOK {
		t.Errorf("admin GET backup-bot = %d %s, want 200", w.Code, w.Body.String())
	}
}
