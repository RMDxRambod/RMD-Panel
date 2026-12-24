package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Disabling the subscription portal must close its routes on the
// panel listener too, not only retire the dedicated socket.
func TestPortalDisabledAnswers404Everywhere(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	client, err := ws.clients.CreateClient("Portal Off", 30, "10.0.0.9")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	ws.SetSubscriptionSettings(&database.SubscriptionSettings{})
	if err := ws.subSettings.Apply(database.SubscriptionSnapshot{
		Enabled: false, URIPath: "/sub", Title: "Off",
	}, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/sub/" + client.Token, ""},
		{http.MethodGet, "/api/sub/" + client.Token, ""},
		{http.MethodPost, "/ip/" + client.Token,
			`{"secret":"` + client.RegisterSecret + `"}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path,
			strings.NewReader(tc.body))
		req.RemoteAddr = "198.51.100.70:12345"
		w := httptest.NewRecorder()
		ws.buildAdminHandler().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404 with portal disabled",
				tc.method, tc.path, w.Code)
		}
	}
}

// The register-IP response must not carry the operator's private
// note (or the write secret) back to the subscriber.
func TestRegisterIPResponseHidesNote(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	client, err := ws.clients.CreateClient("Note Holder", 30, "10.0.0.10")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	note := "private-operator-note-1030"
	if _, err := ws.clients.UpdateClient(client.ID,
		service.UpdateClientRequest{Note: &note}); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/ip/"+client.Token,
		strings.NewReader(`{"secret":"`+client.RegisterSecret+
			`","ip":"203.0.113.77"}`))
	req.RemoteAddr = "198.51.100.71:12345"
	w := httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("register = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), note) {
		t.Error("register response leaked the operator note")
	}
	if strings.Contains(w.Body.String(), client.RegisterSecret) {
		t.Error("register response echoed the register secret")
	}
}
