package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/publicapi"
)

// Round 3 (7): GET /api-key never returns the master key, and a
// read-only scoped key gets client secrets redacted while the
// master key keeps the full record.
func TestAPIKeyGetMaskedAndReadScopeRedaction(t *testing.T) {
	apiInst, db, settings, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	get := func(path, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	w := get("/api/v1/api-key", settings.APIKey)
	if w.Code != http.StatusOK {
		t.Fatalf("GET api-key = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), settings.APIKey) {
		t.Fatalf("GET /api-key leaked the master key: %s", w.Body.String())
	}
	// Client with secrets + a read-only scoped key.
	if err := db.SaveClient(database.Client{
		ID: "c1", Name: "Sub", Token: "secret-token-xyz", Enabled: true,
		ProfilePlan: "gaming", RegisterSecret: "reg-secret-xyz",
		UUID: "uuid-secret-xyz", Note: "private-note-xyz",
	}); err != nil {
		t.Fatal(err)
	}
	raw := publicapi.GenerateKey()
	if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Keys = append(st.Keys, database.PublicAPIKey{
			ID: "k1", Name: "reader", Prefix: publicapi.KeyDisplayPrefix(raw),
			Hash: publicapi.HashKey(raw), Scopes: []string{publicapi.ScopeRead},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w = get("/api/v1/clients/c1", raw)
	if w.Code != http.StatusOK {
		t.Fatalf("read key client = %d %s", w.Code, w.Body.String())
	}
	for _, secret := range []string{"secret-token-xyz", "reg-secret-xyz", "uuid-secret-xyz", "private-note-xyz"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("read-scope key leaked %q: %s", secret, w.Body.String())
		}
	}
	w = get("/api/v1/clients/c1", settings.APIKey)
	if !strings.Contains(w.Body.String(), "secret-token-xyz") {
		t.Fatalf("master key lost full client record: %s", w.Body.String())
	}
}
