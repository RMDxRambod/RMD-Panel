package api

// Round 13 backend regressions (API surface):
//   - item 4: Idempotency-Key on POST /clients (v1 and v2) —
//     replay, payload conflict, pending refusal, validation
//     retry;
//   - item 9: absurd Days is a clear 400, not a wrapped expiry.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func r13Call(t *testing.T, mux *http.ServeMux, path, body, idemKey string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "wpdns_live_testkey123")
	req.Header.Set("Content-Type", "application/json")
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func TestRound13ClientsCreateIdempotentV1(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)

	body := `{"name":"r13-idem","days":30}`
	first := r13Call(t, mux, "/api/v1/clients", body, "r13-key-1")
	if first.Code != http.StatusCreated && first.Code != http.StatusOK {
		t.Fatalf("first create = %d (%s)", first.Code, first.Body.String())
	}
	replay := r13Call(t, mux, "/api/v1/clients", body, "r13-key-1")
	if replay.Code != first.Code {
		t.Fatalf("replay status = %d, want %d", replay.Code, first.Code)
	}
	if replay.Body.String() != first.Body.String() {
		t.Fatalf("replay body differs:\n%s\nvs\n%s", replay.Body.String(), first.Body.String())
	}
	if replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay not marked Idempotency-Replayed")
	}
	clients, err := db.ListClients()
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) != 1 {
		t.Fatalf("clients = %d, want exactly 1 (retry minted a second account)", len(clients))
	}

	// Same key, different payload: 409, nothing created.
	conflict := r13Call(t, mux, "/api/v1/clients", `{"name":"r13-other","days":30}`, "r13-key-1")
	if conflict.Code != http.StatusConflict {
		t.Fatalf("payload conflict = %d, want 409 (%s)", conflict.Code, conflict.Body.String())
	}
	if !strings.Contains(conflict.Body.String(), "idempotency_conflict") {
		t.Fatalf("conflict body missing code: %s", conflict.Body.String())
	}
	if clients, _ := db.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after conflict = %d, want 1", len(clients))
	}

	// A validation failure drops the reservation: the corrected
	// payload with the same key executes.
	bad := r13Call(t, mux, "/api/v1/clients", `{"days":30}`, "r13-key-2")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid create = %d, want 400", bad.Code)
	}
	fixed := r13Call(t, mux, "/api/v1/clients", `{"name":"r13-fixed","days":30}`, "r13-key-2")
	if fixed.Code != http.StatusCreated && fixed.Code != http.StatusOK {
		t.Fatalf("corrected retry = %d (%s)", fixed.Code, fixed.Body.String())
	}
	if clients, _ := db.ListClients(); len(clients) != 2 {
		t.Fatalf("clients after corrected retry = %d, want 2", len(clients))
	}
}

func TestRound13ClientsCreateIdempotentV2(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)

	body := `{"display_name":"r13-v2","validity_days":30}`
	first := r13Call(t, mux, "/api/v2/clients", body, "r13-v2-key")
	if first.Code != http.StatusCreated {
		t.Fatalf("v2 create = %d (%s)", first.Code, first.Body.String())
	}
	loc := first.Header().Get("Location")
	if loc == "" {
		t.Fatal("v2 create has no Location to preserve")
	}
	replay := r13Call(t, mux, "/api/v2/clients", body, "r13-v2-key")
	if replay.Code != http.StatusCreated || replay.Body.String() != first.Body.String() {
		t.Fatalf("v2 replay = %d (%s)", replay.Code, replay.Body.String())
	}
	if replay.Header().Get("Location") != loc {
		t.Fatalf("v2 replay Location = %q, want %q", replay.Header().Get("Location"), loc)
	}
	if clients, _ := db.ListClients(); len(clients) != 1 {
		t.Fatalf("clients = %d, want exactly 1", len(clients))
	}
	conflict := r13Call(t, mux, "/api/v2/clients", `{"display_name":"r13-v2b","validity_days":30}`, "r13-v2-key")
	if conflict.Code != http.StatusConflict {
		t.Fatalf("v2 payload conflict = %d, want 409", conflict.Code)
	}
}

func TestRound13ClientsCreateAbsurdDays(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)

	for _, tc := range []struct{ path, body string }{
		{"/api/v1/clients", `{"name":"r13-days","days":100000000}`},
		{"/api/v1/clients", `{"name":"r13-days","days":-5}`},
		{"/api/v2/clients", `{"display_name":"r13-days","validity_days":100000000}`},
	} {
		w := r13Call(t, mux, tc.path, tc.body, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("POST %s %s = %d, want 400 (%s)", tc.path, tc.body, w.Code, w.Body.String())
		}
	}
	if clients, _ := db.ListClients(); len(clients) != 0 {
		t.Fatalf("absurd-days creates left %d clients, want 0", len(clients))
	}
}
