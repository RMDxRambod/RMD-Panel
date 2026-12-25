package service

// Round 13 backend regressions (service surface):
//   - item 9: absurd Days on create/renew/update is a clear
//     error, never a wrapped (past) expiry;
//   - item 4: the shared idempotency runner refuses a pending
//     reservation and keeps it pending after a 5xx outcome.

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRound13ValidityDaysCap(t *testing.T) {
	svc, db, cleanup := setupClientFixture(t)
	defer cleanup()

	for _, days := range []int{MaxValidityDays + 1, 100_000_000, -1} {
		if _, err := svc.ProvisionClient(CreateClientRequest{Name: "r13", Days: days}); !errors.Is(err, ErrInvalidValidityDays) {
			t.Fatalf("ProvisionClient days=%d err = %v, want ErrInvalidValidityDays", days, err)
		}
	}
	if clients, _ := db.ListClients(); len(clients) != 0 {
		t.Fatalf("refused creates left %d clients", len(clients))
	}

	created, err := svc.ProvisionClient(CreateClientRequest{Name: "r13-ok", Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	before := created.ExpiresAt
	if err := svc.RenewClient(created.ID, 100_000_000); !errors.Is(err, ErrInvalidValidityDays) {
		t.Fatalf("RenewClient huge err = %v", err)
	}
	huge := 100_000_000
	if _, err := svc.UpdateClient(created.ID, UpdateClientRequest{DaysToAdd: &huge}); !errors.Is(err, ErrInvalidValidityDays) {
		t.Fatalf("UpdateClient huge err = %v", err)
	}
	stored, err := db.GetClient(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.ExpiresAt.Equal(before) {
		t.Fatalf("expiry moved on refused renew/update: %v -> %v", before, stored.ExpiresAt)
	}

	// The cap itself is accepted and lands ~100 years out, not
	// wrapped into the past.
	long, err := svc.ProvisionClient(CreateClientRequest{Name: "r13-long", Days: MaxValidityDays})
	if err != nil {
		t.Fatal(err)
	}
	if long.ExpiresAt.Year() < time.Now().Year()+99 {
		t.Fatalf("max-days expiry = %v, want ~100 years out", long.ExpiresAt)
	}
	// Zero stays lifetime.
	life, err := svc.ProvisionClient(CreateClientRequest{Name: "r13-life", Days: 0})
	if err != nil {
		t.Fatal(err)
	}
	if !life.ExpiresAt.IsZero() {
		t.Fatalf("lifetime expiry = %v, want zero", life.ExpiresAt)
	}
}

func TestRound13IdempotencyPendingAnd5xx(t *testing.T) {
	_, db, cleanup := setupClientFixture(t)
	defer cleanup()

	writeErr := func(w http.ResponseWriter, status int, code, message string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(code))
	}
	run := func(key string, status int, runs *int) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader(`{"name":"x"}`))
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		RunPublicIdempotent(db, w, req, "master", writeErr, func(rw http.ResponseWriter) {
			*runs++
			rw.WriteHeader(status)
			_, _ = rw.Write([]byte("done"))
		})
		return w
	}

	// A 5xx outcome may have half-executed: the reservation stays
	// pending and the retry is refused instead of re-running.
	runs := 0
	if w := run("r13-5xx", http.StatusInternalServerError, &runs); w.Code != http.StatusInternalServerError {
		t.Fatalf("first 5xx = %d", w.Code)
	}
	w := run("r13-5xx", http.StatusCreated, &runs)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "idempotency_pending") {
		t.Fatalf("retry after 5xx = %d %s, want 409 idempotency_pending", w.Code, w.Body.String())
	}
	if runs != 1 {
		t.Fatalf("operation ran %d times, want 1", runs)
	}

	// A different caller with the same key is a different
	// namespace: it executes its own operation (never replays
	// another caller's credential-bearing response).
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "r13-5xx")
	rec := httptest.NewRecorder()
	otherRuns := 0
	RunPublicIdempotent(db, rec, req, "session:other-admin", writeErr, func(rw http.ResponseWriter) {
		otherRuns++
		rw.WriteHeader(http.StatusCreated)
	})
	if rec.Code != http.StatusCreated || otherRuns != 1 {
		t.Fatalf("other caller = %d runs=%d, want its own execution", rec.Code, otherRuns)
	}
}
