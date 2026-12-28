package api

// Round 31: POST /api/v1/sales-bot/clients — plan Months are
// honoured (a monthly plan is not lifetime), Idempotency-Key
// replays/conflicts like POST /clients, and a disabled sales
// bot creates nothing.

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"whiteprivatedns/internal/service"
)

func r31SeedSalesBot(t *testing.T, db interface {
	SetSetting(string, any) error
}, enabled bool) {
	t.Helper()
	err := db.SetSetting(service.SalesBotSettingKey, map[string]any{
		"enabled": enabled,
		"plans": []service.SalesPlan{{
			ID: "monthly", Name: "Monthly", ProfilePlan: "gaming",
			Days: 0, Months: 1, TrafficGB: 10, Price: 100000,
			Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRound31SalesBotClientMonthsAndIdempotency(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	r31SeedSalesBot(t, db, true)

	body := `{"plan_id":"monthly","name":"r31-buyer"}`
	first := r13Call(t, mux, "/api/v1/sales-bot/clients", body, "r31-key-1")
	if first.Code != http.StatusCreated {
		t.Fatalf("create = %d (%s)", first.Code, first.Body.String())
	}
	var wire struct {
		ExpiresAt    time.Time `json:"expires_at"`
		DNSSecondary string    `json:"dns_secondary"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	// One calendar month: roughly 28-31 days out, never zero
	// (lifetime) and never absurd.
	delta := time.Until(wire.ExpiresAt)
	if wire.ExpiresAt.IsZero() || delta < 25*24*time.Hour || delta > 35*24*time.Hour {
		t.Fatalf("monthly plan expiry = %v (in %v), want ~1 month", wire.ExpiresAt, delta)
	}
	if wire.DNSSecondary != "" {
		t.Fatalf("dns_secondary = %q, want empty (single-DNS)", wire.DNSSecondary)
	}

	replay := r13Call(t, mux, "/api/v1/sales-bot/clients", body, "r31-key-1")
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay = %d (%s), want identical replay", replay.Code, replay.Body.String())
	}
	if replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay not marked Idempotency-Replayed")
	}
	if clients, _ := db.ListClients(); len(clients) != 1 {
		t.Fatalf("clients = %d, want exactly 1", len(clients))
	}

	conflict := r13Call(t, mux, "/api/v1/sales-bot/clients",
		`{"plan_id":"monthly","name":"r31-other"}`, "r31-key-1")
	if conflict.Code != http.StatusConflict {
		t.Fatalf("payload conflict = %d, want 409 (%s)", conflict.Code, conflict.Body.String())
	}
	if clients, _ := db.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after conflict = %d, want 1", len(clients))
	}
}

func TestRound31SalesBotClientDisabledBot(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	r31SeedSalesBot(t, db, false)

	w := r13Call(t, mux, "/api/v1/sales-bot/clients",
		`{"plan_id":"monthly","name":"r31-off"}`, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled bot create = %d, want 403 (%s)", w.Code, w.Body.String())
	}
	if clients, _ := db.ListClients(); len(clients) != 0 {
		t.Fatalf("disabled bot left %d clients, want 0", len(clients))
	}
}
