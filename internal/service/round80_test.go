package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 80: refreshClientIndex bypassed the ambiguous-IP fence.
// reloadCache and RefreshClients refuse an address two eligible
// accounts claim, but the single-account refresh indexed with no
// fence, so re-filing one account overwrote ipMap over the other
// live owner -- last-writer-wins serving/billing the wrong
// tenant. The refresh now recomputes the fence for its own IPs:
// a duplicated address serves nobody until the duplicate goes.
func TestRound80RefreshClientIndexKeepsAmbiguousIPFence(t *testing.T) {
	svc, db, cleanup := setupClientFixture(t)
	defer cleanup()

	seed := func(id, ip string, enabled bool) database.Client {
		c := database.Client{
			ID: id, UUID: database.GenerateUUID(), Name: id,
			Token: "tok-" + id, AllowedIPs: []string{ip},
			Enabled: enabled, CreatedAt: time.Now(),
			RegisterSecret: "fixturesecret-" + id,
		}
		if err := db.SaveClient(c); err != nil {
			t.Fatalf("SaveClient(%s): %v", id, err)
		}
		return c
	}
	a := seed("a80", "203.0.113.20", true)
	b := seed("b80", "203.0.113.21", true)
	seed("c80", "203.0.113.22", false) // disabled owner must not fence
	d := seed("d80", "203.0.113.23", true)
	svc.reloadCache()

	if got := indexedIP(t, svc, "203.0.113.20"); got != "a80" {
		t.Fatalf("seeded address maps to %q, want a80", got)
	}

	// B re-files claiming A's address: the fence deletes the
	// entry instead of handing it to B (or leaving it with A).
	b.AllowedIPs = []string{"203.0.113.20"}
	svc.refreshClientIndex(&b)
	if got := indexedIP(t, svc, "203.0.113.20"); got != "" {
		t.Errorf("ambiguous address maps to %q after refresh, want nobody", got)
	}
	if got := indexedIP(t, svc, "203.0.113.21"); got != "" {
		t.Errorf("B's old address still maps to %q", got)
	}

	// A re-filing itself does not win the address back while B
	// still claims it.
	svc.refreshClientIndex(&a)
	if got := indexedIP(t, svc, "203.0.113.20"); got != "" {
		t.Errorf("ambiguous address maps to %q after owner refresh, want nobody", got)
	}

	// Once B moves off, A's next refresh claims it again.
	b.AllowedIPs = []string{"203.0.113.21"}
	svc.refreshClientIndex(&b)
	svc.refreshClientIndex(&a)
	if got := indexedIP(t, svc, "203.0.113.20"); got != "a80" {
		t.Errorf("address maps to %q after duplicate removed, want a80", got)
	}
	if got := indexedIP(t, svc, "203.0.113.21"); got != "b80" {
		t.Errorf("B's address maps to %q, want b80", got)
	}

	// A disabled account claiming an address is not a live
	// owner: D takes it without a fence.
	d.AllowedIPs = []string{"203.0.113.22"}
	svc.refreshClientIndex(&d)
	if got := indexedIP(t, svc, "203.0.113.22"); got != "d80" {
		t.Errorf("address maps to %q, want d80 (disabled claimant must not fence)", got)
	}
}
