package web

import (
	"testing"
	"time"
)

// Round 48 parity: deleting a reseller must deleteWebhook at
// Telegram (exactly once, for that reseller's token) and must
// never setWebhook / re-sync the bot during deletion.
func TestRound48DeleteResellerDeletesWebhook(t *testing.T) {
	ws, fake, resellerID, cleanup := r30ResellerBot(t)
	defer cleanup()
	r, err := ws.db.GetReseller(resellerID)
	if err != nil || r == nil {
		t.Fatalf("GetReseller: %v", err)
	}
	if err := ws.deleteResellerCascade(r, time.Now().Unix()); err != nil {
		t.Fatalf("deleteResellerCascade: %v", err)
	}
	if got := fake.find("deleteWebhook", sbTestToken1); len(got) != 1 {
		t.Errorf("deleteWebhook calls = %d, want 1 (%+v)", len(got), fake.calls)
	}
	if got := fake.find("setWebhook", sbTestToken1); len(got) != 0 {
		t.Errorf("setWebhook during deletion = %d, want 0", len(got))
	}
	fresh, err := ws.db.GetReseller(resellerID)
	if err == nil && fresh != nil {
		t.Errorf("reseller still present after cascade: %+v", fresh)
	}
}

// Round 48: crypto invoice amounts ceiling-round (host parity),
// never half-to-even down (under-collect / zero).
func TestRound48GwCeil(t *testing.T) {
	cases := []struct {
		x      float64
		digits int
		want   float64
	}{
		{1.001, 2, 1.01},         // half-to-even would give 1.00
		{1.004, 2, 1.01},         // plain round-down case
		{1.00, 2, 1.00},          // exact stays exact
		{0.0000001, 6, 0.000001}, // tiny amount never zeroes
		{12.3456789, 6, 12.345679},
		{2.5, 0, 3},
	}
	for _, c := range cases {
		if got := gwCeil(c.x, c.digits); got != c.want {
			t.Errorf("gwCeil(%v, %d) = %v, want %v", c.x, c.digits, got, c.want)
		}
	}
}

// Round 48: Rialit rejects creates below 50,000 Toman, so its
// gateway test must use that minimum; others keep 1,000.
func TestRound48GatewayTestAmount(t *testing.T) {
	if got := gatewayTestAmount("rialit"); got != 50000 {
		t.Errorf("gatewayTestAmount(rialit) = %d, want 50000", got)
	}
	for _, id := range []string{"zarinpal", "residesh", "nowpayments", ""} {
		if got := gatewayTestAmount(id); got != 1000 {
			t.Errorf("gatewayTestAmount(%q) = %d, want 1000", id, got)
		}
	}
}
