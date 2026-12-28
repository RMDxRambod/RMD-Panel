package web

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 8 backend fixes: traffic-cap overflow, PAYG idempotency
// scope, stamp/IP hygiene, webhook credentials, bulk fingerprint,
// deferred bot sends, canonical config hash.

func TestRound8TrafficGBOverflowSafe(t *testing.T) {
	if validTrafficGB(1e30) || validTrafficGB(math.NaN()) || validTrafficGB(math.Inf(1)) || validTrafficGB(-1) {
		t.Fatal("huge/NaN/Inf/negative GB accepted")
	}
	if !validTrafficGB(100) || !validTrafficGB(0) {
		t.Fatal("normal GB rejected")
	}
	if got := trafficGBToBytes(1e30); got != math.MaxInt64 {
		t.Fatalf("trafficGBToBytes(1e30) = %d, want saturate MaxInt64", got)
	}
	if got := trafficGBToBytes(math.NaN()); got != 0 {
		t.Fatalf("trafficGBToBytes(NaN) = %d, want 0", got)
	}
	if got := saturatingAddInt64(math.MaxInt64-5, 100); got != math.MaxInt64 {
		t.Fatalf("saturatingAdd = %d, want MaxInt64", got)
	}
}

func TestRound8WalletTxSeenScopedToReseller(t *testing.T) {
	h := newShopHarness(t)
	// Legacy row (random id, not deterministic) for reseller A.
	if err := h.ws.db.SaveResellerWalletTx(database.ResellerWalletTx{
		ID: "legacy-1", ResellerID: "res-a", Kind: "charge",
		OrderID: "shared-order", AmountMicro: 100, CreatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	seenB, err := h.ws.walletTxSeen("res-b", "shared-order", "charge")
	if err != nil || seenB {
		t.Fatalf("reseller B saw A's order: seen=%v err=%v", seenB, err)
	}
	seenA, err := h.ws.walletTxSeen("res-a", "shared-order", "charge")
	if err != nil || !seenA {
		t.Fatalf("reseller A did not see own order: seen=%v err=%v", seenA, err)
	}
}

func TestRound8WebhookCredentialsRejectedAndRedacted(t *testing.T) {
	if err := webhookURLAllowed("https://user:pass@example.com/hook"); err == nil {
		t.Fatal("userinfo webhook URL accepted")
	}
	if err := webhookURLAllowed("http://user:pass@localhost:9000/hook"); err == nil {
		t.Fatal("loopback userinfo webhook URL accepted")
	}
	wh := database.PublicWebhook{ID: "1", URL: "https://user:s3cret@example.com/hook"}
	view := webhookView(wh)
	if strings.Contains(view["url"].(string), "s3cret") || strings.Contains(view["url"].(string), "user") {
		t.Fatalf("webhook view leaks credentials: %v", view["url"])
	}
	errText := redactWebhookError(wh, "Post \"https://user:s3cret@example.com/hook\": dial fail")
	if strings.Contains(errText, "s3cret") {
		t.Fatalf("delivery error leaks credentials: %s", errText)
	}
}

func TestRound8TrafficResetStampHygiene(t *testing.T) {
	now := int64(1_800_000_000)
	// Poisoned stored stamp, node echoes it: repaired to now,
	// usage not rewound.
	c := &database.Client{TrafficManualResetAt: now + 10*365*86400, TrafficUsedBytes: 500}
	if !applyReportedTrafficReset(c, c.TrafficManualResetAt, 0, now) {
		t.Fatal("poisoned stamp not repaired")
	}
	if c.TrafficManualResetAt != now || c.TrafficUsedBytes != 500 {
		t.Fatalf("repair = stamp %d used %d, want %d/500", c.TrafficManualResetAt, c.TrafficUsedBytes, now)
	}
	// Poisoned stored, node reports the real stamp: restored.
	c2 := &database.Client{TrafficManualResetAt: now + 999999, TrafficUsedBytes: 500}
	applyReportedTrafficReset(c2, now-3600, 10, now)
	if c2.TrafficManualResetAt != now-3600 {
		t.Fatalf("real stamp not restored: %d", c2.TrafficManualResetAt)
	}
	// Future stamp beyond skew is not believed.
	c3 := &database.Client{TrafficManualResetAt: now - 100, TrafficUsedBytes: 500}
	if applyReportedTrafficReset(c3, now+100000, 0, now) || c3.TrafficUsedBytes != 500 {
		t.Fatal("far-future stamp believed")
	}
	// Believed newer stamp rewinds usage.
	c4 := &database.Client{TrafficManualResetAt: now - 100, TrafficUsedBytes: 500}
	if !applyReportedTrafficReset(c4, now, 7, now) || c4.TrafficUsedBytes != 7 {
		t.Fatal("valid reset not applied")
	}
}

func TestRound8ReportedIPsSanitized(t *testing.T) {
	got := sanitizeReportedIPs([]string{
		" 1.2.3.4 ", "1.2.3.4", "not-an-ip", "", "2001:0db8:0000::1", "5.6.7.8",
	}, 2)
	// Over-cap trims keep the newest addresses: the last
	// registered/reported address is the buyer's current one.
	if len(got) != 2 || got[0] != "2001:db8::1" || got[1] != "5.6.7.8" {
		t.Fatalf("sanitize = %v", got)
	}
	if canonicalNodeIP("evil.example.com") != "" || canonicalNodeIP("1.2.3.4") != "1.2.3.4" {
		t.Fatal("canonicalNodeIP wrong")
	}
}

func TestRound8BulkFingerprintConflict(t *testing.T) {
	h := newShopHarness(t)
	mk := func(amount int64) error {
		data, _ := json.Marshal(map[string]any{
			"mode": "bot", "amount": amount, "days": 0,
			"confirm": true, "idempotency_key": "bulk-key-1",
		})
		var err error
		h.ws.runSalesPass(context.Background(), func() {
			_, err = h.ws.salesPanelDo(context.Background(),
				salesPanelAction{Action: "bulk_users", Data: data})
		})
		return err
	}
	if err := mk(1000); err != nil {
		t.Fatalf("first bulk: %v", err)
	}
	// Same key + same params: replay, no error.
	if err := mk(1000); err != nil {
		t.Fatalf("replay same params: %v", err)
	}
	// Same key + different amount: 409.
	err := mk(2000)
	pe, ok := err.(*panelActionError)
	if !ok || pe.status != http.StatusConflict {
		t.Fatalf("different params err = %v, want 409", err)
	}
}

func TestRound8DeferredSendsFlushAfterUnlock(t *testing.T) {
	h := newShopHarness(t)
	h.fake.reset()
	inside := -1
	h.ws.runSalesPass(context.Background(), func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		_ = rt.sendHTML(4242, "hello", nil)
		inside = len(h.fake.sentTo(4242))
	})
	if inside != 0 {
		t.Fatalf("send went out under the lock: %d inside", inside)
	}
	if got := h.fake.lastTextTo(4242); !strings.Contains(got, "hello") {
		t.Fatalf("deferred send not flushed: %q", got)
	}
}

func TestRound8ConfigHashCanonicalAndValidity(t *testing.T) {
	now := time.Now().Unix()
	mk := func(expires int64, used uint64) map[string]any {
		return map[string]any{"tenants": []map[string]any{{
			"clients": []map[string]any{{
				"id": "c1", "expires_at": expires, "traffic_used_bytes": used,
			}},
		}}}
	}
	big := int64(1) << 60
	if gatewayConfigHash(mk(big, 1)) == gatewayConfigHash(mk(big+1, 1)) {
		t.Fatal("hash collided on int64 expiry differing by 1 (float64 rounding)")
	}
	if gatewayConfigHash(mk(big, 1)) != gatewayConfigHash(mk(big, 999)) {
		t.Fatal("volatile traffic_used_bytes changed the hash")
	}
	// Validity is expiry-bound, not 45s.
	if until := configValidUntil(mk(now+3600, 0), now); until != now+3600 {
		t.Fatalf("validUntil = %d, want expiry %d", until, now+3600)
	}
	if until := configValidUntil(mk(0, 0), now); until <= now+45 {
		t.Fatalf("validUntil without expiry = %d, want beyond 45s", until)
	}
}
