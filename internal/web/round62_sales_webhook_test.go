package web

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 62: a lifetime-plan renewal under a reseller panel with a
// purchased duration set ExpiresAt=zero unclamped (timed renewals
// clamped since round 54), so the buyer outlived the panel
// forever. A legacy lifetime/over-cap client renewing a timed
// plan kept its expiry through the nil (leave-unchanged) path.
func TestRound62ClampRenewalExpiry(t *testing.T) {
	capAt := int64(2_000_000_000)
	zero := time.Time{}
	if got := clampRenewalExpiry(&zero, capAt-1000, capAt); got == nil || got.Unix() != capAt {
		t.Fatalf("lifetime renewal under cap = %v, want cap %d", got, capAt)
	}
	over := time.Unix(capAt+1000, 0)
	if got := clampRenewalExpiry(&over, capAt-1000, capAt); got == nil || got.Unix() != capAt {
		t.Fatalf("over-cap renewal = %v, want cap %d", got, capAt)
	}
	under := time.Unix(capAt-1000, 0)
	if got := clampRenewalExpiry(&under, capAt-2000, capAt); got == nil || got.Unix() != capAt-1000 {
		t.Fatalf("under-cap renewal = %v, want unchanged", got)
	}
	// Nil (leave unchanged): legacy lifetime and over-cap
	// clients clamp; an in-cap client stays untouched.
	if got := clampRenewalExpiry(nil, 0, capAt); got == nil || got.Unix() != capAt {
		t.Fatalf("legacy lifetime nil-path = %v, want cap %d", got, capAt)
	}
	if got := clampRenewalExpiry(nil, capAt+1000, capAt); got == nil || got.Unix() != capAt {
		t.Fatalf("over-cap nil-path = %v, want cap %d", got, capAt)
	}
	if got := clampRenewalExpiry(nil, capAt-1000, capAt); got != nil {
		t.Fatalf("in-cap nil-path = %v, want nil", got)
	}
	// No cap (master scope / lifetime panel): lifetime stays.
	if got := clampRenewalExpiry(&zero, 0, 0); got == nil || !got.IsZero() {
		t.Fatalf("uncapped lifetime = %v, want zero", got)
	}
	if got := clampRenewalExpiry(nil, 0, 0); got != nil {
		t.Fatalf("uncapped nil-path = %v, want nil", got)
	}
}

// Round 62: delivery re-validates the stored webhook URL. A
// legacy/restored record pointing plain HTTP at a LAN address
// (or an obfuscated loopback) used to be dialed unpinned -- a
// stored-record SSRF triggerable by a scoped webhooks:write key
// through test/enable, since create/update validation never ran
// on the stored record.
func TestRound62StoredWebhookURLRevalidatedAtDelivery(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	oldDo := webhookHTTPDo
	calls := 0
	webhookHTTPDo = func(ctx context.Context, req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	defer func() { webhookHTTPDo = oldDo }()
	for _, raw := range []string{
		"http://192.168.1.1/admin",
		"http://10.0.0.5:8080/hook",
		"http://2130706433/hook",
		"https://192.168.1.1/hook",
		"ftp://example.com/hook",
	} {
		wh := database.PublicWebhook{ID: "wh-r62", URL: raw, Secret: "test-secret"}
		delivery := ws.deliverWebhook(wh, "ping", map[string]any{"message": "test"})
		if delivery.Success {
			t.Fatalf("stored webhook %s delivered, want refused", raw)
		}
	}
	if calls != 0 {
		t.Fatalf("outbound calls = %d, want 0 for refused stored URLs", calls)
	}
	// The legitimate lanes still deliver: loopback HTTP (the
	// operator's own bot) and public HTTPS.
	for _, raw := range []string{
		"http://127.0.0.1:9999/hook",
		"https://hooks.example.com/hook",
	} {
		wh := database.PublicWebhook{ID: "wh-r62-ok", URL: raw, Secret: "test-secret"}
		delivery := ws.deliverWebhook(wh, "ping", map[string]any{"message": "test"})
		if !delivery.Success {
			t.Fatalf("webhook %s refused: %+v", raw, delivery)
		}
	}
	if calls != 2 {
		t.Fatalf("outbound calls = %d, want 2 legitimate deliveries", calls)
	}
}
