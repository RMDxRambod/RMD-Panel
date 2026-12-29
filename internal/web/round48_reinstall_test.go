package web

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// Round 48: a reinstall requested while the node is offline
// waits in a bounded 24h queue; the execution window starts
// at first heartbeat delivery, re-delivery never extends
// it, and a request older than the queue bound is expired
// and never delivered.
func TestRound48ReinstallOfflineQueueDeliveryWindow(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	gw, cred := reinstallApprovedGateway(t, ws, h, pub, admin, "", "offline-node")

	request := func() {
		t.Helper()
		w := mtReq(t, h, http.MethodPost,
			"/api/nodes/gateways/"+gw.ID+"/action",
			`{"action":"reinstall","new_token":false}`, admin)
		if w.Code != http.StatusOK {
			t.Fatalf("reinstall request: %d %s", w.Code, w.Body.String())
		}
	}
	heartbeat := func() map[string]any {
		t.Helper()
		hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-offline-node"}`, gw.ID)
		w := mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, cred)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
		d, _ := decodeBody(t, w)["reinstall"].(map[string]any)
		return d
	}
	backdate := func(age int64) {
		t.Helper()
		stored, err := ws.db.GetGateway(gw.ID)
		if err != nil || stored == nil {
			t.Fatalf("reload: %v", err)
		}
		stored.ReinstallRequestedAt -= age
		stored.ReinstallUpdatedAt = stored.ReinstallRequestedAt
		stored.ReinstallExpiresAt = stored.ReinstallRequestedAt + reinstallQueueTTLSeconds
		if err := ws.db.SaveGateway(*stored); err != nil {
			t.Fatal(err)
		}
	}

	request()
	backdate(2 * 3600) // node offline two hours
	before := time.Now().Unix()
	d := heartbeat()
	if d == nil {
		t.Fatal("queued request not delivered after 2h offline")
	}
	exp := int64(d["expires_at"].(float64))
	if exp < before+reinstallRequestTTLSeconds-5 ||
		exp > before+reinstallRequestTTLSeconds+5 {
		t.Fatalf("directive expiry %d not delivery+window (before %d)", exp, before)
	}
	// Re-delivery never extends the window.
	d2 := heartbeat()
	if d2 == nil || int64(d2["expires_at"].(float64)) != exp {
		t.Fatalf("re-delivery extended window: %v -> %v", exp, d2)
	}

	// Past the queue bound: expired, never delivered, and a
	// fresh request may replace it.
	stored, _ := ws.db.GetGateway(gw.ID)
	stored.ReinstallState = "pending"
	stored.ReinstallUpdatedAt = stored.ReinstallRequestedAt
	stored.ReinstallExpiresAt = stored.ReinstallRequestedAt + reinstallQueueTTLSeconds
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	backdate(reinstallQueueTTLSeconds) // total age > 24h
	stored, _ = ws.db.GetGateway(gw.ID)
	if got := reinstallDerivedState(stored, time.Now().Unix()); got != "expired" {
		t.Fatalf("queue-expired state %q", got)
	}
	if d := heartbeat(); d != nil {
		t.Fatalf("queue-expired request delivered: %v", d)
	}
	request() // replacement allowed
}
