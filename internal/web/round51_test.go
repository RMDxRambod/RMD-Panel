package web

import (
	"testing"
	"time"
)

// Round 51: verifyInitData accepts an auth_date up to 300s in
// the future (clock skew), but the one-time-use tombstone
// expired at exchange+1h. A payload signed 300s ahead therefore
// stayed valid for ~300s AFTER its tombstone could be pruned by
// any other login, and replaying it minted a second session.
// The tombstone must outlive auth_date+maxAge (host-panel
// parity: it keeps the row for maxAge+300).
func TestRound51MiniAppTombstoneOutlivesFutureAuthDate(t *testing.T) {
	h := newShopHarness(t)
	authDate := time.Now().Unix() + 300
	init := signInitData(t, h.ws.loadSalesBot().Token, 5101,
		"skewbuyer", authDate)
	first := h.miniAPI(t, map[string]any{"action": "me", "init_data": init})
	if first["ok"] != true || first["session_token"] == "" {
		t.Fatalf("first exchange = %v", first)
	}
	st := h.ws.loadSalesBotState()
	exp, ok := st.MiniAppInitSeen[miniAppInitDataKey(init)]
	if !ok {
		t.Fatal("tombstone missing after exchange")
	}
	// The payload verifies until authDate+maxAge; the tombstone
	// must not be prunable before that instant.
	want := authDate + int64(miniAppInitDataMaxAge/time.Second)
	if exp < want {
		t.Fatalf("tombstone expires %d, payload valid until %d: "+
			"replay window of %ds", exp, want, want-exp)
	}
}
