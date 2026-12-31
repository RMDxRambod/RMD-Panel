package web

import "testing"

// Round 71: wallet_adjust with an idempotency_key replays
// without moving money twice — credit and debit alike — and
// the same key with different parameters conflicts.
func TestRound71WalletAdjustIdempotency(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")

	adjust := func(delta int64, key string) (map[string]any, error) {
		res, err := panelDo(t, h.ws, "wallet_adjust",
			map[string]any{"user_id": 222, "delta": delta,
				"idempotency_key": key})
		if err != nil {
			return nil, err
		}
		return res.(map[string]any), nil
	}

	if _, err := adjust(50000, "k-credit"); err != nil {
		t.Fatalf("credit: %v", err)
	}
	res, err := adjust(50000, "k-credit")
	if err != nil {
		t.Fatalf("credit replay: %v", err)
	}
	if res["replayed"] != true {
		t.Fatalf("credit replay not marked: %v", res)
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after credit replay = %d, want 50000", got)
	}

	if _, err := adjust(-20000, "k-debit"); err != nil {
		t.Fatalf("debit: %v", err)
	}
	res, err = adjust(-20000, "k-debit")
	if err != nil {
		t.Fatalf("debit replay: %v", err)
	}
	if res["replayed"] != true {
		t.Fatalf("debit replay not marked: %v", res)
	}
	if got := h.user(222).WalletBalance; got != 30000 {
		t.Fatalf("balance after debit replay = %d, want 30000", got)
	}

	// Same key, different parameters: conflict, no movement.
	if _, err := adjust(-10000, "k-debit"); err == nil {
		t.Fatal("key reuse with different delta accepted")
	}
	if got := h.user(222).WalletBalance; got != 30000 {
		t.Fatalf("balance after conflict = %d, want 30000", got)
	}

	// A new key is a new intent and moves money again.
	if _, err := adjust(-20000, "k-debit-2"); err != nil {
		t.Fatalf("second debit: %v", err)
	}
	if got := h.user(222).WalletBalance; got != 10000 {
		t.Fatalf("balance after second debit = %d, want 10000", got)
	}
}
