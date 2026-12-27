package web

import "testing"

// backup_restore applies the coupon_save / save_shop rules:
// invalid coupons and shop configs are rejected whole (nothing
// half-restored), and a gift coupon is normalised to a capped,
// one-per-user code instead of an unlimited money mint.
func TestBackupRestoreValidatesCouponsAndShop(t *testing.T) {
	h := newShopHarness(t)
	restore := func(data map[string]any) error {
		data["format"] = "RMD-SALES-BACKUP-1"
		data["confirm"] = true
		_, err := panelDo(t, h.ws, "backup_restore", data)
		return err
	}
	// Baseline state that must survive every refused restore.
	if err := restore(map[string]any{
		"shop":    map[string]any{"campaign_percent": 10, "extra_admins": []int64{999, 999}},
		"coupons": []map[string]any{{"code": "keep10", "kind": "percent", "value": 10, "enabled": true}},
	}); err != nil {
		t.Fatalf("valid restore: %v", err)
	}
	st := h.ws.loadSalesBotState()
	if st.Shop.CampaignPercent != 10 || len(st.Shop.ExtraAdmins) != 1 ||
		st.Coupons["KEEP10"] == nil {
		t.Fatalf("valid restore not applied/normalised: shop=%+v coupons=%v",
			st.Shop, st.Coupons)
	}

	bad := []map[string]any{
		// Unknown kind / bad values (coupon_save rejects these).
		{"coupons": []map[string]any{{"code": "BADKIND", "kind": "bogus", "value": 10, "enabled": true}}},
		{"coupons": []map[string]any{{"code": "TOOBIG", "kind": "percent", "value": 101, "enabled": true}}},
		{"coupons": []map[string]any{{"code": "NEGVAL", "kind": "fixed", "value": -5, "enabled": true}}},
		{"coupons": []map[string]any{{"code": "x", "kind": "fixed", "value": 5, "enabled": true}}},
		{"coupons": []map[string]any{
			{"code": "DUP10", "kind": "percent", "value": 10, "enabled": true},
			{"code": "dup10", "kind": "percent", "value": 20, "enabled": true},
		}},
		// Shop percents / extra_admins (save_shop rules).
		{"shop": map[string]any{"campaign_percent": 101}},
		{"shop": map[string]any{"first_buy_percent": -1}},
		{"shop": map[string]any{"extra_admins": []int64{0}}},
		{"shop": map[string]any{"extra_admins": []int64{-42}}},
		// One bad part poisons the whole restore, even with a
		// valid shop riding along.
		{
			"shop":    map[string]any{"campaign_percent": 55},
			"coupons": []map[string]any{{"code": "BADKIND", "kind": "bogus", "value": 10, "enabled": true}},
		},
	}
	for i, data := range bad {
		if err := restore(data); err == nil {
			t.Fatalf("bad restore %d accepted: %v", i, data)
		}
		st := h.ws.loadSalesBotState()
		if st.Shop.CampaignPercent != 10 || len(st.Coupons) != 1 ||
			st.Coupons["KEEP10"] == nil {
			t.Fatalf("bad restore %d half-applied: shop=%+v coupons=%v",
				i, st.Shop, st.Coupons)
		}
	}

	// Gift coupon: unlimited in the backup, capped on restore.
	if err := restore(map[string]any{
		"coupons": []map[string]any{{
			"code": "giftfree", "kind": "gift", "value": 50000,
			"max_uses": 0, "per_user_limit": 0, "enabled": true,
		}},
	}); err != nil {
		t.Fatalf("gift restore: %v", err)
	}
	gift := h.ws.loadSalesBotState().Coupons["GIFTFREE"]
	if gift == nil || gift.MaxUses < 1 || gift.PerUserLimit != 1 {
		t.Fatalf("gift coupon not capped on restore: %+v", gift)
	}
}
