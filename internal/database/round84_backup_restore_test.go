package database

import (
	"encoding/json"
	"testing"
)

// Round 84: panel products gained calendar-month terms
// (duration_months) and per-user-month pricing
// (price_per_user_month). A months-only manual product has
// duration_days 0 and must survive backup restore; products the
// save gate (validatePanelProducts) rejects must stay rejected.
func TestRound84BackupRestoreMonthlyPanelProducts(t *testing.T) {
	valid := map[string]string{
		"months-only fixed price":              `{"panel_products":[{"id":"m1","billing_mode":"manual","enabled":true,"duration_days":0,"duration_months":3,"max_users":10,"price":90000}]}`,
		"per-user-month derived price stored":  `{"panel_products":[{"id":"m2","billing_mode":"manual","enabled":true,"duration_days":0,"duration_months":2,"max_users":10,"price":60000,"price_per_user_month":3000}]}`,
		"per-user-month price not yet derived": `{"panel_products":[{"id":"m3","billing_mode":"manual","enabled":true,"duration_months":1,"max_users":5,"price_per_user_month":2000}]}`,
		"days plus months":                     `{"panel_products":[{"id":"m4","billing_mode":"manual","enabled":true,"duration_days":15,"duration_months":1,"price":50000}]}`,
		"legacy days-only manual":              `{"panel_products":[{"id":"m5","billing_mode":"manual","enabled":true,"duration_days":30,"price":50000}]}`,
		"payg unchanged":                       `{"panel_products":[{"id":"p1","billing_mode":"payg","enabled":true,"duration_days":0,"max_users":0}]}`,
	}
	for name, raw := range valid {
		if err := ValidateBackupSetting("payg_settings", json.RawMessage(raw)); err != nil {
			t.Errorf("%s: valid product rejected: %v", name, err)
		}
	}

	invalid := map[string]string{
		"manual no duration at all":        `{"panel_products":[{"id":"x","billing_mode":"manual","price":50000}]}`,
		"months-only no price":             `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":3}]}`,
		"per-user-month no user cap":       `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":1,"max_users":0,"price_per_user_month":1000}]}`,
		"per-user-month no months":         `{"panel_products":[{"id":"x","billing_mode":"manual","duration_days":30,"max_users":5,"price_per_user_month":1000}]}`,
		"per-user-month price disagrees":   `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":2,"max_users":10,"price":999,"price_per_user_month":3000}]}`,
		"per-user-month overflow total":    `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":1,"max_users":1000000,"price_per_user_month":1000000000000}]}`,
		"months over cap":                  `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":121,"price":50000}]}`,
		"negative months":                  `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":-1,"duration_days":30,"price":50000}]}`,
		"negative per-user-month":          `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":1,"max_users":5,"price":50000,"price_per_user_month":-1}]}`,
		"payg with per-user-month":         `{"panel_products":[{"id":"x","billing_mode":"payg","price_per_user_month":1000}]}`,
		"payg with fixed price":            `{"panel_products":[{"id":"x","billing_mode":"payg","price":1000}]}`,
		"manual price over cap":            `{"panel_products":[{"id":"x","billing_mode":"manual","duration_months":1,"price":1000000000001}]}`,
		"unknown billing mode with months": `{"panel_products":[{"id":"x","billing_mode":"bogus","duration_months":1,"price":50000}]}`,
	}
	for name, raw := range invalid {
		if err := ValidateBackupSetting("payg_settings", json.RawMessage(raw)); err == nil {
			t.Errorf("%s: invalid product accepted", name)
		}
	}
}
