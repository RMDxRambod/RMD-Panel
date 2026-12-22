package service

import (
	"path/filepath"
	"strings"
	"testing"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
)

func testDB(t *testing.T) *database.DB {
	t.Helper()
	dir := t.TempDir()
	cipher, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "k.key"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(dir, "t.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Backup round-trip: subscribers (with profile), brand and bot settings
// restore onto a fresh install; the archive text carries no token, and a
// wrong passphrase changes nothing.
func TestBackupRoundTrip(t *testing.T) {
	src := testDB(t)
	// Legacy social record: restore migrates it to gaming and strips
	// the social custom policy.
	client := database.Client{
		ID: "c1", Name: "Sub", Token: "secret-token-123", Enabled: true,
		ProfilePlan: "social", RegisterSecret: "reg-secret-456",
		CustomPolicies: []string{"enable_steam", "enable_discord"},
	}
	if err := src.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := src.SetSetting("panel_brand", map[string]any{
		"neon_color": "#a855f7", "slogan": "Fast DNS", "language": "fa",
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SetSetting("sales_bot", map[string]any{
		"enabled": true, "token": "123456:bot-token-secret",
		"plans": []map[string]any{{"id": "p1", "name": "Social 30", "profile_plan": "social",
			"days": 30, "price": 80000, "enabled": true}},
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := BuildBackupArchive(src, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-token-123", "reg-secret-456", "bot-token-secret"} {
		if strings.Contains(string(archive), secret) {
			t.Errorf("archive plaintext leaks %q", secret)
		}
	}

	dst := testDB(t)
	if _, err := RestoreBackupArchive(dst, archive, "wrong passphrase!!"); err == nil {
		t.Fatal("wrong passphrase restored")
	}
	if clients, _ := dst.ListClients(); len(clients) != 0 {
		t.Fatal("wrong passphrase modified the destination")
	}
	result, err := RestoreBackupArchive(dst, archive, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if result.Clients != 1 || !result.RestartRequired {
		t.Errorf("result = %+v", result)
	}
	clients, err := dst.ListClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("restored clients = %v, %v", clients, err)
	}
	if clients[0].ProfilePlan != "gaming" || clients[0].Token != "secret-token-123" {
		t.Errorf("restored client = %+v, want gaming migration", clients[0])
	}
	for _, pol := range clients[0].CustomPolicies {
		if pol == "enable_discord" {
			t.Errorf("restored client kept social policy: %+v", clients[0])
		}
	}
	cfg := LoadSalesBotConfig(dst)
	if len(cfg.Plans) != 1 || cfg.Plans[0].Price != 80000 || cfg.Plans[0].ProfilePlan != "gaming" {
		t.Errorf("restored plans = %+v", cfg.Plans)
	}
	if cfg.RenewalContact != DefaultRenewalContact {
		t.Errorf("renewal contact = %q", cfg.RenewalContact)
	}
}

// Gaming-only: fresh social/combined sales plans are always rejected,
// even if a stale allowed list still names them; gaming is accepted.
func TestValidateSalesPlansAllowedOnly(t *testing.T) {
	for _, profile := range []string{"social", "combined", "pro", ""} {
		plans := []SalesPlan{{ID: "a", Name: "A", ProfilePlan: profile, Days: 30, Price: 1, Enabled: true}}
		if _, err := ValidateSalesPlans(plans, []string{"gaming", "social", "combined"}); err == nil {
			t.Errorf("fresh %q sales plan accepted", profile)
		}
	}
	plans := []SalesPlan{{ID: "a", Name: "A", ProfilePlan: "gaming", Days: 30, Price: 1, Enabled: true}}
	out, err := ValidateSalesPlans(plans, []string{"social"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].ProfilePlan != "gaming" {
		t.Errorf("validated plans = %+v", out)
	}
}

// A malformed envelope (bad nonce/salt length) is a clean error, never a
// panic inside GCM; and the sales-bot shop state (orders, linked
// subscriptions, trial claims) travels with the backup so a transfer
// does not orphan buyers.
func TestBackupMalformedEnvelopeAndSalesState(t *testing.T) {
	src := testDB(t)
	if err := src.SetSetting("sales_bot_state", map[string]any{
		"orders": map[string]any{"o1": map[string]any{"id": "o1", "status": "pending"}},
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := BuildBackupArchive(src, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	dst := testDB(t)
	for _, bad := range []string{
		`{"format":"rmd-panel-backup-v1","salt":"AA==","nonce":"AA==","ciphertext":"AA=="}`,
		`{"format":"rmd-panel-backup-v1","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AA==","ciphertext":"AA=="}`,
		`{"format":"rmd-panel-backup-v1","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"!!!"}`,
	} {
		if _, err := RestoreBackupArchive(dst, []byte(bad), "correct horse battery"); err == nil {
			t.Errorf("malformed archive restored: %s", bad)
		}
	}
	if _, err := RestoreBackupArchive(dst, archive, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := dst.GetSetting("sales_bot_state", &state); err != nil {
		t.Fatal(err)
	}
	if _, ok := state["orders"]; !ok {
		t.Errorf("sales_bot_state not restored: %v", state)
	}
}
