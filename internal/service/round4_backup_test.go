package service

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 4: absent allowlisted setting in archive deletes current
// value; referential validation and version compare.
func TestRound4BackupAbsentSettingAndRefs(t *testing.T) {
	src := testDB(t)
	archive, err := BuildBackupArchive(src, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	dst := testDB(t)
	if err := dst.SetSetting("payg_settings", map[string]any{"sell_mode": "dns"}); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreBackupArchive(dst, archive, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := dst.GetSettingRaw("payg_settings"); ok {
		t.Fatal("absent setting survived restore")
	}
	if !versionNewer("1.0.46", "1.0.45") || versionNewer("1.0.45", "1.0.45") || versionNewer("v1.0.44", "1.0.45") {
		t.Fatal("versionNewer wrong")
	}
	bad := &backupPayload{
		Resellers:       []database.Reseller{{ID: "r1", Username: "u1"}},
		ResellerWallets: []database.ResellerWallet{{ResellerID: "ghost", BillingMode: database.BillingPayg}},
	}
	if err := validateMasterRefs(bad, masterPresence{resellers: true, wallets: true}, masterFallback{}); err == nil {
		t.Fatal("wallet referencing unknown reseller accepted")
	}
	bad2 := &backupPayload{
		Gateways:     []database.Gateway{{ID: "g1"}},
		LogicalNodes: []database.LogicalNode{{ID: "n1", GatewayID: "ghost"}},
	}
	if err := validateMasterRefs(bad2, masterPresence{gateways: true, nodes: true}, masterFallback{}); err == nil {
		t.Fatal("node referencing unknown gateway accepted")
	}
}
