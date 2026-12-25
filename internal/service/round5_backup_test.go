package service

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

func craftArchive(t *testing.T, payload backupPayload, passphrase string) []byte {
	t.Helper()
	plain, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)
	block, err := aes.NewCipher(backupKey(passphrase, salt))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	env := backupEnvelope{
		Format: BackupFormat, KDF: "argon2id",
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, []byte(BackupFormat))),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const round5Pass = "correct horse battery"

// Legacy archive (no schema marker, master sections absent) must not
// delete the target's resellers/settings/bot state.
func TestRound5LegacyPartialBackupKeepsAbsentSections(t *testing.T) {
	dst := testDB(t)
	reseller := database.Reseller{
		ID: "r1", Username: "shop1", Enabled: true,
		PasswordHash: "pbkdf2-sha256$1000$c2FsdA$aGFzaA",
	}
	if err := dst.SaveReseller(reseller); err != nil {
		t.Fatal(err)
	}
	if err := dst.SetSetting("panel_brand", map[string]any{"slogan": "keep me"}); err != nil {
		t.Fatal(err)
	}
	if err := dst.SetSetting("sales_bot_state:r1", map[string]any{"users": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	archive := craftArchive(t, backupPayload{
		Clients:  []database.Client{{ID: "c1", Name: "Sub", Token: "tok1", Enabled: true}},
		Policies: []database.Policy{},
		Settings: map[string]json.RawMessage{},
	}, round5Pass)
	if _, err := RestoreBackupArchive(dst, archive, round5Pass); err != nil {
		t.Fatal(err)
	}
	if got, err := dst.GetReseller("r1"); err != nil || got == nil {
		t.Fatalf("legacy restore deleted reseller: %v %v", got, err)
	}
	var brand map[string]any
	if err := dst.GetSetting("panel_brand", &brand); err != nil || brand["slogan"] != "keep me" {
		t.Fatalf("legacy restore deleted absent setting: %v %v", brand, err)
	}
	if !dst.HasSetting("sales_bot_state:r1") {
		t.Fatal("legacy restore deleted scoped bot state")
	}
}

// Schema-2 archive with a partial master section set is refused.
func TestRound5CompletePartialBackupRefused(t *testing.T) {
	dst := testDB(t)
	archive := craftArchive(t, backupPayload{
		Schema:    backupSchemaVersion,
		Clients:   []database.Client{},
		Policies:  []database.Policy{},
		Settings:  map[string]json.RawMessage{},
		Resellers: []database.Reseller{},
		// wallets/gateways/... absent = partial
	}, round5Pass)
	if _, err := RestoreBackupArchive(dst, archive, round5Pass); err == nil {
		t.Fatal("partial schema-2 archive restored")
	}
}

// Reseller without wallet gets a legacy wallet; duplicate UUID and
// bad enum/hash/negative records are rejected.
func TestRound5BackupValidation(t *testing.T) {
	dst := testDB(t)
	base := backupPayload{
		Schema: backupSchemaVersion, Clients: []database.Client{},
		Policies: []database.Policy{}, Settings: map[string]json.RawMessage{},
		Resellers: []database.Reseller{{
			ID: "r1", Username: "shop1", Enabled: true,
			PasswordHash: "pbkdf2-sha256$1000$c2FsdA$aGFzaA",
		}},
		ResellerWallets: []database.ResellerWallet{}, ResellerWalletTx: []database.ResellerWalletTx{},
		ResellerUserBilling: []database.ResellerUserBilling{}, Gateways: []database.Gateway{},
		LogicalNodes: []database.LogicalNode{}, JoinCodes: []database.GatewayJoinCode{},
	}
	if _, err := RestoreBackupArchive(dst, craftArchive(t, base, round5Pass), round5Pass); err != nil {
		t.Fatal(err)
	}
	w, err := dst.GetResellerWallet("r1")
	if err != nil || w == nil || w.BillingMode != database.BillingLegacy {
		t.Fatalf("wallet-less reseller not synthesised legacy: %+v %v", w, err)
	}

	bad := base
	bad.Clients = []database.Client{
		{ID: "c1", Name: "A", Token: "t1", UUID: "dup-uuid"},
		{ID: "c2", Name: "B", Token: "t2", UUID: "dup-uuid"},
	}
	if _, err := RestoreBackupArchive(testDB(t), craftArchive(t, bad, round5Pass), round5Pass); err == nil {
		t.Fatal("duplicate UUID accepted")
	}
	bad = base
	bad.Resellers = []database.Reseller{{ID: "r1", Username: "shop1", PasswordHash: "plaintext"}}
	if _, err := RestoreBackupArchive(testDB(t), craftArchive(t, bad, round5Pass), round5Pass); err == nil {
		t.Fatal("bad password hash accepted")
	}
	bad = base
	bad.Settings = map[string]json.RawMessage{"payg_settings": json.RawMessage(`{"fixed_hourly":-5}`)}
	if _, err := RestoreBackupArchive(testDB(t), craftArchive(t, bad, round5Pass), round5Pass); err == nil ||
		!strings.Contains(err.Error(), "payg_settings") {
		t.Fatalf("negative payg setting accepted: %v", err)
	}
	bad = base
	bad.Settings = map[string]json.RawMessage{"panel_admins": json.RawMessage(`[{"username":"x","role":"superuser","password_hash":"h"}]`)}
	if _, err := RestoreBackupArchive(testDB(t), craftArchive(t, bad, round5Pass), round5Pass); err == nil {
		t.Fatal("bad admin role accepted")
	}
}
