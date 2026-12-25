package service

import (
	"encoding/json"
	"strings"
	"testing"
)

// Shared host/server portable-backup fixture. The host panel must
// decrypt this exact archive with passphrase "portable-passphrase"
// and produce the same ciphertext for the same salt/nonce/plaintext.
const portableFixturePlain = `{"schema":2,"version":"1.0.47","clients":[],"policies":[],"settings":{},"resellers":[],"reseller_wallets":[],"reseller_wallet_tx":[],"reseller_user_billing":[],"gateways":[],"logical_nodes":[],"join_codes":[]}`
const portableFixtureArchive = `{"format":"rmd-panel-backup-v1","kdf":"argon2id","kdf_params":{"time":3,"memory_kib":65536,"threads":4,"key_len":32},"cipher":"aes-256-gcm","aad":"rmd-panel-backup-v1","salt":"AAECAwQFBgcICQoLDA0ODw==","nonce":"EBESExQVFhcYGRob","ciphertext":"c6Fz9mfehBLVn+xndCKLtD1+ZkF7aaht1lu3AfoxtjpaiN/ICRRYhgLxU9swoU2r2AGXhu2qdj8CtUyKEYzAEhYpP5jevP6wZH+Db2V1Ig6U7LkmH6B4PoDe4mqK7bVizXdh++kHpi99lSHkFPY7nfhLp73lt/glz9e8g2L4i6l3PVlmpRB0SWnXPyOG29Q0iQJNPxa668XrMCM3siZcx/oISBomz9OuJ9QOHRtuOxHRumZ8gEtcnikFDP8jPeqelFDavj7HeWsYDKiRRCZOsK5fmRdCXLTjukkrgqlXzhWr","created_at":0,"version":"1.0.47"}`

func TestPortableBackupSharedFixtureRoundTrip(t *testing.T) {
	plain, err := DecryptPortableBackupArchive([]byte(portableFixtureArchive), "portable-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != portableFixturePlain {
		t.Fatalf("plain=%s", plain)
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(16 + i)
	}
	archive, err := EncryptPortableBackupPayload([]byte(portableFixturePlain), "portable-passphrase", salt, nonce, 0, "1.0.47")
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(archive, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(portableFixtureArchive), &want); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"format", "kdf", "cipher", "aad", "salt", "nonce", "ciphertext"} {
		if got[k] != want[k] {
			t.Fatalf("%s: got %v want %v", k, got[k], want[k])
		}
	}
	if _, err := DecryptPortableBackupArchive([]byte(portableFixtureArchive), "wrong-passphrase"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// Legacy envelope without metadata still opens.
	legacy := strings.Replace(portableFixtureArchive, `"kdf_params":{"time":3,"memory_kib":65536,"threads":4,"key_len":32},"cipher":"aes-256-gcm","aad":"rmd-panel-backup-v1",`, "", 1)
	if _, err := DecryptPortableBackupArchive([]byte(legacy), "portable-passphrase"); err != nil {
		t.Fatalf("legacy envelope: %v", err)
	}
}
