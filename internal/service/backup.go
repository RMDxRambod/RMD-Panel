package service

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/version"
)

// Encrypted panel backup / restore.
//
// The archive is an Argon2id + AES-256-GCM envelope; the plaintext (which
// contains subscriber tokens and bot tokens) exists only inside the
// ciphertext, so the file can travel through Telegram safely. It carries
// subscribers, policies and the panel settings allowlist below — never
// sessions, or TLS private keys. Restoring replaces
// subscribers/policies/settings; some settings need a panel restart to
// take effect, which the restore result reports.

const BackupFormat = "rmd-panel-backup-v1"

// backupSettingKeys is the settings allowlist inside a backup. The
// record is deliberately absent.
var backupSettingKeys = []string{
	"server", "dns", "sniproxy", "tls", "subscription", "auth", "access",
	"allow_all", "panel_brand", "panel_admins", "sales_bot", "backup_bot",
	"update_settings", "subscription_logo", "sales_bot_state",
}

type backupPayload struct {
	Version  string                     `json:"version"`
	Clients  []database.Client          `json:"clients"`
	Policies []database.Policy          `json:"policies"`
	Settings map[string]json.RawMessage `json:"settings"`
}

type backupEnvelope struct {
	Format     string `json:"format"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	CreatedAt  int64  `json:"created_at"`
	Version    string `json:"version"`
}

func backupKey(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
}

// ValidateBackupPassphrase enforces the minimum archive passphrase.
func ValidateBackupPassphrase(passphrase string) error {
	if len([]rune(passphrase)) < 10 {
		return fmt.Errorf("backup passphrase must be at least 10 characters")
	}
	return nil
}

// BuildBackupArchive creates the encrypted archive bytes.
func BuildBackupArchive(db *database.DB, passphrase string) ([]byte, error) {
	if err := ValidateBackupPassphrase(passphrase); err != nil {
		return nil, err
	}
	clients, err := db.ListClients()
	if err != nil {
		return nil, err
	}
	policies, err := db.ListPolicies()
	if err != nil {
		return nil, err
	}
	settings := map[string]json.RawMessage{}
	for _, key := range backupSettingKeys {
		raw, ok, err := db.GetSettingRaw(key)
		if err != nil {
			return nil, err
		}
		if ok {
			settings[key] = raw
		}
	}
	plain, err := json.Marshal(backupPayload{
		Version: version.Get().Version, Clients: clients, Policies: policies, Settings: settings,
	})
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(backupKey(passphrase, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	env := backupEnvelope{
		Format: BackupFormat, KDF: "argon2id",
		Salt:  base64.StdEncoding.EncodeToString(salt),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(
			gcm.Seal(nil, nonce, plain, []byte(BackupFormat))),
		CreatedAt: time.Now().Unix(), Version: version.Get().Version,
	}
	return json.MarshalIndent(env, "", "  ")
}

// RestoreResult summarises a restore for the operator.
type RestoreResult struct {
	Clients         int      `json:"clients"`
	Policies        int      `json:"policies"`
	Settings        []string `json:"settings"`
	RestartRequired bool     `json:"restart_required"`
	Note            string   `json:"note"`
}

// RestoreBackupArchive decrypts and applies an archive. Everything is
// validated before the first write, so a wrong passphrase or corrupt
// file leaves the panel untouched.
func RestoreBackupArchive(db *database.DB, archive []byte, passphrase string) (RestoreResult, error) {
	if err := ValidateBackupPassphrase(passphrase); err != nil {
		return RestoreResult{}, err
	}
	var env backupEnvelope
	if err := json.Unmarshal(archive, &env); err != nil || env.Format != BackupFormat {
		return RestoreResult{}, fmt.Errorf("not a %s archive", BackupFormat)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 16 {
		return RestoreResult{}, fmt.Errorf("corrupt backup archive")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		// A wrong-length nonce panics inside GCM Open; a malformed
		// archive must be a clean 400, never a crashed handler.
		return RestoreResult{}, fmt.Errorf("corrupt backup archive")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("corrupt backup archive")
	}
	block, err := aes.NewCipher(backupKey(passphrase, salt))
	if err != nil {
		return RestoreResult{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return RestoreResult{}, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(BackupFormat))
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup passphrase is wrong or the archive is corrupt")
	}
	var payload backupPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return RestoreResult{}, fmt.Errorf("corrupt backup payload")
	}
	allowed := map[string]bool{}
	for _, key := range backupSettingKeys {
		allowed[key] = true
	}
	for key, raw := range payload.Settings {
		if !allowed[key] || !json.Valid(raw) {
			return RestoreResult{}, fmt.Errorf("backup contains an unsupported setting %q", key)
		}
	}
	seenClients := map[string]bool{}
	seenTokens := map[string]bool{}
	for _, c := range payload.Clients {
		if c.ID == "" || c.Token == "" {
			return RestoreResult{}, fmt.Errorf("backup contains an incomplete subscriber record")
		}
		if seenClients[c.ID] || seenTokens[c.Token] {
			return RestoreResult{}, fmt.Errorf("backup contains a duplicate subscriber record")
		}
		seenClients[c.ID] = true
		seenTokens[c.Token] = true
	}
	seenPolicies := map[string]bool{}
	for _, pol := range payload.Policies {
		if pol.Key == "" || seenPolicies[pol.Key] {
			return RestoreResult{}, fmt.Errorf("backup contains an incomplete or duplicate policy record")
		}
		seenPolicies[pol.Key] = true
	}

	// Gaming-only migration of a legacy archive: social/combined
	// subscribers become gaming with social policies stripped, social
	// policy rows are stored off, and sales-bot plans/trial/state
	// profiles in settings migrate to gaming.
	for i := range payload.Clients {
		if payload.Clients[i].ProfilePlan == "" || matcher.IsLegacyPlan(payload.Clients[i].ProfilePlan) {
			payload.Clients[i].ProfilePlan = matcher.PlanGaming
		}
		payload.Clients[i].CustomPolicies = matcher.FilterClientPoliciesForPlan(matcher.PlanGaming, payload.Clients[i].CustomPolicies)
	}
	for i := range payload.Policies {
		if matcher.IsLockedPolicy(payload.Policies[i].Key) {
			payload.Policies[i].Enabled = false
		}
	}
	for _, key := range []string{"sales_bot", "sales_bot_state"} {
		if raw, ok := payload.Settings[key]; ok {
			payload.Settings[key] = migrateBackupSettingProfiles(raw)
		}
	}

	// Replace subscribers.
	existing, err := db.ListClients()
	if err != nil {
		return RestoreResult{}, err
	}
	keep := map[string]bool{}
	for _, c := range payload.Clients {
		keep[c.ID] = true
		if err := db.SaveClient(c); err != nil {
			return RestoreResult{}, err
		}
	}
	for _, c := range existing {
		if !keep[c.ID] {
			if err := db.DeleteClient(c.ID); err != nil {
				return RestoreResult{}, err
			}
		}
	}
	// Replace policies.
	existingPolicies, err := db.ListPolicies()
	if err != nil {
		return RestoreResult{}, err
	}
	keepPolicy := map[string]bool{}
	for _, p := range payload.Policies {
		keepPolicy[p.Key] = true
	}
	if err := db.SavePolicies(payload.Policies); err != nil {
		return RestoreResult{}, err
	}
	for _, p := range existingPolicies {
		if !keepPolicy[p.Key] {
			if err := db.DeletePolicy(p.Key); err != nil {
				return RestoreResult{}, err
			}
		}
	}
	// Settings.
	applied := []string{}
	for _, key := range backupSettingKeys {
		if raw, ok := payload.Settings[key]; ok {
			if err := db.SetSettingRaw(key, raw); err != nil {
				return RestoreResult{}, err
			}
			applied = append(applied, key)
		}
	}
	return RestoreResult{
		Clients: len(payload.Clients), Policies: len(payload.Policies),
		Settings: applied, RestartRequired: true,
		Note: "Backup restored. Restart the panel so every restored setting takes effect, then sign in and check the panel.",
	}, nil
}

// migrateBackupSettingProfiles rewrites profile_plan / trial_profile /
// profile / snap_profile string values "social"/"combined" to "gaming"
// anywhere inside a sales-bot settings record. Unparseable records are
// returned untouched (restore validation already checked JSON validity;
// Load paths normalise again on read).
func migrateBackupSettingProfiles(raw json.RawMessage) json.RawMessage {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if str, ok := val.(string); ok {
					switch k {
					case "profile_plan", "trial_profile", "profile", "snap_profile":
						if matcher.IsLegacyPlan(str) {
							t[k] = matcher.PlanGaming
						}
					}
				}
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}
