package service

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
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
	"update_settings", "subscription_logo", "sales_bot_state", "payg_settings",
	"sub_themes", "public_api",
}

type backupPayload struct {
	Version  string                     `json:"version"`
	Clients  []database.Client          `json:"clients"`
	Policies []database.Policy          `json:"policies"`
	Settings map[string]json.RawMessage `json:"settings"`
	// Multi-tenant master records. Nil in a pre-reseller archive:
	// restore then leaves the current records untouched; a present
	// (even empty) section replaces them.
	Resellers           []database.Reseller            `json:"resellers,omitempty"`
	ResellerWallets     []database.ResellerWallet      `json:"reseller_wallets,omitempty"`
	ResellerWalletTx    []database.ResellerWalletTx    `json:"reseller_wallet_tx,omitempty"`
	ResellerUserBilling []database.ResellerUserBilling `json:"reseller_user_billing,omitempty"`
	Gateways            []database.Gateway             `json:"gateways,omitempty"`
	LogicalNodes        []database.LogicalNode         `json:"logical_nodes,omitempty"`
	JoinCodes           []database.GatewayJoinCode     `json:"join_codes,omitempty"`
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
	// Raw clients: a suspended reseller user must back up with its
	// stored toggle, not the effective (suspended) Enabled.
	clients, err := db.ListClientsRaw()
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
	resellers, err := db.ListResellers()
	if err != nil {
		return nil, err
	}
	wallets, err := db.ListResellerWallets()
	if err != nil {
		return nil, err
	}
	walletTx, err := db.ListResellerWalletTx("")
	if err != nil {
		return nil, err
	}
	userBilling, err := db.ListResellerUserBilling("")
	if err != nil {
		return nil, err
	}
	gateways, err := db.ListGateways()
	if err != nil {
		return nil, err
	}
	logicalNodes, err := db.ListLogicalNodes("")
	if err != nil {
		return nil, err
	}
	joinCodes, err := db.ListJoinCodes("")
	if err != nil {
		return nil, err
	}
	// Per-reseller bot state rides in settings under its scope key.
	for _, r := range resellers {
		key := "sales_bot_state:" + r.ID
		if raw, ok, err := db.GetSettingRaw(key); err == nil && ok {
			settings[key] = raw
		}
	}
	// Present-but-empty, never null: restore distinguishes a
	// section that was empty at backup time from a pre-reseller
	// archive that never had the section.
	if resellers == nil {
		resellers = []database.Reseller{}
	}
	if wallets == nil {
		wallets = []database.ResellerWallet{}
	}
	if walletTx == nil {
		walletTx = []database.ResellerWalletTx{}
	}
	if userBilling == nil {
		userBilling = []database.ResellerUserBilling{}
	}
	if gateways == nil {
		gateways = []database.Gateway{}
	}
	if logicalNodes == nil {
		logicalNodes = []database.LogicalNode{}
	}
	if joinCodes == nil {
		joinCodes = []database.GatewayJoinCode{}
	}
	plain, err := json.Marshal(backupPayload{
		Version: version.Get().Version, Clients: clients, Policies: policies, Settings: settings,
		Resellers: resellers, ResellerWallets: wallets, ResellerWalletTx: walletTx,
		ResellerUserBilling: userBilling, Gateways: gateways,
		LogicalNodes: logicalNodes, JoinCodes: joinCodes,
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
		scopedState := strings.HasPrefix(key, "sales_bot_state:") && len(key) > len("sales_bot_state:")
		if (!allowed[key] && !scopedState) || !json.Valid(raw) {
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

	masterPresent := payload.Resellers != nil || payload.ResellerWallets != nil ||
		payload.ResellerWalletTx != nil || payload.ResellerUserBilling != nil ||
		payload.Gateways != nil || payload.LogicalNodes != nil || payload.JoinCodes != nil
	if masterPresent {
		seen := map[string]bool{}
		seenNames := map[string]bool{}
		for _, r := range payload.Resellers {
			if r.ID == "" || r.Username == "" || seen[r.ID] || seenNames[r.Username] {
				return RestoreResult{}, fmt.Errorf("backup contains an incomplete or duplicate reseller record")
			}
			seen[r.ID] = true
			seenNames[r.Username] = true
		}
		for _, w := range payload.ResellerWallets {
			if w.ResellerID == "" || w.BalanceMicro < 0 {
				return RestoreResult{}, fmt.Errorf("backup contains an invalid reseller wallet")
			}
			switch w.BillingMode {
			case database.BillingLegacy, database.BillingTrial, database.BillingPayg:
			default:
				return RestoreResult{}, fmt.Errorf("backup contains an invalid billing mode")
			}
		}
		seenGateways := map[string]bool{}
		for _, g := range payload.Gateways {
			if g.ID == "" || seenGateways[g.ID] {
				return RestoreResult{}, fmt.Errorf("backup contains an incomplete or duplicate gateway record")
			}
			seenGateways[g.ID] = true
		}
		seenNodes := map[string]bool{}
		for _, n := range payload.LogicalNodes {
			if n.ID == "" || n.GatewayID == "" || seenNodes[n.ID] {
				return RestoreResult{}, fmt.Errorf("backup contains an incomplete or duplicate node record")
			}
			seenNodes[n.ID] = true
		}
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
	existing, err := db.ListClientsRaw()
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
	if masterPresent {
		if err := restoreMasterRecords(db, payload); err != nil {
			return RestoreResult{}, err
		}
	}
	for key, raw := range payload.Settings {
		if strings.HasPrefix(key, "sales_bot_state:") {
			if err := db.SetSettingRaw(key, migrateBackupSettingProfiles(raw)); err != nil {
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

// restoreMasterRecords replaces the reseller/wallet/gateway/node
// buckets with the archive's sections.
func restoreMasterRecords(db *database.DB, payload backupPayload) error {
	keepResellers := map[string]bool{}
	for _, r := range payload.Resellers {
		keepResellers[r.ID] = true
		if err := db.SaveReseller(r); err != nil {
			return err
		}
	}
	existing2, err := db.ListResellers()
	if err != nil {
		return err
	}
	for _, r := range existing2 {
		if !keepResellers[r.ID] {
			if err := db.DeleteReseller(r.ID); err != nil {
				return err
			}
		}
	}
	keepWallets := map[string]bool{}
	for _, w := range payload.ResellerWallets {
		keepWallets[w.ResellerID] = true
		if err := db.SaveResellerWallet(w); err != nil {
			return err
		}
	}
	existing3, err := db.ListResellerWallets()
	if err != nil {
		return err
	}
	for _, w := range existing3 {
		if !keepWallets[w.ResellerID] {
			if err := db.DeleteResellerWallet(w.ResellerID); err != nil {
				return err
			}
		}
	}
	keepTx := map[string]bool{}
	for _, tx := range payload.ResellerWalletTx {
		keepTx[tx.ID] = true
		if err := db.SaveResellerWalletTx(tx); err != nil {
			return err
		}
	}
	existing4, err := db.ListResellerWalletTx("")
	if err != nil {
		return err
	}
	for _, tx := range existing4 {
		if !keepTx[tx.ID] {
			if err := db.DeleteResellerWalletTx(tx.ID); err != nil {
				return err
			}
		}
	}
	keepBilling := map[string]bool{}
	for _, b := range payload.ResellerUserBilling {
		keepBilling[b.UserID] = true
		if err := db.SaveResellerUserBilling(b); err != nil {
			return err
		}
	}
	existing5, err := db.ListResellerUserBilling("")
	if err != nil {
		return err
	}
	for _, b := range existing5 {
		if !keepBilling[b.UserID] {
			if err := db.DeleteResellerUserBilling(b.UserID); err != nil {
				return err
			}
		}
	}
	keepGateways := map[string]bool{}
	for _, g := range payload.Gateways {
		keepGateways[g.ID] = true
		if err := db.SaveGateway(g); err != nil {
			return err
		}
	}
	existing6, err := db.ListGateways()
	if err != nil {
		return err
	}
	for _, g := range existing6 {
		if !keepGateways[g.ID] {
			if err := db.DeleteGateway(g.ID); err != nil {
				return err
			}
		}
	}
	keepNodes := map[string]bool{}
	for _, n := range payload.LogicalNodes {
		keepNodes[n.ID] = true
		if err := db.SaveLogicalNode(n); err != nil {
			return err
		}
	}
	existing7, err := db.ListLogicalNodes("")
	if err != nil {
		return err
	}
	for _, n := range existing7 {
		if !keepNodes[n.ID] {
			if err := db.DeleteLogicalNode(n.ID); err != nil {
				return err
			}
		}
	}
	keepCodes := map[string]bool{}
	for _, c := range payload.JoinCodes {
		keepCodes[c.ID] = true
		if err := db.SaveJoinCode(c); err != nil {
			return err
		}
	}
	existing8, err := db.ListJoinCodes("")
	if err != nil {
		return err
	}
	for _, c := range existing8 {
		if !keepCodes[c.ID] {
			if err := db.DeleteJoinCode(c.ID); err != nil {
				return err
			}
		}
	}
	return nil
}
