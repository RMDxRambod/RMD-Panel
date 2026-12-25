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
	Resellers           []database.Reseller            `json:"resellers"`
	ResellerWallets     []database.ResellerWallet      `json:"reseller_wallets"`
	ResellerWalletTx    []database.ResellerWalletTx    `json:"reseller_wallet_tx"`
	ResellerUserBilling []database.ResellerUserBilling `json:"reseller_user_billing"`
	Gateways            []database.Gateway             `json:"gateways"`
	LogicalNodes        []database.LogicalNode         `json:"logical_nodes"`
	JoinCodes           []database.GatewayJoinCode     `json:"join_codes"`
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
	// One consistent snapshot (single bolt View): bucket-by-bucket
	// reads tore under concurrent writes.
	snap, err := db.SnapshotBackup(backupSettingKeys)
	if err != nil {
		return nil, err
	}
	clients, policies, settings := snap.Clients, snap.Policies, snap.Settings
	resellers, wallets := snap.Resellers, snap.ResellerWallets
	walletTx, userBilling := snap.ResellerWalletTx, snap.ResellerUserBilling
	gateways, logicalNodes, joinCodes := snap.Gateways, snap.LogicalNodes, snap.JoinCodes
	if clients == nil {
		clients = []database.Client{}
	}
	if policies == nil {
		policies = []database.Policy{}
	}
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

	// Payload version: an archive from a NEWER panel may carry
	// records this build would silently mangle; refuse it.
	if payload.Version != "" && versionNewer(payload.Version, version.Get().Version) {
		return RestoreResult{}, fmt.Errorf(
			"backup was created by a newer panel version (%s > %s); upgrade the panel first",
			payload.Version, version.Get().Version)
	}
	// Master sections are all-or-none. A partial set (some nil,
	// some present) used to wipe the nil sections to empty.
	masterSections := []bool{
		payload.Resellers != nil, payload.ResellerWallets != nil,
		payload.ResellerWalletTx != nil, payload.ResellerUserBilling != nil,
		payload.Gateways != nil, payload.LogicalNodes != nil, payload.JoinCodes != nil,
	}
	masterPresent := false
	partial := false
	for _, present := range masterSections {
		if present {
			masterPresent = true
		} else {
			partial = true
		}
	}
	// Archives from this build always carry every section (no
	// omitempty); a partial set at the current version is crafted
	// or corrupt and must not wipe the absent sections. Older
	// archives used omitempty, where absent meant empty.
	if masterPresent && partial && payload.Version == version.Get().Version {
		return RestoreResult{}, fmt.Errorf("backup contains a partial master section set; refusing to restore")
	}
	if masterPresent {
		if err := validateMasterRefs(&payload); err != nil {
			return RestoreResult{}, err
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

	// One transaction for the whole restore: a failure anywhere
	// leaves the panel exactly as it was. Absent allowlisted
	// settings are deleted (archive is truth).
	for key, raw := range payload.Settings {
		if strings.HasPrefix(key, "sales_bot_state:") {
			payload.Settings[key] = migrateBackupSettingProfiles(raw)
		}
	}
	applied := []string{}
	for _, key := range backupSettingKeys {
		if _, ok := payload.Settings[key]; ok {
			applied = append(applied, key)
		}
	}
	for key := range payload.Settings {
		if strings.HasPrefix(key, "sales_bot_state:") {
			applied = append(applied, key)
		}
	}
	if err := db.RestoreBackup(&database.BackupData{
		Clients: payload.Clients, Policies: payload.Policies,
		Settings: payload.Settings, Resellers: payload.Resellers,
		ResellerWallets: payload.ResellerWallets, ResellerWalletTx: payload.ResellerWalletTx,
		ResellerUserBilling: payload.ResellerUserBilling, Gateways: payload.Gateways,
		LogicalNodes: payload.LogicalNodes, JoinCodes: payload.JoinCodes,
	}, backupSettingKeys, masterPresent); err != nil {
		return RestoreResult{}, err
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

// versionNewer compares dotted numeric versions (a > b).
func versionNewer(a, b string) bool {
	parse := func(v string) [3]int {
		var out [3]int
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if i := strings.IndexByte(v, '-'); i >= 0 {
			v = v[:i]
		}
		for i, part := range strings.SplitN(v, ".", 3) {
			n := 0
			for _, ch := range part {
				if ch < '0' || ch > '9' {
					break
				}
				n = n*10 + int(ch-'0')
			}
			out[i] = n
		}
		return out
	}
	av, bv := parse(a), parse(b)
	for i := range av {
		if av[i] != bv[i] {
			return av[i] > bv[i]
		}
	}
	return false
}

// validateMasterRefs checks uniqueness and referential integrity
// of the master sections before any write.
func validateMasterRefs(payload *backupPayload) error {
	resellers := map[string]bool{}
	names := map[string]bool{}
	for _, r := range payload.Resellers {
		if r.ID == "" || r.Username == "" || resellers[r.ID] || names[r.Username] {
			return fmt.Errorf("backup contains an incomplete or duplicate reseller record")
		}
		resellers[r.ID] = true
		names[r.Username] = true
	}
	wallets := map[string]bool{}
	for _, w := range payload.ResellerWallets {
		if w.ResellerID == "" || w.BalanceMicro < 0 || wallets[w.ResellerID] {
			return fmt.Errorf("backup contains an invalid or duplicate reseller wallet")
		}
		if !resellers[w.ResellerID] {
			return fmt.Errorf("backup wallet references unknown reseller %q", w.ResellerID)
		}
		wallets[w.ResellerID] = true
		switch w.BillingMode {
		case database.BillingLegacy, database.BillingTrial, database.BillingPayg:
		default:
			return fmt.Errorf("backup contains an invalid billing mode")
		}
	}
	txIDs := map[string]bool{}
	for _, tx := range payload.ResellerWalletTx {
		if tx.ID == "" || txIDs[tx.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate wallet transaction")
		}
		txIDs[tx.ID] = true
		if tx.ResellerID != "" && !resellers[tx.ResellerID] {
			return fmt.Errorf("backup wallet transaction references unknown reseller %q", tx.ResellerID)
		}
	}
	billing := map[string]bool{}
	for _, b := range payload.ResellerUserBilling {
		if b.UserID == "" || billing[b.UserID] {
			return fmt.Errorf("backup contains an incomplete or duplicate billing record")
		}
		billing[b.UserID] = true
		if b.ResellerID != "" && !resellers[b.ResellerID] {
			return fmt.Errorf("backup billing references unknown reseller %q", b.ResellerID)
		}
	}
	gateways := map[string]bool{}
	for _, g := range payload.Gateways {
		if g.ID == "" || gateways[g.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate gateway record")
		}
		gateways[g.ID] = true
		if g.OwnerResellerID != "" && !resellers[g.OwnerResellerID] {
			return fmt.Errorf("backup gateway references unknown reseller %q", g.OwnerResellerID)
		}
	}
	nodes := map[string]bool{}
	for _, n := range payload.LogicalNodes {
		if n.ID == "" || n.GatewayID == "" || nodes[n.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate node record")
		}
		nodes[n.ID] = true
		if !gateways[n.GatewayID] {
			return fmt.Errorf("backup node references unknown gateway %q", n.GatewayID)
		}
	}
	codes := map[string]bool{}
	for _, c := range payload.JoinCodes {
		if c.ID == "" || codes[c.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate join code")
		}
		codes[c.ID] = true
		if c.GatewayID != "" && !gateways[c.GatewayID] {
			return fmt.Errorf("backup join code references unknown gateway %q", c.GatewayID)
		}
	}
	for _, c := range payload.Clients {
		if c.OwnerResellerID != "" && !resellers[c.OwnerResellerID] {
			return fmt.Errorf("backup subscriber references unknown reseller %q", c.OwnerResellerID)
		}
		if c.NodeID != "" && !nodes[c.NodeID] && !database.IsDefaultInternalNode(c.NodeID) {
			return fmt.Errorf("backup subscriber references unknown node %q", c.NodeID)
		}
	}
	return nil
}
