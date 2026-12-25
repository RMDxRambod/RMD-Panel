package service

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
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

// MaxBackupArchiveBytes is THE archive size ceiling, shared by
// build and restore (round 6): build used to happily produce an
// archive restore then refused (>64MiB), discovered only when the
// operator needed it.
const MaxBackupArchiveBytes = 64 << 20

// maxBackupPlainBytes is the plaintext budget that still fits
// the archive cap after GCM tag + base64 (+33%) + envelope
// overhead, with margin.
const maxBackupPlainBytes = (MaxBackupArchiveBytes-1024)/4*3 - 16

var errBackupTooLarge = errors.New("backup archive would exceed the restore size limit; reduce stored data (logos, bot state) before backing up")

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, errBackupTooLarge
	}
	return w.buf.Write(p)
}

// marshalBackupPayloadLimited encodes the payload aborting at
// the plaintext budget instead of materialising an unbounded
// plaintext copy first.
func marshalBackupPayloadLimited(payload backupPayload) ([]byte, error) {
	w := &limitedBuffer{limit: maxBackupPlainBytes + 1}
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(w.buf.Bytes(), []byte("\n")), nil
}

// backupSettingKeys is the settings allowlist inside a backup. The
// record is deliberately absent.
var backupSettingKeys = []string{
	"server", "dns", "sniproxy", "tls", "subscription", "auth", "access",
	"allow_all", "migration", "panel_brand", "panel_admins", "sales_bot", "backup_bot",
	"update_settings", "subscription_logo", "sales_bot_state", "payg_settings",
	"sub_themes", "public_api", "public_api_outbox",
}

// backupSchemaVersion is the completeness marker: schema >= 2
// archives always carry every master section (even empty) and the
// full settings allowlist, so an absent section/setting means
// "cleared". Legacy archives (no marker, omitempty sections) mean
// the opposite: absent = "did not exist yet" and restore must not
// delete the target's current records for it.
const backupSchemaVersion = 2

type backupPayload struct {
	Schema   int                        `json:"schema,omitempty"`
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

// Portable backup contract (shared with the host panel):
//
// Envelope JSON: {format:"rmd-panel-backup-v1", kdf:"argon2id",
// kdf_params:{time:3,memory_kib:65536,threads:4,key_len:32},
// cipher:"aes-256-gcm", aad:"rmd-panel-backup-v1", salt, nonce,
// ciphertext, created_at, version}. salt (16 bytes), nonce (12
// bytes) and ciphertext are standard base64 with padding.
// Key = Argon2id(passphrase UTF-8, salt, time=3, memory=65536 KiB,
// threads=4, keyLen=32). Ciphertext = AES-256-GCM Seal with the
// format string as AAD; the 16-byte GCM tag is appended to the
// ciphertext (Go/Python cryptography convention).
// Plaintext is UTF-8 JSON {schema:2, version, clients, policies,
// settings, resellers, reseller_wallets, reseller_wallet_tx,
// reseller_user_billing, gateways, logical_nodes, join_codes}.
// Every section is present (possibly empty) at schema 2. The host
// panel implements this exact envelope+payload to exchange
// passphrase backups with the server panel; the fixed test vector
// in backup_portable_test.go is the shared fixture.
type backupKDFParams struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
}

type backupEnvelope struct {
	Format     string           `json:"format"`
	KDF        string           `json:"kdf"`
	KDFParams  *backupKDFParams `json:"kdf_params,omitempty"`
	Cipher     string           `json:"cipher,omitempty"`
	AAD        string           `json:"aad,omitempty"`
	Salt       string           `json:"salt"`
	Nonce      string           `json:"nonce"`
	Ciphertext string           `json:"ciphertext"`
	CreatedAt  int64            `json:"created_at"`
	Version    string           `json:"version"`
}

var portableKDFParams = backupKDFParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 4, KeyLen: 32}

// EncryptPortableBackupPayload seals a plaintext payload under the
// shared contract above.
func EncryptPortableBackupPayload(plain []byte, passphrase string, salt, nonce []byte, createdAt int64, version string) ([]byte, error) {
	if len(salt) != 16 || len(nonce) != 12 {
		return nil, fmt.Errorf("corrupt backup archive")
	}
	block, err := aes.NewCipher(backupKey(passphrase, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	params := portableKDFParams
	return json.Marshal(backupEnvelope{
		Format: BackupFormat, KDF: "argon2id", KDFParams: &params,
		Cipher: "aes-256-gcm", AAD: BackupFormat,
		Salt:  base64.StdEncoding.EncodeToString(salt),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(
			gcm.Seal(nil, nonce, plain, []byte(BackupFormat))),
		CreatedAt: createdAt, Version: version,
	})
}

// DecryptPortableBackupArchive opens an archive produced under the
// shared contract (by either panel) and returns the plaintext JSON.
func DecryptPortableBackupArchive(archive []byte, passphrase string) ([]byte, error) {
	var env backupEnvelope
	if err := json.Unmarshal(archive, &env); err != nil || env.Format != BackupFormat {
		return nil, fmt.Errorf("not a %s archive", BackupFormat)
	}
	if env.KDF != "" && env.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported backup kdf %q", env.KDF)
	}
	if env.KDFParams != nil && *env.KDFParams != portableKDFParams {
		return nil, fmt.Errorf("unsupported backup kdf parameters")
	}
	if env.Cipher != "" && env.Cipher != "aes-256-gcm" {
		return nil, fmt.Errorf("unsupported backup cipher %q", env.Cipher)
	}
	if env.AAD != "" && env.AAD != BackupFormat {
		return nil, fmt.Errorf("unsupported backup aad")
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 16 {
		return nil, fmt.Errorf("corrupt backup archive")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, fmt.Errorf("corrupt backup archive")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("corrupt backup archive")
	}
	block, err := aes.NewCipher(backupKey(passphrase, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(BackupFormat))
	if err != nil {
		return nil, fmt.Errorf("backup passphrase is wrong or the archive is corrupt")
	}
	return plain, nil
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

// backupMu serialises build/restore: Argon2id uses 64 MiB per
// operation and the payload is held whole in memory, so concurrent
// backups/restores were a memory-exhaustion lever.
var backupMu sync.Mutex

// BuildBackupArchive creates the encrypted archive bytes.
func BuildBackupArchive(db *database.DB, passphrase string) ([]byte, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	return buildBackupArchiveLocked(db, passphrase)
}

func buildBackupArchiveLocked(db *database.DB, passphrase string) ([]byte, error) {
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
	// Size ceiling BEFORE the RAM copies (round 11/12): the
	// archive cap used to be checked only after the snapshot
	// structs, the plaintext marshal, the Seal copy, the
	// base64 string and the envelope marshal all existed --
	// a database far over the cap OOMed the panel instead of
	// returning the clear error. Settings raw bytes alone
	// over the plaintext budget fail immediately, and the
	// payload encodes through a hard-limited buffer that
	// aborts at the budget instead of growing without bound.
	settingsBytes := 0
	for _, raw := range settings {
		settingsBytes += len(raw)
	}
	if settingsBytes > maxBackupPlainBytes {
		return nil, errBackupTooLarge
	}
	plain, err := marshalBackupPayloadLimited(backupPayload{
		Schema:  backupSchemaVersion,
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
	params := portableKDFParams
	env := backupEnvelope{
		Format: BackupFormat, KDF: "argon2id", KDFParams: &params,
		Cipher: "aes-256-gcm", AAD: BackupFormat,
		Salt:  base64.StdEncoding.EncodeToString(salt),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		// Seal in place over the plaintext buffer (exact
		// overlap is supported): one less whole-payload copy.
		Ciphertext: base64.StdEncoding.EncodeToString(
			gcm.Seal(plain[:0], nonce, plain, []byte(BackupFormat))),
		CreatedAt: time.Now().Unix(), Version: version.Get().Version,
	}
	archive, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(archive) > MaxBackupArchiveBytes {
		return nil, fmt.Errorf("backup archive would be %d bytes, over the %d-byte restore limit; reduce stored data (logos, bot state) before backing up", len(archive), MaxBackupArchiveBytes)
	}
	return archive, nil
}

// RestoreResult summarises a restore for the operator.
type RestoreResult struct {
	// PreRestoreSnapshot: an automatic snapshot of the pre-restore
	// state was stored (setting pre_restore_backup, same
	// passphrase) before anything was replaced.
	PreRestoreSnapshot   bool   `json:"pre_restore_snapshot"`
	PreRestoreSnapshotAt int64  `json:"pre_restore_snapshot_at,omitempty"`
	PreRestoreSnapshotID string `json:"pre_restore_snapshot_id,omitempty"`
	// Disk report for the snapshot store after this restore.
	PreRestoreSnapshots       int      `json:"pre_restore_snapshots,omitempty"`
	PreRestoreSnapshotBytes   int64    `json:"pre_restore_snapshot_bytes,omitempty"`
	PreRestoreSnapshotsPruned int      `json:"pre_restore_snapshots_pruned,omitempty"`
	Clients                   int      `json:"clients"`
	Policies                  int      `json:"policies"`
	Settings                  []string `json:"settings"`
	RestartRequired           bool     `json:"restart_required"`
	Note                      string   `json:"note"`
}

// RestoreBackupArchive decrypts and applies an archive. Everything is
// validated before the first write, so a wrong passphrase or corrupt
// file leaves the panel untouched.
func RestoreBackupArchive(db *database.DB, archive []byte, passphrase string) (RestoreResult, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	return restoreBackupArchiveLocked(db, archive, passphrase)
}

func restoreBackupArchiveLocked(db *database.DB, archive []byte, passphrase string) (RestoreResult, error) {
	if len(archive) > MaxBackupArchiveBytes {
		return RestoreResult{}, fmt.Errorf("backup archive too large")
	}
	if err := ValidateBackupPassphrase(passphrase); err != nil {
		return RestoreResult{}, err
	}
	plain, err := DecryptPortableBackupArchive(archive, passphrase)
	if err != nil {
		return RestoreResult{}, err
	}
	var payload backupPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return RestoreResult{}, fmt.Errorf("corrupt backup payload")
	}
	if payload.Schema > backupSchemaVersion {
		return RestoreResult{}, fmt.Errorf(
			"backup schema %d is newer than this panel supports (%d); upgrade the panel first",
			payload.Schema, backupSchemaVersion)
	}
	if payload.Settings == nil {
		payload.Settings = map[string]json.RawMessage{}
	}
	allowed := map[string]bool{}
	for _, key := range backupSettingKeys {
		allowed[key] = true
	}
	for key, raw := range payload.Settings {
		scopedState := strings.HasPrefix(key, "sales_bot_state:") && len(key) > len("sales_bot_state:")
		if !allowed[key] && !scopedState {
			return RestoreResult{}, fmt.Errorf("backup contains an unsupported setting %q", key)
		}
		if err := database.ValidateBackupSetting(key, raw); err != nil {
			return RestoreResult{}, fmt.Errorf("backup setting %q is invalid: %w", key, err)
		}
	}
	seenClients := map[string]bool{}
	seenTokens := map[string]bool{}
	seenUUIDs := map[string]bool{}
	for _, c := range payload.Clients {
		if c.ID == "" || c.Token == "" || strings.TrimSpace(c.Name) == "" {
			return RestoreResult{}, fmt.Errorf("backup contains an incomplete subscriber record")
		}
		if seenClients[c.ID] || seenTokens[c.Token] || (c.UUID != "" && seenUUIDs[c.UUID]) {
			return RestoreResult{}, fmt.Errorf("backup contains a duplicate subscriber record")
		}
		seenClients[c.ID] = true
		seenTokens[c.Token] = true
		if c.UUID != "" {
			seenUUIDs[c.UUID] = true
		}
		if c.TrafficLimitGB < 0 || math.IsNaN(c.TrafficLimitGB) || math.IsInf(c.TrafficLimitGB, 0) || c.MaxClients < 0 {
			return RestoreResult{}, fmt.Errorf("backup subscriber %q has negative quota fields", c.ID)
		}
		switch c.ProfilePlan {
		case "", matcher.PlanGaming, "social", "combined":
		default:
			return RestoreResult{}, fmt.Errorf("backup subscriber %q has invalid profile_plan %q", c.ID, c.ProfilePlan)
		}
		switch c.TrafficResetCycle {
		case "", "daily", "weekly", "monthly":
		default:
			return RestoreResult{}, fmt.Errorf("backup subscriber %q has invalid traffic_reset_cycle %q", c.ID, c.TrafficResetCycle)
		}
		for _, ip := range c.AllowedIPs {
			if net.ParseIP(strings.TrimSpace(ip)) == nil {
				return RestoreResult{}, fmt.Errorf("backup subscriber %q has invalid allowed IP %q", c.ID, ip)
			}
		}
	}
	seenPolicies := map[string]bool{}
	for _, pol := range payload.Policies {
		if pol.Key == "" || seenPolicies[pol.Key] {
			return RestoreResult{}, fmt.Errorf("backup contains an incomplete or duplicate policy record")
		}
		seenPolicies[pol.Key] = true
		switch pol.Category {
		case "", "gaming", "streaming", "dev", "custom", "preset", "social", "combined":
		default:
			return RestoreResult{}, fmt.Errorf("backup policy %q has invalid category %q", pol.Key, pol.Category)
		}
	}

	// Payload version: an archive from a NEWER panel may carry
	// records this build would silently mangle; refuse it.
	if payload.Version != "" && versionNewer(payload.Version, version.Get().Version) {
		return RestoreResult{}, fmt.Errorf(
			"backup was created by a newer panel version (%s > %s); upgrade the panel first",
			payload.Version, version.Get().Version)
	}
	// Master section presence. Complete (schema >= 2) archives
	// carry every section: a partial set is crafted/corrupt and
	// refused. Legacy archives replace only the sections they
	// carry; absent sections keep the target's current records
	// (they must never be wiped to empty).
	present := masterPresence{
		resellers: payload.Resellers != nil,
		wallets:   payload.ResellerWallets != nil,
		walletTx:  payload.ResellerWalletTx != nil,
		billing:   payload.ResellerUserBilling != nil,
		gateways:  payload.Gateways != nil,
		nodes:     payload.LogicalNodes != nil,
		joinCodes: payload.JoinCodes != nil,
	}
	complete := payload.Schema >= backupSchemaVersion
	if complete && !present.all() {
		return RestoreResult{}, fmt.Errorf("backup contains a partial master section set; refusing to restore")
	}
	// Reference sets for sections the archive does not carry come
	// from the target panel, whose records survive the restore.
	fallback := masterFallback{}
	if !present.resellers {
		if list, err := db.ListResellers(); err == nil {
			modes := map[string]string{}
			if wallets, err := db.ListResellerWallets(); err == nil {
				for _, w := range wallets {
					modes[w.ResellerID] = w.BillingMode
				}
			}
			fallback.caps = map[string]int{}
			for _, r := range list {
				fallback.resellers = append(fallback.resellers, r.ID)
				if capUsers, ok := enforcedUserCap(&r, modes[r.ID]); ok {
					fallback.caps[r.ID] = capUsers
				}
			}
		}
	}
	if !present.gateways {
		if list, err := db.ListGateways(); err == nil {
			for _, g := range list {
				fallback.gateways = append(fallback.gateways, g.ID)
			}
		}
	}
	if !present.nodes {
		if list, err := db.ListLogicalNodes(""); err == nil {
			for _, n := range list {
				fallback.nodes = append(fallback.nodes, n.ID)
			}
		}
	}
	if err := validateMasterRefs(&payload, present, fallback); err != nil {
		return RestoreResult{}, err
	}
	normalizeMasterPayload(&payload, present)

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

	// A restored deliberate allow_all must survive the boot
	// migration: archives predating the migration marker carry no
	// marker, so synthesise it when the archive names allow_all.
	if _, hasAllowAll := payload.Settings["allow_all"]; hasAllowAll {
		if _, hasMarker := payload.Settings["migration"]; !hasMarker {
			payload.Settings["migration"] = json.RawMessage(`{"whitelist_v2_2":true}`)
		}
	}
	// One transaction for the whole restore: a failure anywhere
	// leaves the panel exactly as it was.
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
	// Automatic pre-restore snapshot (round 6): the current state,
	// encrypted with the same passphrase, stored before the first
	// write so a bad restore is reversible. If the snapshot
	// cannot be built/stored, the restore does not run.
	snapshotAt := time.Now().Unix()
	snapshot, err := buildBackupArchiveLocked(db, passphrase)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("pre-restore snapshot failed, restore not applied: %w", err)
	}
	// Append, never overwrite (round 7): each snapshot keeps its
	// own id/time and stays until the operator confirms/dismisses
	// it, so a second restore cannot destroy the first snapshot.
	snapshotID, snapCount, snapBytes, snapPruned, err := appendPreRestoreSnapshotLocked(db, snapshotAt, snapshot)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("pre-restore snapshot could not be stored, restore not applied: %w", err)
	}
	if err := db.RestoreBackup(&database.BackupData{
		Clients: payload.Clients, Policies: payload.Policies,
		Settings: payload.Settings, Resellers: payload.Resellers,
		ResellerWallets: payload.ResellerWallets, ResellerWalletTx: payload.ResellerWalletTx,
		ResellerUserBilling: payload.ResellerUserBilling, Gateways: payload.Gateways,
		LogicalNodes: payload.LogicalNodes, JoinCodes: payload.JoinCodes,
	}, backupSettingKeys, database.BackupRestoreOptions{
		ReplaceResellers:     present.resellers,
		ReplaceWallets:       present.wallets,
		ReplaceWalletTx:      present.walletTx,
		ReplaceUserBilling:   present.billing,
		ReplaceGateways:      present.gateways,
		ReplaceLogicalNodes:  present.nodes,
		ReplaceJoinCodes:     present.joinCodes,
		DeleteAbsentSettings: complete,
	}); err != nil {
		return RestoreResult{}, err
	}
	return RestoreResult{
		PreRestoreSnapshot: true, PreRestoreSnapshotAt: snapshotAt,
		PreRestoreSnapshotID: snapshotID, PreRestoreSnapshots: snapCount,
		PreRestoreSnapshotBytes: snapBytes, PreRestoreSnapshotsPruned: snapPruned,
		Clients: len(payload.Clients), Policies: len(payload.Policies),
		Settings: applied, RestartRequired: true,
		Note: "Backup restored. Restart the panel so every restored setting takes effect, then sign in and check the panel.",
	}, nil
}

// --- pre-restore snapshots -----------------------------------------------------
//
// Round 7: snapshots used to land in one setting with no id and no
// way to use them — no download, no restore, and the next restore
// overwrote the previous snapshot. Each got an id + time and stayed
// until dismissed.
//
// Round 8: they also lived in ONE blob — every append/list/confirm
// loaded and rewrote every archive, and nothing capped count or
// total size, so repeated restores grew the DB without bound. Now
// each snapshot is its own record (pre_restore_snapshot:<id>), the
// index setting holds metadata only, count/total bytes are capped
// (oldest pruned first, newest always kept), and the disk usage is
// reported in the restore result and the snapshot list API.

const preRestoreSnapshotsKey = "pre_restore_backups"
const preRestoreLegacyKey = "pre_restore_backup"
const preRestoreRecordPrefix = "pre_restore_snapshot:"

// Crash-recovery bookkeeping (round 12): there is no
// multi-key transaction in the settings store, so append is
// made atomic-in-effect with an intent record written BEFORE
// the snapshot record and a GC list written BEFORE pruned
// records are deleted. loadPreRestoreIndex sweeps both: an
// intent/GC id absent from the index is an orphan from a
// crash between the steps and its record is deleted; an id
// present in the index committed and only the bookkeeping
// is cleared. The index write is the single commit point,
// and pruning happens only after it -- the old order deleted
// pruned records before saving the index, so a failed index
// write lost old snapshots, left the index pointing at
// deleted records, and orphaned the new record uncounted.
const preRestoreIntentKey = "pre_restore_pending"
const preRestoreGCKey = "pre_restore_gc"

// Snapshot store caps: at most 5 snapshots and 192MiB of archives
// (three max-size archives) — enough rollback history without
// letting restores eat the disk.
const (
	MaxPreRestoreSnapshots     = 5
	MaxPreRestoreSnapshotBytes = 192 << 20
)

type preRestoreSnapshotRecord struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Archive   string `json:"archive"`
}

// PreRestoreSnapshotInfo is the archive-less listing view.
type PreRestoreSnapshotInfo struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	SizeBytes int    `json:"size_bytes"`
}

func preRestoreRecordKey(id string) string { return preRestoreRecordPrefix + id }

// loadPreRestoreIndex returns snapshot metadata oldest-first,
// migrating the round-7 single-blob list (and the pre-round-7
// single snapshot) into per-snapshot records on first touch.
// Caller holds backupMu.
func loadPreRestoreIndex(db *database.DB) []PreRestoreSnapshotInfo {
	var raw []struct {
		ID        string `json:"id"`
		CreatedAt int64  `json:"created_at"`
		SizeBytes int    `json:"size_bytes"`
		Archive   string `json:"archive"`
	}
	_ = db.GetSetting(preRestoreSnapshotsKey, &raw)
	index := make([]PreRestoreSnapshotInfo, 0, len(raw))
	migrated := false
	legacyPending := false
	for _, rec := range raw {
		if rec.ID == "" {
			continue
		}
		size := rec.SizeBytes
		if rec.Archive != "" {
			// Round-7 blob entry: split it into its own record.
			_ = db.SetSetting(preRestoreRecordKey(rec.ID), preRestoreSnapshotRecord{
				ID: rec.ID, CreatedAt: rec.CreatedAt, Archive: rec.Archive,
			})
			size = len(rec.Archive)
			migrated = true
		}
		index = append(index, PreRestoreSnapshotInfo{
			ID: rec.ID, CreatedAt: rec.CreatedAt, SizeBytes: size,
		})
	}
	var legacy struct {
		CreatedAt int64  `json:"created_at"`
		Archive   string `json:"archive"`
	}
	if err := db.GetSetting(preRestoreLegacyKey, &legacy); err == nil && legacy.Archive != "" {
		id := fmt.Sprintf("legacy-%d", legacy.CreatedAt)
		found := false
		for _, info := range index {
			if info.ID == id {
				found = true
			}
		}
		if !found {
			_ = db.SetSetting(preRestoreRecordKey(id), preRestoreSnapshotRecord{
				ID: id, CreatedAt: legacy.CreatedAt, Archive: legacy.Archive,
			})
			index = append(index, PreRestoreSnapshotInfo{
				ID: id, CreatedAt: legacy.CreatedAt, SizeBytes: len(legacy.Archive),
			})
		}
		// Legacy blob cleared only AFTER the index commit
		// below: clearing it first orphaned the migrated
		// record if the process died before the index save.
		legacyPending = true
		migrated = true
	}
	if migrated {
		if err := savePreRestoreIndex(db, index); err == nil && legacyPending {
			_ = db.SetSetting(preRestoreLegacyKey, map[string]any{})
		}
	}
	sweepPreRestoreOrphans(db, index)
	return index
}

// sweepPreRestoreOrphans deletes snapshot records a crash
// left outside the index (intent/GC bookkeeping, round 12)
// and clears the bookkeeping. Caller holds backupMu.
func sweepPreRestoreOrphans(db *database.DB, index []PreRestoreSnapshotInfo) {
	live := map[string]bool{}
	for _, info := range index {
		live[info.ID] = true
	}
	var intent string
	_ = db.GetSetting(preRestoreIntentKey, &intent)
	if intent != "" {
		if !live[intent] {
			deletePreRestoreRecord(db, intent)
		}
		_ = db.SetSetting(preRestoreIntentKey, "")
	}
	var gc []string
	_ = db.GetSetting(preRestoreGCKey, &gc)
	if len(gc) > 0 {
		for _, id := range gc {
			if id != "" && !live[id] {
				deletePreRestoreRecord(db, id)
			}
		}
		_ = db.SetSetting(preRestoreGCKey, []string{})
	}
}

// gcPreRestoreRecords records ids for deletion, deletes them,
// then clears the record: a crash in between is swept by the
// next load instead of orphaning the archives.
func gcPreRestoreRecords(db *database.DB, ids []string) {
	if len(ids) == 0 {
		return
	}
	_ = db.SetSetting(preRestoreGCKey, ids)
	for _, id := range ids {
		deletePreRestoreRecord(db, id)
	}
	_ = db.SetSetting(preRestoreGCKey, []string{})
}

func savePreRestoreIndex(db *database.DB, index []PreRestoreSnapshotInfo) error {
	if index == nil {
		index = []PreRestoreSnapshotInfo{}
	}
	return db.SetSetting(preRestoreSnapshotsKey, index)
}

func deletePreRestoreRecord(db *database.DB, id string) {
	_ = db.SetSetting(preRestoreRecordKey(id), map[string]any{})
}

// appendPreRestoreSnapshotLocked stores one snapshot as its own
// record, then enforces the count/size caps by pruning the oldest
// (never the one just written). Returns id, remaining count, total
// bytes and how many were pruned.
//
// Commit order (round 12): load index (sweeping old orphans),
// compute the kept/pruned sets in memory, write the intent,
// write the record, save the index -- THE commit point --
// clear the intent, and only then delete pruned records via
// the GC list. A failure before the commit deletes the new
// record and leaves every old snapshot and the index exactly
// as they were; a crash after it is swept on next load.
func appendPreRestoreSnapshotLocked(db *database.DB, createdAt int64, archive []byte) (string, int, int64, int, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, 0, 0, err
	}
	id := fmt.Sprintf("%d-%s", createdAt, hex.EncodeToString(raw))
	index := loadPreRestoreIndex(db)
	index = append(index, PreRestoreSnapshotInfo{
		ID: id, CreatedAt: createdAt, SizeBytes: len(archive),
	})
	var total int64
	for _, info := range index {
		total += int64(info.SizeBytes)
	}
	var prunedIDs []string
	for len(index) > 1 && (len(index) > MaxPreRestoreSnapshots || total > MaxPreRestoreSnapshotBytes) {
		oldest := index[0]
		index = index[1:]
		total -= int64(oldest.SizeBytes)
		prunedIDs = append(prunedIDs, oldest.ID)
	}
	if err := db.SetSetting(preRestoreIntentKey, id); err != nil {
		return "", 0, 0, 0, err
	}
	if err := db.SetSetting(preRestoreRecordKey(id), preRestoreSnapshotRecord{
		ID: id, CreatedAt: createdAt, Archive: string(archive),
	}); err != nil {
		_ = db.SetSetting(preRestoreIntentKey, "")
		return "", 0, 0, 0, err
	}
	if err := savePreRestoreIndex(db, index); err != nil {
		// Not committed: remove the new record, keep every
		// old snapshot (pruning has not happened yet).
		deletePreRestoreRecord(db, id)
		_ = db.SetSetting(preRestoreIntentKey, "")
		return "", 0, 0, 0, err
	}
	_ = db.SetSetting(preRestoreIntentKey, "")
	gcPreRestoreRecords(db, prunedIDs)
	return id, len(index), total, len(prunedIDs), nil
}

// ListPreRestoreSnapshots returns snapshot metadata, newest first.
func ListPreRestoreSnapshots(db *database.DB) []PreRestoreSnapshotInfo {
	backupMu.Lock()
	defer backupMu.Unlock()
	index := loadPreRestoreIndex(db)
	out := make([]PreRestoreSnapshotInfo, 0, len(index))
	for i := len(index) - 1; i >= 0; i-- {
		out = append(out, index[i])
	}
	return out
}

// PreRestoreSnapshotDiskUsage reports the snapshot store's disk
// footprint: count, total archive bytes, and the caps.
func PreRestoreSnapshotDiskUsage(db *database.DB) (count int, totalBytes int64) {
	backupMu.Lock()
	defer backupMu.Unlock()
	for _, info := range loadPreRestoreIndex(db) {
		count++
		totalBytes += int64(info.SizeBytes)
	}
	return count, totalBytes
}

func findPreRestoreSnapshot(db *database.DB, id string) (preRestoreSnapshotRecord, bool) {
	for _, info := range loadPreRestoreIndex(db) {
		if info.ID != id {
			continue
		}
		var rec preRestoreSnapshotRecord
		if err := db.GetSetting(preRestoreRecordKey(id), &rec); err == nil && rec.Archive != "" {
			return rec, true
		}
		return preRestoreSnapshotRecord{}, false
	}
	return preRestoreSnapshotRecord{}, false
}

// PreRestoreSnapshotArchive returns one snapshot's archive bytes
// for download.
func PreRestoreSnapshotArchive(db *database.DB, id string) ([]byte, PreRestoreSnapshotInfo, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	rec, ok := findPreRestoreSnapshot(db, id)
	if !ok {
		return nil, PreRestoreSnapshotInfo{}, fmt.Errorf("pre-restore snapshot not found")
	}
	return []byte(rec.Archive), PreRestoreSnapshotInfo{
		ID: rec.ID, CreatedAt: rec.CreatedAt, SizeBytes: len(rec.Archive),
	}, nil
}

// RestorePreRestoreSnapshot restores one stored snapshot. The
// restore itself snapshots the current state first (appended, so
// this snapshot survives until confirmed — subject to the caps).
func RestorePreRestoreSnapshot(db *database.DB, id, passphrase string) (RestoreResult, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	rec, ok := findPreRestoreSnapshot(db, id)
	if !ok {
		return RestoreResult{}, fmt.Errorf("pre-restore snapshot not found")
	}
	return restoreBackupArchiveLocked(db, []byte(rec.Archive), passphrase)
}

// ConfirmPreRestoreSnapshot dismisses a snapshot: the operator
// confirmed the restore it guarded, so it may be deleted. Until
// then snapshots are kept (subject to the caps).
func ConfirmPreRestoreSnapshot(db *database.DB, id string) error {
	backupMu.Lock()
	defer backupMu.Unlock()
	index := loadPreRestoreIndex(db)
	kept := index[:0]
	found := false
	for _, info := range index {
		if info.ID == id {
			found = true
			continue
		}
		kept = append(kept, info)
	}
	if !found {
		return fmt.Errorf("pre-restore snapshot not found")
	}
	// Index commit first (round 12): deleting the record
	// first left the index pointing at a gone snapshot when
	// the index write failed.
	if err := savePreRestoreIndex(db, kept); err != nil {
		return err
	}
	gcPreRestoreRecords(db, []string{id})
	return nil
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

type masterPresence struct {
	resellers, wallets, walletTx, billing, gateways, nodes, joinCodes bool
}

func (m masterPresence) all() bool {
	return m.resellers && m.wallets && m.walletTx && m.billing &&
		m.gateways && m.nodes && m.joinCodes
}

type masterFallback struct {
	resellers, gateways, nodes []string
	// caps: enforced user cap per surviving reseller (archives
	// that do not carry a resellers section).
	caps map[string]int
}

// enforcedUserCap mirrors checkResellerClientCaps (round 16):
// legacy/trial/manual panels always enforce MaxUsers; a PAYG
// panel enforces it only when the offer/admin marked it
// (UserCapEnforced). Import used to look at the flag alone, so
// a manual/trial archive over its cap restored cleanly.
func enforcedUserCap(r *database.Reseller, mode string) (int, bool) {
	if r == nil || r.MaxUsers <= 0 {
		return 0, false
	}
	if mode == database.BillingPayg && !r.UserCapEnforced {
		return 0, false
	}
	return r.MaxUsers, true
}

// validHexHash reports a hex SHA-256 digest (credential/join/update
// hashes are stored in exactly that form).
func validHexHash(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// validPasswordHash reports the pbkdf2-sha256 verifier form every
// reseller/admin password is stored in.
func validPasswordHash(v string) bool {
	parts := strings.Split(v, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters <= 0 {
		return false
	}
	for _, part := range parts[2:] {
		if part == "" {
			return false
		}
		if _, err := base64.RawStdEncoding.DecodeString(part); err != nil {
			if _, err := base64.StdEncoding.DecodeString(part); err != nil {
				return false
			}
		}
	}
	return true
}

// validateMasterRefs checks uniqueness, enums, hashes, negative
// amounts and referential integrity of the master sections the
// archive carries, before any write. References into a section the
// archive does not carry resolve against the target panel's
// surviving records (fallback).
func validateMasterRefs(payload *backupPayload, present masterPresence, fallback masterFallback) error {
	resellers := map[string]bool{}
	for _, id := range fallback.resellers {
		resellers[id] = true
	}
	names := map[string]bool{}
	telegramIDs := map[string]bool{}
	resellerByID := map[string]*database.Reseller{}
	for i := range payload.Resellers {
		resellerByID[payload.Resellers[i].ID] = &payload.Resellers[i]
	}
	for _, r := range payload.Resellers {
		if r.ID == "" || r.Username == "" || names[r.Username] {
			return fmt.Errorf("backup contains an incomplete or duplicate reseller record")
		}
		if present.resellers && resellers[r.ID] && !containsString(fallback.resellers, r.ID) {
			return fmt.Errorf("backup contains a duplicate reseller record")
		}
		resellers[r.ID] = true
		names[r.Username] = true
		if !validPasswordHash(r.PasswordHash) {
			return fmt.Errorf("backup reseller %q has an invalid password hash", r.ID)
		}
		switch r.NodeMode {
		case "", database.NodeModeMaster, database.NodeModeOwn:
		default:
			return fmt.Errorf("backup reseller %q has invalid node_mode %q", r.ID, r.NodeMode)
		}
		if r.MaxUsers < 0 || r.MaxUsers > 1000000 || r.TrafficCapBytes < 0 || r.ExpiresAt < 0 ||
			r.PanelOfferExpiresAt < 0 ||
			r.BotTrialDays < 0 || r.BotReferralPercent < 0 || r.BotReferralPercent > 100 {
			return fmt.Errorf("backup reseller %q has negative or out-of-range caps", r.ID)
		}
		for _, plan := range r.AllowedPlans {
			if plan != matcher.PlanGaming && !matcher.IsLegacyPlan(plan) {
				return fmt.Errorf("backup reseller %q has invalid allowed plan %q", r.ID, plan)
			}
		}
		// Round 16: one Telegram id per panel (the sales-bot
		// identity), numeric shape only.
		if tg := strings.TrimSpace(r.TelegramUserID); tg != "" {
			if n, err := strconv.ParseInt(tg, 10, 64); err != nil || n <= 0 ||
				strconv.FormatInt(n, 10) != tg {
				return fmt.Errorf("backup reseller %q has invalid telegram_user_id", r.ID)
			}
			if telegramIDs[tg] {
				return fmt.Errorf("backup contains duplicate telegram_user_id %q", tg)
			}
			telegramIDs[tg] = true
		}
	}
	// Duplicate reseller IDs inside the archive itself.
	seenResellerIDs := map[string]bool{}
	for _, r := range payload.Resellers {
		if seenResellerIDs[r.ID] {
			return fmt.Errorf("backup contains a duplicate reseller record")
		}
		seenResellerIDs[r.ID] = true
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
		case database.BillingLegacy, database.BillingTrial, database.BillingPayg, database.BillingManual, "":
		default:
			return fmt.Errorf("backup contains an invalid billing mode")
		}
		if w.TrialEndsAt < 0 || w.LastBilledAt < 0 || w.ManualTrafficUsedBytes < 0 ||
			w.ManualCarryBytes < 0 {
			return fmt.Errorf("backup wallet for %q has negative timestamps", w.ResellerID)
		}
		for _, seen := range w.ManualTrafficSeen {
			if seen < 0 {
				return fmt.Errorf("backup wallet for %q has negative manual traffic baseline", w.ResellerID)
			}
		}
		// Round 16 manual/trial invariants, exactly as create
		// enforces them: a manual panel needs a fixed term, a
		// trial needs its end. An archive missing either would
		// restore a panel that serves forever (manual) or
		// flips to balance-driven service (trial).
		switch w.BillingMode {
		case database.BillingManual:
			if r := resellerByID[w.ResellerID]; r != nil &&
				r.PanelOfferExpiresAt <= 0 && r.ExpiresAt <= 0 {
				return fmt.Errorf("backup manual reseller %q has no fixed term", w.ResellerID)
			}
		case database.BillingTrial:
			if w.TrialEndsAt <= 0 {
				return fmt.Errorf("backup trial reseller %q has no trial end", w.ResellerID)
			}
		}
	}
	txIDs := map[string]bool{}
	txOrders := map[string]bool{}
	for _, tx := range payload.ResellerWalletTx {
		if tx.ID == "" || txIDs[tx.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate wallet transaction")
		}
		txIDs[tx.ID] = true
		if tx.ResellerID == "" {
			return fmt.Errorf("backup wallet transaction %q has no reseller", tx.ID)
		}
		// Ledger rows are history: a row for a since-deleted
		// reseller may ride along in a legacy archive, but in a
		// complete archive the reseller set is authoritative.
		if present.resellers && !resellers[tx.ResellerID] {
			return fmt.Errorf("backup wallet transaction references unknown reseller %q", tx.ResellerID)
		}
		if tx.BalanceAfterMicro < 0 || tx.PeriodStart < 0 || tx.PeriodEnd < 0 ||
			(tx.PeriodEnd > 0 && tx.PeriodStart > 0 && tx.PeriodEnd < tx.PeriodStart) {
			return fmt.Errorf("backup wallet transaction %q has invalid amounts or period", tx.ID)
		}
		if tx.OrderID != "" {
			key := tx.OrderID + "|" + tx.Kind
			if txOrders[key] {
				return fmt.Errorf("backup contains duplicate wallet transactions for one order")
			}
			txOrders[key] = true
		}
	}
	billing := map[string]bool{}
	for _, b := range payload.ResellerUserBilling {
		if b.UserID == "" || b.ResellerID == "" || billing[b.UserID] {
			return fmt.Errorf("backup contains an incomplete or duplicate billing record")
		}
		billing[b.UserID] = true
		if present.resellers && !resellers[b.ResellerID] {
			return fmt.Errorf("backup billing references unknown reseller %q", b.ResellerID)
		}
		if b.StartedAt < 0 || b.EndedAt < 0 || (b.EndedAt > 0 && b.EndedAt < b.StartedAt) {
			return fmt.Errorf("backup billing record for %q has an invalid period", b.UserID)
		}
	}
	gateways := map[string]bool{}
	for _, id := range fallback.gateways {
		gateways[id] = true
	}
	seenGatewayIDs := map[string]bool{}
	for _, g := range payload.Gateways {
		if g.ID == "" || seenGatewayIDs[g.ID] {
			return fmt.Errorf("backup contains an incomplete or duplicate gateway record")
		}
		seenGatewayIDs[g.ID] = true
		gateways[g.ID] = true
		if g.OwnerResellerID != "" && !resellers[g.OwnerResellerID] {
			return fmt.Errorf("backup gateway references unknown reseller %q", g.OwnerResellerID)
		}
		switch g.ApprovalStatus {
		case database.GatewayAwaitingJoin, database.GatewayPendingApproval,
			database.GatewayApproved, database.GatewayRejected, "":
		default:
			return fmt.Errorf("backup gateway %q has invalid approval_status %q", g.ID, g.ApprovalStatus)
		}
		for _, hash := range []string{g.CredentialHash, g.PrevCredentialHash, g.ProvisionalCredentialHash, g.UpdateSHA256} {
			if hash != "" && !validHexHash(hash) {
				return fmt.Errorf("backup gateway %q has an invalid credential/update hash", g.ID)
			}
		}
		if g.UsageBytes < 0 || g.LastClientCount < 0 || g.ConfigVersion < 0 ||
			g.CacheFlushSeq < 0 || g.LastAppliedConfigVersion < 0 ||
			g.CPUPercent < 0 || g.CPUPercent > 1000 || g.MemoryPercent < 0 || g.MemoryPercent > 100 ||
			g.DiskPercent < 0 || g.DiskPercent > 100 || g.DiskFreeMB < 0 || g.UptimeSeconds < 0 {
			return fmt.Errorf("backup gateway %q has negative or out-of-range counters", g.ID)
		}
	}
	nodes := map[string]bool{}
	for _, id := range fallback.nodes {
		nodes[id] = true
	}
	seenNodeIDs := map[string]bool{}
	tenants := map[string]bool{}
	for _, n := range payload.LogicalNodes {
		if n.ID == "" || n.GatewayID == "" || n.TenantID == "" || seenNodeIDs[n.ID] || tenants[n.TenantID] {
			return fmt.Errorf("backup contains an incomplete or duplicate node record")
		}
		seenNodeIDs[n.ID] = true
		tenants[n.TenantID] = true
		nodes[n.ID] = true
		if !gateways[n.GatewayID] && !database.IsDefaultInternalGateway(n.GatewayID) {
			return fmt.Errorf("backup node references unknown gateway %q", n.GatewayID)
		}
		if n.Plan != "" && n.Plan != matcher.PlanGaming && !matcher.IsLegacyPlan(n.Plan) {
			return fmt.Errorf("backup node %q has invalid plan %q", n.ID, n.Plan)
		}
		if n.UsageBytes < 0 || n.LastClientCount < 0 {
			return fmt.Errorf("backup node %q has negative counters", n.ID)
		}
		for _, ip := range n.RegisteredUserIPs {
			if net.ParseIP(strings.TrimSpace(ip)) == nil {
				return fmt.Errorf("backup node %q has invalid registered IP %q", n.ID, ip)
			}
		}
	}
	codes := map[string]bool{}
	codeHashes := map[string]bool{}
	for _, c := range payload.JoinCodes {
		if c.ID == "" || c.GatewayID == "" || codes[c.ID] || codeHashes[c.CodeHash] {
			return fmt.Errorf("backup contains an incomplete or duplicate join code")
		}
		if !validHexHash(c.CodeHash) {
			return fmt.Errorf("backup join code %q has an invalid code hash", c.ID)
		}
		codes[c.ID] = true
		codeHashes[c.CodeHash] = true
		if !gateways[c.GatewayID] {
			return fmt.Errorf("backup join code references unknown gateway %q", c.GatewayID)
		}
		if c.ExpiresAt < 0 || c.UsedAt < 0 || c.RevokedAt < 0 {
			return fmt.Errorf("backup join code %q has negative timestamps", c.ID)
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
	// Enforced user cap: an archive whose reseller users exceed
	// the enforced cap (panel-offer/admin cap) is refused whole,
	// before any write — restore never lands an over-cap panel
	// and never silently drops users to fit. Legacy grandfathered
	// over-cap state (cap not enforced) restores as before; new
	// creates stay blocked until under the cap.
	enforcedCaps := map[string]int{}
	for id, capUsers := range fallback.caps {
		enforcedCaps[id] = capUsers
	}
	walletModes := map[string]string{}
	for _, w := range payload.ResellerWallets {
		walletModes[w.ResellerID] = w.BillingMode
	}
	for i := range payload.Resellers {
		r := &payload.Resellers[i]
		if capUsers, ok := enforcedUserCap(r, walletModes[r.ID]); ok {
			enforcedCaps[r.ID] = capUsers
		} else {
			delete(enforcedCaps, r.ID)
		}
	}
	if len(enforcedCaps) > 0 {
		counts := map[string]int{}
		for _, c := range payload.Clients {
			if c.OwnerResellerID != "" {
				counts[c.OwnerResellerID]++
			}
		}
		for id, capUsers := range enforcedCaps {
			if counts[id] > capUsers {
				return fmt.Errorf("backup refused: reseller %q has %d users, over its enforced user cap of %d (بازیابی رد شد: تعداد کاربر نماینده از سقف %d بیشتر است)", id, counts[id], capUsers, capUsers)
			}
		}
	}
	// Reseller node assignments must name nodes that will exist.
	for _, r := range payload.Resellers {
		for _, nodeID := range r.AllowedNodeIDs {
			if !nodes[nodeID] && !database.IsDefaultInternalNode(nodeID) {
				return fmt.Errorf("backup reseller %q is assigned unknown node %q", r.ID, nodeID)
			}
		}
	}
	return nil
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// normalizeMasterPayload migrates legacy record shapes in place:
// empty node_mode (pre-mode resellers with assigned nodes were
// master-mode), empty billing_mode (legacy), a reseller with no
// wallet row at all (legacy panel — synthesise the legacy wallet
// so PAYG paths never meet a wallet-less reseller), and an empty
// gateway approval status (awaiting join).
func normalizeMasterPayload(payload *backupPayload, present masterPresence) {
	walletModes := map[string]string{}
	for _, w := range payload.ResellerWallets {
		walletModes[w.ResellerID] = w.BillingMode
	}
	for i := range payload.Resellers {
		r := &payload.Resellers[i]
		r.TelegramUserID = strings.TrimSpace(r.TelegramUserID)
		if walletModes[r.ID] == database.BillingManual {
			// Round 16: manual invariants exactly as create
			// lands them — the cap always binds (0 = explicitly
			// unlimited) and the term lives in
			// PanelOfferExpiresAt, never the legacy expiry.
			r.UserCapEnforced = true
			if r.PanelOfferExpiresAt <= 0 && r.ExpiresAt > 0 {
				r.PanelOfferExpiresAt = r.ExpiresAt
			}
			r.ExpiresAt = 0
		}
		if r.NodeMode == "" {
			if len(r.AllowedNodeIDs) > 0 {
				r.NodeMode = database.NodeModeMaster
			} else {
				r.NodeMode = database.NodeModeOwn
			}
		}
		for j, plan := range r.AllowedPlans {
			if matcher.IsLegacyPlan(plan) {
				r.AllowedPlans[j] = matcher.PlanGaming
			}
		}
	}
	for i := range payload.ResellerWallets {
		if payload.ResellerWallets[i].BillingMode == "" {
			payload.ResellerWallets[i].BillingMode = database.BillingLegacy
		}
	}
	if present.resellers && present.wallets {
		have := map[string]bool{}
		for _, w := range payload.ResellerWallets {
			have[w.ResellerID] = true
		}
		for _, r := range payload.Resellers {
			if !have[r.ID] {
				payload.ResellerWallets = append(payload.ResellerWallets, database.ResellerWallet{
					ResellerID: r.ID, BillingMode: database.BillingLegacy,
					CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
				})
			}
		}
	}
	for i := range payload.Gateways {
		if payload.Gateways[i].ApprovalStatus == "" {
			payload.Gateways[i].ApprovalStatus = database.GatewayAwaitingJoin
		}
		if payload.Gateways[i].ConfigVersion < 1 {
			payload.Gateways[i].ConfigVersion = 1
		}
	}
	for i := range payload.LogicalNodes {
		if payload.LogicalNodes[i].Plan == "" || matcher.IsLegacyPlan(payload.LogicalNodes[i].Plan) {
			payload.LogicalNodes[i].Plan = matcher.PlanGaming
		}
	}
}
