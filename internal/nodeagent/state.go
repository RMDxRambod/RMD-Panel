package nodeagent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Credential is the node identity the central service returns, in two
// stages. Joining with the one-time code yields a PENDING credential:
// it may only poll heartbeat for the admin's decision and receives no
// user/plan config and serves nobody. Approval delivers the FINAL
// credential (Approved=true), which replaces the pending one in the same
// 0600 file. It is never logged and never sent anywhere except as the
// Authorization bearer on outbound heartbeat requests.
type Credential struct {
	NodeID     string `json:"node_id"`
	Credential string `json:"credential"`
	InstanceID string `json:"instance_id"`
	JoinedAt   int64  `json:"joined_at"`
	// Pending marks the pre-approval polling credential. Files written
	// before pending approval existed have neither flag and are final.
	Pending  bool `json:"pending,omitempty"`
	Approved bool `json:"approved,omitempty"`
	// PublicIP/Domain are the values the central service confirmed or
	// assigned at approval (the node detects candidates itself; the
	// panel is the authority). Persisted so a restart is stable.
	PublicIP string `json:"public_ip,omitempty"`
	Domain   string `json:"domain,omitempty"`
	// KeyFingerprint is the node public key the admin approved.
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	// PanelURL is the origin this credential belongs to
	// (round 14). It lived only in node.json, so a lost
	// node.json orphaned every gateway credential: the
	// installer could see the identities but not which
	// panel each one joins, and reinstall dead-ended.
	// The origin is not a secret; persisting it beside the
	// credential lets reinstall rebuild panels[] from the
	// credential dirs alone. Older files lack it.
	PanelURL string `json:"panel_url,omitempty"`
}

// IsApproved reports whether this is the final, post-approval credential.
func (c *Credential) IsApproved() bool {
	return c != nil && (c.Approved || !c.Pending)
}

// identity is the pre-join stable instance identity, persisted before the
// join code is spent so a retry after a lost response presents the same
// instance_id (the server contract requires join to be idempotent for
// the same code + instance_id pair).
type identity struct {
	InstanceID string `json:"instance_id"`
	CreatedAt  int64  `json:"created_at"`
}

// appliedConfig is the last successfully applied central snapshot, cached
// 0600 (it carries subscriber IPs) so a restart can serve the last known
// configuration while the central service is unreachable. A cached
// disabled snapshot stays disabled across restarts.
type appliedConfig struct {
	ConfigVersion int64         `json:"config_version"`
	Enabled       bool          `json:"enabled"`
	Config        *RemoteConfig `json:"config"`
	AppliedAt     int64         `json:"applied_at"`
}

// Status is the operator-visible state, written to <data_dir>/status.json
// on every transition and heartbeat. It carries no credential and no
// subscriber data. `whiteprivatedns node status -config ...` prints it.
type Status struct {
	InstanceID     string `json:"instance_id"`
	Name           string `json:"name,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	Mode           Mode   `json:"mode"`
	State          string `json:"state"` // unjoined|joining|pending_approval|serving|disabled|rejected|expired|credential_invalid|duplicate_credential|degraded|offline|error|stopped
	Approved       bool   `json:"approved"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	Enabled        bool   `json:"enabled"`
	Serving        bool   `json:"serving"`
	BindIP         string `json:"bind_ip"`
	PublicIP       string `json:"public_ip"`
	Domain         string `json:"domain,omitempty"`
	Version        string `json:"version"`
	ConfigVersion  int64  `json:"config_version"`
	Joined         bool   `json:"joined"`
	LastHeartbeat  int64  `json:"last_heartbeat_at,omitempty"`
	// OfflineGraceExpiresAt: cached config stops serving after
	// this instant if the panel stays unreachable (72h grace).
	OfflineGraceExpiresAt int64          `json:"offline_grace_expires_at,omitempty"`
	LastError             string         `json:"last_error,omitempty"`
	StartedAt             int64          `json:"started_at"`
	UpdatedAt             int64          `json:"updated_at"`
	Tenants               []TenantStatus `json:"tenants,omitempty"`
	// Panels is present only on a multi-panel gateway: one entry per
	// panel connection, so the seller can see which customer's node
	// is pending/rejected/disabled while the others keep serving.
	// Like the rest of the status file it carries no credential and
	// no subscriber data.
	Panels []PanelStatus `json:"panels,omitempty"`
	// TenantGC reports deleted-tenant directory garbage
	// collection (round 8): orphaned dirs kept for the grace
	// window, their size against the cap, and what the last
	// sweep deleted. No tenant ids or subscriber data.
	TenantGC *TenantGCStatus `json:"tenant_gc,omitempty"`
	// Transports is the live DoH/DoT report (round 29): the
	// staged-update applier gates "healthy" on it (fresh
	// internal probe verdict or a real local handshake, plus
	// a local DNS answer). Pointer so a status file written
	// by an older binary (field absent) is distinguishable
	// from a current one reporting no certificate.
	Transports *TransportReport `json:"transports,omitempty"`
}

// TenantGCStatus is the operator-visible deleted-tenant GC
// report in status.json.
type TenantGCStatus struct {
	OrphanedDirs  int    `json:"orphaned_dirs"`
	OrphanedBytes int64  `json:"orphaned_bytes"`
	DeletedDirs   int    `json:"deleted_dirs"`
	DeletedBytes  int64  `json:"deleted_bytes"`
	CapBytes      int64  `json:"cap_bytes"`
	GraceDays     int    `json:"grace_days"`
	LastRunAt     int64  `json:"last_run_at"`
	LastError     string `json:"last_error,omitempty"`
}

// PanelStatus is one panel connection's operator-visible state.
type PanelStatus struct {
	Name                  string `json:"name"`
	NodeID                string `json:"node_id,omitempty"`
	InstanceID            string `json:"instance_id,omitempty"`
	State                 string `json:"state"`
	Approved              bool   `json:"approved"`
	Enabled               bool   `json:"enabled"`
	Serving               bool   `json:"serving"`
	ConfigVersion         int64  `json:"config_version"`
	KeyFingerprint        string `json:"key_fingerprint,omitempty"`
	Domain                string `json:"domain,omitempty"`
	LastHeartbeat         int64  `json:"last_heartbeat_at,omitempty"`
	OfflineGraceExpiresAt int64  `json:"offline_grace_expires_at,omitempty"`
	LastError             string `json:"last_error,omitempty"`
}

type TenantStatus struct {
	// TenantID is always the panel's own tenant_id, never the
	// internal namespaced key. Panel (multi-panel status file only,
	// never sent in a heartbeat) names the connection it came from.
	TenantID string `json:"tenant_id"`
	Panel    string `json:"panel,omitempty"`
	// Name is the logical node's display name from the panel snapshot.
	// The seller-facing usage report shows this name only — never a
	// subscriber name, address or subscription link.
	Name    string `json:"name,omitempty"`
	Enabled bool   `json:"enabled"`
	// Online is enabled, unexpired and under the traffic cap; the CLI
	// also requires the gateway itself to be serving and fresh.
	Online bool `json:"online"`
	// Relayed-traffic totals for this logical node alone (server-local
	// day/month), persisted across restarts in its own usage ledger.
	UsageTodayBytes uint64   `json:"usage_today_bytes"`
	UsageMonthBytes uint64   `json:"usage_month_bytes"`
	UsageTotalBytes uint64   `json:"usage_total_bytes"`
	Domain          string   `json:"domain,omitempty"`
	AllowedPlans    []string `json:"allowed_plans,omitempty"`
	Clients         int      `json:"clients"`
	MaxClients      int      `json:"max_clients,omitempty"`
	ExpiresAt       int64    `json:"expires_at,omitempty"`
	TrafficUsed     uint64   `json:"traffic_used_bytes,omitempty"`
	TrafficCap      uint64   `json:"traffic_cap_bytes,omitempty"`
	AllowAll        bool     `json:"allow_all"`
	LastError       string   `json:"last_error,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// writeFileAtomic0600 writes via a same-directory temp file + rename so a
// crash never leaves a torn credential/config, and the result is 0600
// regardless of umask or a pre-existing looser file.
func writeFileAtomic0600(path string, data []byte) error {
	return writeFileAtomic(path, data, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// Rename preserves the temp file's mode; assert it anyway in case a
	// filesystem ignored the chmod.
	if err := os.Chmod(path, perm); err != nil {
		return err
	}
	// The rename itself is only durable once the directory is
	// fsynced: without this a power cut can resurrect the old
	// file (or lose the new credential/config entirely) even
	// though the temp file was fsynced before the rename.
	return syncDir(dir)
}

// syncDir fsyncs a directory so a rename/create inside it survives
// a power cut.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func writeJSON0600(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(path, append(data, '\n'))
}

// readJSONFile reads a state JSON file with a hard cap and
// non-regular refusal (round 16: identity/credential/applied-
// config/status/usage still went through unbounded os.ReadFile,
// so a FIFO planted at a state path blocked the agent forever
// and a huge file loaded whole into memory).
func readJSONFile(path string, v any) error {
	return readJSONFileBounded(path, v, 32<<20)
}

func readJSONFileBounded(path string, v any, maxBytes int64) error {
	data, err := readStateFileBounded(path, maxBytes)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// loadOrCreateIdentity returns the configured instance_id, else the
// persisted one, else generates and persists a fresh one (0600).
func loadOrCreateIdentity(cfg *InstanceConfig) (string, error) {
	if cfg.InstanceID != "" {
		return cfg.InstanceID, nil
	}
	path := filepath.Join(cfg.DataDir, "identity.json")
	var id identity
	if err := readJSONFileBounded(path, &id, 64<<10); err == nil {
		// An existing identity file with no/invalid id is corrupt,
		// not absent: minting a fresh id here would change the
		// instance the panel approved and break join idempotency.
		if !validInstanceID(id.InstanceID) {
			return "", fmt.Errorf("node identity file %s is corrupt (missing/invalid instance_id); repair or remove it and re-join", path)
		}
		return id.InstanceID, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read node identity: %w", err)
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id = identity{InstanceID: "node-" + hex.EncodeToString(b), CreatedAt: time.Now().Unix()}
	if err := writeJSON0600(path, id); err != nil {
		return "", fmt.Errorf("store node identity: %w", err)
	}
	return id.InstanceID, nil
}

func validInstanceID(id string) bool { return instanceIDPattern.MatchString(id) }

func loadCredential(path string) (*Credential, error) {
	var cred Credential
	if err := readJSONFileBounded(path, &cred, 64<<10); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read node credential: %w", err)
	}
	if cred.NodeID == "" || cred.Credential == "" {
		return nil, fmt.Errorf("node credential file %s is incomplete (missing node_id or credential); remove it and join again with a fresh code", path)
	}
	if cred.Pending && cred.Approved {
		// Ambiguous stage: treating it as approved would serve
		// config on a credential the panel may not have approved.
		return nil, fmt.Errorf("node credential file %s is corrupt (both pending and approved); remove it and join again with a fresh code", path)
	}
	if cred.InstanceID != "" && !validInstanceID(cred.InstanceID) {
		return nil, fmt.Errorf("node credential file %s has an invalid instance_id", path)
	}
	if cred.JoinedAt < 0 {
		return nil, fmt.Errorf("node credential file %s has a negative joined_at", path)
	}
	if cred.PublicIP != "" && net.ParseIP(cred.PublicIP) == nil {
		return nil, fmt.Errorf("node credential file %s has an invalid public_ip", path)
	}
	if cred.KeyFingerprint != "" {
		if raw, err := hex.DecodeString(cred.KeyFingerprint); err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("node credential file %s has an invalid key_fingerprint", path)
		}
	}
	return &cred, nil
}

func storeCredential(path string, cred *Credential) error {
	if err := writeJSON0600(path, cred); err != nil {
		return fmt.Errorf("store node credential: %w", err)
	}
	return nil
}

func (c *InstanceConfig) appliedConfigPath() string {
	return filepath.Join(c.DataDir, "applied-config.json")
}

func (c *InstanceConfig) statusPath() string {
	return filepath.Join(c.DataDir, "status.json")
}

func loadAppliedConfig(cfg *InstanceConfig) (*appliedConfig, error) {
	var ac appliedConfig
	if err := readJSONFile(cfg.appliedConfigPath(), &ac); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read cached node config: %w", err)
	}
	if ac.AppliedAt == 0 && (ac.Config != nil || ac.Enabled) {
		// Round 16: a cache with applied_at=0 (legacy writer,
		// hand-restored file, torn field) got NO grace deadline
		// at all -- gateOpen treats deadline 0 as unbounded, so
		// the cached snapshot served forever past the 72h cap.
		// Age it by the file's mtime instead: the deadline is
		// mtime+72h, already past for an old cache, and a future
		// mtime is clamped to now so it cannot stretch grace.
		ac.AppliedAt = time.Now().Unix()
		if info, err := os.Stat(cfg.appliedConfigPath()); err == nil {
			if mtime := info.ModTime().Unix(); mtime > 0 &&
				mtime < ac.AppliedAt {
				ac.AppliedAt = mtime
			}
		}
	}
	if err := validateAppliedConfig(&ac, time.Now()); err != nil {
		return nil, fmt.Errorf("cached node config %s is invalid: %w", cfg.appliedConfigPath(), err)
	}
	return &ac, nil
}

// validateAppliedConfig rejects a cached snapshot whose wrapper and
// payload disagree, or whose apply time is in the future (which
// would stretch the 72h offline grace indefinitely).
func validateAppliedConfig(ac *appliedConfig, now time.Time) error {
	if ac.ConfigVersion < 0 {
		return fmt.Errorf("config_version %d is negative", ac.ConfigVersion)
	}
	if ac.AppliedAt < 0 || ac.AppliedAt > now.Unix()+300 {
		return fmt.Errorf("applied_at %d is out of range", ac.AppliedAt)
	}
	if ac.Config != nil && ac.Config.ConfigVersion != 0 &&
		ac.Config.ConfigVersion != ac.ConfigVersion {
		return fmt.Errorf("wrapper config_version %d does not match snapshot %d",
			ac.ConfigVersion, ac.Config.ConfigVersion)
	}
	if ac.Config == nil && ac.Enabled {
		return fmt.Errorf("enabled cached state carries no config snapshot")
	}
	return nil
}

func storeAppliedConfig(cfg *InstanceConfig, ac *appliedConfig) error {
	if err := writeJSON0600(cfg.appliedConfigPath(), ac); err != nil {
		return fmt.Errorf("cache applied node config: %w", err)
	}
	return nil
}

// LoadStatus reads the status file for `node status`. It needs only the
// instance config (for the data dir) and never touches the credential.
func LoadStatus(cfg *InstanceConfig) (*Status, error) {
	var st Status
	if err := readJSONFileBounded(cfg.statusPath(), &st, 4<<20); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no status file at %s — the node has not run yet with this config", cfg.statusPath())
		}
		return nil, err
	}
	return &st, nil
}
