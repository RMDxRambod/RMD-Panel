package nodeagent

import (
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// panelConnection is one independent panel connection of this gateway
// process: a logical node (or set of logical nodes) sold to one
// customer joins only this panel.
//
// Everything that must never leak between customers lives here, per
// connection: the panel address and outbound client, the one-time
// join code file, the instance_id, the Ed25519 identity, the
// credential, the applied-config cache (inside cfg.DataDir), the
// desired enable/blocked/expiry state and the tenant set. The Agent
// owns only what is genuinely shared: the bound ports, the DNS/SNI
// servers, the routing table merging every connection's tenants, and
// the seller-facing status file.
//
// The historical single-panel shape is one connection with an empty
// name whose cfg is the instance config itself, so its files, tenant
// keys and behaviour are exactly what they were before panels existed.
type panelConnection struct {
	agent *Agent
	// name is the connection label from the panels array; "" is the
	// legacy single connection. It namespaces internal tenant keys.
	name string
	// cfg is this connection's view of the instance config: its own
	// panel_url, data dir and credential file; shared bind/ports.
	cfg *InstanceConfig
	// client talks only to this connection's panel, signed with this
	// connection's key.
	client *centralClient
	// joinCodeFile holds this connection's one-time join code. It is
	// read only for this panel and deleted after a successful join.
	joinCodeFile string

	instanceID string
	identity   *nodeIdentity
	// prepared is true once identity/credential/cache are loaded.
	// A connection that fails to prepare (corrupt local files) is
	// retried by its own loop and never blocks the other panels.
	prepared bool

	// opMu serialises this connection's join/heartbeat operations.
	// Different connections run in parallel; one slow panel never
	// delays another customer's heartbeat.
	opMu sync.Mutex
	// applyMu serialises snapshot applies for THIS connection
	// only (round 10): the agent-wide mu used to be held across
	// the whole apply (tenant DB decrypt/replace/fsync), so one
	// panel's large snapshot blocked every other panel's
	// heartbeat handling. agent.mu now covers only short
	// shared-state sections inside the apply.
	applyMu sync.Mutex

	// State below is guarded by agent.mu.
	cred             *Credential
	enabled          bool // desired state from this panel
	configVersion    int64
	cacheFlushSeq    int64
	hasApplied       bool
	appliedHash      string // content hash of applied snapshot (same-version change detection)
	serverConfigHash string // panel's stable config hash, echoed next heartbeat (round 6)
	usageCursor      int    // rotating window over client-usage reports
	lastHeartbeat    time.Time
	lastErr          string
	// heartbeatErr is the exact lastErr a failed heartbeat
	// (transport/transient, e.g. database_busy) recorded. It is
	// local status only: the next heartbeat must not report it
	// back to the panel (by the time that request lands the
	// error is stale), and a panel answer clears it. Any other
	// error overwriting lastErr makes the marker inert because
	// the strings no longer match.
	heartbeatErr      string
	state             string
	heartbeatInterval time.Duration
	nodeExpiresAt     int64
	// blockedState is this panel's decision that keeps its tenants
	// closed regardless of the enable flag: rejected / expired /
	// credential_invalid / duplicate_credential. Cleared on approval.
	// It never closes another panel's tenants or the shared listeners
	// while any tenant is still servable.
	blockedState string
	// unknownStreak counts consecutive unknown-status heartbeat
	// answers (round 31 grace, see heartbeatConnectionOnce).
	unknownStreak int
	// tenantKeys are the internal (namespaced) keys of the tenants in
	// this connection's currently applied snapshot, sorted.
	tenantKeys []string
	// updateStatus is this connection's update note (multi-panel:
	// panel-pushed updates are ignored, see heartbeat).
	updateStatus string
	// Per-panel DoH/DoT desired state on the shared gateway
	// listeners (round 20): dohWant/dotWant nil = default on.
	// The listeners run while ANY panel wants them; one panel
	// switching off never kills another panel's transports.
	dohWant, dotWant *bool
	// transportsErr is this panel's transport note (e.g. the
	// shared-hostname conflict), reported only to this panel.
	transportsErr string
	// acmeSeqApplied is this panel's last explicit ACME seq
	// (seq spaces are per panel; the global mirror is only a
	// persisted high-water mark).
	acmeSeqApplied int64
	// reinstallTransient is a one-shot reinstall_status report for
	// a directive that was refused without replacing the stored
	// state of the request still in flight (see reinstall.go).
	reinstallTransient *ReinstallStatus
	// benchmarkTransient is the same one-shot shape for a refused
	// benchmark directive (see benchmark.go).
	benchmarkTransient *BenchmarkResult
	// defaultTenantKey is this panel's default tenant (internal key)
	// for unknown source addresses, or "".
	defaultTenantKey string
	// pendingPersist is the applied snapshot whose cache write
	// failed (round 12): the live config is newer than
	// applied-config.json, so a restart would resurrect the
	// stale cached config. Kept in memory and retried on every
	// heartbeat/apply until it lands; persistErr mirrors the
	// failure into status. Guarded by persistMu, not agent.mu
	// (the file write + fsync must not stall other panels).
	persistMu      sync.Mutex
	pendingPersist *appliedConfig
	persistErr     string

	// Gate atomics mirror the state routing needs, so the query path
	// can test servability without taking agent.mu. Refreshed under
	// agent.mu whenever the underlying state changes.
	gateApproved  atomic.Bool
	gateEnabled   atomic.Bool
	gateBlocked   atomic.Bool
	gateExpiresAt atomic.Int64
	// gateGraceDeadline is the offline-grace deadline (unix): the
	// cached config serves at most offlineGraceSeconds past the
	// last successful heartbeat (or the cached snapshot's apply
	// time across a restart), then fails closed until the panel
	// answers again. 0 = no deadline yet (never applied).
	gateGraceDeadline atomic.Int64

	// Confirmed address for this connection (panel-assigned domain /
	// public IP), read by the portal without agent.mu.
	confirmedDomain   atomic.Value // string
	confirmedPublicIP atomic.Value // string
}

// label is the name used in logs and errors.
func (c *panelConnection) label() string {
	if c.name != "" {
		return c.name
	}
	return "default"
}

// tenantKey namespaces a panel tenant_id into the internal routing
// key. The legacy single connection keeps the bare tenant_id, exactly
// as before; multi-panel keys are "<panel>/<tenant_id>" so identical
// tenant_ids from two panels stay distinct tenants.
func (c *panelConnection) tenantKey(tenantID string) string {
	if c.name == "" {
		return tenantID
	}
	return c.name + "/" + tenantID
}

// refreshGateLocked republishes the routing gate from the connection
// state. Caller holds agent.mu.
func (c *panelConnection) refreshGateLocked() {
	c.gateApproved.Store(c.cred.IsApproved())
	c.gateEnabled.Store(c.enabled)
	c.gateBlocked.Store(c.blockedState != "")
	c.gateExpiresAt.Store(c.nodeExpiresAt)
}

// offlineGraceSeconds bounds cached-config serving while the
// panel is unreachable: 72 hours, then fail closed (heartbeat
// keeps polling, so recovery is automatic when the panel returns).
const offlineGraceSeconds = 72 * 3600

// gateOpen reports whether this panel currently allows its tenants to
// serve: approved, enabled, not blocked, not expired, and inside
// the offline grace window.
func (c *panelConnection) gateOpen() bool {
	if !c.gateApproved.Load() || !c.gateEnabled.Load() || c.gateBlocked.Load() {
		return false
	}
	now := time.Now().Unix()
	if exp := c.gateExpiresAt.Load(); exp > 0 && now >= exp {
		return false
	}
	if deadline := c.gateGraceDeadline.Load(); deadline > 0 && now > deadline {
		return false
	}
	return true
}

// graceDeadline returns the offline-grace deadline for status/log.
func (c *panelConnection) graceDeadline() int64 { return c.gateGraceDeadline.Load() }

// notePanelContact extends the offline grace from a successful
// heartbeat/join answer.
func (c *panelConnection) notePanelContact(now time.Time) {
	c.gateGraceDeadline.Store(now.Unix() + offlineGraceSeconds)
}

func (c *panelConnection) expired() bool {
	return c.nodeExpiresAt > 0 && time.Now().Unix() >= c.nodeExpiresAt
}

func (c *panelConnection) domain() string {
	if v, ok := c.confirmedDomain.Load().(string); ok {
		return v
	}
	return ""
}

func (c *panelConnection) publicIP() string {
	if v, ok := c.confirmedPublicIP.Load().(string); ok && v != "" {
		return v
	}
	return c.cfg.PublicIP
}

func (c *panelConnection) setConfirmedAddress(publicIP, domain string) {
	if publicIP != "" {
		c.confirmedPublicIP.Store(publicIP)
	}
	if domain != "" {
		c.confirmedDomain.Store(domain)
	}
}

// buildConnections constructs the panel connections for an instance
// config. legacyClient is the client for the single-panel shape
// (tests inject one); multi-panel connections always get a fresh
// client bound to their own panel_url.
func buildConnections(agent *Agent, cfg *InstanceConfig, legacyClient *centralClient) []*panelConnection {
	if len(cfg.Panels) == 0 {
		conn := &panelConnection{
			agent:             agent,
			cfg:               cfg,
			client:            legacyClient,
			state:             "unjoined",
			heartbeatInterval: cfg.HeartbeatInterval(),
		}
		conn.setConfirmedAddress(cfg.PublicIP, cfg.Domain)
		return []*panelConnection{conn}
	}
	conns := make([]*panelConnection, 0, len(cfg.Panels))
	for _, panel := range cfg.Panels {
		clone := *cfg
		clone.Panels = nil
		clone.PanelURL = NormalizePanelOrigin(panel.PanelURL)
		clone.DataDir = panel.DataDir
		if clone.DataDir == "" {
			clone.DataDir = filepath.Join(cfg.DataDir, "panels", panel.Name)
		} else if !filepath.IsAbs(clone.DataDir) && cfg.configDir != "" {
			clone.DataDir = filepath.Join(cfg.configDir, clone.DataDir)
		}
		clone.DataDir = filepath.Clean(clone.DataDir)
		// The credential always lives in this connection's own data
		// dir; a top-level credential_file is never shared.
		clone.CredentialFile = filepath.Join(clone.DataDir, "node-credential.json")
		// Each connection presents its own instance_id. A configured
		// top-level id is only a prefix; empty means generate and
		// persist one per connection data dir.
		if cfg.InstanceID != "" {
			clone.InstanceID = cfg.InstanceID + "-" + panel.Name
		} else {
			clone.InstanceID = ""
		}
		joinFile := strings.TrimSpace(panel.JoinCodeFile)
		if joinFile != "" && !filepath.IsAbs(joinFile) && cfg.configDir != "" {
			joinFile = filepath.Join(cfg.configDir, joinFile)
		}
		conn := &panelConnection{
			agent:             agent,
			name:              panel.Name,
			cfg:               &clone,
			client:            newCentralClient(clone.PanelURL),
			joinCodeFile:      joinFile,
			state:             "unjoined",
			heartbeatInterval: cfg.HeartbeatInterval(),
		}
		conn.setConfirmedAddress(clone.PublicIP, clone.Domain)
		conns = append(conns, conn)
	}
	return conns
}
