package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"whiteprivatedns/internal/version"
)

// The outbound management contract. The node only ever dials out:
//
//	POST /api/node/join       one-time join code -> node_id + credential
//	POST /api/node/heartbeat  Bearer credential -> desired state + config
//	POST /api/node/rotate-credential[/commit|/abort]
//	                           reinstall --new-token (see below)
//
// Both go to the panel address from the instance config (panel_url, or
// the RMD_PANEL_URL environment variable) — the open-source binary
// embeds no panel address. There is no inbound management listener, and
// neither the join code nor the credential is ever logged or written
// anywhere except the 0600 credential file.
//
// Join idempotency (server requirement): a join whose response is lost
// after the one-time code was consumed must be retryable with the same
// code + instance_id and return the same node_id/pending credential. The
// agent persists instance_id before spending the code for exactly this
// reason.
//
// Approval flow: join lands in pending_approval. The pending credential
// may only poll heartbeat; the panel must not send user/plan
// config and the node serves nobody until an admin approves it in the
// panel (approving the reported IP/domain and key fingerprint). The
// heartbeat that first reports approved carries the final credential
// (and may carry an issued node certificate for the node's CSR plus the
// confirmed public_ip/domain); the server must keep delivering that same
// final credential to the pending credential until the node heartbeats
// with it, so a lost approval response cannot strand the node.

type JoinRequest struct {
	JoinCode   string `json:"join_code"`
	InstanceID string `json:"instance_id"`
	Mode       Mode   `json:"mode"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version"`
	BindIP     string `json:"bind_ip"`
	PublicIP   string `json:"public_ip"`
	// SecondaryPublicIP is reported only while plain DNS really
	// serves on the node's second address (round 22); empty
	// means this node has no second address to deliver.
	SecondaryPublicIP string `json:"secondary_public_ip,omitempty"`
	Domain            string `json:"domain,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	// The node-generated identity the admin approves: Ed25519 public key,
	// its SHA-256 fingerprint, and a CSR for an issued certificate.
	PublicKey      string `json:"public_key,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	CSRPEM         string `json:"csr_pem,omitempty"`
	// Ports are the standard end-user ports this instance binds; reported
	// so the panel can show what customers should configure.
	Ports map[string]int `json:"ports"`
}

type JoinResponse struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	NodeID string `json:"node_id"`
	// GatewayID is the panel's name for the same id (alias).
	GatewayID            string `json:"gateway_id,omitempty"`
	Credential           string `json:"credential"`
	NodeCredential       string `json:"node_credential"`
	Token                string `json:"token"`
	Enabled              *bool  `json:"enabled,omitempty"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec,omitempty"`
	// HeartbeatIntervalSeconds is the panel's alias for the above.
	HeartbeatIntervalSeconds int           `json:"heartbeat_interval_seconds,omitempty"`
	ConfigVersion            int64         `json:"config_version,omitempty"`
	Config                   *RemoteConfig `json:"config,omitempty"`
	ConfigHash               string        `json:"config_hash,omitempty"`
	ServerTime               int64         `json:"server_time,omitempty"`
	// PendingToken is the pre-approval polling credential (status
	// pending_approval). Credential/NodeCredential/Token are the final
	// credential when the join was pre-approved.
	PendingToken    string `json:"pending_token,omitempty"`
	PublicIP        string `json:"public_ip,omitempty"`
	Domain          string `json:"domain,omitempty"`
	NodeCertificate string `json:"node_certificate,omitempty"`
	ExpiresAt       int64  `json:"expires_at,omitempty"`
}

// credentialValue accepts the field-name variants a central implementation
// might reasonably choose; the documented contract is "credential".
func (r *JoinResponse) credentialValue() string {
	for _, v := range []string{r.Credential, r.NodeCredential, r.Token, r.PendingToken} {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

type HeartbeatRequest struct {
	NodeID     string `json:"node_id"`
	InstanceID string `json:"instance_id"`
	Mode       Mode   `json:"mode"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version"`
	Arch       string `json:"arch,omitempty"`
	BindIP     string `json:"bind_ip"`
	PublicIP   string `json:"public_ip"`
	// SecondaryPublicIP: see JoinRequest. Panels store it as the
	// proven alternate address of this same gateway and clear it
	// when a heartbeat stops reporting it.
	SecondaryPublicIP string         `json:"secondary_public_ip,omitempty"`
	Domain            string         `json:"domain,omitempty"`
	Hostname          string         `json:"hostname,omitempty"`
	KeyFingerprint    string         `json:"key_fingerprint,omitempty"`
	Ports             map[string]int `json:"ports"`
	State             string         `json:"state"`
	Enabled           bool           `json:"enabled"`
	Serving           bool           `json:"serving"`
	ConfigVersion     int64          `json:"config_version"` // last successfully applied
	// ConfigHash is the panel's stable hash of the applied
	// snapshot (round 6): matching it lets the panel answer
	// without re-sending the full config.
	ConfigHash   string        `json:"config_hash,omitempty"`
	Health       HealthReport  `json:"health"`
	Usage        NodeUsage     `json:"usage"`
	Tenants      []TenantUsage `json:"tenants,omitempty"`
	Alerts       []string      `json:"alerts,omitempty"`
	UpdateStatus string        `json:"update_status"`
	// ReinstallStatus reports a panel-requested reinstall back to
	// the panel that asked (contract in reinstall.go).
	ReinstallStatus *ReinstallStatus `json:"reinstall_status,omitempty"`
	// BenchmarkResult reports a panel-requested upstream
	// benchmark back to the panel that asked (contract in
	// benchmark.go).
	BenchmarkResult *BenchmarkResult `json:"benchmark_result,omitempty"`
	// RecentQueries: last query-log batch for the panel admin's live
	// log (this connection's tenants only). Transports: real
	// DoH/DoT listener state + certificate expiry + ACME status.
	RecentQueries []RecentQuery   `json:"recent_queries,omitempty"`
	Transports    TransportReport `json:"transports,omitempty"`
}

type RecentQuery struct {
	TenantID    string `json:"tenant_id,omitempty"`
	Timestamp   string `json:"timestamp"`
	ClientIP    string `json:"client_ip"`
	AccountName string `json:"account_name,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Domain      string `json:"domain"`
	Action      string `json:"action,omitempty"`
	Rule        string `json:"rule,omitempty"`
	LatencyMs   int64  `json:"latency_ms,omitempty"`
	Cached      bool   `json:"cached,omitempty"`
}

type TransportReport struct {
	// Desired state (round 29): the update health gate must
	// tell an active transport from a switched-off one
	// (off = exempt). Explicit false, never omitempty.
	DoHEnabled bool   `json:"doh_enabled"`
	DoTEnabled bool   `json:"dot_enabled"`
	DoHRunning bool   `json:"doh_running"`
	DoTRunning bool   `json:"dot_running"`
	Available  bool   `json:"available"`
	Error      string `json:"error"`
	CertExpiry int64  `json:"cert_not_after,omitempty"`
	ACMEStatus string `json:"acme_status"`
	// Hostname is the gateway's shared DoT/Private-DNS hostname
	// (round 20): one name + certificate for the whole gateway,
	// reported to every panel so each panel shows the real
	// ready hostname. Shared marks a multi-panel gateway.
	Hostname string `json:"hostname,omitempty"`
	Shared   bool   `json:"shared,omitempty"`
	// Round 23 public probe: ready requires fresh success.
	DoHProbeOK     bool   `json:"doh_probe_ok"`
	DoTProbeOK     bool   `json:"dot_probe_ok"`
	ProbeCheckedAt int64  `json:"probe_checked_at,omitempty"`
	ProbeError     string `json:"probe_error,omitempty"`
	// Round 24 firewall: the root installer/update helper opens
	// TCP 853/8443; its persisted outcome rides heartbeat so the
	// panel shows the exact failure instead of a false ready.
	FirewallOK    bool   `json:"firewall_ok"`
	FirewallError string `json:"firewall_error,omitempty"`
	// Round 47: a backend problem that did NOT keep the
	// ports closed (another backend opened them) rides as a
	// warning with its own severity, never inside
	// firewall_error where panels rendered it as a hard red
	// error (live: inactive ufw beside a working iptables).
	FirewallWarning string `json:"firewall_warning,omitempty"`
	// Round 53 diagnostics: WHICH ports/rules the root helper
	// last opened, through which backends, and when. The
	// ok/error/warning trio alone could not distinguish "the
	// helper never opened 8443" (desired state off, foreign
	// owner skip, stale status) from "8443 opened here, a
	// provider firewall still refuses it" -- exactly the
	// live 853-works/8443-refused split. Admin diagnosis
	// only, like the listener report below.
	FirewallPorts     []int    `json:"firewall_ports,omitempty"`
	FirewallRules     []string `json:"firewall_rules,omitempty"`
	FirewallBackends  []string `json:"firewall_backends,omitempty"`
	FirewallCheckedAt int64    `json:"firewall_checked_at,omitempty"`
	// Round 42 structured per-listener state: real bind
	// address(es), certificate hostname/status, defer reason
	// and bind error side by side for DoT and DoH, so an ACME
	// certificate error can never mask a bind/defer cause.
	Listeners []TransportListenerReport `json:"listeners,omitempty"`
	// PlainDNS is the plain UDP/TCP 53 path report: real
	// listener state, firewall outcome for 53/udp+53/tcp, and
	// the unsampled last-query / last-REFUSED activity. The
	// plain path is the main subscriber path (DNS Changer);
	// DoH/DoT readiness alone never proved it.
	PlainDNS *PlainDNSReport `json:"plain_dns,omitempty"`
}

// PlainDNSReport mirrors dns.PlainListenerStatus +
// dns.PlainDNSActivity on the heartbeat wire, plus the plain
// firewall outcome. Scope is "gateway" when the activity
// record is the whole gateway's (single panel) and "tenant"
// when it is only this panel's tenants' (multi-panel: another
// buyer's source IP is never reported to this panel).
type PlainDNSReport struct {
	UDPListening        bool   `json:"udp_listening"`
	TCPListening        bool   `json:"tcp_listening"`
	Port                int    `json:"port"`
	BindAddress         string `json:"bind_address,omitempty"`
	BindError           string `json:"bind_error,omitempty"`
	FirewallOK          bool   `json:"firewall_ok"`
	FirewallError       string `json:"firewall_error,omitempty"`
	Scope               string `json:"scope,omitempty"`
	LastQueryAt         int64  `json:"last_query_at,omitempty"`
	LastQueryIP         string `json:"last_query_ip,omitempty"`
	LastQueryProtocol   string `json:"last_query_protocol,omitempty"`
	RefusedCount        uint64 `json:"refused_count,omitempty"`
	LastRefusedAt       int64  `json:"last_refused_at,omitempty"`
	LastRefusedIP       string `json:"last_refused_ip,omitempty"`
	LastRefusedProtocol string `json:"last_refused_protocol,omitempty"`
}

// TransportListenerReport mirrors dns.TransportListenerStatus
// on the heartbeat wire.
type TransportListenerReport struct {
	Transport       string   `json:"transport"`
	Wanted          bool     `json:"wanted"`
	Serving         bool     `json:"serving"`
	State           string   `json:"state"`
	Port            int      `json:"port"`
	BindAddress     string   `json:"bind_address,omitempty"`
	BindAddresses   []string `json:"bind_addresses,omitempty"`
	IntendedAddress string   `json:"intended_address,omitempty"`
	CertHostname    string   `json:"cert_hostname,omitempty"`
	CertStatus      string   `json:"cert_status,omitempty"`
	DeferReason     string   `json:"defer_reason,omitempty"`
	BindError       string   `json:"bind_error,omitempty"`
	ExtraBindErrors []string `json:"extra_bind_errors,omitempty"`
}

type HealthReport struct {
	State         string         `json:"state"`
	Serving       bool           `json:"serving"`
	Enabled       bool           `json:"enabled"`
	ConfigVersion int64          `json:"config_version"`
	LastError     string         `json:"last_error"`
	UptimeSec     int64          `json:"uptime_sec"`
	Tenants       []TenantStatus `json:"tenants,omitempty"`
	// RelayBoundPorts is the set of relay TCP ports the proxy
	// really bound (round 71), RelayBindError the optional
	// ports that failed while the rest serve. Configured is
	// not bound: a panel must not read "serving" as "every
	// relay port answers".
	RelayBoundPorts []int  `json:"relay_bound_ports,omitempty"`
	RelayBindError  string `json:"relay_bind_error,omitempty"`
}

// NodeUsage is approximate-but-real usage from the core counters since
// process start. BootID changes every start so the central side can tell
// a counter reset from negative usage. Per-client traffic is cumulative
// (persisted), not since-boot.
type NodeUsage struct {
	BootID           string  `json:"boot_id"`
	UptimeSec        int64   `json:"uptime_sec"`
	DNSQueries       uint64  `json:"dns_queries"`
	AccessDenied     uint64  `json:"access_denied"`
	RateLimited      uint64  `json:"rate_limited"`
	ActiveRelays     int64   `json:"active_relays"`
	TotalRelays      uint64  `json:"total_relays"`
	BytesSent        uint64  `json:"bytes_sent"`
	BytesRecv        uint64  `json:"bytes_recv"`
	RelaysRefused    uint64  `json:"relays_refused"`
	RelaysUnreadable uint64  `json:"relays_unreadable"`
	CacheItems       int     `json:"cache_items"`
	CacheHits        uint64  `json:"cache_hits"`
	CacheMisses      uint64  `json:"cache_misses"`
	CPUPercent       float64 `json:"cpu_percent,omitempty"`
	MemUsedMB        float64 `json:"mem_used_mb,omitempty"`
	MemTotalMB       float64 `json:"mem_total_mb,omitempty"`
	MemPercent       float64 `json:"mem_percent,omitempty"`
	Goroutines       int     `json:"goroutines"`
	DiskPercent      float64 `json:"disk_percent,omitempty"`
	DiskFreeMB       float64 `json:"disk_free_mb,omitempty"`
}

type TenantUsage struct {
	TenantID     string        `json:"tenant_id"`
	Enabled      bool          `json:"enabled"`
	Domain       string        `json:"domain,omitempty"`
	AllowedPlans []string      `json:"allowed_plans,omitempty"`
	Clients      int           `json:"clients"`
	MaxClients   int           `json:"max_clients,omitempty"`
	ExpiresAt    int64         `json:"expires_at,omitempty"`
	TrafficUsed  uint64        `json:"traffic_used_bytes"`
	TrafficCap   uint64        `json:"traffic_cap_bytes,omitempty"`
	DNSQueries   uint64        `json:"dns_queries"`
	AccessDenied uint64        `json:"access_denied"`
	RateLimited  uint64        `json:"rate_limited"`
	RelayBytes   uint64        `json:"relay_bytes"` // both directions + handshake, since boot
	ActiveRelays int64         `json:"active_relays"`
	TotalRelays  uint64        `json:"total_relays"`
	CacheItems   int           `json:"cache_items"`
	CacheHits    uint64        `json:"cache_hits"`
	CacheMisses  uint64        `json:"cache_misses"`
	ClientUsage  []ClientUsage `json:"client_usage,omitempty"`
}

type ClientUsage struct {
	ID               string  `json:"id"`
	TrafficUsedBytes uint64  `json:"traffic_used_bytes"` // cumulative, persisted + pending
	TrafficLimitGB   float64 `json:"traffic_limit_gb"`
	Enabled          bool    `json:"enabled"`
	ExpiresAt        int64   `json:"expires_at,omitempty"`
	// AllowedIPs/MaxClients report the account's registered
	// IPs/devices so a registration made on the node portal is
	// persisted by the panel instead of being overwritten by the
	// next config snapshot.
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	MaxClients int      `json:"max_clients,omitempty"`
	// TrafficResetAt is the last usage-reset stamp (manual or
	// local cycle rollover): the panel accepts the lower
	// post-reset figure when this advances.
	TrafficResetAt int64 `json:"traffic_reset_at,omitempty"`
	// Last plain (UDP/TCP) query summary for this account
	// (round 83): time/protocol/action/source IP of the
	// newest plain query the node saw from the account's
	// registered addresses. The subscription test used to
	// infer sightings from the capped 50-row recent-query
	// batch, which on a busy gateway evicted the buyer's
	// row before the heartbeat and read as "never seen".
	LastPlainQueryAt       int64  `json:"last_plain_query_at,omitempty"`
	LastPlainQueryProtocol string `json:"last_plain_query_protocol,omitempty"`
	LastPlainQueryAction   string `json:"last_plain_query_action,omitempty"`
	LastPlainQueryIP       string `json:"last_plain_query_ip,omitempty"`
}

type HeartbeatResponse struct {
	// Status: pending_approval | approved | ok | rejected | disabled |
	// expired | revoked | invalid_credential | duplicate_credential …
	Status                   string        `json:"status"`
	Error                    string        `json:"error,omitempty"`
	NodeID                   string        `json:"node_id,omitempty"`
	GatewayID                string        `json:"gateway_id,omitempty"`
	Enabled                  *bool         `json:"enabled,omitempty"`
	HeartbeatIntervalSec     int           `json:"heartbeat_interval_sec,omitempty"`
	HeartbeatIntervalSeconds int           `json:"heartbeat_interval_seconds,omitempty"`
	ConfigVersion            int64         `json:"config_version,omitempty"`
	Config                   *RemoteConfig `json:"config,omitempty"`
	ConfigHash               string        `json:"config_hash,omitempty"`
	ConfigUnchanged          bool          `json:"config_unchanged,omitempty"`
	ServerTime               int64         `json:"server_time,omitempty"`
	// Credential carries the final credential on approval (and on
	// rotation/renewal). PendingToken may refresh the polling credential.
	Credential      string           `json:"credential,omitempty"`
	NodeCredential  string           `json:"node_credential,omitempty"`
	Token           string           `json:"token,omitempty"`
	PendingToken    string           `json:"pending_token,omitempty"`
	PublicIP        string           `json:"public_ip,omitempty"`
	Domain          string           `json:"domain,omitempty"`
	NodeCertificate string           `json:"node_certificate,omitempty"`
	ExpiresAt       int64            `json:"expires_at,omitempty"`
	Update          *UpdateDirective `json:"update,omitempty"`
	// Reinstall is a panel-requested reinstall directive for this
	// connection (contract in reinstall.go).
	Reinstall *ReinstallDirective `json:"reinstall,omitempty"`
	// Benchmark is a panel-requested upstream benchmark directive
	// for this connection (contract in benchmark.go).
	Benchmark         *BenchmarkDirective `json:"benchmark,omitempty"`
	RetryAfterSeconds int                 `json:"retry_after_seconds,omitempty"`
}

// heartbeatIntervalSec accepts both field-name variants.
func (r *JoinResponse) heartbeatIntervalSec() int {
	if r.HeartbeatIntervalSec > 0 {
		return r.HeartbeatIntervalSec
	}
	return r.HeartbeatIntervalSeconds
}

func (r *HeartbeatResponse) heartbeatIntervalSec() int {
	if r.HeartbeatIntervalSec > 0 {
		return r.HeartbeatIntervalSec
	}
	return r.HeartbeatIntervalSeconds
}

func (r *HeartbeatResponse) finalCredential() string {
	for _, v := range []string{r.Credential, r.NodeCredential, r.Token} {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func normalizedStatus(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func (r *HeartbeatResponse) isPending() bool {
	switch normalizedStatus(r.Status) {
	case "pending_approval", "pending", "awaiting_approval":
		return true
	}
	return false
}

func (r *HeartbeatResponse) isApproved() bool {
	switch normalizedStatus(r.Status) {
	case "approved", "ok", "active", "enabled", "joined":
		return true
	}
	return false
}

func (r *HeartbeatResponse) isRejected() bool {
	switch normalizedStatus(r.Status) {
	case "rejected", "denied", "refused":
		return true
	}
	return false
}

func (r *HeartbeatResponse) isExpired() bool {
	switch normalizedStatus(r.Status) {
	case "expired", "credential_expired":
		return true
	}
	return false
}

// isAuthInvalid: the credential itself is wrong/unknown. Unlike a
// transport failure (keep serving the cached config), this fails closed.
func (r *HeartbeatResponse) isAuthInvalid() bool {
	switch normalizedStatus(r.Status) {
	case "invalid_credential", "invalid_gateway_credential", "gateway_mismatch",
		"unauthorized", "invalid_token", "unknown_node",
		// Round 31: both panels answer a bad/missing node
		// signature with this code; it is an auth refusal the
		// node knows, not an unknown status.
		"invalid_node_signature":
		return true
	}
	return false
}

func (r *HeartbeatResponse) isDuplicate() bool {
	switch normalizedStatus(r.Status) {
	case "duplicate_credential", "duplicate", "credential_conflict", "already_joined",
		"instance_mismatch":
		return true
	}
	return false
}

// desiredEnabled interprets the response's enable/disable signal. An
// explicit enabled flag wins; otherwise a disabled-ish status means
// disabled and anything else keeps the current state (nil = unchanged).
func (r *HeartbeatResponse) desiredEnabled() *bool {
	if r.Enabled != nil {
		return r.Enabled
	}
	if r.Config != nil && r.Config.Enabled != nil {
		return r.Config.Enabled
	}
	switch strings.ToLower(strings.TrimSpace(r.Status)) {
	case "disabled", "suspended", "unavailable", "inactive", "paused", "pause", "revoked",
		"pending_approval", "pending", "awaiting_approval", "rejected", "denied", "refused",
		"expired", "credential_expired", "invalid_credential",
		"invalid_gateway_credential", "gateway_mismatch", "unauthorized",
		"invalid_token", "unknown_node", "invalid_node_signature",
		"duplicate_credential", "duplicate", "credential_conflict", "already_joined",
		"instance_mismatch":
		f := false
		return &f
	case "ok", "active", "enabled", "joined", "approved":
		t := true
		return &t
	}
	return nil
}

func (r *HeartbeatResponse) revoked() bool {
	return strings.EqualFold(strings.TrimSpace(r.Status), "revoked")
}

// isKnownStatus reports whether the status is one this build understands.
// Anything else — a typo'd panel, a newer panel speaking a state this
// node predates, an empty status — is unknown and must fail closed:
// the previous behaviour treated it as a plain ok, cleared any blocked
// state, and applied whatever credential/config rode along.
func (r *HeartbeatResponse) isKnownStatus() bool {
	if r.isPending() || r.isApproved() || r.isRejected() || r.isExpired() ||
		r.isAuthInvalid() || r.isDuplicate() || r.revoked() {
		return true
	}
	switch normalizedStatus(r.Status) {
	case "disabled", "suspended", "unavailable", "inactive", "paused", "pause":
		return true
	}
	return false
}

// isDecisionStatus is a known status that is not an approval: pending,
// rejected, disabled, expired, revoked, wrong/duplicate credential.
// The agent acts on it (closes or disables) instead of treating the
// heartbeat as a transport failure.
func (r *HeartbeatResponse) isDecisionStatus() bool {
	return r.isKnownStatus() && !r.isApproved()
}

// heartbeatFailClosedError is a heartbeat answer the node must close
// on, as opposed to a transport failure (network down, 5xx, 429) where
// it keeps serving the cached config: an unknown status, or an
// auth-shaped HTTP refusal (401/403/404) that does not carry a known
// decision status. A deleted node, a revoked credential and a panel
// URL that no longer names this node all arrive in that shape, and
// treating them as "panel unreachable" kept a dead node serving
// forever.
type heartbeatFailClosedError struct {
	code   int
	status string
	msg    string
}

func (e *heartbeatFailClosedError) Error() string {
	return centralRefusal("heartbeat", e.code, e.status, e.msg).Error()
}

// blockedState is the connection state the agent records for this
// refusal; any non-empty blocked state closes the tenants while
// heartbeat keeps polling for a reversed decision.
func (e *heartbeatFailClosedError) blockedState() string {
	switch e.code {
	case http.StatusNotFound:
		return "unknown_node"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "credential_invalid"
	default:
		return "unknown_status"
	}
}

// heartbeatTransientError is a 429/5xx panel answer (for example
// database_busy) with the panel's Retry-After. The node keeps
// serving cached config and retries on that short cadence
// instead of backing off to five minutes and reading offline /
// DoT-not-ready long after the panel recovered.
type heartbeatTransientError struct {
	err        error
	retryAfter time.Duration
}

func (e *heartbeatTransientError) Error() string { return e.err.Error() }
func (e *heartbeatTransientError) Unwrap() error { return e.err }

func failClosedHeartbeat(code int, resp *HeartbeatResponse) error {
	status, msg := "", ""
	if resp != nil {
		status, msg = normalizedStatus(resp.Status), resp.Error
	}
	if len(status) > 64 {
		status = status[:64]
	}
	return &heartbeatFailClosedError{code: code, status: status, msg: msg}
}

// centralClient is the outbound HTTPS client. baseURL is the embedded
// connect endpoint in production; tests point it at an httptest server.
type centralClient struct {
	baseURL  string
	http     *http.Client
	identity *nodeIdentity
	// Round 49: panel clock offset learned from the Date
	// header of every response. A node clock skewed past
	// the panel's 300s signature window got 403 on every
	// heartbeat and read offline forever (reinstall could
	// never reach it); the first failed response still
	// carries Date, so the next signature lands in-window.
	clockOffset atomic.Int64
}

// centralTransport builds the management-channel transport
// (round 20 heartbeat timeout root cause): heartbeats are ~30s
// apart, far past typical panel/NAT idle-keepalive lifetimes, so
// a pooled connection was routinely dead by the next heartbeat
// and the POST hung waiting for response headers on a socket
// the peer had silently dropped — timeout, "unhealthy", then
// the next heartbeat on a fresh connection succeeded. Keep-
// alives are disabled (one TLS handshake per heartbeat is
// negligible) and every phase has its own bound so a dead path
// fails in seconds, not at the 20s client ceiling.
func centralTransport(tlsCfg *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig:       tlsCfg,
		DisableKeepAlives:     true,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func centralHTTPClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: centralTransport(tlsCfg),
		// Round 21: never follow a redirect on the management
		// channel. Go turns a redirected POST into a bodiless GET;
		// the resulting 404 read as credential_invalid and closed
		// every tenant behind a healthy panel. A 3xx is transport.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}
}

// setIdentity installs the node key: requests are signed and the node
// certificate is presented as a TLS client certificate.
func (c *centralClient) setIdentity(id *nodeIdentity) {
	c.identity = id
	if id == nil {
		return
	}
	transport := centralTransport(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{id.certificate},
	})
	if c.http == nil {
		c.http = &http.Client{Timeout: 20 * time.Second, Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			}}
	} else if c.http.Transport == nil {
		clone := *c.http
		clone.Transport = transport
		if clone.CheckRedirect == nil {
			clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		c.http = &clone
	}
}

func newCentralClient(panelURL string) *centralClient {
	return &centralClient{
		baseURL: NormalizePanelOrigin(panelURL),
		http:    centralHTTPClient(nil),
	}
}

// NormalizePanelOrigin reduces a panel address to its origin
// (scheme://host[:port]), dropping any path, query or fragment. The join
// and heartbeat endpoints live at the panel root (/api/node/join), so a
// panel address copied from the browser — which carries the hidden admin
// path and /ui — must never become the base URL: join would POST to
// .../<hidden>/ui/api/node/join, 404, and the node would sit in error.
// Normalizing at config load also self-heals installs already stored with
// the full browser URL, and keeps the hidden admin path out of status
// output. An unparseable value is returned trimmed, so validateBaseURL
// still reports it as invalid.
func NormalizePanelOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimSuffix(raw, "/")
	}
	return u.Scheme + "://" + u.Host
}

// validateBaseURL enforces HTTPS for the management channel. Plain HTTP
// is accepted only for loopback (tests / local development), never for a
// routable address: the join code and credential travel on this channel.
func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("panel_url is not set or not a valid URL (set panel_url in the node config or RMD_PANEL_URL to the panel address shown in the join instructions)")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		if host == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("panel_url must be https (got scheme %q)", u.Scheme)
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		if secs > 300 {
			secs = 300
		}
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(raw); err == nil {
		d := time.Until(when)
		if d > 0 {
			if d > 5*time.Minute {
				d = 5 * time.Minute
			}
			return d
		}
	}
	return 0
}

func (c *centralClient) post(ctx context.Context, path, bearer string, payload, out any) (int, time.Duration, error) {
	if err := validateBaseURL(c.baseURL); err != nil {
		return 0, 0, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, 0, fmt.Errorf("build central request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "RMD-NODE/"+version.Display())
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if c.identity != nil {
		ts := time.Now().Unix() + c.clockOffset.Load()
		req.Header.Set("X-Node-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-Node-Signature", c.identity.sign(path, body, ts))
		req.Header.Set("X-Node-Public-Key", c.identity.publicKeyHex())
		req.Header.Set("X-Node-Key-Fingerprint", c.identity.fingerprint)
	}
	hc := c.http
	if hc == nil {
		hc = centralHTTPClient(nil)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The error may carry the URL (host) but never the payload, so
		// the join code / credential cannot leak through it.
		return 0, 0, fmt.Errorf("could not reach central service: %w", err)
	}
	defer resp.Body.Close()
	if date := resp.Header.Get("Date"); date != "" {
		if when, derr := http.ParseTime(date); derr == nil {
			off := when.Unix() - time.Now().Unix()
			if off > -7*24*3600 && off < 7*24*3600 {
				c.clockOffset.Store(off)
			}
		}
	}
	retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, retryAfter, fmt.Errorf("central service answered HTTP %d redirect to %q; set panel_url to the final panel address (redirects are not followed on the management channel)", resp.StatusCode, resp.Header.Get("Location"))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return resp.StatusCode, retryAfter, fmt.Errorf("read central response: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return resp.StatusCode, retryAfter, fmt.Errorf("central service answered HTTP %d with an empty body", resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return resp.StatusCode, retryAfter, fmt.Errorf("central service answered HTTP %d with a non-JSON body", resp.StatusCode)
	}
	return resp.StatusCode, retryAfter, nil
}

func centralRefusal(op string, code int, status, msg string) error {
	msg = strings.TrimSpace(msg)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if status != "" && msg != "" {
		return fmt.Errorf("%s refused by central service (HTTP %d, %s): %s", op, code, status, msg)
	}
	if status != "" {
		return fmt.Errorf("%s refused by central service (HTTP %d, %s)", op, code, status)
	}
	if msg != "" {
		return fmt.Errorf("%s refused by central service (HTTP %d): %s", op, code, msg)
	}
	return fmt.Errorf("%s refused by central service (HTTP %d)", op, code)
}

// Join spends the one-time code exactly once per call. The caller must
// not retry with a fresh code automatically; a transport failure may be
// retried with the same code + instance_id (see contract note above).
func (c *centralClient) Join(ctx context.Context, req JoinRequest) (*JoinResponse, error) {
	var resp JoinResponse
	code, _, err := c.post(ctx, "/api/node/join", "", req, &resp)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		// The operator reading node status is Persian-speaking: a dead
		// join code must say plainly that a fresh code from the panel is
		// the fix, not just an HTTP refusal.
		switch {
		case strings.Contains(resp.Error, "join_code_expired"):
			return nil, fmt.Errorf("کد اتصال منقضی شده است؛ از پنل مشتری کد اتصال تازه بگیرید و با همان دستور نصب دوباره اجرا کنید (HTTP %d)", code)
		case strings.Contains(resp.Error, "join_code_used"):
			return nil, fmt.Errorf("این کد اتصال قبلاً استفاده شده است؛ از پنل مشتری کد اتصال تازه بگیرید و با همان دستور نصب دوباره اجرا کنید (HTTP %d)", code)
		case strings.Contains(resp.Error, "invalid_join_code"):
			return nil, fmt.Errorf("کد اتصال معتبر نیست؛ کد را دوباره از پنل مشتری کپی کنید یا کد تازه بگیرید (HTTP %d)", code)
		}
		return nil, centralRefusal("join", code, resp.Status, resp.Error)
	}
	switch normalizedStatus(resp.Status) {
	case "", "pending_approval", "pending", "awaiting_approval", "approved", "joined", "ok", "active":
	default:
		return nil, centralRefusal("join", code, resp.Status, resp.Error)
	}
	if resp.NodeID == "" {
		resp.NodeID = resp.GatewayID
	}
	if resp.HeartbeatIntervalSec == 0 {
		resp.HeartbeatIntervalSec = resp.HeartbeatIntervalSeconds
	}
	if resp.NodeID == "" || resp.credentialValue() == "" {
		return nil, fmt.Errorf("join response is missing node_id or credential")
	}
	return &resp, nil
}

// Heartbeat reports health/usage and returns the desired state plus, when
// the applied config_version is behind, the full versioned snapshot.
func (c *centralClient) Heartbeat(ctx context.Context, cred *Credential, req HeartbeatRequest) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	code, retryAfter, err := c.post(ctx, "/api/node/heartbeat", cred.Credential, req, &resp)
	if err != nil {
		// An auth-shaped refusal fails closed even when its body was
		// empty or non-JSON (a deleted node behind a plain web server
		// answers exactly like that). Everything else here — network
		// unreachable, timeout, a 5xx/429 with an unreadable body — is
		// transport: keep serving the cached config.
		if code == http.StatusUnauthorized || code == http.StatusForbidden ||
			code == http.StatusNotFound {
			return nil, failClosedHeartbeat(code, nil)
		}
		if code == http.StatusTooManyRequests || code >= 500 {
			// Non-JSON 503 from an intermediary is still transient
			// with a short retry, never the long offline backoff.
			if retryAfter <= 0 {
				retryAfter = 3 * time.Second
			}
			return nil, &heartbeatTransientError{err: err, retryAfter: retryAfter}
		}
		return nil, err
	}
	if resp.HeartbeatIntervalSec == 0 {
		resp.HeartbeatIntervalSec = resp.HeartbeatIntervalSeconds
	}
	// 429 and 5xx are transport whatever the body claims: an overloaded
	// or half-broken panel (or an intermediary in front of it) must not
	// be able to close the node with a stray decision-shaped body, and
	// the cached config keeps serving until the panel answers properly.
	if code == http.StatusTooManyRequests || code >= 500 {
		if retryAfter <= 0 && resp.RetryAfterSeconds > 0 {
			retryAfter = time.Duration(resp.RetryAfterSeconds) * time.Second
		}
		if retryAfter <= 0 {
			retryAfter = 3 * time.Second
		}
		return nil, &heartbeatTransientError{
			err:        centralRefusal("heartbeat", code, resp.Status, resp.Error),
			retryAfter: retryAfter,
		}
	}
	// Decision states arrive as a refusal status with a JSON body the
	// agent must still act on (pending, rejected, disabled, expired,
	// wrong/duplicate credential), so they are not transport errors.
	if resp.isDecisionStatus() {
		return &resp, nil
	}
	// 401/403/404 without a known decision status — including an
	// "approved" body riding an auth refusal — is the panel saying
	// this credential/node is not accepted. Fail closed.
	if code == http.StatusUnauthorized || code == http.StatusForbidden ||
		code == http.StatusNotFound {
		return nil, failClosedHeartbeat(code, &resp)
	}
	if code == http.StatusRequestEntityTooLarge ||
		normalizedStatus(resp.Status) == "heartbeat_too_large" {
		// Oversized report: degraded/transport, never fail-closed.
		// The next heartbeat pages the usage list smaller.
		return nil, centralRefusal("heartbeat", code, resp.Status, resp.Error)
	}
	if code != http.StatusOK {
		if resp.isApproved() {
			// Approved in words on a non-200: not a decision this
			// build acts on, and not proof the credential died.
			// Transport-shaped refusal; keep serving cached.
			return nil, centralRefusal("heartbeat", code, resp.Status, resp.Error)
		}
		return nil, failClosedHeartbeat(code, &resp)
	}
	// 200 with an unknown (or empty) status is not an approval.
	if !resp.isKnownStatus() {
		return nil, failClosedHeartbeat(code, &resp)
	}
	return &resp, nil
}

// --- reinstall --new-token: credential rotation ---------------------------
//
// Prepare mints a fresh credential for the SAME gateway (the old one
// stays valid as "previous" until commit), commit presents the new
// credential and kills the old one, abort before commit restores the
// old one as final. Identity, users, usage, quota and remaining time
// are panel-side state keyed by the gateway, so none of them move.
// The raw credential travels only in these HTTPS responses and the
// 0600 credential file; it is never logged or printed.

type RotateCredentialRequest struct {
	InstanceID string `json:"instance_id"`
	NodeID     string `json:"node_id,omitempty"`
	GatewayID  string `json:"gateway_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version,omitempty"`
}

type RotateCredentialResponse struct {
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
	Code           string `json:"code,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	GatewayID      string `json:"gateway_id,omitempty"`
	Name           string `json:"name,omitempty"`
	ApprovalStatus string `json:"approval_status,omitempty"`
	Credential     string `json:"credential,omitempty"`
	PublicIP       string `json:"public_ip,omitempty"`
	Domain         string `json:"domain,omitempty"`
	ServerTime     int64  `json:"server_time,omitempty"`
}

// RotateRefusal is a panel answer the caller must branch on (for
// example abort-after-commit), distinct from a transport failure
// where the panel state is simply unknown.
type RotateRefusal struct {
	HTTPCode int
	Code     string
}

func (e *RotateRefusal) Error() string {
	return fmt.Sprintf("panel refused credential rotation (HTTP %d, %s)", e.HTTPCode, e.Code)
}

func (c *centralClient) rotateCredential(ctx context.Context, path, bearer string, req RotateCredentialRequest) (*RotateCredentialResponse, error) {
	var resp RotateCredentialResponse
	code, _, err := c.post(ctx, path, bearer, req, &resp)
	if err != nil {
		if code != 0 {
			// An HTTP answer with an unreadable body (an older
			// panel without this endpoint answers 404 HTML):
			// a refusal, not a transport failure — retrying
			// the same call cannot succeed.
			return nil, &RotateRefusal{HTTPCode: code, Code: "unreadable_response"}
		}
		return nil, err
	}
	if code != http.StatusOK {
		refusalCode := resp.Code
		if refusalCode == "" {
			refusalCode = resp.Error
		}
		if refusalCode == "" {
			refusalCode = resp.Status
		}
		return nil, &RotateRefusal{HTTPCode: code, Code: refusalCode}
	}
	if resp.NodeID == "" {
		resp.NodeID = resp.GatewayID
	}
	return &resp, nil
}

// RotateCredentialPrepare asks the panel for a fresh credential.
// Idempotent panel-side: a retry returns the same pending credential.
func (c *centralClient) RotateCredentialPrepare(ctx context.Context, cred *Credential, req RotateCredentialRequest) (*RotateCredentialResponse, error) {
	resp, err := c.rotateCredential(ctx, "/api/node/rotate-credential", cred.Credential, req)
	if err != nil {
		return nil, err
	}
	if normalizedStatus(resp.Status) != "rotation_pending" || strings.TrimSpace(resp.Credential) == "" {
		return nil, &RotateRefusal{HTTPCode: http.StatusOK, Code: "unexpected_response"}
	}
	return resp, nil
}

// RotateCredentialCommit presents the NEW credential; afterwards the
// old credential is invalid panel-side.
func (c *centralClient) RotateCredentialCommit(ctx context.Context, newCredential string, req RotateCredentialRequest) (*RotateCredentialResponse, error) {
	resp, err := c.rotateCredential(ctx, "/api/node/rotate-credential/commit", newCredential, req)
	if err != nil {
		return nil, err
	}
	if normalizedStatus(resp.Status) != "rotated" {
		return nil, &RotateRefusal{HTTPCode: http.StatusOK, Code: "unexpected_response"}
	}
	return resp, nil
}

// RotateCredentialAbort rolls a prepared (uncommitted) rotation back
// panel-side so the old credential is final again.
func (c *centralClient) RotateCredentialAbort(ctx context.Context, bearer string, req RotateCredentialRequest) (*RotateCredentialResponse, error) {
	resp, err := c.rotateCredential(ctx, "/api/node/rotate-credential/abort", bearer, req)
	if err != nil {
		return nil, err
	}
	if normalizedStatus(resp.Status) != "rotation_aborted" {
		return nil, &RotateRefusal{HTTPCode: http.StatusOK, Code: "unexpected_response"}
	}
	return resp, nil
}
