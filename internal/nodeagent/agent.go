package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/proxy"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/sysmetrics"
	"whiteprivatedns/internal/version"
)

// Agent is one node process: outbound management (join + heartbeat) plus
// the shared end-user entry point for its logical tenant(s).
type Agent struct {
	cfg    *InstanceConfig
	client *centralClient

	instanceID string
	identity   *nodeIdentity
	bootID     string
	startedAt  time.Time

	pool        *upstream.UpstreamPool
	dnsServer   *dns.Server
	proxyServer *proxy.Server
	gateway     *gatewayDNSHandler

	table      atomic.Pointer[routingTable]
	refusedDNS atomic.Uint64

	mu                sync.Mutex
	cred              *Credential
	tenants           map[string]*tenantRuntime // every runtime ever created (active + retired)
	enabled           bool                      // desired global state from central
	serving           bool
	configVersion     int64
	hasApplied        bool
	lastHeartbeat     time.Time
	lastErr           string
	state             string
	heartbeatInterval time.Duration
	nodeExpiresAt     int64
	// blockedState is a central decision that keeps listeners closed
	// regardless of the enable flag: rejected / expired /
	// credential_invalid / duplicate_credential. Cleared on approval.
	blockedState string
	logFile      *os.File
	updateKey    string
	updateStatus string
}

func NewAgent(cfg *InstanceConfig) *Agent {
	return newAgent(cfg, newCentralClient(cfg.PanelURL))
}

func newAgent(cfg *InstanceConfig, client *centralClient) *Agent {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return &Agent{
		cfg:               cfg,
		client:            client,
		bootID:            hex.EncodeToString(b),
		startedAt:         time.Now(),
		tenants:           map[string]*tenantRuntime{},
		state:             "unjoined",
		heartbeatInterval: cfg.HeartbeatInterval(),
	}
}

func (a *Agent) ports() map[string]int {
	ports := map[string]int{
		"dns": a.cfg.DNSPort, "http": a.cfg.HTTPPort, "https": a.cfg.HTTPSPort,
	}
	if a.cfg.TLS != nil {
		ports["dot"] = a.cfg.TLS.DoTPort
		ports["doh"] = a.cfg.TLS.DoHPort
	}
	return ports
}

// prepare sets up identity, credential, cached config, core servers and
// tenant runtimes. Listeners are not started here; reconcileLocked owns
// that so enable/disable transitions share one path.
func (a *Agent) prepare() error {
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	id, err := loadOrCreateIdentity(a.cfg)
	if err != nil {
		return err
	}
	a.instanceID = id

	identity, err := loadOrCreateNodeIdentity(a.cfg, id)
	if err != nil {
		return err
	}
	a.identity = identity
	a.client.setIdentity(identity)

	cred, err := loadCredential(a.cfg.CredentialFile)
	if err != nil {
		return err
	}
	a.cred = cred
	if cred != nil {
		// Central-confirmed values from approval win over detection.
		if cred.PublicIP != "" {
			a.cfg.PublicIP = cred.PublicIP
		}
		if cred.Domain != "" {
			a.cfg.Domain = cred.Domain
		}
	}

	a.pool = upstream.NewUpstreamPool(a.cfg.Upstreams, 2*time.Second, true, "")
	go a.pool.BenchmarkAll()
	a.gateway = &gatewayDNSHandler{agent: a}

	var tlsCfg *tls.Config
	var doh http.Handler
	dotPort, dohPort := StandardDoTPort, StandardDoHPort
	if a.cfg.TLS != nil {
		cert, err := tls.LoadX509KeyPair(a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile)
		if err != nil {
			return fmt.Errorf("load DoT/DoH certificate: %w", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		doh = &dohHandler{gateway: a.gateway}
		dotPort, dohPort = a.cfg.TLS.DoTPort, a.cfg.TLS.DoHPort
	}
	a.dnsServer = dns.NewServer(a.gateway, tlsCfg, doh, a.cfg.BindIP, a.cfg.DNSPort, dotPort, dohPort)

	sniSettings := database.SNIProxySettings{
		Enabled:             true,
		HTTPPort:            a.cfg.HTTPPort,
		HTTPSPort:           a.cfg.HTTPSPort,
		GameChatTLSPort:     a.cfg.GameChatTLSPort,
		GameChatXMPPPort:    a.cfg.GameChatXMPPPort,
		RiotRTMPort:         a.cfg.RiotRTMPort,
		RiotPatcherPort:     a.cfg.RiotPatcherPort,
		Timeout:             120 * time.Second,
		EnableFragmentation: true,
		FragmentSize:        2,
		FragmentDelayMs:     5,
	}
	a.proxyServer = proxy.NewServer(sniSettings, a.cfg.BindIP, a.cfg.Domain, nil)
	a.proxyServer.SetRouter(a)
	a.proxyServer.SetSelfAddrProvider(func() string { return a.cfg.PublicIP })

	// Cached snapshot: serve the last known config while central is
	// unreachable; a cached disabled state stays disabled.
	cached, err := loadAppliedConfig(a.cfg)
	if err != nil {
		return err
	}
	// A cached snapshot only serves an APPROVED node. Pending approval
	// receives no config and serves nobody, cache or not.
	if cached != nil && a.cred.IsApproved() {
		a.enabled = cached.Enabled
		if cached.Config != nil {
			if err := a.applyRemoteConfig(cached.Config, false); err != nil {
				// A cache that no longer applies (corrupt tenant DB,
				// mode changed) must not brick the node: stay
				// non-serving and let the next heartbeat's fresh
				// snapshot repair it.
				log.Printf("[Node] cached config v%d could not be applied: %v", cached.ConfigVersion, err)
				a.setStateLocked("degraded", err.Error())
			}
		}
	}
	if a.cred != nil && a.state == "unjoined" {
		if a.cred.IsApproved() {
			a.state = "offline" // approved before; first heartbeat pending
		} else {
			a.state = "pending_approval"
		}
	}
	a.writeStatus()
	return nil
}

// joinIfNeeded spends the one-time code when no credential is stored.
// With a stored credential the code (if any was passed again) is ignored:
// it is one-time and must not be replayed.
func (a *Agent) joinIfNeeded(ctx context.Context, joinCode string) error {
	if a.cred != nil {
		if strings.TrimSpace(joinCode) != "" {
			log.Printf("[Node] already joined as %s; ignoring supplied join code", a.cred.NodeID)
		}
		return nil
	}
	joinCode = strings.TrimSpace(joinCode)
	if joinCode == "" {
		return fmt.Errorf("node is not joined and no join code was supplied (use -join-code-file or the WPDNS_NODE_JOIN_CODE environment variable; the code is one-time and is never stored)")
	}
	a.mu.Lock()
	a.state = "joining"
	a.mu.Unlock()
	a.writeStatus()

	joinReq := JoinRequest{
		JoinCode:   joinCode,
		InstanceID: a.instanceID,
		Mode:       a.cfg.Mode,
		Name:       a.cfg.Name,
		Version:    version.Display(),
		BindIP:     a.cfg.BindIP,
		PublicIP:   a.cfg.PublicIP,
		Domain:     a.cfg.Domain,
		Hostname:   detectHostname(),
		Ports:      a.ports(),
	}
	if a.identity != nil {
		joinReq.PublicKey = a.identity.publicKeyHex()
		joinReq.KeyFingerprint = a.identity.fingerprint
		joinReq.CSRPEM = string(a.identity.csrPEM)
	}
	resp, err := a.client.Join(ctx, joinReq)
	if err != nil {
		a.mu.Lock()
		a.setStateLocked("error", err.Error())
		a.mu.Unlock()
		a.writeStatus()
		return err
	}
	pending := normalizedStatus(resp.Status) == "pending_approval" ||
		normalizedStatus(resp.Status) == "pending" ||
		normalizedStatus(resp.Status) == "awaiting_approval" ||
		(resp.PendingToken != "" && resp.Credential == "" && resp.NodeCredential == "" && resp.Token == "")
	cred := &Credential{
		NodeID:     resp.NodeID,
		Credential: resp.credentialValue(),
		InstanceID: a.instanceID,
		JoinedAt:   time.Now().Unix(),
		Pending:    pending,
		Approved:   !pending,
		PublicIP:   resp.PublicIP,
		Domain:     resp.Domain,
	}
	if a.identity != nil {
		cred.KeyFingerprint = a.identity.fingerprint
	}
	if err := storeCredential(a.cfg.CredentialFile, cred); err != nil {
		return err
	}
	a.mu.Lock()
	a.cred = cred
	if resp.HeartbeatIntervalSec > 0 {
		a.heartbeatInterval = time.Duration(clampHeartbeatSec(resp.HeartbeatIntervalSec)) * time.Second
	}
	if resp.ExpiresAt > 0 {
		a.nodeExpiresAt = resp.ExpiresAt
	}
	a.mu.Unlock()
	a.applyConfirmedAddress(resp.PublicIP, resp.Domain)
	if err := a.storeIssuedCertificate(resp.NodeCertificate); err != nil {
		log.Printf("[Node] warning: %v", err)
	}
	if pending {
		// No config, no listeners: the admin approves IP/domain and key
		// fingerprint in the panel first. Heartbeat polls the decision.
		a.mu.Lock()
		a.enabled = false
		a.setStateLocked("pending_approval", "")
		a.reconcileLocked()
		a.mu.Unlock()
		log.Printf("[Node] joined as %s, pending approval (mode=%s bind=%s fingerprint=%s); not serving until approved",
			cred.NodeID, a.cfg.Mode, a.cfg.BindIP, cred.KeyFingerprint)
		a.writeStatus()
		return nil
	}
	log.Printf("[Node] joined as %s (mode=%s bind=%s)", cred.NodeID, a.cfg.Mode, a.cfg.BindIP)

	if resp.Config != nil {
		cfg := resp.Config
		if cfg.ConfigVersion == 0 && resp.ConfigVersion != 0 {
			cfg.ConfigVersion = resp.ConfigVersion
		}
		if cfg.Enabled == nil && resp.Enabled != nil {
			cfg.Enabled = resp.Enabled
		}
		if err := a.applyRemoteConfig(cfg, true); err != nil {
			log.Printf("[Node] initial config apply failed: %v", err)
			a.mu.Lock()
			a.setStateLocked("degraded", err.Error())
			a.mu.Unlock()
		}
	} else if resp.Enabled != nil {
		a.setEnabled(*resp.Enabled)
	}
	a.writeStatus()
	return nil
}

// applyRemoteConfig validates and applies one snapshot, swaps the
// routing table and reconciles listeners. Stale versions are ignored;
// re-applying the applied version is a no-op. persist=false is the
// cached-config path (already on disk).
func (a *Agent) applyRemoteConfig(rc *RemoteConfig, persist bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.applyRemoteConfigLocked(rc, persist)
}

func (a *Agent) applyRemoteConfigLocked(rc *RemoteConfig, persist bool) error {
	if !a.cred.IsApproved() {
		// Pending approval must not receive or apply user/plan config,
		// even if a buggy/misrouted central sends it.
		return fmt.Errorf("refusing config before approval (state=%s)", a.state)
	}
	fallbackID := ""
	if a.cred != nil {
		fallbackID = a.cred.NodeID
	}
	norm, err := rc.normalize(fallbackID, a.cfg.Mode)
	if err != nil {
		a.lastErr = err.Error()
		return err
	}
	if a.hasApplied && norm.version < a.configVersion {
		log.Printf("[Node] ignoring stale config v%d (applied v%d)", norm.version, a.configVersion)
		return nil
	}
	if a.hasApplied && norm.version == a.configVersion {
		// Same snapshot again: only the enable flag may have moved.
		if norm.enabled != a.enabled {
			a.enabled = norm.enabled
			a.reconcileLocked()
			a.persistDesiredEnabledLocked()
		}
		return nil
	}

	// Stage the whole snapshot first. Existing tenants are mutated
	// in place by applyRemote, so keep their previous remote
	// snapshot: on any failure the previous config is re-applied
	// (rollback) and the routing table / enable flag / expiry of
	// the last good config stay exactly as they were. A corrupt or
	// half-applicable snapshot must never take the node down or
	// leave a mix of old and new tenants serving.
	type stagedTenant struct {
		tenant  *tenantRuntime
		prev    RemoteTenant
		created bool
	}
	var staged []stagedTenant
	table := &routingTable{tenants: map[string]*tenantRuntime{}, defaultTenantID: norm.defaultTenantID}
	var applyErrs []error
	for _, remote := range norm.tenants {
		tenant, ok := a.tenants[remote.ID()]
		created := false
		var prev RemoteTenant
		if !ok {
			tenant, err = newTenantRuntime(a.cfg, a.pool, remote)
			if err != nil {
				applyErrs = append(applyErrs, err)
				continue
			}
			a.tenants[remote.ID()] = tenant
			created = true
		} else {
			prev = tenant.remoteSnapshot()
		}
		if err := tenant.applyRemote(a.pool, remote); err != nil {
			applyErrs = append(applyErrs, err)
		}
		staged = append(staged, stagedTenant{tenant, prev, created})
		table.tenants[remote.ID()] = tenant
		table.order = append(table.order, remote.ID())
	}
	sort.Strings(table.order)
	if len(applyErrs) > 0 {
		for _, st := range staged {
			if st.created {
				st.tenant.close()
				delete(a.tenants, st.tenant.id)
			} else if rbErr := st.tenant.applyRemote(a.pool, st.prev); rbErr != nil {
				log.Printf("[Node] config rollback tenant %s failed: %v", st.tenant.id, rbErr)
			}
		}
		err := errors.Join(applyErrs...)
		a.lastErr = err.Error()
		a.setStateLocked("degraded", err.Error())
		a.reconcileLocked()
		a.writeStatusLocked()
		// Version deliberately not advanced and snapshot not cached:
		// the next heartbeat re-sends it and application retries.
		return err
	}
	// Tenants absent from the snapshot leave the routing table at once
	// (isolation: a removed logical node serves nobody). Their runtimes
	// stay open until shutdown so in-flight relays can finish metering
	// and a re-added tenant reuses its database without a lock fight.
	a.table.Store(table)
	a.enabled = norm.enabled
	a.nodeExpiresAt = norm.expiresAt
	a.configVersion = norm.version
	a.hasApplied = true
	a.lastErr = ""
	if persist {
		if err := storeAppliedConfig(a.cfg, &appliedConfig{
			ConfigVersion: norm.version,
			Enabled:       norm.enabled,
			Config:        rc,
			AppliedAt:     time.Now().Unix(),
		}); err != nil {
			log.Printf("[Node] warning: %v", err)
		}
	}
	log.Printf("[Node] applied config v%d: %d tenant(s), enabled=%v", norm.version, len(table.tenants), norm.enabled)
	a.reconcileLocked()
	a.writeStatusLocked()
	return nil
}

// setEnabled applies a desired-state change that arrived without a new
// config snapshot (heartbeat enabled flag / disabled status).
func (a *Agent) setEnabled(enabled bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enabled == enabled && a.hasApplied {
		a.reconcileLocked()
		return
	}
	a.enabled = enabled
	a.reconcileLocked()
	a.persistDesiredEnabledLocked()
	a.writeStatusLocked()
}

// persistDesiredEnabledLocked records the enable flag beside the cached
// snapshot so a restart does not resurrect a disabled node.
func (a *Agent) persistDesiredEnabledLocked() {
	cached, err := loadAppliedConfig(a.cfg)
	if err != nil {
		return
	}
	if cached == nil {
		cached = &appliedConfig{ConfigVersion: a.configVersion}
	}
	cached.Enabled = a.enabled
	if err := storeAppliedConfig(a.cfg, cached); err != nil {
		log.Printf("[Node] warning: could not persist desired state: %v", err)
	}
}

// reconcileLocked starts or stops the shared listeners to match the
// desired state. Serving requires global enable plus at least one
// enabled tenant. Disabled means the DNS/SNI sockets are closed — new
// queries/connections get no listener at all — while heartbeat keeps
// running outbound so re-enable is learned promptly.
func (a *Agent) nodeExpired() bool {
	return a.nodeExpiresAt > 0 && time.Now().Unix() >= a.nodeExpiresAt
}

func (a *Agent) reconcileLocked() {
	shouldServe := a.cred.IsApproved() && a.blockedState == "" && a.enabled &&
		!a.nodeExpired() && a.table.Load().anyEnabled()
	if shouldServe && !a.serving {
		if err := a.dnsServer.StartStrict(); err != nil {
			a.setStateLocked("degraded", err.Error())
			log.Printf("[Node] DNS start failed: %v", err)
			return
		}
		if err := a.proxyServer.StartStrict(); err != nil {
			a.dnsServer.Stop()
			a.setStateLocked("degraded", err.Error())
			log.Printf("[Node] SNI start failed: %v", err)
			return
		}
		a.serving = true
		log.Printf("[Node] serving on %s (DNS %d, HTTP %d, HTTPS %d)", a.cfg.BindIP, a.cfg.DNSPort, a.cfg.HTTPPort, a.cfg.HTTPSPort)
	} else if !shouldServe && a.serving {
		a.proxyServer.Stop()
		a.dnsServer.Stop()
		a.serving = false
		log.Printf("[Node] listeners closed (enabled=%v)", a.enabled)
	}
	switch {
	case a.blockedState != "":
		a.state = a.blockedState
	case a.cred != nil && !a.cred.IsApproved():
		a.state = "pending_approval"
	case a.nodeExpired():
		a.state = "expired"
	case a.serving && a.lastErr == "":
		a.state = "serving"
	case !a.enabled:
		a.state = "disabled"
	case a.serving:
		a.state = "serving"
	case a.cred == nil:
		a.state = "unjoined"
	case !a.table.Load().anyEnabled() && a.hasApplied:
		a.state = "disabled" // every logical tenant disabled
	default:
		if a.state != "degraded" {
			a.state = "offline"
		}
	}
}

func (a *Agent) setStateLocked(state, lastErr string) {
	a.state = state
	if lastErr != "" {
		a.lastErr = lastErr
	}
}

// blockWithState fails closed on a central decision: listeners close,
// state is explicit, heartbeat keeps polling so a reversed decision or a
// renewed credential is learned without a restart.
func (a *Agent) blockWithState(state, reason string) {
	log.Printf("[Node] %s: %s; closing listeners", state, reason)
	a.mu.Lock()
	a.blockedState = state
	a.enabled = false
	a.lastErr = reason
	a.reconcileLocked()
	a.mu.Unlock()
	a.writeStatus()
}

// storeFinalCredential replaces the pending credential with the approved
// final one (or rotates an existing final credential), 0600.
func (a *Agent) storeFinalCredential(final string, resp *HeartbeatResponse) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := &Credential{
		NodeID:     a.cred.NodeID,
		Credential: final,
		InstanceID: a.instanceID,
		JoinedAt:   a.cred.JoinedAt,
		Approved:   true,
		PublicIP:   resp.PublicIP,
		Domain:     resp.Domain,
	}
	if next.PublicIP == "" {
		next.PublicIP = a.cred.PublicIP
	}
	if next.Domain == "" {
		next.Domain = a.cred.Domain
	}
	if a.identity != nil {
		next.KeyFingerprint = a.identity.fingerprint
	}
	if err := storeCredential(a.cfg.CredentialFile, next); err != nil {
		return err
	}
	wasPending := !a.cred.IsApproved()
	a.cred = next
	if wasPending {
		log.Printf("[Node] approved by admin; final credential stored")
	}
	return nil
}

// applyConfirmedAddress adopts the public IP/domain the central service
// confirmed or assigned at approval, updating live tenant handlers.
func (a *Agent) applyConfirmedAddress(publicIP, domain string) {
	publicIP = strings.TrimSpace(publicIP)
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	a.mu.Lock()
	changed := false
	if publicIP != "" && publicIP != a.cfg.PublicIP {
		if ip := parseIPv4(publicIP); ip != "" {
			a.cfg.PublicIP = ip
			changed = true
		}
	}
	if domain != "" && domain != a.cfg.Domain {
		a.cfg.Domain = domain
		changed = true
	}
	table := a.table.Load()
	a.mu.Unlock()
	if changed && table != nil {
		for _, id := range table.order {
			table.tenants[id].currentHandler().SetPublicIP(a.cfg.PublicIP)
		}
	}
}

func parseIPv4(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// heartbeatOnce performs one outbound heartbeat and applies whatever it
// returns: desired enable state, interval, and a newer config snapshot.
func (a *Agent) heartbeatOnce(ctx context.Context) error {
	a.mu.Lock()
	cred := a.cred
	a.mu.Unlock()
	if cred == nil {
		return fmt.Errorf("not joined")
	}
	req := a.buildHeartbeatRequest(cred)
	resp, err := a.client.Heartbeat(ctx, cred, req)
	if err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		if a.serving {
			a.state = "offline" // serving cached config, central unreachable
		} else if a.enabled {
			a.state = "degraded"
		}
		a.mu.Unlock()
		a.writeStatus()
		return err
	}

	a.mu.Lock()
	a.lastHeartbeat = time.Now()
	if resp.HeartbeatIntervalSec > 0 {
		a.heartbeatInterval = time.Duration(clampHeartbeatSec(resp.HeartbeatIntervalSec)) * time.Second
	}
	a.mu.Unlock()

	// Central decision states. Pending/rejected/expired/invalid/duplicate
	// all fail closed (listeners closed, no config applied); only an
	// approved heartbeat may deliver the final credential + config.
	a.applyConfirmedAddress(resp.PublicIP, resp.Domain)
	if err := a.storeIssuedCertificate(resp.NodeCertificate); err != nil {
		log.Printf("[Node] warning: %v", err)
	}
	if resp.ExpiresAt > 0 {
		a.mu.Lock()
		a.nodeExpiresAt = resp.ExpiresAt
		a.mu.Unlock()
	}
	switch {
	case resp.isPending():
		a.mu.Lock()
		a.enabled = false
		a.reconcileLocked()
		a.mu.Unlock()
		a.writeStatus()
		return nil
	case resp.isRejected():
		a.blockWithState("rejected", "rejected by admin in central panel")
		return nil
	case resp.isDuplicate():
		a.blockWithState("duplicate_credential", "central reports this credential/instance is duplicated")
		return nil
	case resp.isAuthInvalid():
		a.blockWithState("credential_invalid", "central rejected the node credential as wrong/unknown")
		return nil
	case resp.revoked():
		a.blockWithState("disabled", "revoked by central service")
		return nil
	case resp.isExpired() && resp.finalCredential() == "":
		a.blockWithState("expired", "node credential expired")
		return nil
	}
	// Approved (or a plain ok from an already-approved node): store the
	// final credential first — securely, 0600 — then apply config.
	if final := resp.finalCredential(); final != "" {
		if err := a.storeFinalCredential(final, resp); err != nil {
			a.mu.Lock()
			a.setStateLocked("degraded", err.Error())
			a.mu.Unlock()
			a.writeStatus()
			return err
		}
	} else if !cred.IsApproved() {
		// Approved in words but no final credential delivered: stay
		// pending and keep polling; the server must redeliver it.
		a.mu.Lock()
		a.enabled = false
		a.lastErr = "central reports approved but sent no final credential"
		a.reconcileLocked()
		a.mu.Unlock()
		a.writeStatus()
		return nil
	}
	a.mu.Lock()
	a.blockedState = ""
	a.mu.Unlock()
	desired := resp.desiredEnabled()
	if desired != nil {
		a.setEnabled(*desired)
	}
	if resp.Config != nil {
		if desired != nil && !*desired {
			// A disabled verdict wins over a snapshot that still says
			// enabled: apply the tenant data, stay closed.
			disabled := false
			resp.Config.Enabled = &disabled
		}
		cfg := resp.Config
		if cfg.ConfigVersion == 0 && resp.ConfigVersion != 0 {
			cfg.ConfigVersion = resp.ConfigVersion
		}
		if err := a.applyRemoteConfig(cfg, true); err != nil {
			log.Printf("[Node] config apply failed: %v", err)
			a.writeStatus()
			return err
		}
	} else if resp.ConfigVersion > a.currentConfigVersion() {
		// Central says a newer snapshot exists but sent none. Keep
		// serving the applied one and say so; the version mismatch in
		// the next heartbeat is what makes central re-send it.
		a.mu.Lock()
		a.lastErr = fmt.Sprintf("central reports config v%d but sent no snapshot (applied v%d)", resp.ConfigVersion, a.configVersion)
		a.mu.Unlock()
	}
	if resp.Update != nil {
		a.maybeStageUpdate(resp.Update)
	}
	// Retry listener start if a previous bind failure left us degraded
	// while desired-enabled (e.g. the conflicting process went away).
	a.mu.Lock()
	if a.enabled && !a.serving && a.table.Load().anyEnabled() {
		a.lastErr = ""
		a.reconcileLocked()
	}
	if a.serving && a.state == "offline" {
		a.state = "serving"
		a.lastErr = ""
	}
	a.mu.Unlock()
	a.writeStatus()
	return nil
}

func (a *Agent) currentConfigVersion() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.configVersion
}

func (a *Agent) buildHeartbeatRequest(cred *Credential) HeartbeatRequest {
	a.mu.Lock()
	state, enabled, serving, cfgVersion, lastErr := a.state, a.enabled, a.serving, a.configVersion, a.lastErr
	updateStatus := a.updateStatus
	a.mu.Unlock()

	table := a.table.Load()
	var tenants []TenantUsage
	var tenantStatuses []TenantStatus
	var alerts []string
	if table != nil {
		for _, id := range table.order {
			t := table.tenants[id]
			tenants = append(tenants, t.usage())
			st := t.status()
			tenantStatuses = append(tenantStatuses, st)
			if st.LastError != "" {
				alerts = append(alerts, "tenant_error:"+id)
			}
			if !st.Enabled {
				alerts = append(alerts, "tenant_disabled:"+id)
			}
		}
	}
	usage := a.nodeUsage(tenants)
	if usage.CPUPercent >= 90 {
		alerts = append(alerts, "high_cpu")
	}
	if usage.MemPercent >= 90 {
		alerts = append(alerts, "high_memory")
	}
	if usage.DiskPercent >= 90 {
		alerts = append(alerts, "high_disk")
	}
	if !enabled {
		alerts = append(alerts, "disabled")
	}
	if lastErr != "" {
		alerts = append(alerts, "last_error")
	}
	return HeartbeatRequest{
		NodeID:         cred.NodeID,
		InstanceID:     a.instanceID,
		Mode:           a.cfg.Mode,
		Name:           a.cfg.Name,
		Version:        version.Display(),
		Arch:           runtime.GOARCH,
		BindIP:         a.cfg.BindIP,
		PublicIP:       a.cfg.PublicIP,
		Domain:         a.cfg.Domain,
		Hostname:       detectHostname(),
		KeyFingerprint: fingerprintOf(a.identity),
		Ports:          a.ports(),
		State:          state,
		Enabled:        enabled,
		Serving:        serving,
		ConfigVersion:  cfgVersion,
		Health: HealthReport{
			State:         state,
			Serving:       serving,
			Enabled:       enabled,
			ConfigVersion: cfgVersion,
			LastError:     lastErr,
			UptimeSec:     int64(time.Since(a.startedAt).Seconds()),
			Tenants:       tenantStatuses,
		},
		Usage:        usage,
		Tenants:      tenants,
		Alerts:       alerts,
		UpdateStatus: updateStatus,
	}
}

func (a *Agent) nodeUsage(tenants []TenantUsage) NodeUsage {
	u := NodeUsage{
		BootID:     a.bootID,
		UptimeSec:  int64(time.Since(a.startedAt).Seconds()),
		Goroutines: runtime.NumGoroutine(),
	}
	for _, t := range tenants {
		u.DNSQueries += t.DNSQueries
		u.AccessDenied += t.AccessDenied
		u.RateLimited += t.RateLimited
		u.CacheItems += t.CacheItems
		u.CacheHits += t.CacheHits
		u.CacheMisses += t.CacheMisses
	}
	u.AccessDenied += a.refusedDNS.Load()
	if a.proxyServer != nil {
		u.ActiveRelays, u.TotalRelays, u.BytesSent, u.BytesRecv = a.proxyServer.GetStats()
		u.RelaysRefused, u.RelaysUnreadable = a.proxyServer.GuardStats()
	}
	if cpu := sysmetrics.CPUPercent(); cpu >= 0 {
		u.CPUPercent = cpu
	}
	if used, total, pct := sysmetrics.Memory(); pct >= 0 {
		u.MemUsedMB, u.MemTotalMB, u.MemPercent = used, total, pct
	}
	if pct, freeMB := sysmetrics.Disk(a.cfg.DataDir); pct >= 0 {
		u.DiskPercent, u.DiskFreeMB = pct, freeMB
	}
	return u
}

func (a *Agent) writeStatus() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writeStatusLocked()
}

func (a *Agent) writeStatusLocked() {
	if a.cfg == nil {
		return
	}
	st := Status{
		InstanceID:    a.instanceID,
		Name:          a.cfg.Name,
		Mode:          a.cfg.Mode,
		State:         a.state,
		Enabled:       a.enabled,
		Serving:       a.serving,
		BindIP:        a.cfg.BindIP,
		PublicIP:      a.cfg.PublicIP,
		Domain:        a.cfg.Domain,
		Version:       version.Display(),
		ConfigVersion: a.configVersion,
		Joined:        a.cred != nil,
		Approved:      a.cred.IsApproved(),
		LastError:     a.lastErr,
		StartedAt:     a.startedAt.Unix(),
		UpdatedAt:     time.Now().Unix(),
	}
	if a.cred != nil {
		st.NodeID = a.cred.NodeID
	}
	if a.identity != nil {
		st.KeyFingerprint = a.identity.fingerprint
	}
	if !a.lastHeartbeat.IsZero() {
		st.LastHeartbeat = a.lastHeartbeat.Unix()
	}
	if table := a.table.Load(); table != nil {
		for _, id := range table.order {
			st.Tenants = append(st.Tenants, table.tenants[id].status())
		}
	}
	data, err := marshalJSONIndent(st)
	if err != nil {
		return
	}
	// Status carries no secrets; 0644 so operator tooling can read it
	// without being the service user.
	if err := writeFileAtomic(a.cfg.statusPath(), data, 0o644); err != nil {
		log.Printf("[Node] warning: write status: %v", err)
	}
}

func marshalJSONIndent(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Run is the node process lifecycle: preflight bind check, prepare,
// join if needed, serve the cached/applied config, heartbeat outbound
// until ctx is cancelled.
func (a *Agent) Run(ctx context.Context, joinCode string) error {
	if err := a.setupLog(); err != nil {
		return err
	}
	defer a.closeLog()

	// Conflict check before anything else: a second instance on the
	// same IP/port fails here with a clear error, before it can join,
	// heartbeat or half-start.
	if err := a.cfg.PreflightBinds(); err != nil {
		return err
	}
	if err := a.prepare(); err != nil {
		return err
	}
	defer a.shutdown()

	if err := a.joinIfNeeded(ctx, joinCode); err != nil {
		return err
	}
	// Serve the cached/applied config immediately; the first heartbeat
	// below confirms or corrects it.
	a.mu.Lock()
	a.reconcileLocked()
	a.mu.Unlock()
	a.writeStatus()

	// Expiry/cap enforcement between heartbeats: a tenant or the node
	// crossing its expiry, or a tenant hitting its traffic cap, closes
	// within half a minute instead of at the next heartbeat.
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.mu.Lock()
				wasServing := a.serving
				a.reconcileLocked()
				changed := wasServing != a.serving
				a.mu.Unlock()
				if changed {
					a.writeStatus()
				}
			}
		}
	}()

	failures := 0
	for {
		hbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := a.heartbeatOnce(hbCtx)
		cancel()
		if err != nil {
			failures++
			log.Printf("[Node] heartbeat failed (%d in a row): %v", failures, err)
		} else {
			failures = 0
		}
		a.mu.Lock()
		interval := a.heartbeatInterval
		pending := a.cred != nil && !a.cred.IsApproved()
		a.mu.Unlock()
		wait := heartbeatWait(interval, failures, pending,
			randFloat)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (a *Agent) setupLog() error {
	if err := os.MkdirAll(filepath.Dir(a.cfg.LogFile), 0o700); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	rotateLogFile(a.cfg.LogFile, 10<<20)
	f, err := os.OpenFile(a.cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", a.cfg.LogFile, err)
	}
	a.logFile = f
	log.SetOutput(io.MultiWriter(os.Stderr,
		&rotatingWriter{path: a.cfg.LogFile, file: f,
			maxBytes: 10 << 20}))
	log.SetFlags(log.LstdFlags)
	return nil
}

func (a *Agent) closeLog() {
	if a.logFile != nil {
		_ = a.logFile.Close()
		a.logFile = nil
	}
}

func (a *Agent) shutdown() {
	a.mu.Lock()
	if a.serving {
		a.proxyServer.Stop()
		a.dnsServer.Stop()
		a.serving = false
	}
	a.state = "stopped"
	tenants := make([]*tenantRuntime, 0, len(a.tenants))
	for _, t := range a.tenants {
		tenants = append(tenants, t)
	}
	a.mu.Unlock()
	a.writeStatus()
	for _, t := range tenants {
		t.close()
	}
}

func fingerprintOf(id *nodeIdentity) string {
	if id == nil {
		return ""
	}
	return id.fingerprint
}
