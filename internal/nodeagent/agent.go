package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"whiteprivatedns/internal/service"
	"whiteprivatedns/internal/sysmetrics"
	"whiteprivatedns/internal/version"
)

// Agent is one node process: outbound management (join + heartbeat)
// for one or more panel connections, plus the shared end-user entry
// point for their logical tenant(s). The ports are bound once, here;
// each panelConnection owns everything customer-specific (panel
// address, join code, instance_id, key, credential, applied config,
// tenants, enable/blocked state), so a node sold to one customer can
// never join, heartbeat to, or serve users of another customer's
// panel. See panel.go.
type Agent struct {
	cfg         *InstanceConfig
	connections []*panelConnection

	bootID    string
	startedAt time.Time

	pool        *upstream.UpstreamPool
	dnsServer   *dns.Server
	proxyServer *proxy.Server
	gateway     *gatewayDNSHandler

	table      atomic.Pointer[routingTable]
	refusedDNS atomic.Uint64
	// sharedIPWarnSig is the signature of the cross-tenant
	// shared-address set last warned about (round 84), guarded
	// by mu: rebuildRoutingTableLocked logs only when the set
	// changes, so a standing CGNAT overlap warns once instead
	// of on every config apply / portal refresh.
	sharedIPWarnSig string
	// plainActivity is the gateway-wide unsampled plain-DNS
	// (UDP/TCP 53) record: last query and last REFUSED source.
	// Reported verbatim only to a single panel; on a
	// multi-panel gateway the per-tenant records are reported
	// instead so one buyer's source IP never reaches another
	// panel (same isolation as the global usage counters).
	plainActivity dns.PlainActivityTracker
	// Pre-route / refused-response global ceilings (round 12),
	// lazily built by allowPreRoute/allowRefused.
	preRouteLimiter atomic.Pointer[globalRateLimiter]
	// preRouteUnknownLimiter is the smaller unknown-source
	// bucket (round 86, see allowPreRouteFor).
	preRouteUnknownLimiter atomic.Pointer[globalRateLimiter]
	refusedLimiter         atomic.Pointer[globalRateLimiter]
	droppedPreRoute        atomic.Uint64

	// portalLimiter is the failure-based rate limit on the node's
	// subscription portal, shared by every listener/handler instance.
	portalLimiter     *service.PortalAttemptTracker
	portalLimiterOnce sync.Once
	// portalRegisterMu serialises portal IP registration across
	// tenants: the gateway-wide duplicate check and the bind must
	// be one step, or two tenants registering the same explicit
	// address concurrently both pass the check (round 6).
	portalRegisterMu sync.Mutex
	// Global resource budgets (round 6), shared by every tenant:
	// per-tenant caps alone multiplied by the tenant count.
	inFlightBudget *dns.InFlightBudget
	upstreamSem    chan struct{}

	mu      sync.Mutex
	tenants map[string]*tenantRuntime // every runtime ever created (active + retired), internal keys
	serving bool
	// bindErr is the last shared-listener bind failure
	// (round 48): a port conflict no longer kills the
	// daemon, so this is what heartbeat reports as the
	// degraded reason until a reconcile binds cleanly.
	bindErr string
	// relayBoundPorts/relayBindErr are the proxy's REAL bind
	// outcome (round 71): optional ports that failed to bind
	// while the rest serve. Heartbeat health reports both,
	// and tenant handlers get exactly the bound set.
	relayBoundPorts []int
	relayBindErr    string
	// tenantGC is the last deleted-tenant GC sweep report,
	// surfaced in status.json (see tenant.go).
	tenantGC TenantGCStatus
	// Round 11 apply/GC coordination: stagingTenants counts
	// tenant directories an in-flight apply is creating (by
	// directory path) so a concurrent panel's GC sweep never
	// treats a half-created tenant as an orphan; gcClaimed
	// is the mirror claim a sweep holds while it stamps or
	// removes an orphan directory, and staging waits for it
	// (gcCond, on mu) instead of recreating files under a
	// RemoveAll. gcMu serialises sweeps; gcLastRun throttles
	// them off the heartbeat path.
	stagingTenants map[string]int
	gcClaimed      map[string]bool
	gcCond         *sync.Cond
	gcMu           sync.Mutex
	gcLastRun      time.Time
	// Status file writes (round 11): snapshot under mu,
	// tenant status + file write outside it, serialised by
	// statusMu with a sequence so a slow older snapshot can
	// never overwrite a newer one.
	// Round 24: last firewall-status timestamp seen, so a fresh
	// root-helper firewall fix kicks an immediate public probe.
	firewallSeenAt   int64
	firewallReqAt    time.Time
	transportsKnown  bool
	transportsDoH    bool
	transportsDoT    bool
	statusMu         sync.Mutex
	statusSeq        uint64
	statusWrittenSeq uint64
	logFile          *os.File
	logWriter        *rotatingWriter
	// Update staging is process-wide (one binary), whichever panel
	// pushed the directive.
	updateKey    string
	updateStatus string
	updateMu     sync.Mutex // serializes staging so two directives cannot interleave binary/meta
	// reinstallMu serialises panel-reinstall directive handling
	// across connections: one instance-wide request file, one
	// reinstall at a time (see reinstall.go).
	reinstallMu sync.Mutex
	// benchmarkMu serialises panel-benchmark directive handling;
	// benchmarkRunning is the instance-wide single-run slot
	// (connection name -> directive id), so two panels sharing
	// one gateway never probe at once (see benchmark.go).
	// benchmarkProbe is the per-sample probe, nil = real DNS;
	// tests substitute a fake.
	benchmarkMu      sync.Mutex
	benchmarkRunning map[string]string
	benchmarkProbe   func(context.Context, string) (time.Duration, bool)
	// legacyJoinCodeFile is the -join-code-file of the single-panel
	// CLI shape; deleted after a successful join like a panel's.
	legacyJoinCodeFile string

	// Legacy single-panel mirrors of the primary connection, kept in
	// sync by syncLegacyLocked. With several panels they describe the
	// first connection (state/enabled/lastErr aggregate); the
	// per-panel truth is in connections and in the status file.
	client            *centralClient
	instanceID        string
	identity          *nodeIdentity
	cred              *Credential
	enabled           bool
	configVersion     int64
	hasApplied        bool
	lastHeartbeat     time.Time
	lastErr           string
	state             string
	heartbeatInterval time.Duration
	nodeExpiresAt     int64
	blockedState      string

	// Panel-managed DoH/DoT + node-side ACME (1.0.38).
	transportsErr string
	// transportsDisabled is the EFFECTIVE --disable-extra-ports
	// state prepare computed (explicit field or the legacy
	// inference); the report must name it instead of a generic
	// "not running" while both listeners stay unbound.
	transportsDisabled bool
	// acmeCertErr is why the transport certificate pair could
	// not be used (round 35: stored ACME pair present and
	// unexpired, but not covering the known transport
	// hostname — both listeners deferred with only a log line
	// while the panel showed a valid certificate; round 36:
	// the manual pair's defer reason rides here too, since
	// transportsErr is cleared by every heartbeat directive).
	// Cleared when a valid pair loads.
	acmeCertErr    string
	acmeStatus     string
	acmeSeqApplied int64
	acmeDomain     string
	// transportDomainOwner is the connection name that claimed
	// the shared DoT hostname (round 20). Only that panel may
	// change it; other panels see/use the same hostname.
	transportDomainOwner string
	acmeStateReady       bool
	certNotAfter         int64
	acmeMu               sync.Mutex
	acmeIssue            func(domain, email string) (certPEM, keyPEM []byte, err error)
}

// Global resource budgets (round 6). Per-tenant caps (1024
// in-flight queries, cfg.CacheSize cache entries, an upstream pool
// each) multiplied by the tenant count with no process-wide bound:
// 100 tenants meant 100k in-flight slots and 500k cache entries.
// Now one global budget per resource, divided across live tenants
// (with floors so a tenant stays usable), plus a resource-based
// tenant ceiling — each tenant pins a DB handle, watcher/flusher
// goroutines, a matcher and a cache, so the count itself is a
// resource. Exceeding it rejects the new snapshot with a clear
// error; tenants already serving keep their previous config.
const (
	maxResourceTenants      = 128
	globalInFlightQueries   = 4096
	globalUpstreamExchanges = 512
	globalCacheEntries      = 65536
	minTenantInFlight       = 32
	minTenantCacheEntries   = 512
)

// ensureBudgetsLocked lazily builds the shared budgets (agents
// constructed by hand in tests included). Caller holds a.mu, or
// the agent is not yet serving.
func (a *Agent) ensureBudgetsLocked() {
	if a.inFlightBudget == nil {
		a.inFlightBudget = dns.NewInFlightBudget(globalInFlightQueries)
	}
	if a.upstreamSem == nil {
		a.upstreamSem = make(chan struct{}, globalUpstreamExchanges)
	}
	if a.pool != nil {
		a.pool.SetExchangeBudget(a.upstreamSem)
	}
}

// rebalanceBudgetsLocked divides the global budgets across the
// live tenants. Caller holds a.mu.
func (a *Agent) rebalanceBudgetsLocked() {
	a.ensureBudgetsLocked()
	n := len(a.tenants)
	if n == 0 {
		return
	}
	perInFlight := int64(globalInFlightQueries / n)
	if perInFlight < minTenantInFlight {
		perInFlight = minTenantInFlight
	}
	if perInFlight > 1024 {
		perInFlight = 1024
	}
	perCache := globalCacheEntries / n
	if a.cfg != nil && a.cfg.CacheSize > 0 && perCache > a.cfg.CacheSize {
		perCache = a.cfg.CacheSize
	}
	if perCache < minTenantCacheEntries {
		perCache = minTenantCacheEntries
	}
	for _, tenant := range a.tenants {
		tenant.setUpstreamSem(a.upstreamSem)
		if pool := tenant.currentPool(); pool != nil {
			pool.SetExchangeBudget(a.upstreamSem)
		}
		if h := tenant.currentHandler(); h != nil {
			h.SetInFlightBudget(a.inFlightBudget, perInFlight)
		}
		if tenant.cache != nil && tenant.cache.MaxSize() != perCache {
			tenant.cache.SetMaxSize(perCache)
		}
	}
}

func NewAgent(cfg *InstanceConfig) *Agent {
	return newAgent(cfg, newCentralClient(cfg.PanelURL))
}

func newAgent(cfg *InstanceConfig, client *centralClient) *Agent {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	a := &Agent{
		cfg:               cfg,
		bootID:            hex.EncodeToString(b),
		startedAt:         time.Now(),
		tenants:           map[string]*tenantRuntime{},
		state:             "unjoined",
		heartbeatInterval: cfg.HeartbeatInterval(),
	}
	a.connections = buildConnections(a, cfg, client)
	a.client = a.primary().client
	return a
}

// portalAttempts returns the portal failure tracker, building it on
// first use so Agents constructed by hand in tests still have one.
func (a *Agent) portalAttempts() *service.PortalAttemptTracker {
	a.portalLimiterOnce.Do(func() {
		if a.portalLimiter == nil {
			a.portalLimiter = service.NewPortalAttemptTracker()
		}
	})
	return a.portalLimiter
}

// primary is the first (or only) panel connection.
func (a *Agent) primary() *panelConnection { return a.connections[0] }

func (a *Agent) multiPanel() bool { return len(a.connections) > 1 }

func (a *Agent) connectionByName(name string) *panelConnection {
	for _, conn := range a.connections {
		if conn.name == name {
			return conn
		}
	}
	return nil
}

func (a *Agent) ports() map[string]int {
	ports := map[string]int{
		"dns": a.cfg.DNSPort, "http": a.cfg.HTTPPort, "https": a.cfg.HTTPSPort,
	}
	// Round 35: report the transport ports the listeners
	// really carry. An ACME-only node has no tls block, so the
	// old shape reported no dot/doh ports at all and every
	// panel guessed 853/8443 — right by luck on standard
	// installs, wrong (and probe-misdirecting) on any other.
	if a.dnsServer != nil {
		dot, doh := a.dnsServer.TransportPorts()
		if dot > 0 {
			ports["dot"] = dot
		}
		if doh > 0 {
			ports["doh"] = doh
		}
		return ports
	}
	if a.cfg.TLS != nil {
		ports["dot"] = a.cfg.TLS.DoTPort
		ports["doh"] = a.cfg.TLS.DoHPort
	} else if !a.transportsDisabled && !a.cfg.TransportsDisabled {
		ports["dot"] = StandardDoTPort
		ports["doh"] = StandardDoHPort
	}
	return ports
}

// publicIPForSelf is the address the SNI relay treats as itself: the
// shared gateway public IP (the primary connection's confirmed
// address in the single-panel shape).
// secondaryPublicIP reports the internal second listener
// address to the panel only while plain DNS really serves on
// the configured secondary bind address of this same host.
// Panels never deliver it as Secondary DNS.
func (a *Agent) secondaryPublicIP() string {
	if a.cfg == nil || a.cfg.SecondaryBindIP == "" || a.dnsServer == nil {
		return ""
	}
	if !a.dnsServer.ExtraBindServing(a.cfg.SecondaryBindIP) {
		return ""
	}
	return a.cfg.SecondaryPublicIP
}

// localInterfaceIPs lists the addresses really assigned to
// this host's interfaces. A var seam so round-42 tests can
// model an assigned PublicIP deterministically.
var localInterfaceIPs = func() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			out = append(out, ipnet.IP)
		}
	}
	return out
}

// extraTLSBindHosts is the round-42 same-host extra DoT/DoH
// bind list: SecondaryBindIP (config-validated as assigned to
// this host) plus PublicIP/SecondaryPublicIP only when really
// assigned to a local interface and distinct from the primary
// bind. A NAT public address that is not assigned locally is
// never bind-attempted, so no spurious bind error is reported
// for the normal NAT shape.
func extraTLSBindHosts(cfg *InstanceConfig) []string {
	if cfg == nil {
		return nil
	}
	assigned := map[string]bool{}
	for _, ip := range localInterfaceIPs() {
		assigned[ip.String()] = true
	}
	seen := map[string]bool{cfg.BindIP: true, "": true, "0.0.0.0": true, "::": true}
	var out []string
	add := func(raw string, requireAssigned bool) {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return
		}
		name := ip.String()
		if seen[name] || (requireAssigned && !assigned[name]) {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	add(cfg.SecondaryBindIP, false)
	add(cfg.PublicIP, true)
	add(cfg.SecondaryPublicIP, true)
	return out
}

func (a *Agent) publicIPForSelf() string {
	if ips := a.publicIPsForSelf(); len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// publicIPsForSelf is every address this node answers on,
// for the relay's self guard (round 85): the configured
// primary and secondary public/bind addresses plus each
// panel connection's confirmed address. The old single
// value read only the top-level cfg.PublicIP on a
// multi-panel gateway — a field panel confirmations never
// update there (each connection carries a cloned config) —
// and never knew the secondary address at all, so a target
// resolving to either was relayed into this node's own
// listener in a loop.
func (a *Agent) publicIPsForSelf() []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}
	if a.cfg != nil {
		add(a.cfg.PublicIP)
		add(a.cfg.SecondaryPublicIP)
		add(a.cfg.BindIP)
		add(a.cfg.SecondaryBindIP)
	}
	for _, conn := range a.connections {
		if conn == nil {
			continue
		}
		add(conn.publicIP())
		if conn.cfg != nil {
			add(conn.cfg.PublicIP)
			add(conn.cfg.SecondaryPublicIP)
			add(conn.cfg.BindIP)
			add(conn.cfg.SecondaryBindIP)
		}
	}
	return out
}

// prepare sets up the shared servers and every panel connection
// (identity, credential, cached config, tenant runtimes). Listeners
// are not started here; reconcileLocked owns that so enable/disable
// transitions share one path. A connection that fails to prepare is
// isolated and retried by its own loop; it only fails the process
// when it is the only connection (historical behaviour) or when
// every connection failed.
func (a *Agent) prepare() error {
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	a.pool = upstream.NewUpstreamPool(a.cfg.Upstreams, 2*time.Second, true, "")
	a.ensureBudgetsLocked()
	go a.pool.BenchmarkAll()
	a.gateway = &gatewayDNSHandler{agent: a}

	var tlsCfg *tls.Config
	doh := http.Handler(&dohHandler{gateway: a.gateway})
	dotPort, dohPort := StandardDoTPort, StandardDoHPort
	// Round 21: --disable-extra-ports promise. Explicit field,
	// plus migration inference for installs written before it:
	// every game port -1 and no tls block was that shape.
	// Round 31: disabled WINS over a tls block — the old shape
	// set -1/-1 here and then let the ACME/manual branches
	// below overwrite both ports from cfg.TLS, so a node with
	// transports_disabled AND a tls block bound 853/8443
	// anyway. Every port assignment below is gated on this.
	transportsDisabled := a.cfg.TransportsDisabled || (a.cfg.TLS == nil &&
		a.cfg.GameChatTLSPort < 0 && a.cfg.GameChatXMPPPort < 0 &&
		a.cfg.RiotRTMPort < 0 && a.cfg.RiotPatcherPort < 0)
	if transportsDisabled {
		dotPort, dohPort = -1, -1
	}
	a.transportsDisabled = transportsDisabled
	a.loadACMEStateLocked()
	acmeCfg, acmeNotAfter := a.loadACMETransportCert()
	if acmeNotAfter > 0 {
		// Round 20: preserve the stored pair's expiry even
		// when the pair is expired/non-covering (acmeCfg nil):
		// dropping it reported cert_not_after=0, so the panel
		// showed "missing" instead of the honest expired date.
		a.certNotAfter = acmeNotAfter
	}
	if acmeCfg != nil {
		// A panel-requested ACME pair from a previous run wins over
		// the file pair in config.
		tlsCfg = acmeCfg
		if a.cfg.TLS != nil && !transportsDisabled {
			dotPort, dohPort = a.cfg.TLS.DoTPort, a.cfg.TLS.DoHPort
		}
	} else if a.cfg.TLS != nil {
		if !transportsDisabled {
			dotPort, dohPort = a.cfg.TLS.DoTPort, a.cfg.TLS.DoHPort
		}
		// Round 31: a missing/mismatched/expired manual pair
		// defers DoT/DoH, it never fails prepare — plain DNS
		// (53/80/443) and the panel repair paths must survive
		// a dead manual certificate. The reason recorded at
		// config load (TLSCertError) is reported as-is; the
		// pair is still loaded when possible so its real
		// expiry reaches the panel.
		cert, err := tls.LoadX509KeyPair(a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile)
		if err != nil {
			a.transportsErr = a.cfg.TLSCertError
			if a.transportsErr == "" {
				a.transportsErr = "گواهی دستی DoH/DoT خوانده نشد (" + err.Error() + ")؛ DoT/DoH تا صدور/اصلاح گواهی معتبر متوقف است و DNS ساده ادامه دارد"
			}
			// Round 36: keep the defer reason in acmeCertErr,
			// which survives the per-heartbeat transportsErr
			// clearing in applyTransports (the TLSCertError
			// report fallback only fires once the pair is
			// expired, so an unloadable-but-unexpired pair
			// read as a generic not-running).
			a.acmeCertErr = a.transportsErr
			// Expiry honesty even when the pair cannot load:
			// report the cert file's own notAfter if it parses.
			if raw, rerr := readStateFileBounded(a.cfg.TLS.CertFile, 1<<20); rerr == nil {
				if leaf := parseCertPEMLeaf(raw); leaf != nil {
					a.certNotAfter = leaf.NotAfter.Unix()
				}
			}
			log.Printf("[Node] Manual DoT/DoH certificate cannot load (%v) — transports deferred, plain DNS continues", err)
		} else {
			leaf := certLeaf(&cert)
			if leaf != nil {
				a.certNotAfter = leaf.NotAfter.Unix()
			}
			// Manual pair: same validity bar as ACME. An expired or
			// non-covering pair defers DoT/DoH (plain DNS still
			// serves) instead of occupying 853/8443 with a handshake
			// every client rejects.
			known := a.knownTransportDomain()
			status := transportCertStatus(leaf, known)
			if status != "valid" {
				// Round 36: the manual pair gets the same
				// SAN adoption as a stored ACME pair. A
				// valid pair for dns.<domain> beside a
				// gateway cfg.Domain (or a stale claim
				// whose owner panel is gone) deferred both
				// listeners forever and reported no
				// hostname, while the panel showed a valid
				// certificate and 853/8443 refused.
				if adopted := a.adoptStoredACMEDomain(leaf); adopted != "" &&
					transportCertStatus(leaf, adopted) == "valid" {
					known, status = adopted, "valid"
				}
			}
			if status != "valid" {
				a.transportsErr = a.cfg.TLSCertError
				if a.transportsErr == "" {
					a.transportsErr = "گواهی دستی DoH/DoT معتبر نیست (" + status + ")؛ DoT/DoH تا صدور گواهی معتبر متوقف است"
				}
				// Survives heartbeat clearing (round 36, see
				// the unloadable-pair branch above).
				a.acmeCertErr = a.transportsErr
				log.Printf("[Node] Manual DoT/DoH certificate is not valid (%s) — transports deferred", status)
			} else {
				tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
				a.acmeCertErr = ""
				// Round 35: a valid manual pair is an issued
				// certificate for the known hostname; without
				// this the host panel's issued gate kept both
				// transports not-ready forever on manual-cert
				// nodes (and after every restart).
				// Round 36: also record the hostname itself.
				// acmeStatus said issued:<known> while the
				// report Hostname (acmeDomain) stayed empty,
				// so the panel/subscription hostname read
				// "—" on every manual-cert node.
				if a.acmeDomain == "" && known != "" {
					a.acmeDomain = known
				}
				if known != "" &&
					!strings.HasPrefix(a.acmeStatus, "issued:") {
					a.acmeStatus = "issued:" + known
				}
			}
		}
	}
	if tlsCfg == nil && a.acmeCertErr != "" && a.transportsErr == "" {
		// Round 35: name the real defer reason in the report
		// (stored pair not covering the hostname / unloadable)
		// instead of a generic not-running on both transports.
		a.transportsErr = a.acmeCertErr
	}
	// Even with no valid pair yet, hand the DNS server an empty
	// TLS config so a later ACME issuance can bind 853/8443 via
	// SetTLSConfig/Ensure without a process restart. The server
	// defers binding until a valid certificate is present.
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	a.dnsServer = dns.NewServer(a.gateway, tlsCfg, doh, a.cfg.BindIP, a.cfg.DNSPort, dotPort, dohPort)
	if a.cfg.SecondaryBindIP != "" {
		a.dnsServer.SetExtraBindHosts(a.cfg.SecondaryBindIP)
	}
	// Round 42: DoT/DoH also bind best-effort on the other
	// addresses of this same host (SecondaryBindIP, and the
	// PublicIP/SecondaryPublicIP when really assigned to a
	// local interface), so a hostname record pointing at the
	// second address reaches the listeners beside a specific
	// primary bind. Internal only: never delivered as
	// Secondary DNS, and a failed extra bind is reported, not
	// fatal (another instance may own that address).
	a.dnsServer.SetExtraTLSBindHosts(extraTLSBindHosts(a.cfg)...)
	a.dnsServer.SetTransportHostname(a.knownTransportDomain())
	// Round 56: apply the persisted desired state before
	// Start, so a switched-off transport does not bind again
	// after restart/update until the first heartbeat.
	if desired, present, derr := a.cfg.loadTransportsDesired(); derr != nil {
		if a.transportsErr == "" {
			a.transportsErr = derr.Error()
		}
	} else if present && !transportsDisabled {
		_ = a.dnsServer.SetDoHEnabled(desired.DoH)
		_ = a.dnsServer.SetDoTEnabled(desired.DoT)
		a.transportsKnown = true
		a.transportsDoH, a.transportsDoT = desired.DoH, desired.DoT
	}
	// Round 42: ask the root firewall helper at boot, before
	// any panel heartbeat directive arrives (the panel may be
	// unreachable after a reboot that reset runtime firewall
	// rules). The plain DNS path is always wanted; ensure()
	// itself honours the persisted DoH/DoT desired state.
	if a.requestFirewallHelper() {
		a.firewallReqAt = time.Now()
	}

	sniSettings := database.SNIProxySettings{
		Enabled:          true,
		HTTPPort:         a.cfg.HTTPPort,
		HTTPSPort:        a.cfg.HTTPSPort,
		GameChatTLSPort:  a.cfg.GameChatTLSPort,
		GameChatXMPPPort: a.cfg.GameChatXMPPPort,
		RiotRTMPort:      a.cfg.RiotRTMPort,
		RiotPatcherPort:  a.cfg.RiotPatcherPort,
		// Round 48: 120 s severed silent-but-healthy game
		// presence/chat relays; fragmentation now cuts inside
		// the SNI name (two gaps), so a 2 ms gap costs ~4 ms
		// per TLS connection instead of the old ~315 ms.
		Timeout:             15 * time.Minute,
		EnableFragmentation: true,
		FragmentSize:        2,
		FragmentDelayMs:     2,
	}
	if !transportsDisabled {
		sniSettings.PlayStationPorts = []int{3478, 3479, 3480, 8080}
	}
	a.proxyServer = proxy.NewServer(sniSettings, a.cfg.BindIP, a.cfg.Domain, nil)
	a.proxyServer.SetRouter(a)
	a.proxyServer.SetSelfAddrsProvider(a.publicIPsForSelf)

	var errs []error
	prepared := 0
	for _, conn := range a.connections {
		if err := a.prepareConnection(conn); err != nil {
			log.Printf("[Node] panel %s: prepare failed: %v", conn.label(), err)
			a.mu.Lock()
			conn.state = "error"
			conn.lastErr = err.Error()
			conn.refreshGateLocked()
			a.mu.Unlock()
			errs = append(errs, fmt.Errorf("panel %s: %w", conn.label(), err))
			continue
		}
		prepared++
	}
	a.writeStatus()
	if prepared == 0 {
		return errors.Join(errs...)
	}
	if !a.multiPanel() && len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// prepareConnection loads one connection's identity, credential and
// cached config from its own data dir.
func (a *Agent) prepareConnection(conn *panelConnection) error {
	if err := os.MkdirAll(conn.cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	id, err := loadOrCreateIdentity(conn.cfg)
	if err != nil {
		return err
	}
	identity, err := loadOrCreateNodeIdentity(conn.cfg, id)
	if err != nil {
		return err
	}
	cred, err := loadCredential(conn.cfg.CredentialFile)
	if err != nil {
		return err
	}
	if cred != nil && cred.InstanceID != "" && cred.InstanceID != id {
		return fmt.Errorf("node credential belongs to instance %q, not this instance %q; refusing to use it", cred.InstanceID, id)
	}
	if cred != nil && cred.KeyFingerprint != "" && identity != nil &&
		cred.KeyFingerprint != identity.fingerprint {
		return fmt.Errorf("node credential was approved for a different node key (fingerprint mismatch); re-join with a fresh code")
	}
	if cred != nil && cred.PanelURL == "" {
		// Backfill the panel origin into pre-round-14
		// credential files so a later lost node.json can
		// still rebuild panels[] from the credential dirs.
		// Best-effort: a failed rewrite never blocks serving.
		if origin := NormalizePanelOrigin(conn.cfg.PanelURL); origin != "" {
			cred.PanelURL = origin
			_ = storeCredential(conn.cfg.CredentialFile, cred)
		}
	}
	a.mu.Lock()
	conn.instanceID = id
	conn.identity = identity
	conn.cred = cred
	if cred != nil {
		// Central-confirmed values from approval win over detection,
		// for this connection only.
		if cred.PublicIP != "" {
			conn.cfg.PublicIP = cred.PublicIP
		}
		if cred.Domain != "" {
			conn.cfg.Domain = cred.Domain
		}
	}
	conn.setConfirmedAddress(conn.cfg.PublicIP, conn.cfg.Domain)
	conn.refreshGateLocked()
	a.mu.Unlock()
	conn.client.setIdentity(identity)

	// Cached snapshot: serve the last known config while this panel
	// is unreachable; a cached disabled state stays disabled. A
	// cached snapshot only serves an APPROVED connection. Pending
	// approval receives no config and serves nobody, cache or not.
	cached, err := loadAppliedConfig(conn.cfg)
	if err != nil {
		return err
	}
	if cached != nil && cred.IsApproved() {
		// Offline grace runs from the cached snapshot's apply
		// time, so a restart does not restart the 72h clock.
		if cached.AppliedAt > 0 {
			conn.gateGraceDeadline.Store(cached.AppliedAt + offlineGraceSeconds)
		}
		a.mu.Lock()
		conn.enabled = cached.Enabled
		conn.refreshGateLocked()
		a.mu.Unlock()
		if cached.Config != nil {
			if err := a.applyRemoteConfigFor(conn, cached.Config, false); err != nil {
				// A cache that no longer applies (corrupt tenant DB,
				// mode changed) must not brick the node: stay
				// non-serving for this panel and let the next
				// heartbeat's fresh snapshot repair it.
				log.Printf("[Node] panel %s: cached config v%d could not be applied: %v", conn.label(), cached.ConfigVersion, err)
				a.mu.Lock()
				conn.state = "degraded"
				conn.lastErr = err.Error()
				a.mu.Unlock()
			} else {
				// The persisted desired flag is newer than the
				// snapshot's own enabled field (a later heartbeat
				// verdict): it wins across a restart.
				a.mu.Lock()
				conn.enabled = cached.Enabled
				conn.refreshGateLocked()
				a.reconcileLocked()
				a.mu.Unlock()
			}
		}
	}
	a.mu.Lock()
	if conn.cred != nil && conn.state == "unjoined" {
		if conn.cred.IsApproved() {
			conn.state = "offline" // approved before; first heartbeat pending
		} else {
			conn.state = "pending_approval"
		}
	}
	conn.prepared = true
	conn.refreshGateLocked()
	a.syncLegacyLocked()
	a.mu.Unlock()
	a.writeStatus()
	return nil
}

// joinIfNeeded is the single-panel entry point: it spends the
// one-time code when no credential is stored. On a multi-panel
// gateway a supplied code is never spent on any panel (each
// connection reads only its own join_code_file); joinAll runs instead.
func (a *Agent) joinIfNeeded(ctx context.Context, joinCode string) error {
	if a.cfg.MultiPanel() {
		if strings.TrimSpace(joinCode) != "" {
			log.Printf("[Node] multi-panel gateway: ignoring supplied join code; each panel connection uses only its own join_code_file")
		}
		return a.joinAll(ctx)
	}
	conn := a.primary()
	if a.legacyJoinCodeFile != "" && conn.joinCodeFile == "" {
		conn.joinCodeFile = a.legacyJoinCodeFile
	}
	return a.joinConnection(ctx, conn, joinCode)
}

// joinAll attempts every connection's join, in config order. One
// panel failing (down, bad code) never blocks the others: the error
// is returned only when no connection holds a credential afterwards.
func (a *Agent) joinAll(ctx context.Context) error {
	var errs []error
	joined := 0
	for _, conn := range a.connections {
		if err := a.joinConnection(ctx, conn, ""); err != nil {
			errs = append(errs, fmt.Errorf("panel %s: %w", conn.label(), err))
			continue
		}
		joined++
	}
	if joined == 0 && len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// deleteJoinCodeFile removes a connection's spent join code file.
// The code is one-time; leaving it on disk after a successful join
// would keep a live secret around for no reason.
func (a *Agent) deleteJoinCodeFile(conn *panelConnection) {
	if conn.joinCodeFile == "" {
		return
	}
	if err := os.Remove(conn.joinCodeFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[Node] panel %s: warning: could not delete spent join code file %s: %v", conn.label(), conn.joinCodeFile, err)
	}
}

// joinConnection spends this connection's one-time code — supplied
// directly (single-panel CLI) or read from its own join_code_file —
// against its own panel only. With a stored credential the code (if
// any was supplied again) is ignored: it is one-time and must not be
// replayed, and a stale code file is cleaned up.
func (a *Agent) joinConnection(ctx context.Context, conn *panelConnection, suppliedCode string) error {
	conn.opMu.Lock()
	defer conn.opMu.Unlock()
	return a.joinConnectionLocked(ctx, conn, suppliedCode)
}

func (a *Agent) joinConnectionLocked(ctx context.Context, conn *panelConnection, suppliedCode string) error {
	a.mu.Lock()
	a.adoptLegacyLocked()
	cred := conn.cred
	a.mu.Unlock()
	if cred != nil {
		if strings.TrimSpace(suppliedCode) != "" {
			log.Printf("[Node] panel %s: already joined as %s; ignoring supplied join code", conn.label(), cred.NodeID)
		}
		a.deleteJoinCodeFile(conn)
		return nil
	}
	joinCode := strings.TrimSpace(suppliedCode)
	if joinCode == "" && conn.joinCodeFile != "" {
		raw, err := readStateFileBounded(conn.joinCodeFile, 4096)
		if err != nil {
			return fmt.Errorf("panel %s: read join code file: %w", conn.label(), err)
		}
		joinCode = strings.TrimSpace(string(raw))
	}
	if joinCode == "" {
		if a.multiPanel() {
			return fmt.Errorf("panel %s is not joined and its join_code_file supplied no code (the code is one-time and is never stored)", conn.label())
		}
		return fmt.Errorf("node is not joined and no join code was supplied (use -join-code-file or the WPDNS_NODE_JOIN_CODE environment variable; the code is one-time and is never stored)")
	}
	a.mu.Lock()
	conn.state = "joining"
	a.syncLegacyLocked()
	a.mu.Unlock()
	a.writeStatus()

	name := conn.cfg.Name
	if name == "" {
		name = conn.name
	}
	joinReq := JoinRequest{
		JoinCode:          joinCode,
		InstanceID:        conn.instanceID,
		Mode:              a.cfg.Mode,
		Name:              name,
		Version:           version.Display(),
		BindIP:            a.cfg.BindIP,
		PublicIP:          conn.publicIP(),
		SecondaryPublicIP: a.secondaryPublicIP(),
		Domain:            conn.domain(),
		Hostname:          detectHostname(),
		Ports:             a.ports(),
	}
	if conn.identity != nil {
		joinReq.PublicKey = conn.identity.publicKeyHex()
		joinReq.KeyFingerprint = conn.identity.fingerprint
		joinReq.CSRPEM = string(conn.identity.csrPEM)
	}
	resp, err := conn.client.Join(ctx, joinReq)
	if err != nil {
		// The code file stays: a lost response is retried with the
		// same code + instance_id (server-side idempotent), and a
		// refused code is the operator's to replace.
		a.mu.Lock()
		conn.state = "error"
		conn.lastErr = err.Error()
		a.syncLegacyLocked()
		a.mu.Unlock()
		a.writeStatus()
		return err
	}
	// Only an EXPLICIT approved/ok/active/joined status approves.
	// An empty or unknown status used to fall through as approved
	// (!pending) and serve with no approval at all; now it stays
	// pending and heartbeat polls the real decision.
	approvedStatus := false
	switch normalizedStatus(resp.Status) {
	case "approved", "ok", "active", "joined":
		approvedStatus = true
	}
	pending := !approvedStatus ||
		(resp.PendingToken != "" && resp.Credential == "" && resp.NodeCredential == "" && resp.Token == "")
	newCred := &Credential{
		NodeID:     resp.NodeID,
		Credential: resp.credentialValue(),
		InstanceID: conn.instanceID,
		JoinedAt:   time.Now().Unix(),
		Pending:    pending,
		Approved:   !pending,
		PublicIP:   resp.PublicIP,
		Domain:     resp.Domain,
		PanelURL:   NormalizePanelOrigin(conn.cfg.PanelURL),
	}
	if conn.identity != nil {
		newCred.KeyFingerprint = conn.identity.fingerprint
	}
	if err := storeCredential(conn.cfg.CredentialFile, newCred); err != nil {
		return err
	}
	// Join succeeded and the credential is safely stored: the
	// one-time code file has done its job.
	a.deleteJoinCodeFile(conn)
	a.mu.Lock()
	conn.cred = newCred
	if resp.heartbeatIntervalSec() > 0 {
		conn.heartbeatInterval = time.Duration(clampHeartbeatSec(resp.heartbeatIntervalSec())) * time.Second
	}
	if resp.ExpiresAt > 0 {
		conn.nodeExpiresAt = resp.ExpiresAt
	}
	conn.refreshGateLocked()
	a.syncLegacyLocked()
	a.mu.Unlock()
	a.applyConfirmedAddressFor(conn, resp.PublicIP, resp.Domain)
	if err := conn.storeIssuedCertificate(resp.NodeCertificate); err != nil {
		log.Printf("[Node] panel %s: warning: %v", conn.label(), err)
	}
	if pending {
		// No config, no serving for this panel: the admin approves
		// IP/domain and key fingerprint in that panel first.
		// Heartbeat polls the decision. Other panels keep serving.
		a.mu.Lock()
		conn.enabled = false
		conn.state = "pending_approval"
		conn.refreshGateLocked()
		a.reconcileLocked()
		a.mu.Unlock()
		log.Printf("[Node] panel %s: joined as %s, pending approval (mode=%s bind=%s fingerprint=%s); not serving this panel until approved",
			conn.label(), newCred.NodeID, a.cfg.Mode, a.cfg.BindIP, newCred.KeyFingerprint)
		a.writeStatus()
		return nil
	}
	log.Printf("[Node] panel %s: joined as %s (mode=%s bind=%s)", conn.label(), newCred.NodeID, a.cfg.Mode, a.cfg.BindIP)

	if resp.Config != nil {
		cfg := resp.Config
		if cfg.ConfigVersion == 0 && resp.ConfigVersion != 0 {
			cfg.ConfigVersion = resp.ConfigVersion
		}
		if cfg.Enabled == nil && resp.Enabled != nil {
			cfg.Enabled = resp.Enabled
		}
		if err := a.applyRemoteConfigFor(conn, cfg, true); err != nil {
			log.Printf("[Node] panel %s: initial config apply failed: %v", conn.label(), err)
			a.mu.Lock()
			conn.state = "degraded"
			conn.lastErr = err.Error()
			a.syncLegacyLocked()
			a.mu.Unlock()
		}
	} else if resp.Enabled != nil {
		a.setEnabledFor(conn, *resp.Enabled)
	}
	a.writeStatus()
	return nil
}

// applyRemoteConfig applies a snapshot to the primary connection
// (single-panel shape).
func (a *Agent) applyRemoteConfig(rc *RemoteConfig, persist bool) error {
	return a.applyRemoteConfigFor(a.primary(), rc, persist)
}

// applyRemoteConfigFor validates and applies one panel's snapshot,
// swaps the merged routing table and reconciles the shared
// listeners. Stale versions are ignored; re-applying the applied
// version is a no-op. persist=false is the cached-config path
// (already on disk). Version tracking is per connection: two panels
// both at config v1 apply independently.
func (a *Agent) applyRemoteConfigFor(conn *panelConnection, rc *RemoteConfig, persist bool) error {
	// Per-connection serialisation (round 10): this panel's
	// applies stay ordered, other panels' heartbeats proceed
	// while this snapshot stages. agent.mu is taken only for
	// the short shared-state sections below.
	conn.applyMu.Lock()
	defer conn.applyMu.Unlock()
	return a.applyRemoteConfigStagedFor(conn, rc, persist)
}

func (a *Agent) applyRemoteConfigStagedFor(conn *panelConnection, rc *RemoteConfig, persist bool) error {
	a.mu.Lock()
	a.adoptLegacyLocked()
	approved := conn.cred.IsApproved()
	connState := conn.state
	fallbackID := ""
	if conn.cred != nil {
		fallbackID = conn.cred.NodeID
	}
	a.mu.Unlock()
	if !approved {
		// Pending approval must not receive or apply user/plan config,
		// even if a buggy/misrouted panel sends it.
		return fmt.Errorf("panel %s: refusing config before approval (state=%s)", conn.label(), connState)
	}
	norm, err := rc.normalize(fallbackID, a.cfg.Mode)
	if err != nil {
		a.mu.Lock()
		conn.lastErr = err.Error()
		a.syncLegacyLocked()
		a.mu.Unlock()
		return err
	}
	for _, warning := range norm.warnings {
		log.Printf("[Node] panel %s: config v%d: %s", conn.label(), norm.version, warning)
	}
	// Content hash: time-based changes (client/reseller expiry,
	// rule toggles) move the snapshot content without a version
	// bump on some panels; same version + different content must
	// still apply, or expiry/toggles never reach the node.
	contentHash := ""
	// Usage figures are excluded from the content hash: they move
	// on every heartbeat (the panel echoes back what the node just
	// reported), and hashing them forced a full config apply —
	// client re-sync, cache flush, fsyncs — every 30 seconds for
	// a change that is not a config change at all. The node's
	// local cumulative counter is authoritative for usage anyway.
	hashTenants := make([]RemoteTenant, len(norm.tenants))
	for i, tenant := range norm.tenants {
		hashTenants[i] = tenant
		if len(tenant.Clients) > 0 {
			clients := make([]RemoteClient, len(tenant.Clients))
			copy(clients, tenant.Clients)
			for j := range clients {
				clients[j].TrafficUsedBytes = nil
			}
			hashTenants[i].Clients = clients
		}
	}
	// Round 86: default_tenant_id is routing content — a
	// snapshot that only moved the default tenant (same
	// version, same tenants) hashed identical and was
	// ignored as a re-send, so unknown sources kept routing
	// to the old default forever.
	if raw, err := json.Marshal(struct {
		Enabled         bool
		ExpiresAt       int64
		DefaultTenantID string
		Tenants         []RemoteTenant
	}{norm.enabled, norm.expiresAt, norm.defaultTenantID, hashTenants}); err == nil {
		sum := sha256.Sum256(raw)
		contentHash = hex.EncodeToString(sum[:])
	}
	a.mu.Lock()
	if conn.hasApplied && norm.version < conn.configVersion {
		log.Printf("[Node] panel %s: ignoring stale config v%d (applied v%d)", conn.label(), norm.version, conn.configVersion)
		a.mu.Unlock()
		return nil
	}
	if conn.hasApplied && norm.version == conn.configVersion && contentHash == conn.appliedHash {
		// Same snapshot again: only the enable flag may have moved,
		// plus a cache-flush command.
		if norm.enabled != conn.enabled {
			conn.enabled = norm.enabled
			conn.refreshGateLocked()
			a.reconcileLocked()
			a.persistDesiredEnabledLockedFor(conn)
		}
		a.flushCachesLockedFor(conn, norm.cacheFlushSeq)
		a.applyTransportsForLocked(conn, norm.transports)
		a.mu.Unlock()
		// A previous cache write may still be pending: this
		// re-send is a retry point (round 12).
		if persist {
			if err := a.retryPendingPersist(conn); err != nil {
				a.writeStatus()
				return err
			}
		}
		// Same snapshot again is still a GC tick (throttled,
		// outside agent.mu): a tenant deleted 30 days ago
		// must be collected even when the panel config never
		// changes again.
		if a.gcDeletedTenants(time.Now()).DeletedDirs > 0 {
			a.writeStatus()
		}
		return nil
	}
	a.mu.Unlock()

	// Stage the whole snapshot first. Existing tenants are mutated
	// in place by applyRemote, so keep their previous remote
	// snapshot: on any failure the previous config is re-applied
	// (rollback) and this panel's routing entries / enable flag /
	// expiry stay exactly as they were. A corrupt snapshot from one
	// panel must never take the gateway or another panel down.
	type stagedTenant struct {
		tenant  *tenantRuntime
		prev    RemoteTenant
		created bool
		// prevValid: the tenant had a real applied snapshot before
		// this one. Rolling back to an empty prev (tenant existed
		// but never applied) would syncClients-delete every stored
		// client — data loss dressed as rollback.
		prevValid bool
	}
	// Resource-based tenant ceiling across ALL panels (the
	// per-panel normalize cap cannot see other panels' tenants).
	{
		a.mu.Lock()
		live := map[string]bool{}
		for key, tenant := range a.tenants {
			if tenant.conn != conn {
				live[key] = true
			}
		}
		for _, remote := range norm.tenants {
			live[conn.tenantKey(remote.ID())] = true
		}
		if len(live) > maxResourceTenants {
			err := fmt.Errorf("tenant limit exceeded: %d tenants would exceed the resource ceiling of %d (each tenant pins a database, goroutines and cache); remove logical nodes or split gateways", len(live), maxResourceTenants)
			conn.lastErr = err.Error()
			conn.state = "degraded"
			log.Printf("[Node] panel %s: %v", conn.label(), err)
			snap := a.snapshotStatusLocked()
			a.mu.Unlock()
			a.writeStatusSnapshot(snap)
			return err
		}
		a.mu.Unlock()
	}
	var staged []stagedTenant
	var keys []string
	var applyErrs []error
	for _, remote := range norm.tenants {
		key := conn.tenantKey(remote.ID())
		// Map lookup/registration is the only shared-state part;
		// tenant creation (DB open) and applyRemote (decrypt,
		// replace, fsync) run WITHOUT agent.mu so other panels'
		// heartbeats are not blocked behind this snapshot.
		a.mu.Lock()
		tenant, ok := a.tenants[key]
		a.mu.Unlock()
		created := false
		prevValid := false
		var prev RemoteTenant
		if ok && tenant.conn != nil && tenant.conn != conn {
			applyErrs = append(applyErrs, fmt.Errorf("tenant %s already owned by panel %s", key, tenant.panelName))
			continue
		}
		if !ok {
			// Mark the directory as staging BEFORE creating
			// it (round 11): a concurrent panel's GC sweep
			// must not stamp/delete a half-created tenant,
			// and creation waits out a GC claim on the dir.
			tenantDir := filepath.Join(conn.cfg.DataDir, "tenants", remote.ID())
			a.markStagingTenant(tenantDir)
			tenant, err = newTenantRuntimeForPanel(conn, a.pool, remote, key)
			if err != nil {
				a.unmarkStagingTenant(tenantDir)
				applyErrs = append(applyErrs, err)
				continue
			}
			// Install the shared exchange budget before the
			// tenant is visible to rebalance/apply races.
			a.mu.Lock()
			a.ensureBudgetsLocked()
			tenant.setUpstreamSem(a.upstreamSem)
			if existing, raced := a.tenants[key]; raced {
				// Another panel registered this key meanwhile
				// (namespaced keys make this near-impossible);
				// never overwrite its runtime.
				a.mu.Unlock()
				a.unmarkStagingTenant(tenantDir)
				tenant.close()
				applyErrs = append(applyErrs, fmt.Errorf("tenant %s already owned by panel %s", key, existing.panelName))
				continue
			}
			a.tenants[key] = tenant
			if a.serving && a.relayBoundPorts != nil {
				// Round 71: a tenant created while the
				// proxy already serves inherits the real
				// bound set, not the configured one.
				tenant.setBoundRelayPorts(a.relayBoundPorts)
			}
			a.mu.Unlock()
			a.unmarkStagingTenant(tenantDir)
			created = true
		} else {
			prev = tenant.remoteSnapshot()
			prevValid = prev.ID() != ""
		}
		if err := tenant.applyRemote(a.pool, remote); err != nil {
			applyErrs = append(applyErrs, err)
		}
		staged = append(staged, stagedTenant{tenant, prev, created, prevValid})
		keys = append(keys, key)
	}
	if len(applyErrs) > 0 {
		for _, st := range staged {
			if st.created {
				a.mu.Lock()
				delete(a.tenants, st.tenant.id)
				a.mu.Unlock()
				st.tenant.close()
			} else if !st.prevValid {
				// No valid previous snapshot: disable the tenant
				// and keep its stored data untouched.
				st.tenant.setEnabled(false)
				log.Printf("[Node] panel %s: tenant %s disabled after failed first apply; stored data kept", conn.label(), st.tenant.id)
			} else if rbErr := st.tenant.applyRemote(a.pool, st.prev); rbErr != nil {
				log.Printf("[Node] panel %s: config rollback tenant %s failed: %v", conn.label(), st.tenant.id, rbErr)
			}
		}
		err := errors.Join(applyErrs...)
		a.mu.Lock()
		conn.lastErr = err.Error()
		conn.state = "degraded"
		a.reconcileLocked()
		snap := a.snapshotStatusLocked()
		a.mu.Unlock()
		a.writeStatusSnapshot(snap)
		// Version deliberately not advanced and snapshot not cached:
		// the next heartbeat re-sends it and application retries.
		return err
	}
	// Tenants absent from this panel's snapshot leave the routing
	// table at once (isolation: a removed logical node serves
	// nobody) and their runtimes are closed and dropped: keeping
	// every retired tenant's watcher/flusher goroutines, DB handle
	// and cache open until shutdown leaked one runtime per deleted
	// logical node. On-disk data stays, so a re-added tenant
	// reopens over its previous database/ledger. Other panels'
	// tenants are not part of this snapshot and stay as they were.
	sort.Strings(keys)
	// Commit under agent.mu (short): connection fields, tenant
	// map, routing table. Removed runtimes are closed AFTER
	// the new table is published and the lock released --
	// closing under the lock stalled other panels on DB flush,
	// and closing before the rebuild left the old table
	// pointing at a closed tenant.
	a.mu.Lock()
	conn.tenantKeys = keys
	var removed []*tenantRuntime
	{
		live := map[string]bool{}
		for _, key := range keys {
			live[key] = true
		}
		for key, tenant := range a.tenants {
			if tenant.conn == conn && !live[key] {
				removed = append(removed, tenant)
				delete(a.tenants, key)
			}
		}
	}
	conn.defaultTenantKey = ""
	if norm.defaultTenantID != "" {
		conn.defaultTenantKey = conn.tenantKey(norm.defaultTenantID)
	}
	conn.enabled = norm.enabled
	conn.nodeExpiresAt = norm.expiresAt
	conn.configVersion = norm.version
	conn.appliedHash = contentHash
	conn.hasApplied = true
	a.flushCachesLockedFor(conn, norm.cacheFlushSeq)
	conn.lastErr = ""
	conn.refreshGateLocked()
	// Rebalance BEFORE publishing the routing table (round 7):
	// a freshly added tenant used to serve with the default
	// per-handler cap and its own pool semaphore until the
	// post-publish rebalance ran.
	a.rebalanceBudgetsLocked()
	a.rebuildRoutingTableLocked()
	a.applyTransportsForLocked(conn, norm.transports)
	a.reconcileLocked()
	a.mu.Unlock()
	for _, tenant := range removed {
		tenant.close()
	}
	// Mark/collect deleted-tenant directories (30-day grace,
	// size cap, status report) outside agent.mu, throttled:
	// orphans from before this feature are discovered too,
	// without walking/RemoveAll under the lock.
	a.gcDeletedTenants(time.Now())
	if persist {
		if err := a.persistAppliedConfig(conn, &appliedConfig{
			ConfigVersion: norm.version,
			Enabled:       norm.enabled,
			Config:        rc,
			AppliedAt:     time.Now().Unix(),
		}); err != nil {
			// Live config applied and serving, but the restart
			// cache is stale: report the failure (not a mere
			// warning) and keep the snapshot pending for retry
			// on the next heartbeat.
			a.writeStatus()
			return fmt.Errorf("panel %s: config v%d applied but could not be cached for restart: %w", conn.label(), norm.version, err)
		}
	}
	a.writeStatus()
	log.Printf("[Node] panel %s: applied config v%d: %d tenant(s), enabled=%v", conn.label(), norm.version, len(keys), norm.enabled)
	return nil
}

// flushCachesLockedFor runs the panel's cache-flush command for
// this connection only: when cache_flush_seq advances, every tenant
// cache belonging to this panel is emptied. Other panels sharing
// the gateway keep their caches. Caller holds agent.mu.
func (a *Agent) flushCachesLockedFor(conn *panelConnection, seq int64) {
	if seq <= conn.cacheFlushSeq {
		return
	}
	conn.cacheFlushSeq = seq
	for _, key := range conn.tenantKeys {
		if tenant, ok := a.tenants[key]; ok && tenant.cache != nil {
			tenant.cache.Flush()
		}
	}
	log.Printf("[Node] panel %s: DNS cache flushed (seq %d)", conn.label(), seq)
}

// rebuildRoutingTableLocked merges every connection's current tenant
// set into the shared routing table. Caller holds agent.mu.
func (a *Agent) rebuildRoutingTableLocked() {
	table := &routingTable{tenants: map[string]*tenantRuntime{}}
	for _, conn := range a.connections {
		for _, key := range conn.tenantKeys {
			if tenant, ok := a.tenants[key]; ok {
				table.tenants[key] = tenant
				table.order = append(table.order, key)
			}
		}
		if conn.defaultTenantKey != "" {
			if _, ok := table.tenants[conn.defaultTenantKey]; ok {
				table.defaultTenantIDs = append(table.defaultTenantIDs, conn.defaultTenantKey)
			}
		}
	}
	sort.Strings(table.order)
	// IP + allow_all indexes (round 12) from the snapshots
	// just published; route verifies candidates live.
	table.byIP = map[string][]string{}
	table.allowAllIDs = []string{}
	table.registeredIDs = []string{}
	table.orderPos = make(map[string]int, len(table.order))
	for i, key := range table.order {
		table.orderPos[key] = i
		st := table.tenants[key].loadState()
		for ip := range st.clientsByIP {
			table.byIP[ip] = append(table.byIP[ip], key)
		}
		if st.remote.AllowAll {
			table.allowAllIDs = append(table.allowAllIDs, key)
		}
		if len(st.registeredNets) > 0 {
			table.registeredIDs = append(table.registeredIDs, key)
		}
	}
	// Round 84: warn (once per changed set) when one source
	// address is claimed by several tenants — across panels
	// this never passed through one snapshot's normalize
	// warnings, and route() serves the first tenant silently.
	warnings := sharedIPWarnings(table.byIP)
	if sig := strings.Join(warnings, "\n"); sig != a.sharedIPWarnSig {
		a.sharedIPWarnSig = sig
		for _, warning := range warnings {
			log.Printf("[Node] WARNING: %s", warning)
		}
	}
	a.table.Store(table)
}

// refreshRoutingTable rebuilds the routing table (and its IP
// index) after an address registration outside a config
// apply, e.g. a portal IP binding.
func (a *Agent) refreshRoutingTable() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.adoptLegacyLocked()
	a.rebuildRoutingTableLocked()
}

// setEnabled applies a desired-state change for the primary
// connection (single-panel shape).
func (a *Agent) setEnabled(enabled bool) {
	a.setEnabledFor(a.primary(), enabled)
}

// setEnabledFor applies one panel's desired-state change that arrived
// without a new config snapshot. Only that panel's gate moves.
func (a *Agent) setEnabledFor(conn *panelConnection, enabled bool) {
	a.mu.Lock()
	a.adoptLegacyLocked()
	if conn.enabled == enabled && conn.hasApplied {
		a.reconcileLocked()
		a.mu.Unlock()
		return
	}
	conn.enabled = enabled
	conn.refreshGateLocked()
	a.reconcileLocked()
	a.persistDesiredEnabledLockedFor(conn)
	snap := a.snapshotStatusLocked()
	a.mu.Unlock()
	a.writeStatusSnapshot(snap)
}

// persistAppliedConfig caches one applied snapshot, keeping it
// as pendingPersist on failure (round 12). The old warning-only
// path left applied-config.json stale with no retry: the panel
// was told the new version applied, sent only light
// ConfigUnchanged responses afterwards, and a restart
// resurrected the old config. Now the failure is surfaced
// (degraded + lastErr + returned error) and the exact snapshot
// is retried on every heartbeat/apply until it lands.
func (a *Agent) persistAppliedConfig(conn *panelConnection,
	ac *appliedConfig) error {
	conn.persistMu.Lock()
	err := storeAppliedConfig(conn.cfg, ac)
	if err != nil {
		conn.pendingPersist = ac
	} else if conn.pendingPersist == nil ||
		conn.pendingPersist.ConfigVersion <= ac.ConfigVersion {
		conn.pendingPersist = nil
	}
	conn.persistMu.Unlock()
	a.notePersistResult(conn, err)
	return err
}

// retryPendingPersist re-attempts a failed cache write. Called
// on heartbeat responses that carry no fresh snapshot (the
// panel believes the node already applied it) and on
// same-snapshot re-applies.
func (a *Agent) retryPendingPersist(conn *panelConnection) error {
	conn.persistMu.Lock()
	pending := conn.pendingPersist
	if pending == nil {
		conn.persistMu.Unlock()
		return nil
	}
	err := storeAppliedConfig(conn.cfg, pending)
	if err == nil {
		conn.pendingPersist = nil
	}
	conn.persistMu.Unlock()
	a.notePersistResult(conn, err)
	if err != nil {
		log.Printf("[Node] panel %s: cached-config write still failing: %v", conn.label(), err)
	}
	return err
}

func (a *Agent) notePersistResult(conn *panelConnection, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		conn.persistErr = err.Error()
		conn.lastErr = "applied config could not be cached for restart: " + err.Error()
		conn.state = "degraded"
	} else if conn.persistErr != "" {
		conn.persistErr = ""
		if conn.state == "degraded" {
			conn.state = "serving"
		}
		conn.lastErr = ""
	}
	a.syncLegacyLocked()
}

// persistDesiredEnabledLockedFor records the enable flag beside the
// connection's cached snapshot so a restart does not resurrect a
// node its panel disabled. Caller holds agent.mu.
func (a *Agent) persistDesiredEnabledLockedFor(conn *panelConnection) {
	conn.persistMu.Lock()
	defer conn.persistMu.Unlock()
	if conn.pendingPersist != nil {
		// The pending snapshot is newer than the file: fold the
		// flag into it and retry that write, never overwrite the
		// file with the stale cached config + new flag.
		conn.pendingPersist.Enabled = conn.enabled
		if err := storeAppliedConfig(conn.cfg, conn.pendingPersist); err != nil {
			conn.persistErr = err.Error()
			conn.lastErr = "applied config could not be cached for restart: " + err.Error()
			conn.state = "degraded"
			log.Printf("[Node] panel %s: could not persist desired state: %v", conn.label(), err)
			return
		}
		conn.pendingPersist = nil
		conn.persistErr = ""
		return
	}
	cached, err := loadAppliedConfig(conn.cfg)
	if err != nil {
		return
	}
	if cached == nil {
		cached = &appliedConfig{ConfigVersion: conn.configVersion}
	}
	cached.Enabled = conn.enabled
	if err := storeAppliedConfig(conn.cfg, cached); err != nil {
		conn.pendingPersist = cached
		conn.persistErr = err.Error()
		conn.lastErr = "applied config could not be cached for restart: " + err.Error()
		conn.state = "degraded"
		log.Printf("[Node] panel %s: could not persist desired state: %v", conn.label(), err)
	}
}

// reconcileLocked starts or stops the shared listeners to match the
// merged desired state: they serve while at least one tenant of any
// panel is servable, and close only when none is. Disabling,
// rejecting, expiring or deleting one panel's node therefore never
// closes the listeners under another panel's node. Heartbeats keep
// running outbound either way so re-enable is learned promptly.
// Caller holds agent.mu.
func (a *Agent) reconcileLocked() {
	a.adoptLegacyLocked()
	shouldServe := a.table.Load().anyListenerWanted()
	if shouldServe && !a.serving {
		// Round 74: relay first, DNS second. DNS answering
		// with the node IP before the relay listens blackholed
		// proxied names during every node restart/update --
		// exactly mid customer test.
		if err := a.proxyServer.StartStrict(); err != nil {
			a.relayBoundPorts = nil
			a.relayBindErr = formatRelayBindErrors(
				a.proxyServer.BindErrors())
			a.markBindFailureLocked(err)
			log.Printf("[Node] SNI start failed: %v", err)
			return
		}
		if err := a.dnsServer.StartStrict(); err != nil {
			a.proxyServer.Stop()
			a.markBindFailureLocked(err)
			log.Printf("[Node] DNS start failed: %v", err)
			return
		}
		a.serving = true
		// Round 71: install the REAL bound set on every
		// tenant handler (configured-but-unbound optional
		// ports read as unrelayable) and keep the bind
		// outcome for heartbeat health. Degraded optional
		// ports are logged and reported, never silent.
		a.relayBoundPorts = a.proxyServer.BoundPorts()
		a.relayBindErr = formatRelayBindErrors(
			a.proxyServer.BindErrors())
		for _, tenant := range a.tenants {
			tenant.setBoundRelayPorts(a.relayBoundPorts)
		}
		if a.relayBindErr != "" {
			log.Printf("[Node] DEGRADED: relay bind incomplete: %s (bound: %v)", a.relayBindErr, a.relayBoundPorts)
		}
		if a.bindErr != "" {
			// Listeners recovered (the conflicting process
			// went away): the stale bind error must not
			// linger in heartbeat as a phantom failure.
			for _, conn := range a.connections {
				if conn.lastErr == a.bindErr {
					conn.lastErr = ""
				}
			}
			a.bindErr = ""
		}
		log.Printf("[Node] serving on %s (DNS %d, HTTP %d, HTTPS %d)", a.cfg.BindIP, a.cfg.DNSPort, a.cfg.HTTPPort, a.cfg.HTTPSPort)
	} else if !shouldServe && a.serving {
		// Round 79: stop in the reverse of start order --
		// DNS first, relay second. Closing the relay while
		// DNS still steered proxied names at the node IP
		// blackholed every fresh lookup in the window;
		// existing relay connections now outlive the DNS
		// drain instead.
		a.dnsServer.Stop()
		a.proxyServer.Stop()
		a.serving = false
		a.relayBoundPorts = nil
		a.relayBindErr = ""
		log.Printf("[Node] listeners closed (no servable tenant on any panel)")
	}
	for _, conn := range a.connections {
		conn.state = a.deriveConnStateLocked(conn)
	}
	a.syncLegacyLocked()
}

// formatRelayBindErrors renders the proxy's per-port bind
// failures as one stable line for logs and heartbeat health
// (round 71); "" when every configured port bound.
func formatRelayBindErrors(errs map[int]string) string {
	if len(errs) == 0 {
		return ""
	}
	ports := make([]int, 0, len(errs))
	for port := range errs {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts,
			fmt.Sprintf("tcp/%d: %s", port, errs[port]))
	}
	return strings.Join(parts, "; ")
}

// markBindFailureLocked records a shared-listener bind failure on the
// connections that wanted to serve. Caller holds agent.mu.
func (a *Agent) markBindFailureLocked(err error) {
	a.bindErr = err.Error()
	for _, conn := range a.connections {
		if a.connAnyTenantServableLocked(conn) {
			conn.state = "degraded"
			conn.lastErr = err.Error()
		}
	}
	a.syncLegacyLocked()
}

// connAnyTenantServableLocked reports whether any of the connection's
// current tenants could serve right now. Caller holds agent.mu.
func (a *Agent) connAnyTenantServableLocked(conn *panelConnection) bool {
	for _, key := range conn.tenantKeys {
		if tenant, ok := a.tenants[key]; ok && tenant.servable() {
			return true
		}
	}
	return false
}

// deriveConnStateLocked computes one connection's operator state.
// Caller holds agent.mu.
func (a *Agent) deriveConnStateLocked(conn *panelConnection) string {
	connServing := a.serving && a.connAnyTenantServableLocked(conn)
	switch {
	case conn.blockedState != "":
		return conn.blockedState
	case conn.cred != nil && !conn.cred.IsApproved():
		return "pending_approval"
	case conn.expired():
		return "expired"
	case conn.cred == nil:
		if conn.state == "joining" || conn.state == "error" {
			return conn.state
		}
		return "unjoined"
	case connServing && conn.lastErr == "":
		return "serving"
	case !conn.enabled:
		return "disabled"
	case connServing:
		return "serving"
	case !a.connAnyTenantServableLocked(conn) && conn.hasApplied:
		return "disabled" // every logical tenant of this panel disabled/expired/capped
	case conn.state == "degraded":
		return "degraded"
	default:
		return "offline"
	}
}

// adoptLegacyLocked picks up a credential assigned directly to the
// legacy mirror field (tests, single-panel callers) into the primary
// connection. Caller holds agent.mu.
func (a *Agent) adoptLegacyLocked() {
	primary := a.primary()
	if primary.cred == nil && a.cred != nil {
		primary.cred = a.cred
		primary.refreshGateLocked()
	}
	if primary.instanceID == "" && a.instanceID != "" {
		primary.instanceID = a.instanceID
	}
	if primary.identity == nil && a.identity != nil {
		primary.identity = a.identity
	}
}

// syncLegacyLocked refreshes the legacy mirror fields from the
// connections. Caller holds agent.mu.
func (a *Agent) syncLegacyLocked() {
	primary := a.primary()
	a.client = primary.client
	a.instanceID = primary.instanceID
	a.identity = primary.identity
	a.cred = primary.cred
	a.configVersion = primary.configVersion
	a.hasApplied = primary.hasApplied
	a.heartbeatInterval = primary.heartbeatInterval
	a.nodeExpiresAt = primary.nodeExpiresAt
	a.blockedState = primary.blockedState
	a.enabled = false
	a.lastHeartbeat = time.Time{}
	var errs []string
	for _, conn := range a.connections {
		if conn.enabled {
			a.enabled = true
		}
		if conn.lastHeartbeat.After(a.lastHeartbeat) {
			a.lastHeartbeat = conn.lastHeartbeat
		}
		if conn.lastErr != "" {
			if a.multiPanel() {
				errs = append(errs, conn.label()+": "+conn.lastErr)
			} else {
				errs = append(errs, conn.lastErr)
			}
		}
	}
	a.lastErr = strings.Join(errs, "; ")
	a.state = a.aggregateStateLocked()
}

// aggregateStateLocked is the process-level state: serving while any
// panel serves, else the most significant connection state. The
// per-panel states are in the status file. Caller holds agent.mu.
func (a *Agent) aggregateStateLocked() string {
	if !a.multiPanel() {
		// Historical single-panel state, including "offline" while
		// serving the cached config with the panel unreachable.
		return a.primary().state
	}
	for _, conn := range a.connections {
		if conn.state == "serving" {
			return "serving"
		}
	}
	if a.serving {
		// Listeners open on cached config while every serving
		// panel is unreachable.
		for _, conn := range a.connections {
			if conn.state == "offline" {
				return "offline"
			}
		}
	}
	for _, want := range []string{
		"rejected", "credential_invalid", "duplicate_credential",
		"expired", "pending_approval", "disabled", "degraded",
		"error", "offline", "joining", "unjoined", "stopped",
	} {
		for _, conn := range a.connections {
			if conn.state == want {
				return want
			}
		}
	}
	return a.primary().state
}

// blockWithState fails the primary connection closed (single-panel).
func (a *Agent) blockWithState(state, reason string) {
	a.blockConnection(a.primary(), state, reason)
}

// blockConnection fails one panel connection closed on that panel's
// decision: its tenants stop serving, its heartbeat keeps polling so
// a reversed decision is learned without a restart, and every other
// panel (and the shared listeners, while any tenant remains
// servable) is untouched.
func (a *Agent) blockConnection(conn *panelConnection, state, reason string) {
	log.Printf("[Node] panel %s: %s: %s; closing this panel's tenants", conn.label(), state, reason)
	a.mu.Lock()
	conn.blockedState = state
	conn.enabled = false
	conn.lastErr = reason
	conn.refreshGateLocked()
	a.reconcileLocked()
	a.mu.Unlock()
	a.writeStatus()
}

// storeFinalCredential replaces the primary connection's pending
// credential with the approved final one (single-panel shape).
func (a *Agent) storeFinalCredential(final string, resp *HeartbeatResponse) error {
	return a.storeFinalCredentialFor(a.primary(), final, resp)
}

// storeFinalCredentialFor replaces one connection's pending
// credential with the approved final one (or rotates an existing
// final credential), 0600 in that connection's own data dir.
func (a *Agent) storeFinalCredentialFor(conn *panelConnection, final string, resp *HeartbeatResponse) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := &Credential{
		NodeID:     conn.cred.NodeID,
		Credential: final,
		InstanceID: conn.instanceID,
		JoinedAt:   conn.cred.JoinedAt,
		Approved:   true,
		PublicIP:   resp.PublicIP,
		Domain:     resp.Domain,
		PanelURL:   NormalizePanelOrigin(conn.cfg.PanelURL),
	}
	if next.PanelURL == "" {
		next.PanelURL = conn.cred.PanelURL
	}
	if next.PublicIP == "" {
		next.PublicIP = conn.cred.PublicIP
	}
	if next.Domain == "" {
		next.Domain = conn.cred.Domain
	}
	if conn.identity != nil {
		next.KeyFingerprint = conn.identity.fingerprint
	}
	if err := storeCredential(conn.cfg.CredentialFile, next); err != nil {
		return err
	}
	wasPending := !conn.cred.IsApproved()
	conn.cred = next
	conn.refreshGateLocked()
	a.syncLegacyLocked()
	if wasPending {
		log.Printf("[Node] panel %s: approved by admin; final credential stored", conn.label())
	}
	return nil
}

// applyConfirmedAddress adopts the primary connection's confirmed
// address (single-panel shape).
func (a *Agent) applyConfirmedAddress(publicIP, domain string) {
	a.applyConfirmedAddressFor(a.primary(), publicIP, domain)
}

// applyConfirmedAddressFor adopts the public IP/domain one panel
// confirmed or assigned at approval, updating only that connection's
// tenant handlers.
func (a *Agent) applyConfirmedAddressFor(conn *panelConnection, publicIP, domain string) {
	publicIP = strings.TrimSpace(publicIP)
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	a.mu.Lock()
	changed := false
	if publicIP != "" && publicIP != conn.cfg.PublicIP {
		if ip := parseIPv4(publicIP); ip != "" {
			conn.cfg.PublicIP = ip
			changed = true
		}
	}
	if domain != "" && domain != conn.cfg.Domain {
		conn.cfg.Domain = domain
		changed = true
	}
	conn.setConfirmedAddress(conn.cfg.PublicIP, conn.cfg.Domain)
	var tenants []*tenantRuntime
	for _, key := range conn.tenantKeys {
		if tenant, ok := a.tenants[key]; ok {
			tenants = append(tenants, tenant)
		}
	}
	newPublicIP := conn.cfg.PublicIP
	a.mu.Unlock()
	_ = changed
	// Round 81: apply idempotently on every heartbeat, not
	// only on change. A handler rebuilt between the confirm
	// and its publish kept the stale IP forever: cfg already
	// held the new address, so later heartbeats saw
	// changed=false and never re-applied it.
	for _, tenant := range tenants {
		tenant.currentHandler().SetPublicIP(newPublicIP)
	}
}

func parseIPv4(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// heartbeatOnce heartbeats every panel connection once, in config
// order, each to its own panel with its own credential. Every
// connection is attempted even when an earlier one fails; the first
// error is returned. The long-lived Run loops heartbeat connections
// in parallel instead.
func (a *Agent) heartbeatOnce(ctx context.Context) error {
	var firstErr error
	for _, conn := range a.connections {
		if err := a.heartbeatConnectionOnce(ctx, conn); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// heartbeatPanelOnce heartbeats one named panel connection.
func (a *Agent) heartbeatPanelOnce(ctx context.Context, name string) error {
	conn := a.connectionByName(name)
	if conn == nil {
		return fmt.Errorf("no panel connection named %q", name)
	}
	return a.heartbeatConnectionOnce(ctx, conn)
}

// heartbeatConnectionOnce performs one outbound heartbeat to this
// connection's panel and applies whatever it returns: desired enable
// state, interval, and a newer config snapshot. Nothing it returns
// can move another connection's state.
func (a *Agent) heartbeatConnectionOnce(ctx context.Context, conn *panelConnection) error {
	conn.opMu.Lock()
	defer conn.opMu.Unlock()
	a.mu.Lock()
	a.adoptLegacyLocked()
	cred := conn.cred
	a.mu.Unlock()
	if cred == nil {
		return fmt.Errorf("panel %s: not joined", conn.label())
	}
	req, nextCursor, advanceCursor :=
		a.buildHeartbeatRequestPending(conn, cred)
	resp, err := conn.client.Heartbeat(ctx, cred, req)
	if err == nil {
		// Round 71: the usage window is only consumed once
		// the panel accepted the heartbeat carrying it.
		a.commitUsageCursor(conn, nextCursor, advanceCursor)
	}
	if err != nil {
		// Fail-closed answers (unknown status, 401/403/404 without a
		// known decision) close this connection's tenants; heartbeat
		// keeps polling so a fixed panel/credential recovers without a
		// restart. Transport failures (network, 5xx, 429) fall through
		// to the offline path and keep serving the cached config.
		var failClosed *heartbeatFailClosedError
		if errors.As(err, &failClosed) {
			// Round 31 grace: an UNKNOWN status is not a
			// panel decision -- it is a panel/intermediary
			// malfunction or version skew (live: one 400
			// bad_request from the host panel closed a
			// healthy node, stopped DoH/DoT, then the next
			// heartbeat unblocked it: online/unknown_status/
			// offline flap). An already-approved node with
			// an applied config keeps serving the cached
			// config through the first two consecutive
			// unknown answers (nothing they carry is
			// applied); the third consecutive unknown
			// answer fails closed as before. Known
			// decisions and auth refusals (401/403/404)
			// still close immediately.
			if failClosed.blockedState() == "unknown_status" {
				a.mu.Lock()
				conn.unknownStreak++
				streak := conn.unknownStreak
				grace := cred.IsApproved() && conn.hasApplied && streak < 3
				if grace {
					conn.lastErr = err.Error()
					conn.heartbeatErr = conn.lastErr
					if a.serving && a.connAnyTenantServableLocked(conn) {
						conn.state = "serving"
					} else if conn.enabled {
						conn.state = "degraded"
					}
					a.syncLegacyLocked()
				}
				a.mu.Unlock()
				if grace {
					log.Printf("[Node] panel %s: unknown heartbeat status (%d in a row); serving cached config, not applying the answer", conn.label(), streak)
					a.writeStatus()
					return err
				}
			}
			a.blockConnection(conn, failClosed.blockedState(), failClosed.Error())
			return nil
		}
		a.mu.Lock()
		conn.lastErr = err.Error()
		// Round 22: mark it as a heartbeat (transport/transient)
		// error so the next heartbeat does not report this stale
		// error back to the panel and the next panel answer
		// clears it (see buildHeartbeatRequestFor).
		conn.heartbeatErr = conn.lastErr
		if a.serving && a.connAnyTenantServableLocked(conn) {
			// Serving cached config: the node itself is serving;
			// panel contact staleness is last_heartbeat_at, not a
			// false offline health report on the next success.
			conn.state = "serving"
		} else if conn.enabled {
			conn.state = "degraded"
		}
		a.syncLegacyLocked()
		a.mu.Unlock()
		a.writeStatus()
		return err
	}

	a.mu.Lock()
	conn.unknownStreak = 0
	conn.lastHeartbeat = time.Now()
	conn.notePanelContact(conn.lastHeartbeat)
	// Round 22: the panel answered, so a transient heartbeat
	// error (database_busy, 429/5xx, network) is resolved and
	// must not linger as lastErr through this success -- the
	// ConfigUnchanged light path applies no snapshot, so the
	// config-apply clear never ran and every later heartbeat
	// kept reporting the stale error. A different lastErr (a
	// real local failure) is untouched; failures later in this
	// heartbeat record their own.
	if conn.heartbeatErr != "" {
		if conn.lastErr == conn.heartbeatErr {
			conn.lastErr = ""
		}
		conn.heartbeatErr = ""
	}
	if resp.heartbeatIntervalSec() > 0 {
		conn.heartbeatInterval = time.Duration(clampHeartbeatSec(resp.heartbeatIntervalSec())) * time.Second
	}
	a.syncLegacyLocked()
	a.mu.Unlock()

	// Defence in depth: the client already refuses unknown statuses,
	// but nothing an unrecognised answer carries (address, certificate,
	// credential, config) may be applied before this check.
	if !resp.isKnownStatus() {
		a.blockConnection(conn, "unknown_status",
			"central answered heartbeat with unknown status "+normalizedStatus(resp.Status))
		return nil
	}
	// This panel's decision states. Pending/rejected/expired/invalid/
	// duplicate all fail this connection closed (its tenants stop, no
	// config applied); only an approved heartbeat may deliver the
	// final credential + config. Other panels are untouched.
	a.applyConfirmedAddressFor(conn, resp.PublicIP, resp.Domain)
	if err := conn.storeIssuedCertificate(resp.NodeCertificate); err != nil {
		log.Printf("[Node] panel %s: warning: %v", conn.label(), err)
	}
	if resp.ExpiresAt > 0 {
		a.mu.Lock()
		conn.nodeExpiresAt = resp.ExpiresAt
		conn.refreshGateLocked()
		a.syncLegacyLocked()
		a.mu.Unlock()
	}
	switch {
	case resp.isPending():
		a.mu.Lock()
		conn.enabled = false
		conn.refreshGateLocked()
		a.reconcileLocked()
		a.mu.Unlock()
		a.writeStatus()
		return nil
	case resp.isRejected():
		a.blockConnection(conn, "rejected", "rejected by admin in central panel")
		return nil
	case resp.isDuplicate():
		a.blockConnection(conn, "duplicate_credential", "central reports this credential/instance is duplicated")
		return nil
	case resp.isAuthInvalid():
		a.blockConnection(conn, "credential_invalid", "central rejected the node credential as wrong/unknown")
		return nil
	case resp.revoked():
		a.blockConnection(conn, "disabled", "revoked by central service")
		return nil
	case resp.isExpired() && resp.finalCredential() == "":
		a.blockConnection(conn, "expired", "node credential expired")
		return nil
	}
	// Approved (or a plain ok from an already-approved node): store the
	// final credential first — securely, 0600 — then apply config.
	if final := resp.finalCredential(); final != "" {
		if err := a.storeFinalCredentialFor(conn, final, resp); err != nil {
			a.mu.Lock()
			conn.state = "degraded"
			conn.lastErr = err.Error()
			a.syncLegacyLocked()
			a.mu.Unlock()
			a.writeStatus()
			return err
		}
	} else if !cred.IsApproved() {
		// Approved in words but no final credential delivered: stay
		// pending and keep polling; the server must redeliver it.
		a.mu.Lock()
		conn.enabled = false
		conn.lastErr = "central reports approved but sent no final credential"
		conn.refreshGateLocked()
		a.reconcileLocked()
		a.mu.Unlock()
		a.writeStatus()
		return nil
	}
	a.mu.Lock()
	conn.blockedState = ""
	conn.refreshGateLocked()
	a.syncLegacyLocked()
	a.mu.Unlock()
	desired := resp.desiredEnabled()
	if desired != nil {
		a.setEnabledFor(conn, *desired)
	}
	// Round 16: a config-apply (or cache-persist) failure must not
	// swallow the corrective update/reinstall directive riding
	// the same heartbeat -- the update is exactly what fixes a
	// binary that cannot apply the new snapshot. The failure is
	// remembered and returned after the directives are handled.
	var applyErr error
	if resp.Config == nil {
		// No fresh snapshot (light ConfigUnchanged or verdict
		// only): retry a pending cache write here, or it would
		// never land and a restart would resurrect stale config.
		if err := a.retryPendingPersist(conn); err != nil {
			applyErr = err
		}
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
		if err := a.applyRemoteConfigFor(conn, cfg, true); err != nil {
			log.Printf("[Node] panel %s: config apply failed: %v", conn.label(), err)
			applyErr = err
		}
		// Round 20: the server hash is recorded ONLY after a
		// successful apply. Recording it after a failed apply
		// made the next heartbeat claim the snapshot was
		// current, so the panel answered ConfigUnchanged and
		// the snapshot was never re-sent.
		if applyErr == nil && resp.ConfigHash != "" {
			a.mu.Lock()
			conn.serverConfigHash = resp.ConfigHash
			a.mu.Unlock()
		}
	} else if resp.ConfigUnchanged && resp.ConfigVersion > a.connectionConfigVersion(conn) {
		// Round 26: unchanged with a NEWER panel version must
		// never be accepted — recording the hash stranded the
		// node on the old snapshot forever (applied v25 while
		// the panel was on v26). Drop the hash so the next
		// heartbeat fetches the full snapshot, and say so.
		a.mu.Lock()
		conn.serverConfigHash = ""
		conn.lastErr = fmt.Sprintf("central reports config v%d unchanged but applied is v%d; requesting full snapshot", resp.ConfigVersion, conn.configVersion)
		a.syncLegacyLocked()
		a.mu.Unlock()
	} else if resp.ConfigUnchanged {
		// Light response (round 6): the panel confirmed the
		// applied snapshot is current; nothing to apply.
		if resp.ConfigHash != "" {
			a.mu.Lock()
			conn.serverConfigHash = resp.ConfigHash
			a.mu.Unlock()
		}
	} else if resp.ConfigVersion > a.connectionConfigVersion(conn) {
		// This panel says a newer snapshot exists but sent none. Keep
		// serving the applied one and say so; the version mismatch in
		// the next heartbeat is what makes the panel re-send it.
		a.mu.Lock()
		conn.lastErr = fmt.Sprintf("central reports config v%d but sent no snapshot (applied v%d)", resp.ConfigVersion, conn.configVersion)
		a.syncLegacyLocked()
		a.mu.Unlock()
	}
	if resp.Update != nil {
		// Round 21: a multi-panel gateway accepts a panel-pushed
		// update too. Safety does not come from refusing it (that
		// stranded shared nodes on old binaries forever, with no
		// panel able to fix CPU/heartbeat/DoT bugs): stageUpdate
		// only ever installs a strictly newer OFFICIAL release
		// asset (pinned URL + SHA-256 + anti-downgrade), the
		// update gate is single-flight and monotonic across
		// panels, and the root applier health-checks and rolls
		// back. Every connection, credential and tenant is
		// preserved by the binary swap.
		a.mu.Lock()
		conn.updateStatus = ""
		a.mu.Unlock()
		a.maybeStageUpdate(resp.Update)
	}
	if resp.Reinstall != nil {
		// Panel-requested reinstall for THIS connection. Unlike a
		// panel-pushed binary update it also runs on a multi-panel
		// gateway (the node seller's customers share one instance):
		// the reinstall preserves every connection, and a fresh
		// token is minted for the requesting connection only.
		a.handleReinstallDirective(ctx, conn, cred, resp.Reinstall)
	}
	if resp.Benchmark != nil {
		// Panel-requested upstream benchmark for THIS connection:
		// probes this connection's effective upstreams only, one
		// run at a time instance-wide, deduped by id (see
		// benchmark.go).
		a.handleBenchmarkDirectiveAt(ctx, conn, cred, resp.Benchmark, resp.ServerTime)
	}
	// Retry listener start if a previous bind failure left the
	// gateway degraded while some tenant is servable (e.g. the
	// conflicting process went away), and clear the offline mark
	// now this panel answered again.
	a.mu.Lock()
	if applyErr == nil && !a.serving && a.table.Load().anyEnabled() {
		conn.lastErr = ""
		a.reconcileLocked()
	} else if !a.serving && a.table.Load().anyEnabled() {
		a.reconcileLocked()
	}
	if applyErr == nil && a.serving && conn.state == "offline" {
		conn.state = "serving"
		conn.lastErr = ""
	}
	// A transient failure left state degraded/offline while the
	// cached config kept serving; with its lastErr cleared by
	// this success the derived state is the current truth.
	if applyErr == nil && conn.lastErr == "" &&
		(conn.state == "degraded" || conn.state == "offline") {
		conn.state = a.deriveConnStateLocked(conn)
	}
	a.syncLegacyLocked()
	a.mu.Unlock()
	a.writeStatus()
	return applyErr
}

func (a *Agent) currentConfigVersion() int64 {
	return a.connectionConfigVersion(a.primary())
}

func (a *Agent) connectionConfigVersion(conn *panelConnection) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return conn.configVersion
}

// buildHeartbeatRequest builds the primary connection's heartbeat
// (single-panel shape).
func (a *Agent) buildHeartbeatRequest(cred *Credential) HeartbeatRequest {
	return a.buildHeartbeatRequestFor(a.primary(), cred)
}

// buildHeartbeatRequestFor reports only this connection's tenants and
// usage to its panel, under the panel's own tenant_ids. Another
// customer's tenants, clients and usage never appear here. It does
// NOT advance the usage cursor: a built-but-unsent (or failed)
// heartbeat must re-report the same window next time (round 71).
// Senders use buildHeartbeatRequestPending and commit the cursor
// only after the panel answers successfully.
func (a *Agent) buildHeartbeatRequestFor(conn *panelConnection, cred *Credential) HeartbeatRequest {
	req, _, _ := a.buildHeartbeatRequestPending(conn, cred)
	return req
}

// commitUsageCursor advances the rotating client-usage window
// after a heartbeat the panel accepted (round 71). Before, the
// cursor moved at build time, so one failed heartbeat silently
// skipped a whole 2000-row window until the rotation came back
// around.
func (a *Agent) commitUsageCursor(conn *panelConnection, next int, advance bool) {
	if !advance {
		return
	}
	a.mu.Lock()
	conn.usageCursor = next
	a.mu.Unlock()
}

func (a *Agent) buildHeartbeatRequestPending(conn *panelConnection, cred *Credential) (HeartbeatRequest, int, bool) {
	a.mu.Lock()
	state, enabled, cfgVersion, lastErr := conn.state, conn.enabled, conn.configVersion, conn.lastErr
	// Round 22: never report a heartbeat transport/transient
	// error back to the panel. If this request lands, that
	// error (database_busy, a dropped connection) is already
	// stale; if it fails too, the failure path records a fresh
	// one. Local status keeps showing it until a panel answer
	// clears it. A different lastErr is a real local failure
	// and is still reported.
	if conn.heartbeatErr != "" && lastErr == conn.heartbeatErr {
		lastErr = ""
	}
	serverConfigHash := conn.serverConfigHash
	serving := a.serving && a.connAnyTenantServableLocked(conn)
	updateStatus := a.updateStatus
	if conn.updateStatus != "" {
		updateStatus = conn.updateStatus
	}
	name := conn.cfg.Name
	if name == "" {
		name = conn.name
	}
	domain, publicIP := conn.domain(), conn.publicIP()
	instanceID := conn.instanceID
	fingerprint := fingerprintOf(conn.identity)
	var tenants []*tenantRuntime
	for _, key := range conn.tenantKeys {
		if tenant, ok := a.tenants[key]; ok {
			tenants = append(tenants, tenant)
		}
	}
	recentQueries := a.recentQueriesLocked(conn)
	transports := a.transportReportForLocked(conn)
	relayBoundPorts := append([]int(nil), a.relayBoundPorts...)
	relayBindErr := a.relayBindErr
	usageCursor := conn.usageCursor
	a.mu.Unlock()

	// Page client-usage reports BEFORE building them (round 6):
	// a huge gateway's full list blew the panel body cap and the
	// refusal slept the node, and building every tenant's full
	// ClientUsage (plus status twice — usage() computed it, then
	// the loop recomputed it) only to slice a 2000-row window out
	// wasted the work the paging exists to save. Counts come from
	// the in-memory index; only the rotating window's rows build.
	const maxClientUsagePerHeartbeat = 2000
	totalUsage := 0
	for _, tenant := range tenants {
		totalUsage += tenant.clients.Count()
	}
	windowStart, windowLen := 0, totalUsage
	nextCursor, advanceCursor := usageCursor, false
	if totalUsage > maxClientUsagePerHeartbeat {
		windowStart = usageCursor % totalUsage
		// Pending only: committed by the sender after a
		// successful heartbeat (round 71).
		nextCursor = windowStart + maxClientUsagePerHeartbeat
		advanceCursor = true
		windowLen = maxClientUsagePerHeartbeat
	}
	var tenantUsages []TenantUsage
	var tenantStatuses []TenantStatus
	var alerts []string
	skip, remaining := windowStart, windowLen
	for _, tenant := range tenants {
		count := tenant.clients.Count()
		offset, limit := 0, 0
		if skip >= count {
			skip -= count
		} else {
			offset = skip
			skip = 0
			limit = remaining
			if limit > count-offset {
				limit = count - offset
			}
			remaining -= limit
		}
		u, st, _ := tenant.usageWindow(offset, limit)
		if limit == 0 {
			u.ClientUsage = nil
		}
		tenantUsages = append(tenantUsages, u)
		tenantStatuses = append(tenantStatuses, st)
		if st.LastError != "" {
			alerts = append(alerts, "tenant_error:"+st.TenantID)
		}
		if !st.Enabled {
			alerts = append(alerts, "tenant_disabled:"+st.TenantID)
		}
	}
	usage := a.nodeUsageFor(conn, tenantUsages)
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
	if relayBindErr != "" {
		alerts = append(alerts, "relay_bind_degraded")
	}
	return HeartbeatRequest{
		NodeID:            cred.NodeID,
		InstanceID:        instanceID,
		Mode:              a.cfg.Mode,
		Name:              name,
		Version:           version.Display(),
		Arch:              runtime.GOARCH,
		BindIP:            a.cfg.BindIP,
		PublicIP:          publicIP,
		SecondaryPublicIP: a.secondaryPublicIP(),
		Domain:            domain,
		Hostname:          detectHostname(),
		KeyFingerprint:    fingerprint,
		Ports:             a.ports(),
		State:             state,
		Enabled:           enabled,
		Serving:           serving,
		ConfigVersion:     cfgVersion,
		ConfigHash:        serverConfigHash,
		Health: HealthReport{
			State:         state,
			Serving:       serving,
			Enabled:       enabled,
			ConfigVersion: cfgVersion,
			LastError:     lastErr,
			UptimeSec:     int64(time.Since(a.startedAt).Seconds()),
			Tenants:       tenantStatuses,
			// Round 71: real bind outcome, not configured.
			RelayBoundPorts: relayBoundPorts,
			RelayBindError:  relayBindErr,
		},
		Usage:           usage,
		Tenants:         tenantUsages,
		Alerts:          alerts,
		UpdateStatus:    updateStatus,
		ReinstallStatus: a.reinstallStatusFor(conn),
		BenchmarkResult: a.benchmarkResultFor(conn),
		RecentQueries:   recentQueries,
		Transports:      transports,
	}, nextCursor, advanceCursor
}

// nodeUsageFor aggregates only this connection's tenant usage. On a
// multi-panel gateway the process-global relay counters are not
// reported to any panel (they would mix customers' traffic); relay
// totals come from this connection's own tenants instead.
func (a *Agent) nodeUsageFor(conn *panelConnection, tenants []TenantUsage) NodeUsage {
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
		if a.multiPanel() {
			u.ActiveRelays += t.ActiveRelays
			u.TotalRelays += t.TotalRelays
			u.BytesSent += t.RelayBytes
		}
	}
	if !a.multiPanel() {
		u.AccessDenied += a.refusedDNS.Load()
		if a.proxyServer != nil {
			u.ActiveRelays, u.TotalRelays, u.BytesSent, u.BytesRecv = a.proxyServer.GetStats()
			u.RelaysRefused, u.RelaysUnreadable = a.proxyServer.GuardStats()
		}
	}
	if cpu := sysmetrics.ProcessCPUPercent(); cpu >= 0 {
		u.CPUPercent = cpu
	}
	if used, total, pct := sysmetrics.Memory(); pct >= 0 {
		u.MemUsedMB, u.MemTotalMB, u.MemPercent = used, total, pct
	}
	if pct, freeMB := sysmetrics.Disk(conn.cfg.DataDir); pct >= 0 {
		u.DiskPercent, u.DiskFreeMB = pct, freeMB
	}
	return u
}

func (a *Agent) writeStatus() {
	a.mu.Lock()
	snap := a.snapshotStatusLocked()
	a.mu.Unlock()
	a.writeStatusSnapshot(snap)
}

// statusSnapshot is one status file's worth of state captured
// under agent.mu; the expensive parts (per-tenant status,
// which flushes usage ledgers, and the atomic file write)
// happen in writeStatusSnapshot WITHOUT agent.mu (round 11:
// writeStatusLocked did all of it under the lock every
// heartbeat, stalling other panels' apply/heartbeat).
type statusSnapshot struct {
	seq     uint64
	st      Status
	tenants []statusTenantRef
	path    string
}

type statusTenantRef struct {
	tenant *tenantRuntime
	panel  string // "" in single-panel shape
}

// snapshotStatusLocked captures the aggregated seller/operator
// status: every panel connection's state and every tenant's
// name, online flag and usage — and nothing else about
// subscribers (no client IPs, names, tokens or subscription
// links ever enter this file). Caller holds agent.mu.
func (a *Agent) snapshotStatusLocked() *statusSnapshot {
	if a.cfg == nil {
		return nil
	}
	a.statusSeq++
	a.adoptLegacyLocked()
	a.syncLegacyLocked()
	primary := a.primary()
	st := Status{
		InstanceID:    primary.instanceID,
		Name:          a.cfg.Name,
		Mode:          a.cfg.Mode,
		State:         a.state,
		Enabled:       a.enabled,
		Serving:       a.serving,
		BindIP:        a.cfg.BindIP,
		PublicIP:      a.cfg.PublicIP,
		Domain:        a.cfg.Domain,
		Version:       version.Display(),
		ConfigVersion: primary.configVersion,
		LastError:     a.lastErr,
		StartedAt:     a.startedAt.Unix(),
		UpdatedAt:     time.Now().Unix(),
	}
	if !a.multiPanel() {
		st.PublicIP = primary.publicIP()
		st.Domain = primary.domain()
	}
	if primary.cred != nil {
		st.NodeID = primary.cred.NodeID
	}
	if primary.identity != nil {
		st.KeyFingerprint = primary.identity.fingerprint
	}
	if !a.lastHeartbeat.IsZero() {
		st.LastHeartbeat = a.lastHeartbeat.Unix()
	}
	st.OfflineGraceExpiresAt = primary.graceDeadline()
	snap := &statusSnapshot{seq: a.statusSeq, path: a.cfg.statusPath()}
	for _, conn := range a.connections {
		if conn.cred != nil {
			st.Joined = true
		}
		if conn.cred.IsApproved() {
			st.Approved = true
		}
		for _, key := range conn.tenantKeys {
			tenant, ok := a.tenants[key]
			if !ok {
				continue
			}
			ref := statusTenantRef{tenant: tenant}
			if a.cfg.MultiPanel() {
				ref.panel = conn.name
			}
			snap.tenants = append(snap.tenants, ref)
		}
		if a.cfg.MultiPanel() {
			ps := PanelStatus{
				Name:          conn.name,
				InstanceID:    conn.instanceID,
				State:         conn.state,
				Approved:      conn.cred.IsApproved(),
				Enabled:       conn.enabled,
				Serving:       a.serving && a.connAnyTenantServableLocked(conn),
				ConfigVersion: conn.configVersion,
				Domain:        conn.domain(),
				LastError:     conn.lastErr,
			}
			if conn.cred != nil {
				ps.NodeID = conn.cred.NodeID
			}
			if conn.identity != nil {
				ps.KeyFingerprint = conn.identity.fingerprint
			}
			if !conn.lastHeartbeat.IsZero() {
				ps.LastHeartbeat = conn.lastHeartbeat.Unix()
			}
			ps.OfflineGraceExpiresAt = conn.graceDeadline()
			st.Panels = append(st.Panels, ps)
		}
	}
	if a.tenantGC.LastRunAt > 0 {
		gc := a.tenantGC
		st.TenantGC = &gc
	}
	// Round 29: the update health gate reads the transport
	// verdict from the status file.
	transports := a.transportReportLocked()
	st.Transports = &transports
	snap.st = st
	return snap
}

// writeStatusSnapshot fills tenant statuses and writes the
// file, serialised so snapshots land in capture order: a
// slow older snapshot never overwrites a newer one.
func (a *Agent) writeStatusSnapshot(snap *statusSnapshot) {
	if snap == nil {
		return
	}
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	if snap.seq <= a.statusWrittenSeq {
		return
	}
	st := snap.st
	for _, ref := range snap.tenants {
		ts := ref.tenant.status()
		ts.Panel = ref.panel
		st.Tenants = append(st.Tenants, ts)
	}
	data, err := marshalJSONIndent(st)
	if err != nil {
		return
	}
	// Status carries no secrets; 0644 so operator tooling can read it
	// without being the service user.
	if err := writeFileAtomic(snap.path, data, 0o644); err != nil {
		log.Printf("[Node] warning: write status: %v", err)
		return
	}
	a.statusWrittenSeq = snap.seq
}

func marshalJSONIndent(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Run is the node process lifecycle: preflight bind check (the shared
// ports, once), prepare every panel connection, join, serve the
// cached/applied configs, heartbeat outbound to each panel until ctx
// is cancelled.
//
// Single-panel: a join failure is fatal, as before. Multi-panel:
// each connection joins/heartbeats in its own loop, so one panel
// being down, pending or rejecting its node never stops the others
// from joining, heartbeating and serving.
func (a *Agent) Run(ctx context.Context, joinCode string) error {
	if err := a.setupLog(); err != nil {
		return err
	}
	defer a.closeLog()

	// Round 48: one daemon per data dir. The bind-conflict
	// path below keeps heartbeat alive in degraded state,
	// which is only safe if a second copy of THIS instance
	// (same identity/credential) cannot also heartbeat and
	// flap the panel state: the duplicate fails here, the
	// first process keeps the lock for its whole life.
	releaseDaemon, err := a.acquireDaemonLock()
	if err != nil {
		return err
	}
	defer releaseDaemon()

	// Bind conflict check. Round 48: a conflict (another
	// service already on 53/80/443/...) is NOT fatal any
	// more. Dying here crash-looped under systemd, the
	// panel saw a plain offline node, and neither reinstall
	// nor update could reach it. Instead the daemon stays
	// up degraded: join/heartbeat continue, the bind error
	// rides heartbeat health, reconcile retries the bind
	// every tick, and the panel can still push reinstall /
	// update. `node check` still reports the conflict as a
	// hard failure for the installer.
	var bindErr error
	if err := a.cfg.PreflightBinds(); err != nil {
		bindErr = err
		log.Printf("[Node] bind conflict, continuing degraded with heartbeat alive: %v", err)
	}
	if err := a.prepare(); err != nil {
		return err
	}
	defer a.shutdown()

	if !a.cfg.MultiPanel() {
		if err := a.joinIfNeeded(ctx, joinCode); err != nil {
			return err
		}
	} else if strings.TrimSpace(joinCode) != "" {
		log.Printf("[Node] multi-panel gateway: ignoring supplied join code; each panel connection uses only its own join_code_file")
	}
	// Serve the cached/applied configs immediately; the first
	// heartbeats below confirm or correct them per panel.
	a.mu.Lock()
	a.reconcileLocked()
	if bindErr != nil && !a.serving {
		a.markBindFailureLocked(bindErr)
	}
	a.mu.Unlock()
	a.writeStatus()

	// Expiry/cap enforcement between heartbeats: a tenant or a panel
	// connection crossing its expiry, or a tenant hitting its traffic
	// cap, closes within half a minute instead of at the next
	// heartbeat — for that tenant/panel only.
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							log.Printf("[Node] reconcile panic recovered: %v", rec)
						}
					}()
					a.reconcileTick()
				}()
			}
		}
	}()

	var wg sync.WaitGroup
	for _, conn := range a.connections {
		wg.Add(1)
		go func(conn *panelConnection) {
			defer wg.Done()
			a.connectionLoop(ctx, conn)
		}(conn)
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// acquireDaemonLock takes the per-instance daemon lock in
// the data dir (round 48). Non-blocking: a second daemon on
// the same data dir is a clear fatal error, never a second
// heartbeat identity.
func (a *Agent) acquireDaemonLock() (func(), error) {
	dir := a.cfg.DataDir
	if dir == "" {
		return nil, fmt.Errorf("node data dir is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("node data dir: %w", err)
	}
	path := filepath.Join(dir, "daemon.lock")
	f, err := openInstanceLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("daemon lock %s: %w", path, err)
	}
	if err := verifyInstanceLockFile(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(
			"another rmd-node daemon is already running for this instance (data dir %s); refusing to start a second copy", dir)
	}
	return func() {
		unlockFile(f)
		_ = f.Close()
	}, nil
}

func (a *Agent) reconcileTick() {
	a.mu.Lock()
	wasServing := a.serving
	a.reconcileLocked()
	changed := wasServing != a.serving
	serving := a.serving
	a.mu.Unlock()
	if serving {
		// Round 26 self-heal: a wanted DoT/DoH listener that
		// died (or never bound) while plain DNS kept serving
		// was never repaired — reconcile only restarted the
		// whole stack when nothing served, and the unchanged
		// heartbeat path applied nothing. Ensure is a no-op
		// for healthy listeners.
		if err := a.dnsServer.EnsureTLSListeners(); err != nil {
			log.Printf("[Node] DoT/DoH listener repair failed: %v", err)
		}
	}
	if changed {
		a.writeStatus()
	}
}

// connectionLoop is one panel connection's outbound lifecycle:
// prepare (retrying local failures), join with its own code when it
// has no credential, then heartbeat its own panel at its own cadence
// with its own backoff. It shares nothing with the other loops but
// the agent lock around state transitions.
func (a *Agent) connectionLoop(ctx context.Context, conn *panelConnection) {
	failures := 0
	for {
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		prepared := conn.prepared
		joined := conn.cred != nil
		a.mu.Unlock()

		var err error
		what := "heartbeat"
		switch {
		case !prepared:
			what = "prepare"
			err = a.prepareConnection(conn)
			if err != nil {
				a.mu.Lock()
				conn.state = "error"
				conn.lastErr = err.Error()
				conn.refreshGateLocked()
				a.syncLegacyLocked()
				a.mu.Unlock()
				a.writeStatus()
			}
		case !joined:
			what = "join"
			err = a.joinConnection(ctx, conn, "")
		default:
			hbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = a.heartbeatConnectionOnce(hbCtx, conn)
			cancel()
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			failures++
			log.Printf("[Node] panel %s: %s failed (%d in a row): %v", conn.label(), what, failures, err)
		} else {
			failures = 0
			if what != "heartbeat" {
				// Just prepared/joined: heartbeat immediately, the
				// way the single-panel process always has.
				continue
			}
		}
		a.mu.Lock()
		interval := conn.heartbeatInterval
		pending := conn.cred != nil && !conn.cred.IsApproved()
		a.mu.Unlock()
		wait := heartbeatWait(interval, failures, pending, randFloat)
		var transient *heartbeatTransientError
		if errors.As(err, &transient) && transient.retryAfter > 0 {
			wait = transient.retryAfter
			if wait < 3*time.Second {
				wait = 3 * time.Second
			}
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
			wait = time.Duration(float64(wait) * (0.9 + 0.2*randFloat()))
		}
		select {
		case <-ctx.Done():
			return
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
	a.logWriter = &rotatingWriter{path: a.cfg.LogFile, file: f,
		maxBytes: 10 << 20}
	log.SetOutput(io.MultiWriter(os.Stderr, a.logWriter))
	log.SetFlags(log.LstdFlags)
	return nil
}

func (a *Agent) closeLog() {
	// Close the writer's CURRENT handle: after a rotation it is
	// not a.logFile, and closing only the original leaked the
	// live handle (round 9).
	if a.logWriter != nil {
		_ = a.logWriter.Close()
		a.logWriter = nil
		a.logFile = nil
		log.SetOutput(os.Stderr)
		return
	}
	if a.logFile != nil {
		_ = a.logFile.Close()
		a.logFile = nil
	}
}

func (a *Agent) shutdown() {
	a.mu.Lock()
	if a.serving {
		// DNS first, relay second (round 79, see
		// reconcileLocked): never steer a fresh lookup at a
		// relay that is already gone.
		a.dnsServer.Stop()
		a.proxyServer.Stop()
		a.serving = false
	}
	for _, conn := range a.connections {
		conn.state = "stopped"
		conn.refreshGateLocked()
	}
	tenants := make([]*tenantRuntime, 0, len(a.tenants))
	for _, t := range a.tenants {
		tenants = append(tenants, t)
	}
	a.syncLegacyLocked()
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
