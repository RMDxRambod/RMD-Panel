package nodeagent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// tenantRuntime is one logical node inside the process: its own encrypted
// database (users), matcher (plans/rules), cache, stats and DNS handler.
// Isolation is structural — there is no shared client table or matcher
// for a query to leak across — and the gateway routing table is the only
// place tenants meet.
type tenantRuntime struct {
	// id is the internal routing-table key. On a multi-panel gateway
	// it is namespaced by panel connection ("alpha/<tenant_id>") so
	// the same tenant_id from two panels never collides; tenantID is
	// the panel's own id, the only one ever reported back to that
	// panel or shown in the seller status. panelName/conn identify
	// the owning connection (empty/nil for a standalone runtime).
	id        string
	tenantID  string
	panelName string
	conn      *panelConnection
	cfg       *InstanceConfig

	db      *database.DB
	clients *service.ClientService
	cache   *cache.Cache
	stats   *service.StatsService

	// state is the query-path snapshot (handler, matcher, pool,
	// remote, enabled): loaded atomically by route()/servable()/
	// currentHandler() with NO lock. Round 9: applyRemote used
	// to hold a write lock across FlushTraffic + ListClients
	// (decrypt all) + ReplaceClients (bbolt fsync), so a large
	// tenant or slow disk stalled every DNS query for seconds
	// on the read lock, piling goroutines ahead of the
	// in-flight budget. Now the heavy work happens outside any
	// query-path lock and the finished state swaps in one
	// atomic store; in-flight queries finish on the old state.
	state atomic.Pointer[tenantState]
	// applyMu serialises snapshot applies (and only applies).
	applyMu sync.Mutex
	// publishMu serialises the brief publish step of applies
	// (round 10). Round 11: the query path no longer takes it
	// at all -- routing reads the atomic tenantState snapshot
	// (clientsByIP, matcher, handler, allow_all), so one
	// tenant's publish (or a writer queued on it) cannot stall
	// DNS for every tenant, which routeAndLock's
	// lock-every-tenant routing did. No fsync runs under it:
	// allow_all is persisted before it is taken and flipped
	// in memory after it is released.
	publishMu sync.RWMutex
	// upstreamSem is the agent's shared exchange budget, installed
	// on every pool this tenant creates (round 6). Atomic
	// (round 11): rebalanceBudgetsLocked rewrites it under
	// agent.mu while another panel's applyRemote reads it
	// during staging -- a plain field was a data race.
	upstreamSem atomic.Pointer[upstreamSemBox]

	// plainActivity survives handler rebuilds (config applies):
	// the tenant's unsampled plain-DNS last-query/last-refused
	// record reported to its own panel only.
	plainActivity dns.PlainActivityTracker

	// portalIPMu serialises node-portal IP registrations
	// against syncClients (round 82) and guards
	// pendingPortalIPs. A registration the panel has not
	// echoed back yet is pending: the panel rightly refuses
	// the node's IP report while its applied config version
	// is stale (or the usage window has not reached the
	// account yet), so the next snapshot still carries the
	// old address list and used to silently undo a
	// registration the portal had just confirmed. Pending
	// registrations are re-applied over each snapshot until
	// the panel echoes them or they expire. The lock is
	// held across RegisterIP + recording the pending entry,
	// and across syncClients' read-merge-replace, so a
	// registration landing mid-apply cannot be overwritten
	// by a batch built before it. The DNS query path never
	// takes it.
	portalIPMu       sync.Mutex
	pendingPortalIPs map[string]pendingPortalIP

	// boundRelayPorts is the proxy's REAL bound port set
	// (round 71), installed by the agent after each proxy
	// start and inherited by every handler rebuild. Nil until
	// the first start: handlers then use the configured set.
	boundRelayPorts atomic.Pointer[boundPortsBox]

	relayBytes atomic.Uint64
	// usageLedger persists this logical node's relayed bytes by local
	// day/month/total, in this tenant's own data directory.
	usageLedger  *tenantUsageLedger
	activeRelays atomic.Int64
	totalRelays  atomic.Uint64
	// Traffic-cap accounting: baselineUsed is the summed cumulative
	// client usage at last sync, baselineRelay the relay counter then;
	// current tenant usage ≈ baselineUsed + relay bytes since.
	baselineUsed  atomic.Uint64
	baselineRelay atomic.Uint64

	stopFlusher func()
	stopWatcher chan struct{}
	closeOnce   sync.Once
}

// tenantState is one immutable applied snapshot of a tenant.
// A new one is built per apply and stored atomically; readers
// never lock and never see a half-applied tenant.
type tenantState struct {
	handler  *dns.Handler
	matcher  *matcher.Matcher
	pool     *upstream.UpstreamPool
	poolKey  string
	remote   RemoteTenant
	enabled  bool
	warnings []string
	lastErr  string
	// clientsByIP is the routing snapshot of registered
	// source addresses (round 11): built at publish from the
	// staged client set so route() needs no publish lock and
	// never sees a half-refreshed client index. Values are
	// copies; the live index in t.clients stays authoritative
	// for the handler's own checks.
	clientsByIP map[string]*database.Client
	// registeredNets is the compiled node-level registered
	// IP/CIDR allowlist of this tenant (RemoteTenant.
	// RegisteredUserIPs), built at publish. Empty = none.
	registeredNets []*net.IPNet
}

// upstreamSemBox wraps the shared semaphore channel for
// atomic.Pointer storage.
type upstreamSemBox struct{ ch chan struct{} }

func (t *tenantRuntime) setUpstreamSem(sem chan struct{}) {
	if sem != nil {
		t.upstreamSem.Store(&upstreamSemBox{ch: sem})
	}
}

func (t *tenantRuntime) getUpstreamSem() chan struct{} {
	if box := t.upstreamSem.Load(); box != nil {
		return box.ch
	}
	return nil
}

// buildClientsByIP snapshots the staged client set by source
// address, mirroring the live index's ambiguous-IP fence: an
// address held by two live accounts is refused, not guessed.
func buildClientsByIP(all []database.Client) map[string]*database.Client {
	now := time.Now()
	byIP := map[string]*database.Client{}
	ambiguous := map[string]bool{}
	for i := range all {
		c := all[i]
		c.AllowedIPs = slices.Clone(all[i].AllowedIPs)
		c.CustomPolicies = slices.Clone(all[i].CustomPolicies)
		live := c.Enabled && (c.ExpiresAt.IsZero() || !now.After(c.ExpiresAt))
		// Round 63: a dead account must not poison a live
		// account's address. CGNAT addresses recycle; the
		// expired/disabled holder made the new live holder
		// ambiguous, so registration said success while DNS
		// refused. Only live-vs-live is ambiguous.
		if !live {
			continue
		}
		for _, ip := range c.AllowedIPs {
			if ip == "" {
				continue
			}
			if prev, seen := byIP[ip]; seen && prev.ID != c.ID {
				ambiguous[ip] = true
				continue
			}
			cp := c
			byIP[ip] = &cp
		}
	}
	for ip := range ambiguous {
		delete(byIP, ip)
	}
	return byIP
}

func (t *tenantRuntime) loadState() *tenantState {
	if st := t.state.Load(); st != nil {
		return st
	}
	return &tenantState{}
}

// updateState CAS-swaps a mutated copy of the current state
// (brief, lock-free; used for enabled/lastErr flips).
func (t *tenantRuntime) updateState(mut func(*tenantState)) {
	for {
		old := t.state.Load()
		next := tenantState{}
		if old != nil {
			next = *old
		}
		mut(&next)
		if t.state.CompareAndSwap(old, &next) {
			return
		}
	}
}

func newTenantRuntime(cfg *InstanceConfig, pool *upstream.UpstreamPool, remote RemoteTenant) (*tenantRuntime, error) {
	return newTenantRuntimeInternal(cfg, pool, remote, remote.ID(), "", nil)
}

// newTenantRuntimeForPanel creates a tenant owned by one panel
// connection: its database, master key and usage ledger live under
// that connection's data dir, and its internal key is namespaced by
// the connection name.
func newTenantRuntimeForPanel(conn *panelConnection, pool *upstream.UpstreamPool, remote RemoteTenant, internalID string) (*tenantRuntime, error) {
	return newTenantRuntimeInternal(conn.cfg, pool, remote, internalID, conn.name, conn)
}

func newTenantRuntimeInternal(cfg *InstanceConfig, pool *upstream.UpstreamPool, remote RemoteTenant, internalID, panelName string, conn *panelConnection) (*tenantRuntime, error) {
	dir := filepath.Join(cfg.DataDir, "tenants", remote.ID())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tenant %s: create data dir: %w", remote.ID(), err)
	}
	// A re-added tenant reopens its previous directory: the
	// deleted-tenant GC marker must not collect it later.
	_ = os.Remove(filepath.Join(dir, tenantDeletedMarker))
	cipher, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", remote.ID(), err)
	}
	db, err := database.Open(filepath.Join(dir, "data.db"), cipher)
	if err != nil {
		return nil, fmt.Errorf("tenant %s: open database: %w", remote.ID(), err)
	}
	ledger, ledgerErr := loadTenantUsageLedger(filepath.Join(dir, "usage.json"))
	if ledgerErr != nil {
		log.Printf("[Node] tenant %s: %v", remote.ID(), ledgerErr)
	}
	t := &tenantRuntime{id: internalID, tenantID: remote.ID(), panelName: panelName, conn: conn, cfg: cfg, db: db, usageLedger: ledger}
	t.clients = service.NewClientService(db, remote.AllowAll)
	initialMatcher := matcher.NewMatcher()
	// Fail closed until the first snapshot applies plans: a bare matcher
	// would proxy the legacy game set for whoever asks.
	initialMatcher.SetAllowedPlans(nil)
	initialMatcher.SetProxyEnabled(true)
	t.cache = cache.NewCache(cfg.CacheSize, 5, 3600) // round 64 TTL 5s..1h
	t.cache.SetStaleWindow(30 * time.Second)
	t.stats = service.NewStatsService(db, nil, t.cache.GetStats)
	t.state.Store(&tenantState{
		matcher: initialMatcher,
		pool:    pool,
		handler: t.newHandler(initialMatcher, pool,
			rateLimitFor(cfg, remote), nil),
	})
	t.stats.SetGuardStatsSource(func() (uint64, int) {
		h := t.currentHandler()
		return h.RateLimited(), h.RateLimitQPS()
	})
	t.stats.SetAccessDeniedSource(func() uint64 { return t.currentHandler().AccessDenied() })
	t.stopWatcher = t.clients.StartExpirationWatcher(time.Minute)
	t.stopFlusher = t.clients.StartTrafficFlusher(0)
	return t, nil
}

// routingChanged compares the fields that decide where a query
// goes; client/usage/cap changes do not invalidate cached answers.
func routingChanged(prev, next RemoteTenant) bool {
	if prev.ID() == "" {
		return true
	}
	shape := func(t RemoteTenant) string {
		raw, _ := json.Marshal(struct {
			Plans     []string
			Defs      map[string][]string
			Rules     map[string]bool
			Blocked   []string
			Direct    []string
			AllowAll  bool
			Domain    string
			SNI       []string
			Upstreams []string
			RegIPs    []string
		}{t.AllowedPlans, t.PlanDefinitions, t.Rules, t.CustomBlocked,
			t.CustomDirect, t.AllowAll, t.Domain, t.SNIDomains, t.Upstreams,
			t.RegisteredUserIPs})
		return string(raw)
	}
	return shape(prev) != shape(next)
}

func rateLimitFor(cfg *InstanceConfig, remote RemoteTenant) int {
	if remote.RateLimitQPS != nil {
		return *remote.RateLimitQPS
	}
	return cfg.RateLimitQPS
}

type boundPortsBox struct{ ports []int }

// setBoundRelayPorts installs the proxy's actually-bound
// relay ports (round 71) on this tenant: the live handler
// now, and every handler a later config apply rebuilds. A
// configured-but-unbound optional port (PlayStation set)
// must read as unrelayable in SRV learning, not steer
// clients to the node address on a port nothing binds.
func (t *tenantRuntime) setBoundRelayPorts(ports []int) {
	cp := append([]int(nil), ports...)
	t.boundRelayPorts.Store(&boundPortsBox{ports: cp})
	if h := t.currentHandler(); h != nil {
		h.SetRelayPorts(cp)
	}
}

func (t *tenantRuntime) newHandler(m *matcher.Matcher, pool *upstream.UpstreamPool, rateLimitQPS int, prev *dns.Handler) *dns.Handler {
	h := dns.NewHandler(tenantAccess{t}, t.cache, m, pool, t.stats, t.cfg.PublicIP)
	h.SetPlainActivityTracker(&t.plainActivity)
	// Handler replacement (pool/rate-limit/matcher swap)
	// inherits the live runtime state (round 79): confirmed
	// public IP, bound relay ports, the rate limiter's
	// buckets at an unchanged rate, the in-flight budget and
	// SRV/CNAME direct learning. Building the replacement
	// from config alone resurrected the stale public IP,
	// reset every rate-limit bucket, and could fall back to
	// configured (unbound) relay ports.
	if prev != nil {
		h.InheritSRVDirectFrom(prev)
		h.InheritRuntimeFrom(prev, rateLimitQPS)
	} else {
		h.SetRateLimit(rateLimitQPS)
	}
	// The tenant's newest bound set wins over the inherited
	// one; with neither, the configured set applies.
	if box := t.boundRelayPorts.Load(); box != nil {
		h.SetRelayPorts(box.ports)
	} else if h.RelayPorts() == nil {
		h.SetRelayPorts(t.cfg.relayPorts())
	}
	return h
}

// Query-path accessors: atomic load, no lock (round 9).
func (t *tenantRuntime) currentHandler() *dns.Handler {
	return t.loadState().handler
}

func (t *tenantRuntime) currentMatcher() *matcher.Matcher {
	return t.loadState().matcher
}

func (t *tenantRuntime) currentPool() *upstream.UpstreamPool {
	return t.loadState().pool
}

// remoteSnapshot returns the last applied tenant snapshot.
func (t *tenantRuntime) remoteSnapshot() RemoteTenant {
	return t.loadState().remote
}

// setEnabled flips the tenant switch without touching stored
// clients (failed-first-apply rollback path).
func (t *tenantRuntime) setEnabled(enabled bool) {
	t.updateState(func(st *tenantState) { st.enabled = enabled })
}

func (t *tenantRuntime) isEnabled() bool {
	return t.loadState().enabled
}

// servable is enabled, unexpired and under the tenant traffic cap,
// and its owning panel connection's gate is open (approved, enabled,
// not rejected/expired/blocked by that panel). Closing one panel's
// gate makes only its tenants unservable; the shared listeners and
// the other panels' tenants are unaffected.
func (t *tenantRuntime) servable() bool {
	return t.servableState(t.loadState())
}

// servableState is servable() against one already-loaded
// snapshot, so routing decides from a single consistent state.
func (t *tenantRuntime) servableState(st *tenantState) bool {
	if t.conn != nil && !t.conn.gateOpen() {
		return false
	}
	if !st.enabled {
		return false
	}
	if st.remote.ExpiresAt > 0 && time.Now().Unix() >= int64(st.remote.ExpiresAt) {
		return false
	}
	// Round 68: the tenant traffic cap is NOT a servability
	// gate. It used to close the shared listeners when the
	// only tenant hit its cap, blackholing the whole device
	// (Secondary is empty by design) and the portal with it.
	// The cap now degrades through QuotaExceeded below:
	// proxied names refuse, direct names keep resolving.
	return true
}

// accepting reports whether the tenant may take portal actions
// (subscription view as enabled, IP registration): enabled, its
// panel gate open, and unexpired. Traffic cap is the client's own
// quota check, not this gate.
func (t *tenantRuntime) accepting() bool {
	if t.conn != nil && !t.conn.gateOpen() {
		return false
	}
	return t.isEnabled() && !t.expired(time.Now())
}

// originalID is the tenant_id its panel knows it by.
func (t *tenantRuntime) originalID() string {
	if t.tenantID != "" {
		return t.tenantID
	}
	return t.id
}

// close stops the tenant's background loops and flushes usage. The
// database handle is closed last; a retired tenant that is re-added in a
// later snapshot gets a fresh runtime over the same on-disk data.
func (t *tenantRuntime) close() {
	t.closeOnce.Do(func() {
		if t.stopWatcher != nil {
			close(t.stopWatcher)
		}
		if t.stopFlusher != nil {
			t.stopFlusher() // final traffic flush
		}
		t.usageLedger.flush()
		t.stats.Close()
		t.cache.Close()
		_ = t.db.Close()
	})
}

// configureMatcher applies a snapshot's plans/rules/lists to m.
// Used offline on a throwaway matcher for validation and again
// on the live matcher inside the publish lock.
func configureMatcher(m *matcher.Matcher, remote RemoteTenant) ([]string, error) {
	m.SetProxyEnabled(true)
	if err := m.SetPlanDefinitions(remote.PlanDefinitions); err != nil {
		return nil, err
	}
	m.SetAllowedPlans(remote.AllowedPlans)
	var warnings []string
	for _, entry := range matcher.PolicyCatalog() {
		want, present := remote.Rules[entry.Key]
		if !present {
			want = m.DefaultRuleEnabled(entry.Key)
		}
		if !m.SetRuleEnabled(entry.Key, want) && want {
			warnings = append(warnings, fmt.Sprintf("rule %s refused: outside allowed_plans %v", entry.Key, remote.AllowedPlans))
		}
	}
	// Custom proxied domains / pinned records stay locked empty, exactly
	// as in the customer panel: they would walk around the plan lock.
	m.SetCustomRules(nil, remote.CustomBlocked, remote.CustomDirect, nil)
	return warnings, nil
}

// applyRemote folds one tenant snapshot into the runtime: plans, rule
// toggles, custom lists, allow_all, rate limit and the full client set.
// It is idempotent; partial failure returns an error and the caller keeps
// the config version un-advanced so the snapshot is re-sent.
func (t *tenantRuntime) applyRemote(pool *upstream.UpstreamPool, remote RemoteTenant) error {
	// Serialise applies only; the query path never takes
	// applyMu, and the state it reads swaps atomically at the
	// end (round 9). All heavy work below — traffic flush,
	// client decrypt/list, bbolt replace+fsync, matcher build —
	// runs while queries keep serving the previous state.
	t.applyMu.Lock()
	defer t.applyMu.Unlock()
	prev := t.loadState()
	fail := func(err error) error {
		t.updateState(func(st *tenantState) { st.lastErr = err.Error() })
		return err
	}

	var warnings []string
	if len(remote.AllowedPlans) == 0 {
		warnings = append(warnings, "no allowed_plans: nothing proxies for this tenant")
	}
	// Build the next matcher OFFLINE first: a snapshot that
	// fails validation must leave the previous config serving
	// exactly as it was.
	nextMatcher := matcher.NewMatcher()
	ruleWarnings, err := configureMatcher(nextMatcher, remote)
	if err != nil {
		return fail(fmt.Errorf("tenant %s: plan definitions: %w", t.id, err))
	}
	warnings = append(warnings, ruleWarnings...)

	// Per-tenant upstream pool: a panel-sent list gets its own pool
	// (never the shared one), so one panel cannot move another
	// panel's traffic on a shared node. Empty = instance default.
	wantPool := pool
	poolKey := ""
	if len(remote.Upstreams) > 0 {
		poolKey = strings.Join(remote.Upstreams, ",")
		if poolKey == prev.poolKey && prev.pool != nil {
			wantPool = prev.pool
		} else {
			wantPool = upstream.NewUpstreamPool(
				remote.Upstreams, 2*time.Second, true, "")
			if sem := t.getUpstreamSem(); sem != nil {
				wantPool.SetExchangeBudget(sem)
			}
		}
	}

	// Stage the client set: DB commit only. The live index,
	// pending-traffic discards, allow_all and cache flush are
	// publish steps (round 10) -- doing them here served a
	// half-applied snapshot (new clients/allow_all under the
	// old matcher) for the whole staging duration, and a
	// failure after them left that mix in force.
	staged, err := t.syncClients(remote, nextMatcher)
	if err != nil {
		return fail(err)
	}

	// Persist allow_all BEFORE the publish lock (round 11):
	// SetAllowAll fsyncs the tenant DB, and that fsync used
	// to run inside publishMu while every DNS query queued
	// behind the writer. The in-memory flip happens after
	// the state swap below; routing reads allow_all from the
	// atomic snapshot (remote.AllowAll), so the persisted
	// value alone changes nothing live. (The tenant DB's
	// allow_all record is not read back for node tenants --
	// the cached remote snapshot is -- so persisting it
	// ahead of a publish that then fails is harmless.)
	allowAllFlip := t.clients.IsAllowAll() != remote.AllowAll
	if allowAllFlip {
		if err := t.db.SetSetting("allow_all", remote.AllowAll); err != nil {
			return fail(fmt.Errorf("tenant %s: set allow_all: %w", t.id, err))
		}
	}
	// The brief publish. Queries route from the atomic state
	// snapshot and take no lock, so nothing here stalls DNS;
	// publishMu only serialises publishes against each other.
	t.publishMu.Lock()
	staged.publish(t)
	// Flush only when routing-relevant fields actually changed:
	// flushing on every apply (usage-only snapshots, re-applies)
	// threw away the whole DNS cache every heartbeat.
	if routingChanged(prev.remote, remote) {
		t.cache.Flush()
	}
	// Handler reuse (round 10): a fresh handler per apply reset
	// the per-source rate limiter, the per-tenant in-flight
	// count, miss coalescing and the SERVFAIL negative cache --
	// every config push briefly lifted every pressure cap.
	// When the pool is unchanged the SAME handler (and matcher,
	// mutated here under the publish lock where no query can
	// observe a half-configured matcher) keeps serving; the
	// rate limit is re-set only when it actually changes. A
	// pool change still needs a fresh handler (the pool is a
	// constructor field), inheriting the in-flight budget.
	handler := prev.handler
	liveMatcher := prev.matcher
	if handler == nil || liveMatcher == nil ||
		prev.remote.ID() == "" || wantPool != prev.pool {
		handler = t.newHandler(nextMatcher, wantPool,
			rateLimitFor(t.cfg, remote), prev.handler)
		liveMatcher = nextMatcher
	} else {
		// Adopt the offline-validated indexes; configuring the
		// live matcher again re-indexed every preset twice.
		liveMatcher.ReplaceWith(nextMatcher)
		if want := rateLimitFor(t.cfg, remote); handler.RateLimitQPS() != want {
			handler.SetRateLimit(want)
		}
	}
	t.state.Store(&tenantState{
		handler:        handler,
		matcher:        liveMatcher,
		pool:           wantPool,
		poolKey:        poolKey,
		remote:         remote,
		enabled:        remote.IsEnabled(),
		warnings:       warnings,
		clientsByIP:    buildClientsByIP(staged.all),
		registeredNets: compileRegisteredNets(remote.RegisteredUserIPs),
	})
	t.publishMu.Unlock()
	if allowAllFlip {
		// In-memory flip (and its redundant persist) outside
		// publishMu. Until it lands the handler fails closed
		// for a newly-allowed unknown address, and routing
		// already stopped selecting this tenant for unknown
		// addresses when allow_all turned off.
		if err := t.clients.SetAllowAll(remote.AllowAll); err != nil {
			return fail(fmt.Errorf("tenant %s: set allow_all: %w", t.id, err))
		}
	}
	return nil
}

// syncClients replaces the tenant's subscriber set with the
// snapshot's. Local-only fields are preserved across updates: the
// synthetic token/register secret (never sent by central, never usable
// anywhere — the node has no portal), UUID, creation time, last seen,
// query count and the traffic-cycle anchor. TrafficUsedBytes is
// authoritative only when the snapshot carries it; otherwise the local
// cumulative counter (stored + pending) stands, so a config push can
// never rewind usage the central side has not seen yet.
// stagedClientSync is a DB-committed client set whose live
// publish (index refresh, pending-traffic discards, baseline)
// has not happened yet.
type stagedClientSync struct {
	all       []database.Client // full remote set, for index refresh
	deleteIDs []string
	resetIDs  []string // manual traffic resets to discard pending for
	baseline  uint64
}

// publish makes the staged set live. Caller holds publishMu.
// The FULL set is refreshed (not only changed rows) so a retry
// after a publish failure -- DB already committed, index still
// old -- converges instead of seeing an empty changed-batch.
func (st *stagedClientSync) publish(t *tenantRuntime) {
	t.clients.RefreshClients(st.all, st.deleteIDs)
	for _, id := range st.resetIDs {
		t.clients.DiscardPendingTraffic(id)
	}
	t.baselineUsed.Store(st.baseline)
	t.baselineRelay.Store(t.relayBytes.Load())
}

func (t *tenantRuntime) syncClients(remote RemoteTenant, nextMatcher *matcher.Matcher) (*stagedClientSync, error) {
	// Round 82: hold portalIPMu across the whole
	// read-merge-replace. A portal registration either
	// completes (and records its pending entry) before this
	// sync reads anything, or waits and binds on top of the
	// committed snapshot; it can no longer land between the
	// batch being built and ReplaceClients committing and
	// be silently overwritten by the older list.
	t.portalIPMu.Lock()
	defer t.portalIPMu.Unlock()
	// Flush pending metered bytes first so the stored totals we merge
	// against are current.
	if err := t.clients.FlushTraffic(); err != nil {
		log.Printf("[Node] tenant %s: traffic flush before sync failed: %v", t.id, err)
	}
	existing, err := t.db.ListClients()
	if err != nil {
		return nil, fmt.Errorf("tenant %s: list clients: %w", t.id, err)
	}
	byID := make(map[string]*database.Client, len(existing))
	for i := range existing {
		byID[existing[i].ID] = &existing[i]
	}
	now := time.Now()
	keep := make(map[string]bool, len(remote.Clients))
	// Snapshot address claims (round 82): which live account
	// the panel says holds each address. A pending portal
	// registration must not re-claim an address the panel
	// has since given to another live account — that would
	// fence both accounts off as ambiguous. An address two
	// live snapshot accounts claim maps to "" (ambiguous):
	// pending never wins it either.
	claimed := make(map[string]string)
	for _, rc := range remote.Clients {
		if !rc.IsEnabled() || (rc.ExpiresAt > 0 &&
			now.After(time.Unix(int64(rc.ExpiresAt), 0))) {
			continue
		}
		for _, ip := range rc.AllowedIPs {
			if owner, seen := claimed[ip]; seen && owner != rc.ID {
				claimed[ip] = ""
			} else if !seen {
				claimed[ip] = rc.ID
			}
		}
	}
	var batch []database.Client
	var all []database.Client
	var resetIDs []string
	for _, rc := range remote.Clients {
		keep[rc.ID] = true
		old := byID[rc.ID]
		c := database.Client{
			ID:                rc.ID,
			Name:              strings.TrimSpace(rc.Name),
			AllowedIPs:        append([]string(nil), rc.AllowedIPs...),
			TrafficLimitGB:    rc.TrafficLimitGB,
			MaxClients:        rc.MaxClients,
			Enabled:           rc.IsEnabled(),
			CustomPolicies:    withDownloads(nextMatcher.FilterClientPoliciesForPlan(rc.ProfilePlan, rc.CustomPolicies), rc.downloadsOpen()),
			ProfilePlan:       rc.ProfilePlan,
			TrafficResetCycle: rc.TrafficResetCycle,
			Note:              rc.Note,
		}
		// Round 82: a portal registration the panel has not
		// echoed yet wins over this snapshot's address list
		// (see pendingPortalIPsForLocked). The staged record
		// is what the DB, the live index, the routing
		// snapshot and the next heartbeat's IP report all
		// read, so re-applying here keeps every surface —
		// and the report that eventually convinces the
		// panel — on the registered address.
		c.AllowedIPs = t.pendingPortalIPsForLocked(rc, c.AllowedIPs, claimed, now)
		if c.Name == "" {
			c.Name = rc.ID
		}
		if c.ProfilePlan == "" && len(remote.AllowedPlans) > 0 {
			c.ProfilePlan = remote.AllowedPlans[0]
		}
		if rc.ExpiresAt > 0 {
			c.ExpiresAt = time.Unix(int64(rc.ExpiresAt), 0).UTC()
		}
		if rc.Token != "" {
			c.Token = rc.Token
		}
		if rc.RegisterSecret != "" {
			c.RegisterSecret = rc.RegisterSecret
		}
		resetApplied := false
		if old != nil {
			c.UUID = old.UUID
			c.OwnerResellerID = old.OwnerResellerID
			c.NodeID = old.NodeID
			if c.Token == "" {
				c.Token = old.Token
			}
			if c.RegisterSecret == "" {
				c.RegisterSecret = old.RegisterSecret
			}
			c.CreatedAt = old.CreatedAt
			c.LastSeen = old.LastSeen
			c.TotalQueries = old.TotalQueries
			c.TrafficUsedBytes = old.TrafficUsedBytes
			c.TrafficManualResetAt = old.TrafficManualResetAt
			if int64(rc.TrafficResetAt) > old.TrafficManualResetAt {
				// Manual reset from the panel: zero the stored
				// counter and drop unpersisted bytes so the next
				// flush cannot resurrect the old total.
				c.TrafficUsedBytes = 0
				c.TrafficManualResetAt = int64(rc.TrafficResetAt)
				resetApplied = true
				// Discard only at publish, after the DB commit
				// (round 10): discarding here lost pending
				// bytes when ReplaceClients then failed.
				resetIDs = append(resetIDs, rc.ID)
			}
			c.TrafficResetAnchor = old.TrafficResetAnchor
			c.TrafficResetCount = old.TrafficResetCount
			c.TrafficPrevCycleBytes = old.TrafficPrevCycleBytes
			if rc.TrafficResetCycle != old.TrafficResetCycle && rc.TrafficResetCycle != "" {
				// A newly switched-on cycle anchors now, so the first
				// rollover is a whole period away (core semantics).
				c.TrafficResetAnchor = now
				c.TrafficResetCount = 0
			}
		} else {
			c.TrafficManualResetAt = int64(rc.TrafficResetAt)
			c.CreatedAt = now
			if c.Token == "" {
				c.Token = syntheticLocalToken()
			}
			if c.RegisterSecret == "" {
				c.RegisterSecret = service.GenerateRegisterSecret()
			}
			if rc.TrafficResetCycle != "" {
				c.TrafficResetAnchor = now
			}
		}
		// A local cycle reset stamps TrafficManualResetAt newer
		// than the panel's snapshot stamp: the panel figure is
		// pre-reset and adopting it resurrects the old total.
		localResetNewer := old != nil && old.TrafficManualResetAt > int64(rc.TrafficResetAt)
		if !resetApplied && !localResetNewer && rc.TrafficUsedBytes != nil && *rc.TrafficUsedBytes > c.TrafficUsedBytes {
			// (Skipped entirely on the snapshot that applied a
			// reset: its usage figure may be the pre-reset total
			// a stale heartbeat reported, and adopting it would
			// resurrect exactly what the reset zeroed.)
			// 1.0.43: never rewind local usage to the panel's
			// snapshot value. The panel only knows the cumulative
			// total from the last heartbeat; bytes relayed since
			// then live only here. Overwriting with the stale
			// snapshot on every config apply discarded them, so
			// usage could stall (or stay 0 B) while traffic flowed.
			// A manual reset still zeroes via TrafficResetAt above.
			c.TrafficUsedBytes = *rc.TrafficUsedBytes
		}
		// Changed-only (round 6): an unchanged account earns no
		// write. The old path ReplaceClients'd the whole set,
		// Reload()ed (decrypt all) and ListClients'd again on
		// every snapshot apply, per tenant.
		if old == nil || !syncClientEqual(old, &c) {
			batch = append(batch, c)
		}
		all = append(all, c)
	}
	var deleteIDs []string
	for id := range byID {
		if !keep[id] {
			deleteIDs = append(deleteIDs, id)
		}
	}
	// Round 82: pending registrations of accounts this
	// snapshot no longer carries die with the account; a
	// later re-added account with the same id must not
	// inherit the old bind.
	for id := range t.pendingPortalIPs {
		if !keep[id] {
			delete(t.pendingPortalIPs, id)
		}
	}
	if len(batch) > 0 || len(deleteIDs) > 0 {
		// One transaction for the changed set: a duplicate identity
		// or a write failure leaves the previous subscribers
		// untouched.
		if err := t.db.ReplaceClients(batch, deleteIDs); err != nil {
			return nil, fmt.Errorf("tenant %s: sync clients: %w", t.id, err)
		}
		// Index refresh is a publish step, not staging.
	}
	// Baseline from the list already in hand, adjusted for the
	// changed/deleted rows — no second full decrypt.
	var sum uint64
	for _, old := range existing {
		sum += old.TrafficUsedBytes
	}
	for _, c := range batch {
		if old := byID[c.ID]; old != nil {
			sum -= old.TrafficUsedBytes
		}
		sum += c.TrafficUsedBytes
	}
	for _, id := range deleteIDs {
		sum -= byID[id].TrafficUsedBytes
	}
	// Never let a sync shrink the baseline: deleting a client
	// must not refund its historical usage against the cap.
	if prev := t.trafficUsedApprox(); prev > sum {
		sum = prev
	}
	return &stagedClientSync{
		all: all, deleteIDs: deleteIDs,
		resetIDs: resetIDs, baseline: sum,
	}, nil
}

// syncClientEqual compares the fields a snapshot sync can move.
// StoredEnabled/ServiceSuspended are derived, not synced.
func syncClientEqual(a, b *database.Client) bool {
	return a.ID == b.ID && a.UUID == b.UUID && a.Name == b.Name &&
		a.Token == b.Token && a.RegisterSecret == b.RegisterSecret &&
		slices.Equal(a.AllowedIPs, b.AllowedIPs) &&
		a.TrafficLimitGB == b.TrafficLimitGB && a.MaxClients == b.MaxClients &&
		a.TrafficUsedBytes == b.TrafficUsedBytes &&
		a.ExpiresAt.Equal(b.ExpiresAt) && a.CreatedAt.Equal(b.CreatedAt) &&
		a.LastSeen.Equal(b.LastSeen) && a.TotalQueries == b.TotalQueries &&
		a.Enabled == b.Enabled && a.Note == b.Note &&
		slices.Equal(a.CustomPolicies, b.CustomPolicies) &&
		a.ProfilePlan == b.ProfilePlan &&
		a.TrafficResetCycle == b.TrafficResetCycle &&
		a.TrafficResetAnchor.Equal(b.TrafficResetAnchor) &&
		a.TrafficResetCount == b.TrafficResetCount &&
		a.TrafficPrevCycleBytes == b.TrafficPrevCycleBytes &&
		a.TrafficManualResetAt == b.TrafficManualResetAt &&
		a.OwnerResellerID == b.OwnerResellerID && a.NodeID == b.NodeID
}

// capBytes is the tenant traffic cap in bytes (0 = uncapped).
func (t *tenantRuntime) capBytes() uint64 {
	remote := t.loadState().remote
	if remote.TrafficLimitBytes > 0 {
		return remote.TrafficLimitBytes
	}
	if remote.TrafficLimitGB > 0 {
		return uint64(remote.TrafficLimitGB * (1 << 30))
	}
	return 0
}

// trafficUsedApprox is the tenant's aggregate usage for cap/heartbeat.
// The persisted ledger total is the floor: it includes anonymous
// (allow_all) relay bytes and bytes of since-deleted clients, both
// of which the client-sum baseline used to drop — the cap was
// systematically under-counted.
func (t *tenantRuntime) trafficUsedApprox() uint64 {
	relay := t.relayBytes.Load()
	base := t.baselineRelay.Load()
	var since uint64
	if relay > base {
		since = relay - base
	}
	used := t.baselineUsed.Load() + since
	if ledger := t.usageLedger.snapshot().Total; ledger > used {
		used = ledger
	}
	return used
}

func (t *tenantRuntime) capExceeded() bool {
	cap := t.capBytes()
	return cap > 0 && t.trafficUsedApprox() >= cap
}

func (t *tenantRuntime) expired(now time.Time) bool {
	remote := t.loadState().remote
	return remote.ExpiresAt > 0 && now.Unix() >= int64(remote.ExpiresAt)
}

// syntheticLocalToken mints the placeholder credential a stored client
// record requires. It is random per account, sealed in the tenant DB and
// never leaves this process; the node exposes no surface that accepts it.
func syntheticLocalToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "node-local-" + hex.EncodeToString(b)
}

// addTraffic accounts relayed bytes to this logical node only: the
// in-memory relay counter (cap/heartbeat) and the persisted day/month/
// total ledger behind the seller-facing terminal report.
func (t *tenantRuntime) addTraffic(delta uint64) {
	t.relayBytes.Add(delta)
	t.usageLedger.add(delta)
}

func (t *tenantRuntime) status() TenantStatus {
	usage := t.usageLedger.snapshotAndFlush()
	st := t.loadState()
	var capB uint64
	if st.remote.TrafficLimitBytes > 0 {
		capB = st.remote.TrafficLimitBytes
	} else if st.remote.TrafficLimitGB > 0 {
		capB = uint64(st.remote.TrafficLimitGB * (1 << 30))
	}
	name := st.remote.Name
	if name == "" {
		name = t.originalID()
	}
	// Online includes the owning panel's gate: a node whose panel
	// disabled/rejected/expired it reports offline in the seller
	// report even while another panel keeps the listeners open.
	online := st.enabled &&
		(t.conn == nil || t.conn.gateOpen()) &&
		!(st.remote.ExpiresAt > 0 && time.Now().Unix() >= int64(st.remote.ExpiresAt)) &&
		!(capB > 0 && t.trafficUsedApprox() >= capB)
	return TenantStatus{
		TenantID:        t.originalID(),
		Name:            name,
		Enabled:         st.enabled,
		Online:          online,
		UsageTodayBytes: usage.Today,
		UsageMonthBytes: usage.Month,
		UsageTotalBytes: usage.Total,
		Domain:          st.remote.Domain,
		AllowedPlans:    append([]string(nil), st.remote.AllowedPlans...),
		Clients:         t.clients.Count(),
		MaxClients:      st.remote.MaxClients,
		ExpiresAt:       int64(st.remote.ExpiresAt),
		TrafficUsed:     t.trafficUsedApprox(),
		TrafficCap:      capB,
		AllowAll:        st.remote.AllowAll,
		LastError:       st.lastErr,
		Warnings:        append([]string(nil), st.warnings...),
	}
}

func (t *tenantRuntime) usage() TenantUsage {
	st := t.status()
	clients, _ := t.clients.ListClientsWindow(0, -1)
	return t.usageFromStatus(st, clients)
}

// usageWindow is usage() with only one window of client-usage rows
// built (heartbeat paging, round 6): status is computed once and
// the full client list is never materialised for a 2000-row page.
func (t *tenantRuntime) usageWindow(offset, limit int) (TenantUsage, TenantStatus, int) {
	st := t.status()
	clients, total := t.clients.ListClientsWindow(offset, limit)
	return t.usageFromStatus(st, clients), st, total
}

func (t *tenantRuntime) usageFromStatus(st TenantStatus, clients []database.Client) TenantUsage {
	live := t.stats.GetLiveStats()
	u := TenantUsage{
		TenantID:     st.TenantID,
		Enabled:      st.Enabled,
		Domain:       st.Domain,
		AllowedPlans: st.AllowedPlans,
		Clients:      st.Clients,
		MaxClients:   st.MaxClients,
		ExpiresAt:    st.ExpiresAt,
		TrafficUsed:  st.TrafficUsed,
		TrafficCap:   st.TrafficCap,
		DNSQueries:   live.TotalQueries,
		AccessDenied: live.AccessDenied,
		RateLimited:  live.RateLimited,
		RelayBytes:   t.relayBytes.Load(),
		ActiveRelays: t.activeRelays.Load(),
		TotalRelays:  t.totalRelays.Load(),
		CacheItems:   live.CacheItems,
		CacheHits:    live.CacheHits,
		CacheMisses:  live.CacheMisses,
	}
	if clients != nil {
		u.ClientUsage = make([]ClientUsage, 0, len(clients))
		for i := range clients {
			c := &clients[i]
			cu := ClientUsage{
				ID: c.ID,
				// ListClientsWindow already folded pending bytes in;
				TrafficUsedBytes: c.TrafficUsedBytes,
				TrafficLimitGB:   c.TrafficLimitGB,
				Enabled:          c.Enabled,
				AllowedIPs:       append([]string(nil), c.AllowedIPs...),
				MaxClients:       c.MaxClients,
				TrafficResetAt:   c.TrafficManualResetAt,
			}
			if !c.ExpiresAt.IsZero() {
				cu.ExpiresAt = c.ExpiresAt.Unix()
			}
			if t.stats != nil {
				if seen, ok := t.stats.LastPlainSeenFor(c.Name, c.AllowedIPs); ok {
					cu.LastPlainQueryAt = seen.At.Unix()
					cu.LastPlainQueryProtocol = seen.Protocol
					cu.LastPlainQueryAction = seen.Action
					cu.LastPlainQueryIP = seen.ClientIP
				}
			}
			u.ClientUsage = append(u.ClientUsage, cu)
		}
		sort.Slice(u.ClientUsage, func(i, j int) bool { return u.ClientUsage[i].ID < u.ClientUsage[j].ID })
	}
	return u
}

// registeredClient returns the tenant's account for a source IP, or nil
// when the address is not registered here (allow_all does not make an
// unknown address "registered" — that distinction is what routing keys
// on).
func (t *tenantRuntime) registeredClient(ip string) *database.Client {
	return registeredClientInState(t.loadState(), ip)
}

// pendingPortalIP is one node-portal IP registration the
// panel has not echoed back in a snapshot yet (round 82):
// the account's full address list as the registration left
// it, and when the node stops defending it against
// snapshots. The full list, not just the new address, so
// cap displacement (a new bind evicting the oldest) is
// preserved exactly instead of resurrecting the evicted
// address or overflowing the cap.
type pendingPortalIP struct {
	ips      []string
	deadline time.Time
}

// pendingPortalIPTTL bounds how long a registration is
// defended. Convergence normally takes one or two
// heartbeats: the snapshot that lacked the address applies
// (applied version catches up), the next heartbeat's report
// is accepted, the panel bumps and echoes the address, and
// the pending entry clears. Ten minutes also covers a
// usage window that has not rotated to the account yet on
// a large gateway, while keeping the window in which a
// pending bind can win over a concurrent panel-side
// address change to minutes, never indefinitely.
const pendingPortalIPTTL = 10 * time.Minute

// maxPendingPortalIPs caps pending entries per tenant (var
// for tests). Registrations are rate-limited, but a tenant
// with very many buyers registering inside one TTL window
// must not grow this map without bound; the oldest entry
// is evicted first.
var maxPendingPortalIPs = 4096

// beginPortalIPRegistration serialises one portal
// registration against syncClients (round 82). The caller
// holds the returned unlock across RegisterIP and
// noteRegisteredIPLocked.
func (t *tenantRuntime) beginPortalIPRegistration() func() {
	t.portalIPMu.Lock()
	return t.portalIPMu.Unlock
}

// recordPendingPortalIPLocked remembers a successful
// portal registration until the panel echoes it. Caller
// holds portalIPMu.
func (t *tenantRuntime) recordPendingPortalIPLocked(client *database.Client, now time.Time) {
	if client == nil || client.ID == "" || len(client.AllowedIPs) == 0 {
		return
	}
	if t.pendingPortalIPs == nil {
		t.pendingPortalIPs = map[string]pendingPortalIP{}
	}
	for id, p := range t.pendingPortalIPs {
		if !now.Before(p.deadline) {
			delete(t.pendingPortalIPs, id)
		}
	}
	if _, exists := t.pendingPortalIPs[client.ID]; !exists {
		for len(t.pendingPortalIPs) >= maxPendingPortalIPs {
			oldestID, oldest := "", time.Time{}
			for id, p := range t.pendingPortalIPs {
				if oldestID == "" || p.deadline.Before(oldest) {
					oldestID, oldest = id, p.deadline
				}
			}
			if oldestID == "" {
				break
			}
			delete(t.pendingPortalIPs, oldestID)
		}
	}
	t.pendingPortalIPs[client.ID] = pendingPortalIP{
		ips:      slices.Clone(client.AllowedIPs),
		deadline: now.Add(pendingPortalIPTTL),
	}
}

// pendingPortalIPsForLocked decides one snapshot record's
// address list against a pending portal registration
// (round 82). Caller holds portalIPMu. The panel's stale
// guard is untouched: this only stops the node undoing its
// own confirmed registration locally before the panel has
// had a report it is allowed to accept.
func (t *tenantRuntime) pendingPortalIPsForLocked(rc RemoteClient, snapshotIPs []string, claimed map[string]string, now time.Time) []string {
	p, ok := t.pendingPortalIPs[rc.ID]
	if !ok {
		return snapshotIPs
	}
	if !now.Before(p.deadline) {
		delete(t.pendingPortalIPs, rc.ID)
		return snapshotIPs
	}
	// A snapshot that disables or expires the account is a
	// deliberate panel-side state, not a stale address
	// list: the pending bind dies with it instead of being
	// reported back onto a suspended account.
	if !rc.IsEnabled() || (rc.ExpiresAt > 0 &&
		now.After(time.Unix(int64(rc.ExpiresAt), 0))) {
		delete(t.pendingPortalIPs, rc.ID)
		return snapshotIPs
	}
	ips := p.ips
	// The snapshot's cap governs now: if the panel lowered
	// it after the registration, keep the newest addresses
	// (registration appends, so the tail) within the cap.
	if rc.MaxClients > 0 && len(ips) > rc.MaxClients {
		ips = ips[len(ips)-rc.MaxClients:]
	}
	if len(ips) > maxIPsPerClient {
		ips = ips[len(ips)-maxIPsPerClient:]
	}
	kept := make([]string, 0, len(ips))
	for _, ip := range ips {
		if owner, taken := claimed[ip]; taken && owner != rc.ID {
			continue
		}
		kept = append(kept, ip)
	}
	if len(kept) == 0 {
		// Every pending address now belongs to another
		// live account on the panel: nothing left to
		// defend, and keeping any of it would fence the
		// other account off as ambiguous.
		delete(t.pendingPortalIPs, rc.ID)
		return snapshotIPs
	}
	if sameIPSet(kept, snapshotIPs) {
		// The panel echoed the registration: it is the
		// panel's own state now, no defence needed.
		delete(t.pendingPortalIPs, rc.ID)
		return snapshotIPs
	}
	if len(kept) != len(p.ips) {
		p.ips = slices.Clone(kept)
		t.pendingPortalIPs[rc.ID] = p
	}
	return kept
}

// sameIPSet reports whether two address lists hold the
// same addresses, order aside (the panel may echo them in
// its own order).
func sameIPSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, ip := range a {
		counts[ip]++
	}
	for _, ip := range b {
		if counts[ip] == 0 {
			return false
		}
		counts[ip]--
	}
	return true
}

// noteRegisteredIP folds a portal IP registration into the
// routing snapshot (round 11): routing no longer reads the
// live client index, so a just-bound address must appear in
// the snapshot or DNS from it would refuse until the next
// panel snapshot. The ambiguous-IP fence still applies.
// Round 82: it also records the pending registration that
// syncClients re-applies until the panel echoes it.
func (t *tenantRuntime) noteRegisteredIP(client *database.Client) {
	t.portalIPMu.Lock()
	defer t.portalIPMu.Unlock()
	t.noteRegisteredIPLocked(client)
}

// noteRegisteredIPLocked is noteRegisteredIP for a caller
// already holding portalIPMu (the portal handler, across
// RegisterIP itself).
func (t *tenantRuntime) noteRegisteredIPLocked(client *database.Client) {
	t.recordPendingPortalIPLocked(client, time.Now())
	if client == nil {
		return
	}
	t.updateState(func(st *tenantState) {
		next := make(map[string]*database.Client, len(st.clientsByIP)+len(client.AllowedIPs))
		// Round 66: prune this client's stale IPs first; the
		// old map only ever grew, so a cap=1 user who moved
		// left the old IP candidate here (ambiguous refuse
		// for its next holder, free service meanwhile).
		keep := make(map[string]bool, len(client.AllowedIPs))
		for _, ip := range client.AllowedIPs {
			keep[ip] = true
		}
		for ip, c := range st.clientsByIP {
			if c.ID == client.ID && !keep[ip] {
				continue
			}
			next[ip] = c
		}
		cp := *client
		cp.AllowedIPs = slices.Clone(client.AllowedIPs)
		cp.CustomPolicies = slices.Clone(client.CustomPolicies)
		now := time.Now()
		live := cp.Enabled && (cp.ExpiresAt.IsZero() || !now.After(cp.ExpiresAt))
		for _, ip := range cp.AllowedIPs {
			if ip == "" {
				continue
			}
			if prev, seen := next[ip]; seen && prev.ID != cp.ID {
				prevLive := prev.Enabled && (prev.ExpiresAt.IsZero() || !now.After(prev.ExpiresAt))
				if live && !prevLive {
					// Round 63: recycled CGNAT address; the
					// dead holder yields to the live one.
				} else if live && prevLive {
					delete(next, ip) // ambiguous: refuse, never guess
					continue
				} else {
					continue // dead newcomer never evicts anyone
				}
			}
			c := cp
			next[ip] = &c
		}
		st.clientsByIP = next
	})
}

// registeredClientInState looks ip up in one snapshot's
// routing map, applying the same enabled/expiry rules as the
// live index (an account that expired since publish stops
// resolving now, not at the next snapshot).
func registeredClientInState(st *tenantState, ip string) *database.Client {
	c := st.clientsByIP[ip]
	if c == nil || !c.Enabled {
		return nil
	}
	if !c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt) {
		return nil
	}
	return c
}

// compileRegisteredNets parses the (already normalised) registered
// IP/CIDR list into networks; a bare IP becomes its host route.
func compileRegisteredNets(list []string) []*net.IPNet {
	if len(list) == 0 {
		return nil
	}
	nets := make([]*net.IPNet, 0, len(list))
	for _, entry := range list {
		if _, network, err := net.ParseCIDR(entry); err == nil {
			nets = append(nets, network)
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			continue
		}
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return nets
}

// registeredIPMatches reports whether ip is in this snapshot's
// node-level registered IP/CIDR list. Pure membership: enabled /
// expiry / cap are the caller's servable() decision, so a disabled
// tenant still claims its registered addresses in routing (and
// refuses them) instead of leaking them to another tenant's
// allow_all/default.
func (st *tenantState) registeredIPMatches(ip string) bool {
	if st == nil || len(st.registeredNets) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range st.registeredNets {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// registeredIPClientID prefixes the synthetic account a registered
// IP is authorized as. The "/" can never appear in a real client
// id (clientIDPattern), so it cannot collide with a subscriber.
const registeredIPClientID = "registered-ip/"

// syntheticRegisteredClient is the account a node-level registered
// IP is served as: this tenant's gaming plan, no quota, no portal
// credential. It is never stored, counted or reported as a client.
func (t *tenantRuntime) syntheticRegisteredClient(st *tenantState, ip string) *database.Client {
	name := st.remote.Name
	if name == "" {
		name = t.originalID()
	}
	plan := "gaming"
	if len(st.remote.AllowedPlans) > 0 {
		plan = st.remote.AllowedPlans[0]
	}
	return &database.Client{
		ID:          registeredIPClientID + t.originalID(),
		Name:        name,
		AllowedIPs:  []string{ip},
		ProfilePlan: plan,
		Enabled:     true,
	}
}

// tenantAccess is the DNS/SNI access table of one tenant: real
// subscriber accounts first (their quota/profile govern), then the
// node-level registered IP/CIDR list of THIS tenant. It delegates
// quota/metering to the client service; synthetic registered-IP
// traffic is metered only at tenant level (OnTraffic), never
// against a stored account.
type tenantAccess struct{ t *tenantRuntime }

func (a tenantAccess) IsIPAllowed(ip string) (*database.Client, bool) {
	if c, ok := a.t.clients.IsIPAllowed(ip); ok && c != nil {
		return c, true
	} else if st := a.t.loadState(); st.enabled &&
		!(st.remote.ExpiresAt > 0 && time.Now().Unix() >= int64(st.remote.ExpiresAt)) &&
		st.registeredIPMatches(ip) {
		return a.t.syntheticRegisteredClient(st, ip), true
	} else {
		return c, ok
	}
}

func (a tenantAccess) IsAllowAll() bool { return a.t.clients.IsAllowAll() }

func (a tenantAccess) QuotaExceeded(c *database.Client) bool {
	// Round 68: tenant cap degrades like client quota.
	return a.t.capExceeded() || a.t.clients.QuotaExceeded(c)
}

func (a tenantAccess) AddTraffic(clientID string, n uint64) {
	if strings.HasPrefix(clientID, registeredIPClientID) {
		return
	}
	a.t.clients.AddTraffic(clientID, n)
}

// Deleted-tenant directory GC (round 8). A tenant removed from
// the panel snapshot keeps its on-disk directory (database,
// master key, usage ledger) so a re-added tenant reopens over
// its previous data -- but nothing ever collected it, so every
// deleted logical node leaked disk forever. Now: the first
// sweep that sees an orphan stamps .deleted-at (the grace
// clock; orphans from before this feature start their grace
// at discovery, never retroactively), directories are removed
// after a 30-day grace, and the total orphaned size is capped
// (oldest first) so a churn of deleted tenants cannot fill the
// disk inside the grace window. Every sweep is reported in
// status.json (tenant_gc).
const (
	tenantDeletedMarker = ".deleted-at"
	tenantGCGrace       = 30 * 24 * time.Hour
)

// tenantGCCapBytes caps total orphaned tenant data (var for tests).
var tenantGCCapBytes int64 = 512 << 20

type orphanTenantDir struct {
	path      string
	deletedAt time.Time
	size      int64
}

func tenantDirSize(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// tenantGCInterval throttles sweeps (round 11): the sweep
// used to run under agent.mu on EVERY heartbeat (same-
// snapshot applies included), walking every orphan directory
// and RemoveAll-ing under the lock that heartbeat/status
// handling needs. Orphans have a 30-day grace; an hourly
// sweep is plenty. Var for tests.
var tenantGCInterval = time.Hour

type gcConnPlan struct {
	conn *panelConnection
	base string
	live map[string]bool
}

// gcDeletedTenants runs one sweep WITHOUT holding agent.mu
// across filesystem work (round 11): plan (live sets) under
// mu, walk/stamp/remove outside it, report recorded under
// mu. Mutations of an orphan directory (marker stamp,
// RemoveAll) hold a per-directory claim checked against
// live/staging tenants under mu, so a tenant another panel
// is concurrently creating or re-adding is never stamped or
// deleted under its apply (round 11 apply/GC race).
func (a *Agent) gcDeletedTenants(now time.Time) TenantGCStatus {
	a.gcMu.Lock()
	defer a.gcMu.Unlock()
	a.mu.Lock()
	if !a.gcLastRun.IsZero() && now.Sub(a.gcLastRun) < tenantGCInterval {
		report := a.tenantGC
		a.mu.Unlock()
		return report
	}
	a.gcLastRun = now
	var plans []gcConnPlan
	for _, conn := range a.connections {
		if conn == nil || conn.cfg == nil || !conn.hasApplied {
			continue
		}
		live := map[string]bool{}
		for _, tenant := range a.tenants {
			if tenant.conn == conn {
				live[tenant.tenantID] = true
			}
		}
		plans = append(plans, gcConnPlan{
			conn: conn,
			base: filepath.Join(conn.cfg.DataDir, "tenants"),
			live: live,
		})
	}
	a.mu.Unlock()

	report := TenantGCStatus{
		CapBytes:  tenantGCCapBytes,
		GraceDays: int(tenantGCGrace / (24 * time.Hour)),
		LastRunAt: now.Unix(),
	}
	type orphanRef struct {
		orphanTenantDir
		conn *panelConnection
		name string
	}
	var orphans []orphanRef
	for _, plan := range plans {
		entries, err := os.ReadDir(plan.base)
		if err != nil {
			if !os.IsNotExist(err) {
				report.LastError = err.Error()
			}
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 ||
				!tenantIDPattern.MatchString(name) ||
				name == "." || name == ".." {
				continue
			}
			dir := filepath.Join(plan.base, name)
			if plan.live[name] {
				_ = os.Remove(filepath.Join(dir, tenantDeletedMarker))
				continue
			}
			marker := filepath.Join(dir, tenantDeletedMarker)
			deletedAt := time.Time{}
			if raw, err := readStateFileBounded(marker, 64); err == nil {
				if sec, err := strconv.ParseInt(
					strings.TrimSpace(string(raw)), 10, 64); err == nil && sec > 0 {
					deletedAt = time.Unix(sec, 0)
				}
			}
			if deletedAt.IsZero() || deletedAt.After(now) {
				// Stamp only under claim: the tenant may
				// have been re-added (live or staging)
				// since the plan was made.
				if !a.claimOrphanDir(plan.conn, name, dir) {
					continue
				}
				deletedAt = now
				if err := writeFileAtomic(marker,
					[]byte(strconv.FormatInt(now.Unix(), 10)+"\n"),
					0o600); err != nil {
					report.LastError = err.Error()
				}
				a.releaseOrphanDir(dir)
			}
			orphans = append(orphans, orphanRef{
				orphanTenantDir: orphanTenantDir{
					path: dir, deletedAt: deletedAt,
					size: tenantDirSize(dir)},
				conn: plan.conn, name: name})
		}
	}
	sort.Slice(orphans, func(i, j int) bool {
		return orphans[i].deletedAt.Before(orphans[j].deletedAt)
	})
	var total int64
	for _, orphan := range orphans {
		total += orphan.size
	}
	for _, orphan := range orphans {
		expired := now.Sub(orphan.deletedAt) >= tenantGCGrace
		overCap := total > tenantGCCapBytes
		if !expired && !overCap {
			report.OrphanedDirs++
			report.OrphanedBytes += orphan.size
			continue
		}
		if !a.claimOrphanDir(orphan.conn, orphan.name, orphan.path) {
			// Became live/staging since the plan: not an
			// orphan anymore, never delete under an apply.
			total -= orphan.size
			continue
		}
		err := os.RemoveAll(orphan.path)
		a.releaseOrphanDir(orphan.path)
		if err != nil {
			report.LastError = err.Error()
			report.OrphanedDirs++
			report.OrphanedBytes += orphan.size
			continue
		}
		total -= orphan.size
		report.DeletedDirs++
		report.DeletedBytes += orphan.size
		log.Printf("[Node] tenant GC: removed deleted tenant directory %s (%d bytes, deleted %s)",
			orphan.path, orphan.size,
			orphan.deletedAt.Format(time.RFC3339))
	}
	a.mu.Lock()
	a.tenantGC = report
	a.mu.Unlock()
	return report
}

// claimOrphanDir reserves dir for a GC mutation if the tenant
// is still neither live nor being staged by an apply.
func (a *Agent) claimOrphanDir(conn *panelConnection, tenantID, dir string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stagingTenants[dir] > 0 || a.gcClaimed[dir] {
		return false
	}
	for _, tenant := range a.tenants {
		if tenant.conn == conn && tenant.tenantID == tenantID {
			return false
		}
	}
	if a.gcClaimed == nil {
		a.gcClaimed = map[string]bool{}
	}
	a.gcClaimed[dir] = true
	return true
}

func (a *Agent) releaseOrphanDir(dir string) {
	a.mu.Lock()
	delete(a.gcClaimed, dir)
	if a.gcCond != nil {
		a.gcCond.Broadcast()
	}
	a.mu.Unlock()
}

// markStagingTenant records that an apply is about to create
// (or reopen) this tenant directory, waiting out any GC
// claim on it first. The caller unmarks after the tenant is
// registered in a.tenants (or creation failed).
func (a *Agent) markStagingTenant(dir string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.gcCond == nil {
		a.gcCond = sync.NewCond(&a.mu)
	}
	for a.gcClaimed[dir] {
		a.gcCond.Wait()
	}
	if a.stagingTenants == nil {
		a.stagingTenants = map[string]int{}
	}
	a.stagingTenants[dir]++
}

func (a *Agent) unmarkStagingTenant(dir string) {
	a.mu.Lock()
	if a.stagingTenants[dir] <= 1 {
		delete(a.stagingTenants, dir)
	} else {
		a.stagingTenants[dir]--
	}
	a.mu.Unlock()
}
