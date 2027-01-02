package nodeagent

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/proxy"
	"whiteprivatedns/internal/database"
)

// routingTable is the immutable snapshot of logical tenants behind the
// shared entry point. Config application builds a new table and swaps it
// atomically; in-flight queries/connections finish on the tenant they
// started with.
type routingTable struct {
	// tenants is keyed by the internal tenant key, namespaced by
	// panel connection on a multi-panel gateway ("alpha/<id>"), and
	// merges the tenants of every panel connection. order is the
	// deterministic iteration order. defaultTenantIDs holds each
	// panel's default tenant (internal keys) for unknown addresses.
	tenants          map[string]*tenantRuntime
	order            []string
	defaultTenantIDs []string
	// byIP indexes registered source addresses to the tenant
	// keys that may own them (round 12), built at table
	// rebuild from each tenant's clientsByIP snapshot.
	// route() verifies every candidate against the tenant's
	// CURRENT state, so a stale entry can only cost a lookup,
	// never misroute; a missing entry is the dangerous
	// direction, so every path that registers an address
	// outside a config apply (portal IP binding) rebuilds
	// the table. nil = index not built (hand-built tables in
	// tests): route falls back to scanning order.
	byIP map[string][]string
	// allowAllIDs precomputes the allow_all tenants so the
	// unknown-address path does not scan every tenant either.
	// nil = not built (scan fallback); empty = built, none.
	allowAllIDs []string
	// registeredIDs precomputes tenants carrying a node-level
	// registered IP/CIDR list: a CIDR match cannot be indexed by
	// exact address, so route() examines these tenants (each
	// verified against its current snapshot) in addition to the
	// byIP candidates. nil with a built byIP = none.
	registeredIDs []string
	// orderPos is each key's index in order, for merging the
	// byIP and registeredIDs candidate lists deterministically.
	orderPos map[string]int
}

// sharedIPWarnings describes every source address claimed by
// more than one tenant in the routing index (round 84).
// Within one panel snapshot, normalize already warns; tenants
// arriving from different panels never meet there, so a shared
// CGNAT address silently routed to the first tenant (route(),
// round 67) with nothing in the node log for the operator to
// find. Deterministic order; the caller dedups by signature so
// a standing overlap warns once, not per rebuild.
func sharedIPWarnings(byIP map[string][]string) []string {
	var ips []string
	for ip, keys := range byIP {
		if len(keys) > 1 {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		keys := append([]string(nil), byIP[ip]...)
		sort.Strings(keys)
		out = append(out, "allowed_ip "+ip+" claimed by tenants "+
			strings.Join(keys, ", ")+
			"; shared/CGNAT address: where both would proxy/block a name, "+
			"the first tenant in table order serves it and the later "+
			"tenant's subscriber gets that tenant's rules/quota — "+
			"re-register one of them from a different address if that is wrong")
	}
	return out
}

// globalRateLimiter is a token bucket bounding aggregate
// query rate before routing (round 12). Per-tenant per-source
// limits live inside tenant handlers, i.e. AFTER route(): an
// unknown-source UDP flood paid the full routing scan (every
// tenant, twice) plus a REFUSED write per packet with no cap
// at all. The pre-route ceiling is generous -- far above the
// 4096 global in-flight budget's sustainable rate for cached
// answers on a node this size -- so legitimate aggregate
// traffic does not feel it; it exists to bound flood CPU and
// response amplification. Excess is dropped silently (no
// REFUSED write to a possibly spoofed source).
type globalRateLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64 // tokens per second
	burst  float64
}

func newGlobalRateLimiter(rate, burst float64) *globalRateLimiter {
	return &globalRateLimiter{tokens: burst, last: time.Now(),
		rate: rate, burst: burst}
}

func (l *globalRateLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// Pre-route and refused-response ceilings (vars for tests).
// Round 86: two pre-route tiers. Registered sources keep the
// full historical budget in their own reserved bucket;
// unknown sources draw from a separate, smaller bucket, so
// an unknown-source flood can no longer drain the budget
// paying subscribers route through (one shared bucket meant
// a spoofed-source flood silently dropped legitimate game
// DNS/relay admissions at the same ceiling).
var (
	preRouteQPS          = 16384.0
	preRouteBurst        = 8192.0
	preRouteUnknownQPS   = 4096.0
	preRouteUnknownBurst = 2048.0
	refusedQPS           = 1024.0
	refusedBurst         = 512.0
)

// allowPreRoute is the unknown-source tier (callers with no
// source address at hand).
func (a *Agent) allowPreRoute() bool { return a.allowPreRouteFor("") }

// allowPreRouteFor reports whether one more query/connection
// from clientIP may enter routing. The registered check is
// the cheap byIP/registered-list index lookup — no full
// route() scan — done BEFORE the bucket draw, so a flood
// still costs one map hit. The limiters are created lazily
// so hand-built agents in tests work too. A spoofed packet
// claiming a registered address draws the registered
// bucket, but that bucket's ceiling is the old global one,
// so the worst case is no worse than the single bucket was;
// the tenant per-source limiter still applies after route.
func (a *Agent) allowPreRouteFor(clientIP string) bool {
	registered := clientIP != "" && a.table.Load().isRegisteredSource(clientIP)
	slot := &a.preRouteUnknownLimiter
	rate, burst := preRouteUnknownQPS, preRouteUnknownBurst
	if registered {
		slot = &a.preRouteLimiter
		rate, burst = preRouteQPS, preRouteBurst
	}
	l := slot.Load()
	if l == nil {
		fresh := newGlobalRateLimiter(rate, burst)
		if slot.CompareAndSwap(nil, fresh) {
			l = fresh
		} else {
			l = slot.Load()
		}
	}
	if l.allow(time.Now()) {
		return true
	}
	a.droppedPreRoute.Add(1)
	return false
}

// isRegisteredSource is the cheap pre-route membership test:
// the byIP index (subscriber addresses) plus the tenants
// carrying a node-level registered IP/CIDR list, each
// verified against its current snapshot. Hand-built tables
// without the index fall back to scanning tenant snapshots.
// It only picks a rate-limit bucket — route() still makes
// the real admission decision — so a stale index entry can
// at worst lend a source the registered bucket briefly.
func (rt *routingTable) isRegisteredSource(ip string) bool {
	if rt == nil || ip == "" {
		return false
	}
	if rt.byIP != nil {
		if len(rt.byIP[ip]) > 0 {
			return true
		}
		for _, id := range rt.registeredIDs {
			if t := rt.tenants[id]; t != nil && t.loadState().registeredIPMatches(ip) {
				return true
			}
		}
		return false
	}
	for _, id := range rt.order {
		t := rt.tenants[id]
		if t == nil {
			continue
		}
		st := t.loadState()
		if registeredClientInState(st, ip) != nil || st.registeredIPMatches(ip) {
			return true
		}
	}
	return false
}

// allowRefused bounds REFUSED answers to unknown/disabled/
// ambiguous sources: even with the IP index, answering every
// spoofed packet is amplification and CPU for nobody.
func (a *Agent) allowRefused() bool {
	l := a.refusedLimiter.Load()
	if l == nil {
		fresh := newGlobalRateLimiter(refusedQPS, refusedBurst)
		if a.refusedLimiter.CompareAndSwap(nil, fresh) {
			l = fresh
		} else {
			l = a.refusedLimiter.Load()
		}
	}
	return l.allow(time.Now())
}

func (rt *routingTable) anyEnabled() bool {
	if rt == nil {
		return false
	}
	for _, t := range rt.tenants {
		if t.servable() {
			return true
		}
	}
	return false
}

// anyListenerWanted reports whether the shared listeners must
// stay up (round 68): a tenant that is enabled behind an open
// panel gate keeps DNS/portal answering REFUSED/status even
// when expired or over its traffic cap, instead of the whole
// device timing out on an empty Secondary. Disabling the
// node or closing the panel gate still frees the ports.
func (rt *routingTable) anyListenerWanted() bool {
	if rt == nil {
		return false
	}
	for _, t := range rt.tenants {
		if t.conn != nil && !t.conn.gateOpen() {
			continue
		}
		if t.loadState().enabled {
			return true
		}
	}
	return false
}

type routeOutcome int

const (
	routeOK routeOutcome = iota
	routeUnknown
	routeDisabled
	routeAmbiguous
)

// route picks the tenant for one source IP + destination domain.
//
//   - An address registered under exactly one enabled tenant goes there.
//   - Registered under several (shared/CGNAT address sold by two logical
//     nodes): the destination disambiguates — the unique tenant whose
//     plan/profile would proxy or block that domain wins, including
//     through its CNAME chain when no tenant is strong on the name
//     itself (round 87). When several
//     would (round 67), refusing both killed two paying subscribers, so
//     the first holder in deterministic table order with quota left
//     serves it and the later tenant's subscriber gets that tenant's
//     rules/quota; rebuildRoutingTableLocked logs a WARNING naming the
//     shared address and tenants (round 84) so this is never silent.
//     When no tenant would proxy/block it, every candidate would answer
//     the same direct upstream result, so the first candidate serves it
//     — otherwise a shared address could not resolve ordinary direct
//     names at all.
//   - Registered only under disabled tenants: refused as disabled; it
//     never falls through to another tenant's allow_all/default.
//   - A node-level registered IP/CIDR (logical-node list) routes to
//     its tenant only when NO tenant holds a real subscriber
//     account for the address: existing subscriber routing is
//     untouched, and a broad CIDR can neither steal nor ambiguously
//     block another tenant's subscriber. Several registered-IP
//     tenants disambiguate exactly like shared subscriber addresses.
//   - Registered nowhere: the configured default tenant, else a single
//     enabled allow_all tenant, else refused. Several allow_all tenants
//     with no default is ambiguous by construction and refuses.
//
// route decides from each tenant's atomic state snapshot
// (round 11): no publish lock is taken for any tenant, so a
// publish in progress -- or a writer queued on one tenant --
// never stalls routing for the others. The returned state
// is the exact snapshot the decision was made from; callers
// serve through its handler/matcher.
// mergeCandidateIDs unions two candidate lists (both in table
// order) preserving that order, without duplicates.
func mergeCandidateIDs(a, b []string, pos map[string]int) []string {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, id := range append(append([]string{}, a...), b...) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if pos != nil {
		sort.Slice(out, func(i, j int) bool { return pos[out[i]] < pos[out[j]] })
	}
	return out
}

func (rt *routingTable) route(ip, domain string) (*tenantRuntime, *tenantState, routeOutcome) {
	if rt == nil {
		return nil, nil, routeUnknown
	}
	type candidate struct {
		tenant *tenantRuntime
		state  *tenantState
		client *database.Client
	}
	var enabled, disabled []candidate
	var regEnabled, regDisabled []candidate
	// IP index first (round 12): only tenants that may own
	// this address are examined, each verified against its
	// current snapshot. Unknown addresses touch no tenant
	// beyond the (usually empty) registered-IP list.
	candidateIDs := rt.order
	if rt.byIP != nil {
		candidateIDs = mergeCandidateIDs(rt.byIP[ip], rt.registeredIDs, rt.orderPos)
	}
	for _, id := range candidateIDs {
		t := rt.tenants[id]
		if t == nil {
			continue
		}
		st := t.loadState()
		if c := registeredClientInState(st, ip); c != nil {
			if t.servableState(st) {
				enabled = append(enabled, candidate{t, st, c})
			} else {
				disabled = append(disabled, candidate{t, st, c})
			}
			continue
		}
		if st.registeredIPMatches(ip) {
			c := t.syntheticRegisteredClient(st, ip)
			if t.servableState(st) {
				regEnabled = append(regEnabled, candidate{t, st, c})
			} else {
				regDisabled = append(regDisabled, candidate{t, st, c})
			}
		}
	}
	// Subscriber tier wins whole: registered-IP candidates are
	// considered only when no tenant holds the address as a
	// subscriber (enabled or disabled).
	if len(enabled) == 0 && len(disabled) == 0 {
		enabled, disabled = regEnabled, regDisabled
	}
	switch {
	case len(enabled) == 1:
		return enabled[0].tenant, enabled[0].state, routeOK
	case len(enabled) > 1:
		var strong []candidate
		for _, cand := range enabled {
			action, _ := cand.state.matcher.MatchForClientProfile(domain, cand.client.ProfilePlan, cand.client.CustomPolicies)
			if action == matcher.ActionProxy || action == matcher.ActionBlock {
				strong = append(strong, cand)
			}
		}
		if len(strong) == 0 && domain != "" {
			// Round 87: no candidate is strong on the
			// presented name itself, but the name may
			// chain (CNAME) into a name only ONE
			// candidate proxies/blocks -- DNS truncates
			// the chain there and steers the client to
			// the node, and the relay then presents the
			// ORIGINAL name. Judging only that name
			// picked the first candidate with quota, so
			// the shared/CGNAT subscriber was served
			// (and billed) under the wrong tenant
			// whenever the proxy verdict lived in the
			// chain. Walk each candidate's chain in
			// order: the first decisive hop decides,
			// exactly as relay admission judges it -- a
			// vetoed name/hop (block is decisive-strong
			// here, forced-direct/downloads is
			// decisive-not-strong) stops the walk. A
			// chain lookup error proves nothing and
			// leaves the candidate not strong; the
			// fallback below still serves the name.
			for _, cand := range enabled {
				if chainStrong(cand.state, cand.client, domain) {
					strong = append(strong, cand)
				}
			}
		}
		if len(strong) == 1 {
			return strong[0].tenant, strong[0].state, routeOK
		}
		if len(strong) > 1 {
			// Round 67: cross-panel shared CGNAT address.
			// Refusing both killed two paying subscribers;
			// the first holder (table order) keeps service
			// and the later bind is the quarantined one.
			// Round 70: unless that holder is quota-exhausted
			// (client or tenant cap) and a later holder is
			// not -- then the exhausted holder's refusal was
			// killing the paying second subscriber too.
			for _, cand := range strong {
				if !(tenantAccess{cand.tenant}).QuotaExceeded(cand.client) {
					return cand.tenant, cand.state, routeOK
				}
			}
			return strong[0].tenant, strong[0].state, routeOK
		}
		for _, cand := range enabled {
			if !(tenantAccess{cand.tenant}).QuotaExceeded(cand.client) {
				return cand.tenant, cand.state, routeOK
			}
		}
		return enabled[0].tenant, enabled[0].state, routeOK // handler/proxy will refuse on quota
	case len(disabled) > 0:
		return nil, nil, routeDisabled
	}
	// Unknown address. Each panel may name a default tenant; with
	// several panels' defaults servable at once there is no safe
	// guess about which customer an unknown address belongs to, so
	// it refuses as ambiguous instead of leaking into one of them.
	if len(rt.defaultTenantIDs) > 0 {
		var defaults []candidate
		for _, id := range rt.defaultTenantIDs {
			if t, ok := rt.tenants[id]; ok {
				if st := t.loadState(); t.servableState(st) {
					defaults = append(defaults, candidate{tenant: t, state: st})
				}
			}
		}
		if len(defaults) == 1 {
			return defaults[0].tenant, defaults[0].state, routeOK
		}
		if len(defaults) > 1 {
			return nil, nil, routeAmbiguous
		}
		return nil, nil, routeUnknown
	}
	var allowAll []candidate
	allowAllIDs := rt.order
	if rt.allowAllIDs != nil {
		allowAllIDs = rt.allowAllIDs
	}
	for _, id := range allowAllIDs {
		t := rt.tenants[id]
		if t == nil {
			continue
		}
		st := t.loadState()
		if t.servableState(st) && st.remote.AllowAll {
			allowAll = append(allowAll, candidate{tenant: t, state: st})
		}
	}
	if len(allowAll) == 1 {
		return allowAll[0].tenant, allowAll[0].state, routeOK
	}
	if len(allowAll) > 1 {
		return nil, nil, routeAmbiguous
	}
	return nil, nil, routeUnknown
}

// chainStrong reports whether domain's CNAME chain makes
// this candidate strong for routing (round 87): walking
// the chain in order under this client's verdicts, the
// first decisive hop wins -- proxy or block is strong, a
// forced-direct/downloads veto hop is decisively not (DNS
// served that leg its real address; this tenant does not
// steer it to the node). The presented name's own veto
// likewise disqualifies the chain, mirroring relay
// admission. The chain resolves through the tenant's own
// pool (60s cached there), so the shared-address path
// pays at most one cached lookup per candidate; a lookup
// error or a missing pool is simply not strong.
func chainStrong(state *tenantState, client *database.Client, domain string) bool {
	if state == nil || state.matcher == nil || state.pool == nil {
		return false
	}
	verdict := func(name string) (matcher.Action, string) {
		return state.matcher.MatchForClientProfile(name, client.ProfilePlan, client.CustomPolicies)
	}
	if action, rule := verdict(domain); matcher.RelayAdmissionVeto(action, rule) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	chain, err := state.pool.LookupCNAMEChain(ctx, domain)
	cancel()
	if err != nil && len(chain) == 0 {
		return false
	}
	for _, hop := range chain {
		action, rule := verdict(hop)
		switch {
		case action == matcher.ActionProxy || action == matcher.ActionBlock:
			return true
		case matcher.RelayAdmissionVeto(action, rule):
			return false
		}
	}
	return false
}

// gatewayDNSHandler is the single DNS entry point (53 UDP/TCP, plus DoT
// when configured) dispatching to tenant handlers.
type gatewayDNSHandler struct {
	agent *Agent
}

func (g *gatewayDNSHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	g.serve(w, r, "")
}

func (g *gatewayDNSHandler) ServeWithProto(proto string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		g.serve(w, r, proto)
	})
}

func (g *gatewayDNSHandler) serve(w dns.ResponseWriter, r *dns.Msg, proto string) {
	clientIP, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	if clientIP == "" {
		clientIP = w.RemoteAddr().String()
	}
	// Global ceiling BEFORE routing (round 12): excess flood
	// packets are dropped silently, no route scan and no
	// REFUSED write to a possibly spoofed source. Round 86:
	// registered sources draw their reserved bucket.
	if !g.agent.allowPreRouteFor(clientIP) {
		g.agent.refusedDNS.Add(1)
		return
	}
	// Plain path activity, unsampled: proto "" is plain
	// UDP/TCP 53 (DoT arrives tagged). The network names the
	// leg. Recorded before routing so a refused unknown
	// source is visible with its exact IP — the diagnosis
	// "registered IP != query source IP" depends on it.
	plainProto := ""
	if proto == "" {
		switch w.RemoteAddr().Network() {
		case "udp", "udp4", "udp6":
			plainProto = "UDP"
		case "tcp", "tcp4", "tcp6":
			plainProto = "TCP"
		}
	}
	if plainProto != "" {
		g.agent.plainActivity.RecordQuery(clientIP, plainProto, time.Now())
	}
	domain := ""
	if r != nil && len(r.Question) == 1 {
		domain = strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
	}
	tenant, state, outcome := g.agent.table.Load().route(clientIP, domain)
	if outcome != routeOK || tenant == nil {
		g.agent.refusedDNS.Add(1)
		if plainProto != "" {
			g.agent.plainActivity.RecordRefused(clientIP, plainProto, time.Now())
		}
		if !g.agent.allowRefused() {
			return
		}
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		// Same header contract as a tenant handler's refusal
		// (RA + mirrored OPT + Prohibited EDE): an unregistered
		// source must learn WHY, and a RA=0/OPT-less REFUSED
		// reads as a broken non-recursive server, not as
		// "register your IP".
		coredns.AttachProhibitedEDE(resp, r)
		_ = w.WriteMsg(coredns.NormalizeReply(resp, r))
		return
	}
	h := state.handler
	if proto != "" {
		h.ServeWithProto(proto).ServeDNS(w, r)
		return
	}
	h.ServeDNS(w, r)
}

// processQuery is the DoH path: same routing, tenant handler directly.
func (g *gatewayDNSHandler) processQuery(r *dns.Msg, clientIP string) *dns.Msg {
	if !g.agent.allowPreRouteFor(clientIP) {
		g.agent.refusedDNS.Add(1)
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		return coredns.NormalizeReply(resp, r)
	}
	domain := ""
	if r != nil && len(r.Question) == 1 {
		domain = strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
	}
	tenant, state, outcome := g.agent.table.Load().route(clientIP, domain)
	if outcome != routeOK || tenant == nil {
		g.agent.refusedDNS.Add(1)
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		coredns.AttachProhibitedEDE(resp, r)
		return coredns.NormalizeReply(resp, r)
	}
	return state.handler.ProcessQuery(r, clientIP, "DoH")
}

// dohHandler serves RFC 8484 wire-format DoH on the optional TLS
// listener. No device links or bearer tokens: routing and access are by
// registered source IP, exactly like plain DNS. The peer address is used
// as-is; forwarding headers are never trusted here.
type dohHandler struct {
	gateway *gatewayDNSHandler
}

// corsOriginAllowed reflects an Origin only when it is this
// node's own portal hostname over HTTPS. A wildcard would let any
// website use this resolver through its visitors' browsers; the
// portal origin is the one browser surface that may test DoH.
func (h *dohHandler) corsOriginAllowed(origin string) bool {
	if origin == "" || h.gateway == nil || h.gateway.agent == nil {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return false
	}
	return h.gateway.agent.isPortalHostname(strings.ToLower(u.Hostname()))
}

func (h *dohHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Restricted, rate-limited CORS for the node's own portal
	// origin only (see corsOriginAllowed). Preflight spends the
	// same pre-route budget as a query, so it cannot be used as
	// a free amplification/reflection surface.
	if origin := r.Header.Get("Origin"); origin != "" && h.corsOriginAllowed(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			optIP, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !h.gateway.agent.allowPreRouteFor(optIP) {
				http.Error(w, "Too many requests", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else if r.Method == http.MethodOptions {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/sub/") || strings.HasPrefix(r.URL.Path, "/api/sub/") ||
		strings.HasPrefix(r.URL.Path, "/ip/") {
		h.gateway.agent.portal().ServeHTTP(w, r)
		return
	}
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	var raw []byte
	switch r.Method {
	case http.MethodGet:
		param := r.URL.Query().Get("dns")
		if param == "" {
			http.Error(w, "Missing 'dns' query parameter", http.StatusBadRequest)
			return
		}
		decoded, err := base64.RawURLEncoding.DecodeString(param)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(param)
		}
		if err != nil {
			http.Error(w, "Invalid base64 payload", http.StatusBadRequest)
			return
		}
		raw = decoded
	case http.MethodPost:
		// Round 21: bound the body read; a drip-fed body held a
		// slot of the 512-connection HTTPS cap forever.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusBadRequest)
			return
		}
		raw = body
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	reqMsg := new(dns.Msg)
	if err := reqMsg.Unpack(raw); err != nil {
		http.Error(w, "Invalid DNS wire format", http.StatusBadRequest)
		return
	}
	clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if clientIP == "" {
		clientIP = r.RemoteAddr
	}
	resp := h.gateway.processQuery(reqMsg, clientIP)
	if resp == nil {
		http.Error(w, "DNS query failed", http.StatusInternalServerError)
		return
	}
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, "DNS response encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(packed)
}

// Route implements proxy.Router for the shared SNI/HTTP entry point.
func (a *Agent) Route(clientIP, hostname string, isTLS bool, listenPort int) (*proxy.Route, bool) {
	return a.route(clientIP, hostname, isTLS, listenPort, true, false)
}

// RevalidateRoute re-runs admission for an established relay
// without consuming the pre-route budget: a flood draining that
// budget must refuse NEW work, never sever healthy relays
// (round 52). Round 77: it also fail-opens the CNAME-chain
// check (see chainProxied) -- an upstream hiccup during the
// 30s sever sweep severed healthy game relays whose SNI name
// is direct but chains into a proxied name.
func (a *Agent) RevalidateRoute(clientIP, hostname string, isTLS bool, listenPort int) (*proxy.Route, bool) {
	return a.route(clientIP, hostname, isTLS, listenPort, false, true)
}

// cnameChainLookup is the slice of the upstream pool relay
// admission needs, as an interface so the fail-open rule is
// testable without a live upstream.
type cnameChainLookup interface {
	LookupCNAMEChain(ctx context.Context, host string) ([]string, error)
}

// chainProxied reports whether host or any CNAME hop it chains
// through proxies for this client. veto is the host's OWN
// verdict taking precedence (round 78): a forced-direct or
// downloads-vetoed SNI/Host name never relays, even when a
// chain hop proxies -- DNS served that name its real chain
// address (filterBailiwick keeps it), so a connection
// presenting it here is not one DNS steered to the node,
// and admitting it let the downloads veto be walked around
// through any CNAME into a proxied zone (bulk bytes on the
// relay the veto exists to keep them off), and forced-direct
// realtime names onto a TCP relay that cannot carry them.
// The scenario the chain check exists for is untouched: a
// PLAIN direct name (no forced/downloads verdict) chaining
// into a proxied name still admits via the hop. A vetoed
// host also severs on revalidation: fail-open covers lookup
// errors, not a policy verdict on the name itself.
// failOpenOnLookupError is
// for REVALIDATION of an established relay only: the relay
// was admitted when the chain resolved, access/quota/client
// identity are re-checked separately by the sever sweep, and
// a transient lookup error is not evidence the policy
// changed -- severing on it dropped live game sessions every
// upstream hiccup. The next sweep (30s) re-checks; a chain
// that then resolves without a proxied hop severs as before.
// Initial admission stays fail-closed: a NEW connection whose
// chain cannot be verified admits nothing, or any direct name
// could relay during an upstream outage.

// relayAdmissionVeto is the round-78/86 own-verdict veto,
// shared with the internal default node since round 87
// (matcher.RelayAdmissionVeto): the presented SNI/Host
// name itself verdicts block, forced-direct or
// downloads-vetoed for this client.
func relayAdmissionVeto(action matcher.Action, rule string) bool {
	return matcher.RelayAdmissionVeto(action, rule)
}

// chainProxied applies the veto, then the host/hop proxy
// check described above. The rule itself lives in
// proxy.ChainProxied (round 87) so the gateway and the
// internal default node can never drift apart again.
func chainProxied(match, veto func(string) bool, pool cnameChainLookup, host string, failOpenOnLookupError bool) bool {
	var lookup func(ctx context.Context, host string) ([]string, error)
	if pool != nil {
		lookup = pool.LookupCNAMEChain
	}
	return proxy.ChainProxied(match, veto, lookup, host, failOpenOnLookupError)
}

func (a *Agent) route(clientIP, hostname string, isTLS bool, listenPort int, consumePreRoute, revalidate bool) (*proxy.Route, bool) {
	if consumePreRoute && !a.allowPreRouteFor(clientIP) {
		return nil, false
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	// The node's own name on plain HTTP is the subscription portal, not
	// a relay destination. (TLS 443 for the tenant domain would need a
	// publicly trusted per-tenant certificate to terminate; see docs.)
	if !isTLS && hostname != "" && a.isPortalHostname(hostname) {
		return &proxy.Route{TenantID: "portal", LocalHTTP: a.portal()}, true
	}
	tenant, state, outcome := a.table.Load().route(clientIP, hostname)
	if outcome != routeOK || tenant == nil {
		return nil, false
	}
	// The relay closures start from the same snapshot the
	// route decision was made from.
	routeMatcher := state.matcher
	routePool := state.pool
	// Admission mirrors the DNS decision, including its CNAME
	// truncation: a direct name whose chain crosses into a
	// proxied name was answered (via the re-queried target)
	// with this node's IP, and the client now presents the
	// ORIGINAL name as SNI/Host. Matching only that name
	// called it direct and dropped the very connection DNS
	// steered here — "resolves, connects, TLS dies". The
	// chain is a public DNS fact resolved through the
	// tenant's own upstream pool and cached; the verdict for
	// every hop still comes from this client's matcher, so a
	// chain landing outside the client's plan admits nothing.
	proxiedFor := func(c *database.Client, host string) bool {
		verdict := func(name string) (matcher.Action, string) {
			if c != nil {
				return routeMatcher.MatchForClientProfile(name, c.ProfilePlan, c.CustomPolicies)
			}
			return routeMatcher.Match(name)
		}
		match := func(name string) bool {
			action, _ := verdict(name)
			return action == matcher.ActionProxy
		}
		// Round 78: the presented name's own forced-direct /
		// downloads verdict vetoes admission before the
		// chain is consulted (see chainProxied).
		veto := func(name string) bool {
			action, rule := verdict(name)
			return relayAdmissionVeto(action, rule)
		}
		return chainProxied(match, veto, routePool, host, revalidate)
	}
	return &proxy.Route{
		TenantID: tenant.id,
		Access:   tenantAccess{tenant},
		ClientDomainAllowed: func(c *database.Client, host string) bool {
			return proxiedFor(c, host)
		},
		PublicDomainAllowed: func(host string) bool {
			return proxiedFor(nil, host)
		},
		// The relay target resolves through this tenant's
		// upstream pool — the resolvers the DNS answer came
		// from — never the host's /etc/resolv.conf, whose
		// filtered/slow provider DNS dropped TLS handshakes
		// for names DNS had just proxied.
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			if routePool == nil {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			}
			return routePool.LookupIP(ctx, host)
		},
		InvalidateIP: func(host string) {
			if routePool != nil {
				routePool.InvalidateIP(host)
			}
		},
		LookupSRV: func(ctx context.Context, service, proto, host string) ([]*net.SRV, error) {
			if routePool == nil {
				_, srvs, err := net.DefaultResolver.LookupSRV(ctx, service, proto, host)
				return srvs, err
			}
			return routePool.LookupSRV(ctx, service, proto, host)
		},
		OnTraffic:    func(delta uint64) { tenant.addTraffic(delta) },
		OnRelayStart: func() { tenant.activeRelays.Add(1); tenant.totalRelays.Add(1) },
		OnRelayEnd:   func() { tenant.activeRelays.Add(-1) },
	}, true
}

// isPortalHostname reports whether hostname is the gateway domain or a
// tenant domain (unique; a domain shared by several tenants still serves
// the portal, which routes by token).
func (a *Agent) isPortalHostname(hostname string) bool {
	// The gateway domain and every panel connection's confirmed
	// domain serve the portal; tenant domains below do too. The
	// portal then routes by subscription token, so a name shared by
	// two panels still cannot reach the wrong tenant.
	for _, conn := range a.connections {
		if d := conn.domain(); d != "" && hostname == d {
			return true
		}
	}
	if len(a.connections) == 0 && a.cfg.Domain != "" && hostname == a.cfg.Domain {
		return true
	}
	table := a.table.Load()
	if table == nil {
		return false
	}
	for _, id := range table.order {
		remote := table.tenants[id].remoteSnapshot()
		if remote.Domain != "" && hostname == remote.Domain {
			return true
		}
		for _, d := range remote.SNIDomains {
			if d != "" && hostname == d {
				return true
			}
		}
	}
	return false
}
