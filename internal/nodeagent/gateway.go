package nodeagent

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/miekg/dns"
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
//     plan/profile would proxy or block that domain wins; several such
//     tenants is ambiguous and refuses rather than guessing into the
//     wrong tenant's quota and rules. When no tenant would proxy/block
//     it, every candidate would answer the same direct upstream result,
//     so the first candidate (deterministic order, quota not spent)
//     serves it — otherwise a shared address could not resolve ordinary
//     direct names at all.
//   - Registered only under disabled tenants: refused as disabled; it
//     never falls through to another tenant's allow_all/default.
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
	for _, id := range rt.order {
		t := rt.tenants[id]
		st := t.loadState()
		c := registeredClientInState(st, ip)
		if c == nil {
			continue
		}
		if t.servableState(st) {
			enabled = append(enabled, candidate{t, st, c})
		} else {
			disabled = append(disabled, candidate{t, st, c})
		}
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
		if len(strong) == 1 {
			return strong[0].tenant, strong[0].state, routeOK
		}
		if len(strong) > 1 {
			return nil, nil, routeAmbiguous
		}
		for _, cand := range enabled {
			if !cand.tenant.clients.QuotaExceeded(cand.client) {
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
	for _, id := range rt.order {
		t := rt.tenants[id]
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
	domain := ""
	if r != nil && len(r.Question) == 1 {
		domain = strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
	}
	tenant, state, outcome := g.agent.table.Load().route(clientIP, domain)
	if outcome != routeOK || tenant == nil {
		g.agent.refusedDNS.Add(1)
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(resp)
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
	domain := ""
	if r != nil && len(r.Question) == 1 {
		domain = strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
	}
	tenant, state, outcome := g.agent.table.Load().route(clientIP, domain)
	if outcome != routeOK || tenant == nil {
		g.agent.refusedDNS.Add(1)
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		return resp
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

func (h *dohHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	return &proxy.Route{
		TenantID: tenant.id,
		Access:   tenant.clients,
		ClientDomainAllowed: func(c *database.Client, host string) bool {
			action, _ := routeMatcher.MatchForClientProfile(host, c.ProfilePlan, c.CustomPolicies)
			return action == matcher.ActionProxy
		},
		PublicDomainAllowed: func(host string) bool {
			action, _ := routeMatcher.Match(host)
			return action == matcher.ActionProxy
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
