package dns

import (
	"fmt"
	"log"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/logsample"
)

type AccessProvider interface {
	IsIPAllowed(ip string) (*database.Client, bool)
	IsAllowAll() bool
}

type TelemetrySink interface {
	PushQueryLog(item database.QueryLogItem)
	RecordQuery()
}

// QuotaEnforcer reports whether a client has spent its traffic allowance. It is
// optional: the access provider is asked for it by type assertion, so a test
// double that only knows about IP checks keeps working and simply never has a
// quota applied.
type QuotaEnforcer interface {
	QuotaExceeded(c *database.Client) bool
}

type Handler struct {
	access       AccessProvider
	cache        *cache.Cache
	matcher      *matcher.Matcher
	upstreams    *upstream.UpstreamPool
	telemetry    TelemetrySink
	publicIP     atomic.Value // string; read on every proxied query, changed by an operator save
	totalQueries atomic.Uint64
	accessDenied atomic.Uint64
	// plain is the unsampled plain-DNS (UDP/TCP 53) activity
	// record: last query + last unregistered-source REFUSED
	// with exact source IP. The query log samples REFUSED
	// 1-in-128; this record never does. Shared per tenant via
	// SetPlainActivityTracker so config applies (which rebuild
	// handlers) do not reset it.
	plain atomic.Pointer[PlainActivityTracker]

	quota QuotaEnforcer

	// limiter is swapped live by config apply (round 21): atomic
	// pointer, query path loads it without a lock.
	limiter atomic.Pointer[rateLimiter]
	limited atomic.Uint64

	// inFlight bounds concurrent queries for THIS handler. Each
	// tenant runs its own handler, so this is the per-tenant
	// TCP/DoT/UDP concurrency cap: one tenant's flood cannot
	// occupy every upstream worker for the others.
	inFlight    atomic.Int64
	inFlightCap atomic.Int64
	// budget, when set, is the process-wide in-flight ceiling
	// shared by every tenant handler (round 6): per-tenant caps
	// alone multiply by the tenant count, so N tenants could pin
	// N x cap goroutines/sockets with no global bound.
	// Atomic (round 7): rebalance swaps it while queries run; a
	// plain pointer raced and release could hit the new budget.
	budget atomic.Pointer[InFlightBudget]
	// Hot-path log samplers (round 6): first occurrence, then
	// 1-in-128 with a suppressed count.
	upstreamErrLog *logsample.Sampler
	tcLog          *logsample.Sampler
	proxyFailLog   *logsample.Sampler

	// missMu guards the miss-coalescing table and the short
	// SERVFAIL negative cache (round 8): a burst of identical
	// cache misses used to fan out into identical upstream
	// exchanges, and a failing name re-hit upstream on every
	// query with no negative caching at all.
	missMu   sync.Mutex
	inflight map[string]*missCall
	negFail  map[string]time.Time

	// srvDirect remembers SRV targets whose port this relay
	// cannot carry (round 64): the SRV answer is real, but the
	// target's A used to get the proxy answer, so the client
	// connected to the node IP on a port nobody listens on
	// (Minecraft 25565 inside a proxied zone). Those targets
	// resolve direct until the SRV TTL-ish window expires.
	srvMu     sync.Mutex
	srvDirect map[string]time.Time
	// cnameDirect is the CNAME twin of srvDirect (round 75):
	// a forced-direct/downloads name whose answer chains
	// into a proxied-zone target keeps its verdict inside
	// that answer (round 74), but the client's follow-up
	// query for the target alone got the node IP again --
	// the relay leg the forced-direct plane exists to avoid.
	// Learned per client IP for the served CNAME TTL.
	cnameDirect map[string]time.Time
	// relayPortSet is the node's REAL bound relay ports
	// (round 67); nil box = the standard set below. Atomic
	// (round 71): the agent installs the actually-bound set
	// after the proxy starts, while queries are already
	// reading it on other goroutines.
	relayPortSet atomic.Pointer[relayPortSetBox]
}

type relayPortSetBox struct{ set map[uint16]bool }

// SetRelayPorts installs the node's actual bound relay
// port set. A node installed with --disable-extra-ports or
// custom game ports used to keep steering chat/Riot names
// to the node IP on ports nobody listens on. Round 71:
// only ports the proxy really bound may be installed (a
// configured-but-unbound optional port, e.g. a PlayStation
// port another service holds, must read as unrelayable),
// and an empty set is installed as empty — nothing bound
// means nothing is relayable, not "fall back to standard".
func (h *Handler) SetRelayPorts(ports []int) {
	set := map[uint16]bool{}
	for _, port := range ports {
		if port >= 1 && port <= 65535 {
			set[uint16(port)] = true
		}
	}
	h.relayPortSet.Store(&relayPortSetBox{set: set})
}

// RelayPorts returns the installed bound relay port set
// (sorted), or nil when none was installed and the standard
// set applies. Diagnostics/tests: what DNS believes is
// relayable must equal what the relay actually bound.
func (h *Handler) RelayPorts() []int {
	box := h.relayPortSet.Load()
	if box == nil {
		return nil
	}
	out := make([]int, 0, len(box.set))
	for port := range box.set {
		out = append(out, int(port))
	}
	slices.Sort(out)
	return out
}

func (h *Handler) relayPortOK(port uint16) bool {
	if box := h.relayPortSet.Load(); box != nil {
		return box.set[port]
	}
	return relayPorts[port]
}

// relayPorts are the TCP ports the SNI/Host relay listens on.
var relayPorts = map[uint16]bool{
	80: true, 443: true, 5222: true, 5223: true,
	2099: true, 8393: true,
	3478: true, 3479: true, 3480: true, 8080: true,
}

// srvServedTTLMax caps the TTL an SRV answer is served with
// (round 71). The direct-target learning below lives exactly
// as long as the served TTL: shorter, and the client still
// holds the SRV record while its target's A flips back to the
// proxy answer mid-session; longer (or tenant-wide), and one
// service's unrelayable SRV knocks the same host's HTTPS path
// direct for everyone (round 67). Capping the served TTL at
// the learning bound keeps the two equal by construction.
const srvServedTTLMax = 120

// learnSRVDirectTargets caps the served SRV TTLs in resp at
// srvServedTTLMax, then remembers the unrelayable targets.
// Call it on the exact message about to be served, after
// bailiwick filtering and cache TTL clamping, so the TTL the
// client receives is the TTL the learning lives for. Round
// 71: it runs for EVERY SRV answer, whatever the qname's own
// verdict — a direct qname (a game's discovery name outside
// every preset) can still point at a target that proxies for
// this client, and that target's A must not get the node
// address on a port nothing binds. The round-66 poisoning
// guard is the target check inside: only a target that
// proxies for THIS client is learned, and (round 67) only
// for this client's IP, so an attacker's SRV record can at
// most send his own traffic direct for srvServedTTLMax.
func (h *Handler) learnSRVDirectTargets(resp *dns.Msg, client *database.Client, clientIP string) {
	if resp == nil {
		return
	}
	for _, rr := range resp.Answer {
		if srv, ok := rr.(*dns.SRV); ok && srv.Hdr.Ttl > srvServedTTLMax {
			srv.Hdr.Ttl = srvServedTTLMax
		}
	}
	h.rememberSRVDirectTargets(resp, client, clientIP)
}

// srvDirectPerIPCap bounds learned SRV targets per client IP
// (round 77, mirroring cnameDirectPerIPCap): the table had
// only the global 4096 cap, so one client asking SRV names
// that chain everywhere filled it with unexpired entries and
// every other client's unrelayable target stopped learning
// -- its A went back to the node IP on a port nothing binds.
const srvDirectPerIPCap = 64

func (h *Handler) rememberSRVDirectTargets(resp *dns.Msg, client *database.Client, clientIP string) {
	if resp == nil || clientIP == "" {
		// No client IP = no per-client key: learning under a
		// shared empty suffix would knock the target direct
		// for every other address-less caller (the CNAME
		// learning already refuses this shape).
		return
	}
	now := time.Now()
	for _, rr := range resp.Answer {
		srv, ok := rr.(*dns.SRV)
		if !ok {
			continue
		}
		// Round 70: relayPortOK is a TCP port set. An SRV owner
		// like _stun._udp.… port 3478 read as "relayable" once
		// the PS ports joined the relay set, so the target's A
		// got the node IP and the client's UDP went where
		// nothing listens. Only _tcp SRV can ever be relayed;
		// every other transport learns direct. Round 71: the
		// transport is the SECOND label of the owner
		// (_service._proto.name) — a substring search also
		// matched "x.y._tcp.example", a name whose service
		// label merely contains _tcp deeper down.
		labels := strings.Split(
			strings.ToLower(srv.Hdr.Name), ".")
		if len(labels) >= 2 && labels[1] == "_tcp" &&
			h.relayPortOK(srv.Port) {
			continue
		}
		target := strings.TrimSuffix(
			strings.ToLower(srv.Target), ".")
		if target == "" || target == "." ||
			len(target) > 253 ||
			strings.Contains(target, "..") ||
			strings.HasPrefix(target, ".") {
			continue
		}
		if client != nil {
			if act, _ := h.matcher.MatchForClientProfile(
				target, client.ProfilePlan,
				client.CustomPolicies); act != matcher.ActionProxy {
				continue
			}
		} else if act, _ := h.matcher.Match(target); act != matcher.ActionProxy {
			continue
		}
		// Round 71: the learning lives exactly as long as
		// the TTL served with this answer (learnSRVDirectTargets
		// already capped it at srvServedTTLMax; cap again here
		// so a direct caller cannot teach a longer window).
		// No floor: a short served TTL means the client
		// re-asks SRV soon and re-teaches the target, while a
		// floored window kept the host direct past the answer
		// the client was told to trust. Per-client (round 67).
		ttl := time.Duration(
			min(srv.Hdr.Ttl, srvServedTTLMax)) * time.Second
		if ttl <= 0 {
			continue // a zero-TTL answer teaches nothing
		}
		key := target + "|" + clientIP
		suffix := "|" + clientIP
		h.srvMu.Lock()
		if h.srvDirect == nil {
			h.srvDirect = map[string]time.Time{}
		}
		if len(h.srvDirect) >= 4096 {
			for k, until := range h.srvDirect {
				if now.After(until) {
					delete(h.srvDirect, k)
				}
			}
		}
		if _, exists := h.srvDirect[key]; !exists {
			perIP := 0
			for k, until := range h.srvDirect {
				if strings.HasSuffix(k, suffix) &&
					now.Before(until) {
					perIP++
				}
			}
			if perIP >= srvDirectPerIPCap ||
				len(h.srvDirect) >= 4096 {
				h.srvMu.Unlock()
				continue
			}
		}
		h.srvDirect[key] = now.Add(ttl)
		h.srvMu.Unlock()
	}
}

// InheritSRVDirectFrom carries unexpired SRV-direct learning
// across a handler rebuild (round 73): a config apply that
// swapped the handler used to forget targets the client still
// holds SRV records for, steering their A back to the node IP
// on a port nothing binds until the client re-asked SRV.
func (h *Handler) InheritSRVDirectFrom(prev *Handler) {
	if prev == nil || prev == h {
		return
	}
	now := time.Now()
	prev.srvMu.Lock()
	copied := make(map[string]time.Time, len(prev.srvDirect))
	for k, until := range prev.srvDirect {
		if now.Before(until) {
			copied[k] = until
		}
	}
	copiedCNAME := make(map[string]time.Time, len(prev.cnameDirect))
	for k, until := range prev.cnameDirect {
		if now.Before(until) {
			copiedCNAME[k] = until
		}
	}
	prev.srvMu.Unlock()
	if len(copied) == 0 && len(copiedCNAME) == 0 {
		return
	}
	h.srvMu.Lock()
	// Round 77: inheritance enforces the same per-IP caps as
	// learning. A table built before the cap existed (or two
	// tables merged) must not re-import one client's flood
	// past srvDirectPerIPCap/cnameDirectPerIPCap.
	inherit := func(dst, src map[string]time.Time, perIPCap int) map[string]time.Time {
		if dst == nil {
			dst = map[string]time.Time{}
		}
		perIP := map[string]int{}
		for k, until := range dst {
			if now.Before(until) {
				if i := strings.LastIndex(k, "|"); i >= 0 {
					perIP[k[i:]]++
				}
			}
		}
		for k, until := range src {
			if len(dst) >= 4096 {
				break
			}
			if cur, ok := dst[k]; ok {
				if until.After(cur) {
					dst[k] = until
				}
				continue
			}
			suffix := ""
			if i := strings.LastIndex(k, "|"); i >= 0 {
				suffix = k[i:]
			}
			if suffix == "|" || perIP[suffix] >= perIPCap {
				continue // address-less or over the per-IP cap
			}
			perIP[suffix]++
			dst[k] = until
		}
		return dst
	}
	h.srvDirect = inherit(h.srvDirect, copied, srvDirectPerIPCap)
	h.cnameDirect = inherit(h.cnameDirect, copiedCNAME, cnameDirectPerIPCap)
	h.srvMu.Unlock()
}

// InheritRuntimeFrom carries the live runtime state a handler
// rebuild must not reset (round 79): the confirmed public IP
// (a panel-confirmed address lives on the handler, and the
// replacement built from config could resurrect the stale
// one), the installed bound relay-port set, and the
// per-source rate limiter itself -- buckets included -- when
// the configured rate is unchanged, so a pool swap no longer
// briefly lifts every pressure cap. A changed rate installs
// a fresh limiter at the new rate, as an explicit config
// change should. Relay ports are inherited only when prev
// had a set installed; the caller may still override with a
// newer bound set.
func (h *Handler) InheritRuntimeFrom(prev *Handler, rateLimitQPS int) {
	if prev == nil || prev == h {
		h.SetRateLimit(rateLimitQPS)
		return
	}
	if ip := prev.PublicIP(); ip != "" {
		h.SetPublicIP(ip)
	}
	if ports := prev.RelayPorts(); ports != nil {
		h.SetRelayPorts(ports)
	}
	if prev.RateLimitQPS() == rateLimitQPS {
		h.limiter.Store(prev.limiter.Load())
	} else {
		h.SetRateLimit(rateLimitQPS)
	}
	if budget, cap := prev.InFlightBudgetOf(); budget != nil {
		h.SetInFlightBudget(budget, cap)
	}
}

// negativeWithSOA is the handler-side shape check for the
// consensus-negative cache gate (round 83): NXDOMAIN, or
// NOERROR with an empty answer section, carrying an SOA in
// the authority section. Anything else (a sinkhole address,
// a CNAME-only answer, a negative without authority) is not
// cacheable as a consensus negative.
func negativeWithSOA(resp *dns.Msg) bool {
	if resp == nil || resp.Truncated {
		return false
	}
	if resp.Rcode != dns.RcodeNameError &&
		!(resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 0) {
		return false
	}
	for _, rr := range resp.Ns {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

// stripSuspectSinkholes drops private/sinkhole addresses from
// a mixed public+private suspect fallback before it reaches
// the client (round 79, upstream.StripSinkholeAddresses).
// Custom Direct names are exempt: the operator pointed them
// direct precisely because they legitimately resolve to a
// private address (an intranet name), and that answer is
// theirs to serve untouched.
func stripSuspectSinkholes(resp *dns.Msg, ruleName string) {
	if resp == nil || ruleName == matcher.RuleCustomDirect {
		return
	}
	if upstream.SuspectAnswer(resp) {
		upstream.StripSinkholeAddresses(resp)
	}
}

// cnameDirectPerIPCap bounds learned CNAME targets per client
// IP (round 75 anti-poisoning): one client asking a
// forced-direct name that chains everywhere cannot fill the
// table or knock more than this many names direct for
// itself; other clients are keyed separately regardless.
const cnameDirectPerIPCap = 64

// learnCNAMEDirectTargets remembers the CNAME chain targets
// of a forced-direct/downloads answer -- or, round 78, of an
// answer served under directOverride (a learned SRV/CNAME
// target, or quota direct-only) -- as direct for THIS
// client IP, for the served TTL capped at srvServedTTLMax
// (the CNAME TTLs in resp are capped to match, exactly like
// learnSRVDirectTargets caps SRV). Call on the exact message
// about to be served, after bailiwick filtering/TTL clamping.
//
// Poisoning guards, mirroring the SRV learning: only a
// qname whose own verdict is forced-direct/downloads, or
// one already direct for this client under directOverride
// (itself learned per-IP or quota-degraded, never a plain
// direct name), teaches; only chain hops reachable from
// the qname in the served answer; only a target that
// proxies for THIS client (a blocked target stays blocked,
// a direct one needs no learning); keyed per client IP;
// per-IP and global caps.
// An attacker's answer can at most send his own traffic
// direct for <=120s.
func (h *Handler) learnCNAMEDirectTargets(resp *dns.Msg, domain string, client *database.Client, clientIP string, directOverride bool) {
	if resp == nil || clientIP == "" || h.matcher == nil {
		return
	}
	_, qRule := h.matchForClient(domain, client)
	// Round 78: the second hop. A name already direct for
	// this client under directOverride (learned SRV/CNAME
	// target, quota direct-only) served its real chain, but
	// the chain's final target learned nothing -- the
	// client's follow-up A for that target got the node IP
	// and the unrelayable/quota-direct leg blackholed one
	// hop later. The override is per-client-IP state the
	// handler itself granted, so teaching from it carries
	// the same guards below (chain-reachable hops only,
	// proxied-for-this-client targets only, per-IP cap,
	// TTL capped at srvServedTTLMax).
	if !directOverride &&
		!matcher.IsForcedDirectRule(qRule) &&
		qRule != matcher.RuleDownloads {
		return
	}
	norm := func(s string) string {
		return strings.TrimSuffix(strings.ToLower(s), ".")
	}
	// Walk the chain from the qname through served CNAMEs.
	type hop struct {
		target string
		ttl    uint32
	}
	var hops []hop
	seen := map[string]bool{norm(domain): true}
	current := norm(domain)
	for {
		found := false
		for _, rr := range resp.Answer {
			cn, ok := rr.(*dns.CNAME)
			if !ok || norm(cn.Hdr.Name) != current {
				continue
			}
			if cn.Hdr.Ttl > srvServedTTLMax {
				cn.Hdr.Ttl = srvServedTTLMax
			}
			target := norm(cn.Target)
			if target == "" || seen[target] ||
				len(target) > 253 ||
				strings.Contains(target, "..") ||
				strings.HasPrefix(target, ".") {
				continue
			}
			seen[target] = true
			hops = append(hops, hop{target, cn.Hdr.Ttl})
			current = target
			found = true
			break
		}
		if !found {
			break
		}
	}
	if len(hops) == 0 {
		return
	}
	now := time.Now()
	suffix := "|" + clientIP
	for _, hp := range hops {
		if act, _ := h.matchForClient(hp.target, client); act != matcher.ActionProxy {
			continue
		}
		ttl := time.Duration(
			min(hp.ttl, srvServedTTLMax)) * time.Second
		if ttl <= 0 {
			continue
		}
		key := hp.target + suffix
		h.srvMu.Lock()
		if h.cnameDirect == nil {
			h.cnameDirect = map[string]time.Time{}
		}
		if len(h.cnameDirect) >= 4096 {
			for k, until := range h.cnameDirect {
				if now.After(until) {
					delete(h.cnameDirect, k)
				}
			}
		}
		if _, exists := h.cnameDirect[key]; !exists {
			perIP := 0
			for k, until := range h.cnameDirect {
				if strings.HasSuffix(k, suffix) &&
					now.Before(until) {
					perIP++
				}
			}
			if perIP >= cnameDirectPerIPCap ||
				len(h.cnameDirect) >= 4096 {
				h.srvMu.Unlock()
				continue
			}
		}
		h.cnameDirect[key] = now.Add(ttl)
		h.srvMu.Unlock()
	}
}

func (h *Handler) isCNAMEDirectTarget(domain, clientIP string) bool {
	if clientIP == "" {
		return false
	}
	key := domain + "|" + clientIP
	h.srvMu.Lock()
	defer h.srvMu.Unlock()
	until, ok := h.cnameDirect[key]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(h.cnameDirect, key)
		return false
	}
	return true
}

func (h *Handler) isSRVDirectTarget(domain, clientIP string) bool {
	if clientIP == "" {
		return false
	}
	key := domain + "|" + clientIP
	h.srvMu.Lock()
	defer h.srvMu.Unlock()
	until, ok := h.srvDirect[key]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(h.srvDirect, key)
		return false
	}
	return true
}

// missCall is one in-flight upstream exchange shared by every
// identical miss that arrives while it runs.
type missCall struct {
	done chan struct{}
	resp *dns.Msg
	err  error
}

// servfailNegativeTTL is how long a SERVFAIL outcome is answered
// from the negative cache instead of re-querying upstream.
const servfailNegativeTTL = 5 * time.Second

// maxNegativeEntries caps the SERVFAIL cache; expired entries are
// pruned on insert once past the cap.
const maxNegativeEntries = 4096

// missKey identifies an upstream exchange: question + DO/CD variant
// (the same identity the cache keys on). ECS never varies per
// client here (operator-configured only), so it is not in the key.
func missKey(r *dns.Msg) string {
	q := r.Question[0]
	do := false
	if opt := r.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	return strings.ToLower(q.Name) + "|" + strconv.Itoa(int(q.Qtype)) + "|" +
		strconv.Itoa(int(q.Qclass)) + "|" + strconv.FormatBool(do) + "|" +
		strconv.FormatBool(r.CheckingDisabled)
}

// exchangeCoalesced runs the upstream exchange for r, coalescing
// identical concurrent misses into one exchange and answering
// recent SERVFAILs from the negative cache. Followers get a copy
// re-addressed to their own request id/question. The leader's
// response is returned as-is (the caller filters/caches it);
// follower copies are marked shared so the caller does not
// re-cache or re-filter a copy another client already handled —
// filtering is per-client, so followers still filter their copy.
func (h *Handler) exchangeCoalesced(r *dns.Msg) (resp *dns.Msg, shared bool, negCached bool, meta upstream.ExchangeMeta, err error) {
	key := missKey(r)
	now := time.Now()
	h.missMu.Lock()
	if h.inflight == nil {
		h.inflight = map[string]*missCall{}
		h.negFail = map[string]time.Time{}
	}
	if until, ok := h.negFail[key]; ok && now.Before(until) {
		h.missMu.Unlock()
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		return m, true, true, upstream.ExchangeMeta{}, nil
	}
	if call, ok := h.inflight[key]; ok {
		h.missMu.Unlock()
		<-call.done
		if call.err != nil || call.resp == nil {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			return m, true, false, upstream.ExchangeMeta{}, call.err
		}
		cp := call.resp.Copy()
		cp.Id = r.Id
		cp.Question = r.Question
		return cp, true, false, upstream.ExchangeMeta{}, nil
	}
	call := &missCall{done: make(chan struct{})}
	h.inflight[key] = call
	h.missMu.Unlock()

	resp, _, _, meta, err = h.upstreams.ExchangeWithMeta(r)

	h.missMu.Lock()
	// Followers copy from a snapshot: the leader goes on to filter
	// and TTL-clamp its own response in place.
	if resp != nil {
		call.resp = resp.Copy()
	}
	call.err = err
	delete(h.inflight, key)
	if err != nil || (resp != nil && resp.Rcode == dns.RcodeServerFailure) {
		if len(h.negFail) >= maxNegativeEntries {
			for k, until := range h.negFail {
				if now.After(until) {
					delete(h.negFail, k)
				}
			}
		}
		if len(h.negFail) < maxNegativeEntries {
			h.negFail[key] = time.Now().Add(servfailNegativeTTL)
		}
	} else {
		delete(h.negFail, key)
	}
	h.missMu.Unlock()
	close(call.done)
	return resp, false, false, meta, err
}

// maxInFlightQueries is the per-handler (per-tenant) concurrent
// query ceiling across all transports.
const maxInFlightQueries = 1024

// InFlightBudget is a shared concurrent-query ceiling. Handlers
// acquire one slot per query on top of their per-tenant cap.
type InFlightBudget struct {
	cur atomic.Int64
	max int64
}

func NewInFlightBudget(max int64) *InFlightBudget {
	if max <= 0 {
		max = 4096
	}
	return &InFlightBudget{max: max}
}

func (b *InFlightBudget) acquire() bool {
	if b == nil {
		return true
	}
	if b.cur.Add(1) > b.max {
		b.cur.Add(-1)
		return false
	}
	return true
}

func (b *InFlightBudget) release() {
	if b != nil {
		b.cur.Add(-1)
	}
}

// SetInFlightBudget installs the shared budget and this handler's
// slice of it (the agent rebalances the slice as tenants come and
// go). cap<=0 keeps the default per-handler ceiling.
func (h *Handler) SetInFlightBudget(b *InFlightBudget, cap int64) {
	h.budget.Store(b)
	if cap > 0 {
		h.inFlightCap.Store(cap)
	}
}

// InFlightBudgetOf returns the shared budget (handler replacement
// inherits it so a pool/rate-limit swap cannot drop the ceiling).
func (h *Handler) InFlightBudgetOf() (*InFlightBudget, int64) {
	return h.budget.Load(), h.inFlightCap.Load()
}

func NewHandler(
	access AccessProvider,
	c *cache.Cache,
	m *matcher.Matcher,
	u *upstream.UpstreamPool,
	t TelemetrySink,
	publicIP string,
) *Handler {
	h := &Handler{
		access:    access,
		cache:     c,
		matcher:   m,
		upstreams: u,
		telemetry: t,

		upstreamErrLog: logsample.New(128),
		tcLog:          logsample.New(128),
		proxyFailLog:   logsample.New(128),
	}
	h.plain.Store(&PlainActivityTracker{})
	h.limiter.Store(newRateLimiter(defaultRateLimitQPS))
	h.SetPublicIP(publicIP)
	if q, ok := access.(QuotaEnforcer); ok {
		h.quota = q
	}
	// Let the cache renew its own entries through the pool. A name anyone is
	// actually using is then refreshed in the background before it expires,
	// instead of costing whoever asks next a full upstream round trip.
	if c != nil && u != nil {
		c.SetRefresher(h.refreshUpstream)
	}
	return h
}

// refreshUpstream re-resolves one question for the cache's background refresh.
//
// It builds a fresh query rather than replaying a client's: the stored question is
// all the cache knows, and a refresh must not carry some earlier client's
// transaction ID or EDNS0 options into the pool. The pool attaches its own ECS
// option from the configured public address, so a refresh is scoped exactly as a
// client-driven query is.
//
// The DO/CD variant is replayed exactly, though: it is part of the entry's
// identity. A DO=1 entry refreshed without DO would lose its DNSSEC records,
// and a CD=0 entry refreshed with checking disabled could be replaced by an
// answer validation would have rejected.
func (h *Handler) refreshUpstream(q dns.Question, v cache.Variant) (*dns.Msg, error) {
	query := buildRefreshQuery(q, v)
	resp, _, _, err := h.upstreams.Exchange(query)
	if err == nil && resp != nil && upstream.SuspectAnswer(resp) {
		// Round 75: a suspect refresh answer (NXDOMAIN /
		// filtered NODATA / sinkhole address) must never
		// replace the cached entry -- the client path
		// already refuses to cache it, but prefetch put it
		// straight in, so one filtered upstream answer
		// poisoned the name for a full TTL. Report it as a
		// failed refresh; the stale entry keeps serving.
		return nil, fmt.Errorf("suspect refresh answer for %s", q.Name)
	}
	if err == nil && resp != nil {
		// Round 21: background refresh must apply the same
		// bailiwick/CNAME-truncation filter as the client path,
		// or prefetch caches the real A record behind a
		// proxied/blocked CNAME target and later clients bypass
		// the proxy/block entirely.
		h.filterBailiwick(resp, query, nil)
	}
	return resp, err
}

// buildRefreshQuery is the fresh query a background refresh sends: the
// question and its DO/CD variant, nothing of the client that happened to
// trigger it — no transaction ID, no EDNS0 options, no ECS.
func buildRefreshQuery(q dns.Question, v cache.Variant) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	m.Question[0].Qclass = q.Qclass
	m.RecursionDesired = true
	m.CheckingDisabled = v.CD
	// Ask for AD so a refresh does not silently clear the entry's
	// authenticated flag: upstream only sets AD when the query asked.
	m.AuthenticatedData = true
	if v.DO {
		m.SetEdns0(4096, true)
	}
	return m
}

// SetRateLimit replaces the per-source query limit. A value of zero or less turns
// limiting off entirely. Safe to call live (atomic swap).
func (h *Handler) SetRateLimit(qps int) {
	h.limiter.Store(newRateLimiter(qps))
}

// RateLimited is the number of queries dropped or refused for exceeding a
// source's query rate since start.
func (h *Handler) RateLimited() uint64 {
	return h.limited.Load()
}

// AccessDenied counts queries that reached this resolver but were refused
// because their source address was not registered in private mode.
func (h *Handler) AccessDenied() uint64 {
	return h.accessDenied.Load()
}

// SetPlainActivityTracker shares one plain-DNS activity
// record across every handler rebuilt for the same tenant.
func (h *Handler) SetPlainActivityTracker(t *PlainActivityTracker) {
	if t != nil {
		h.plain.Store(t)
	}
}

// PlainActivity is this handler's unsampled plain-DNS
// activity snapshot (last query / last refused source).
func (h *Handler) PlainActivity() PlainDNSActivity {
	return h.plain.Load().Snapshot()
}

// RateLimitQPS is the per-source limit in effect, or 0 when limiting is off.
// The dropped count alone is not interpretable — "1,204 dropped" reads as an
// attack to an operator who set the limit to 20 by hand and as a
// misconfiguration to one who left it at the default — so the dashboard is given
// both numbers.
func (h *Handler) RateLimitQPS() int {
	lim := h.limiter.Load()
	if lim == nil {
		return 0
	}
	return int(lim.qps)
}

// SetPublicIP installs the address proxied A answers point at. Only a usable
// IPv4 is accepted (v2.1.0 B-13 remediation): an IPv6 literal or a typo made
// dns.NewRR fail per query, and the discarded error turned every proxied A
// answer into an empty NOERROR logged as a successful "PROXY" — clients failed
// silently and the log said everything was fine. The daemon cannot run without
// an operator fixing the value, but it can refuse to pretend.
func (h *Handler) SetPublicIP(ip string) {
	if ip != "" {
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed == nil || parsed.To4() == nil {
			log.Printf("[DNS] Warning: public IP %q is not a usable IPv4 address; proxied A records will answer SERVFAIL until it is fixed in Settings or -public-ip", ip)
			h.publicIP.Store("")
			return
		}
	}
	h.publicIP.Store(strings.TrimSpace(ip))
}

// TotalQueries is the number of questions this handler has processed since start,
// across every transport (UDP, TCP, DoT, DoH).
func (h *Handler) PublicIP() string {
	s, _ := h.publicIP.Load().(string)
	return s
}

func (h *Handler) TotalQueries() uint64 {
	return h.totalQueries.Load()
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	h.serve(w, r, "")
}

// ServeWithProto returns a handler that tags every query with an explicit
// protocol label. The DoT listener runs over plain TCP as far as the
// ResponseWriter is concerned, so without this its traffic is indistinguishable
// from port-53 TCP in the query log.
func (h *Handler) ServeWithProto(proto string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		h.serve(w, r, proto)
	})
}

func (h *Handler) serve(w dns.ResponseWriter, r *dns.Msg, proto string) {
	clientIP, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	if clientIP == "" {
		clientIP = w.RemoteAddr().String()
	}
	if proto == "" {
		proto = w.RemoteAddr().Network()
	}
	proto = normalizeProto(proto)

	resp := h.ProcessQuery(r, clientIP, proto, w.RemoteAddr().String())
	if resp == nil {
		return
	}
	attachTCPKeepalive(resp, r, proto)
	// Datagram replies must fit what the client said it can receive, otherwise
	// the write fails outright or the answer is fragmented and dropped.
	if proto == "UDP" {
		fitUDPResponse(resp, udpSize(r))
	}
	_ = w.WriteMsg(resp)
}

// attachTCPKeepalive answers RFC 7828's edns-tcp-keepalive option, which is how a
// server tells a connection-oriented client how long it may keep the connection
// idle. Without the option the client can only guess, and guessing badly is
// expensive in both directions: guess too long and it writes a query into a socket
// the server has already closed, then waits out a timeout before retrying; guess
// too short and it throws away a connection — and for DoT a whole TLS handshake —
// that would have been reused.
//
// Sent only when the query asked for it, and never over UDP: RFC 7828 §3.3
// forbids it there, where there is no connection to hold open and the option would
// be extra bytes in a reply that can be aimed at a spoofed source.
func attachTCPKeepalive(resp, req *dns.Msg, proto string) {
	if resp == nil || req == nil {
		return
	}
	var timeout time.Duration
	switch proto {
	case "TCP":
		timeout = tcpIdleTimeout
	case "DoT":
		timeout = dotIdleTimeout
	default:
		return
	}

	reqOpt := req.IsEdns0()
	if reqOpt == nil || findOption(reqOpt, dns.EDNS0TCPKEEPALIVE) == nil {
		return
	}

	opt := resp.IsEdns0()
	if opt == nil {
		// A reply may only carry an OPT record when the query did (RFC 6891 §6.1.1),
		// and this one did — that is where the option came from. An answer served
		// from cache can still arrive without one.
		resp.SetEdns0(dns.DefaultMsgSize, reqOpt.Do())
		if opt = resp.IsEdns0(); opt == nil {
			return
		}
	}

	ka := &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: keepaliveUnits(timeout)}
	for i, o := range opt.Option {
		if o.Option() == dns.EDNS0TCPKEEPALIVE {
			opt.Option[i] = ka
			return
		}
	}
	opt.Option = append(opt.Option, ka)
}

// AttachProhibitedEDE adds the RFC 8914 "Prohibited" Extended DNS Error to an
// access-refusal reply, but only when the query itself carried an OPT record —
// RFC 6891 §6.1.1 forbids a reply from introducing OPT the client never offered,
// and a plain client sees nothing but the REFUSED it always saw. The option
// merge mirrors attachTCPKeepalive: a reply that already carries OPT (the
// keepalive path above may have run first on connection transports) gets the
// option merged in rather than a second OPT appended.
func AttachProhibitedEDE(resp, req *dns.Msg) {
	if resp == nil || req == nil {
		return
	}
	reqOpt := req.IsEdns0()
	if reqOpt == nil {
		return
	}
	opt := resp.IsEdns0()
	if opt == nil {
		resp.SetEdns0(dns.DefaultMsgSize, reqOpt.Do())
		if opt = resp.IsEdns0(); opt == nil {
			return
		}
	}
	for _, o := range opt.Option {
		if o.Option() == dns.EDNS0EDE {
			return // one EDE per reply; the first cause stands
		}
	}
	opt.Option = append(opt.Option, &dns.EDNS0_EDE{
		InfoCode:  dns.ExtendedErrorCodeProhibited,
		ExtraText: "This address is not registered with this server.",
	})
}

func findOption(opt *dns.OPT, code uint16) dns.EDNS0 {
	for _, o := range opt.Option {
		if o.Option() == code {
			return o
		}
	}
	return nil
}

// keepaliveUnits converts an idle timeout to the unit RFC 7828 carries it in,
// hundreds of milliseconds. Never zero: a server sending zero is telling the
// client to close the connection at once, which is the opposite of the message.
func keepaliveUnits(d time.Duration) uint16 {
	units := d / (100 * time.Millisecond)
	if units < 1 {
		return 1
	}
	return uint16(min(units, math.MaxUint16))
}

// udpSize is the largest UDP payload this server will send: the client's
// EDNS0 advertised buffer, or the RFC 1035 512-byte floor when the query
// carries no OPT record, capped at 1232 either way (round 62). The old
// 4096 cap honoured a Windows/console stub's advertisement literally and
// emitted datagrams that fragment on the mobile-hotspot/CGNAT path the
// subscriber actually sits on; dropped fragments look like a dead DNS
// server, and the stub retries the same oversized answer. 1232 is the
// DNS Flag Day ceiling every public resolver converged on: larger
// answers truncate with TC=1 and the stub retries over TCP 53, which
// this node serves.
func udpSize(r *dns.Msg) int {
	size := dns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		if adv := int(opt.UDPSize()); adv > size {
			size = adv
		}
	}
	return min(size, 1232)
}

// fitUDPResponse makes a datagram reply fit size without IP
// fragmentation (round 71, live PS5 evidence: NAT Type 3 with
// "router does not support IP packet fragmentation", games not
// entering). Truncate alone sets TC=1 and relies on the stub
// retrying over TCP — console stubs are not guaranteed to, and
// an answer that only overflows because of its additional /
// authority sections does not need the retry at all: the
// additional addresses are a convenience (the client queries
// the target itself; SRV learning depends on exactly that) and
// authority records only tune negative caching. Drop Extra,
// then Ns, and only if the answer section itself still does
// not fit fall back to TC truncation. The OPT record lives in
// Extra but is not droppable: it carries the EDNS contract
// (and any EDE/keepalive already attached).
func fitUDPResponse(resp *dns.Msg, size int) {
	if resp == nil || resp.Len() <= size {
		return
	}
	if len(resp.Extra) > 0 {
		kept := resp.Extra[:0]
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype == dns.TypeOPT {
				kept = append(kept, rr)
			}
		}
		resp.Extra = kept
		if resp.Len() <= size {
			return
		}
	}
	if len(resp.Ns) > 0 {
		resp.Ns = nil
		if resp.Len() <= size {
			return
		}
	}
	resp.Truncate(size)
}

// questionName is the queried name for logging, without its trailing dot. A
// message with no question at all still has to be loggable: the rate limiter runs
// before the shape of the query is validated.
func questionName(r *dns.Msg) string {
	if len(r.Question) == 0 {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
}

func normalizeProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "udp", "udp4", "udp6":
		return "UDP"
	case "tcp", "tcp4", "tcp6":
		return "TCP"
	case "dot", "tcp-tls":
		return "DoT"
	case "doh", "https":
		return "DoH"
	}
	return p
}

func (h *Handler) ProcessQuery(r *dns.Msg, clientIP string, protocol ...string) *dns.Msg {
	return h.processQuery(r, clientIP, false, protocol...)
}

// ProcessQueryPreRateLimited is ProcessQuery for a caller that
// already spent exactly one rate-limit token for this request
// (round 20: the personal DoH link check). The query must not
// spend a second token inside ProcessQuery — a personal-link
// subscriber was limited at half the configured rate.
func (h *Handler) ProcessQueryPreRateLimited(r *dns.Msg, clientIP string, protocol ...string) *dns.Msg {
	return h.processQuery(r, clientIP, true, protocol...)
}

// NormalizeReply stamps the two header facts every answer from
// this recursive resolver must carry, whatever path produced it.
//
// miekg's SetReply/SetRcode — which build every locally
// generated answer here (proxied A, AAAA/HTTPS sink, block,
// REFUSED, SERVFAIL, quota) — set neither RecursionAvailable
// nor an OPT record. Direct answers inherited RA=1 and OPT
// from the upstream, so the same server looked recursive for
// ordinary names and non-recursive for exactly the proxied
// gaming names it exists for. Stub resolvers and DNS-Changer
// style forwarders are entitled to distrust or deprioritise a
// RA=0 answer to an RD=1 query, and an EDNS0 query answered
// without OPT reads as a pre-EDNS server (RFC 6891 §6.1.1:
// the OPT record is expected in the reply when the query
// carried one). AdGuard/Technitium/dnsdist all answer RA=1
// with OPT mirrored; so does this, on every path, in one
// place — a new local-answer branch cannot forget it again.
func NormalizeReply(resp, req *dns.Msg) *dns.Msg {
	if resp == nil || req == nil {
		return resp
	}
	resp.RecursionAvailable = true
	// Mirror OPT on answers, not on refusals: a self-composed
	// refusal must never be larger than the query that earned
	// it (amplification_test.go), and the REFUSED that needs
	// an OPT already carries one for its Prohibited EDE.
	if resp.Rcode == dns.RcodeSuccess ||
		resp.Rcode == dns.RcodeServerFailure {
		if reqOpt := req.IsEdns0(); reqOpt != nil && resp.IsEdns0() == nil {
			resp.SetEdns0(1232, reqOpt.Do())
		}
	}
	return resp
}

func (h *Handler) processQuery(r *dns.Msg, clientIP string, preRateLimited bool, protocol ...string) *dns.Msg {
	return NormalizeReply(h.processQueryInner(r, clientIP, preRateLimited, protocol...), r)
}

func (h *Handler) processQueryInner(r *dns.Msg, clientIP string, preRateLimited bool, protocol ...string) *dns.Msg {
	cap := h.inFlightCap.Load()
	if cap <= 0 {
		cap = maxInFlightQueries
	}
	// Capture the budget locally: acquire and the deferred
	// release must hit the SAME budget even if rebalance swaps
	// it mid-query. Left-to-right: a per-tenant refusal never
	// takes a budget slot; a budget refusal releases its own
	// slot inside acquire.
	budget := h.budget.Load()
	if h.inFlight.Add(1) > cap || !budget.acquire() {
		h.inFlight.Add(-1)
		proto := "UDP"
		if len(protocol) > 0 && protocol[0] != "" {
			proto = normalizeProto(protocol[0])
		}
		h.plain.Load().RecordQuery(clientIP, proto, time.Now())
		if proto == "UDP" {
			return nil
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		return m
	}
	defer func() {
		h.inFlight.Add(-1)
		budget.release()
	}()
	start := time.Now()
	h.totalQueries.Add(1)
	if h.telemetry != nil {
		h.telemetry.RecordQuery()
	}

	proto := "UDP"
	if len(protocol) > 0 && protocol[0] != "" {
		proto = normalizeProto(protocol[0])
	}
	// Unsampled plain-path activity (see PlainDNSActivity):
	// recorded on arrival, before rate limiting, so the
	// diagnosis sees the query even when it is then dropped.
	h.plain.Load().RecordQuery(clientIP, proto, start)

	// peerIP is the immediate transport peer, NOT the header-resolved client
	// address. The rate limiter's loopback exemption keys on it (v2.1.0 fix for
	// the finding that a spoofable clientIP could claim the exemption), while
	// the bucket itself still keys on the effective client address.
	peerIP := clientIP
	if len(protocol) > 1 && protocol[1] != "" {
		peerIP = protocol[1]
	}

	// Rate limit before any parsing or lookup, so a flood costs one hash and one
	// mutex. A UDP query over the limit is dropped without a reply: the source
	// address of a flood is typically forged, and a "you are being limited"
	// answer is still a packet aimed at whoever the flood names. Connection-
	// oriented transports have a peer that completed a handshake, and the DoH
	// bridge turns a nil response into HTTP 500, so those are refused explicitly.
	if lim := h.limiter.Load(); !preRateLimited && lim != nil && !lim.allow(clientIP, peerIP) {
		n := h.limited.Add(1)
		// One log line per drop would give a flood a query-log write and a
		// fan-out to every SSE dashboard subscriber for each packet it sends —
		// the amplification this check exists to remove. Sampling keeps the
		// offending source visible at bounded cost.
		if n%rateLimitLogSample == 1 {
			h.logQuery(start, clientIP, "Public", proto, questionName(r), "Rate limit", "RATELIMIT", false)
		}
		if proto == "UDP" {
			return nil
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		return m
	}

	// Exactly one question is the only shape ever deployed; anything else is
	// malformed and is a favourite probe for amplification reflectors.
	if len(r.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		return m
	}
	if r.Opcode != dns.OpcodeQuery {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNotImplemented)
		return m
	}

	// 1. Validate Access Control
	var accountName = "Public"
	var activeClient *database.Client
	if h.access != nil {
		client, allowed := h.access.IsIPAllowed(clientIP)
		if allowed && client != nil {
			activeClient = client
			accountName = client.Name
		} else if !h.access.IsAllowAll() {
			denied := h.accessDenied.Add(1)
			// Every unregistered-source refusal is recorded
			// unsampled (the log line below stays 1-in-128):
			// the panel diagnosis and the subscription test
			// compare this exact source IP with the
			// registered IP instead of guessing.
			h.plain.Load().RecordRefused(clientIP, proto, start)
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			// RFC 8914 Extended DNS Error, so a client that sent OPT learns WHY the
			// answer is REFUSED instead of retrying or blaming its resolver: the
			// address is not registered with this server. Sent only to queries that
			// carried an OPT record (a reply may never introduce one the query did
			// not), and only here — every other REFUSED below has a different cause
			// a "Prohibited" label would misstate.
			AttachProhibitedEDE(m, r)
			// Record the first refusal and sample thereafter. Operators need the
			// source address to compare with a registered client, but logging every
			// packet from a forged-source flood would amplify work into the SSE log.
			if denied%rateLimitLogSample == 1 {
				h.logQuery(start, clientIP, "Unregistered", proto, questionName(r), "Source IP not registered", "REFUSED", false)
			}
			return m
		}
	}

	// An account that has spent its traffic allowance is refused, not disabled:
	// disabling would need an operator to re-enable it by hand after a top-up,
	// while a refusal clears itself the moment the limit is raised or the counter
	// is reset. An unidentified "Public" source has no allowance to exceed, so
	// this only ever applies to a client the access provider recognised.
	// Round 86: an anonymous allow_all source (activeClient nil)
	// still answers to the TENANT traffic cap — tenantAccess
	// QuotaExceeded(nil) is capExceeded, while the internal
	// panel's ClientService returns false for nil, so the
	// single-tenant shape is untouched. Degrade stays
	// direct-only below.
	// Round 64: quota is enforced after the matcher, below.
	// Refusing here killed the WHOLE device DNS (Secondary is
	// empty by design) including direct names that cost the
	// node nothing; an exhausted allowance must degrade to
	// direct-only, not blackhole the console.
	quotaExceeded := h.quota != nil && h.quota.QuotaExceeded(activeClient)

	q := r.Question[0]
	qName := strings.ToLower(q.Name)
	domain := strings.TrimSuffix(qName, ".")

	// 2. RFC 8482: never serve ANY. Dumping every RRset for a name is the
	// classic DNS amplification primitive, so refuse before any lookup.
	if q.Qtype == dns.TypeANY {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		h.logQuery(start, clientIP, accountName, proto, domain, "ANY refused", "BLOCK", false)
		return m
	}

	// 3. Custom record overrides outrank every preset rule. Both address
	// families are answered here — previously only A was intercepted, so a
	// client could reach the real host by asking for AAAA instead.
	if customIP, ok := h.matcher.GetCustomRecord(domain); ok && q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		// A custom-record name must not leak its real TXT/CNAME/MX
		// either: every other qtype sinks empty, never upstream.
		if net.ParseIP(strings.TrimSpace(customIP)) != nil {
			m := new(dns.Msg)
			m.SetReply(r)
			h.logQuery(start, clientIP, accountName, proto, domain, "Custom Record", "CUSTOM_SINK", false)
			return m
		}
	}
	if customIP, ok := h.matcher.GetCustomRecord(domain); ok && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) {
		if ip := net.ParseIP(strings.TrimSpace(customIP)); ip != nil {
			m := new(dns.Msg)
			m.SetReply(r)
			isV4 := ip.To4() != nil
			if isV4 && q.Qtype == dns.TypeA {
				if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, ip.String())); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			} else if !isV4 && q.Qtype == dns.TypeAAAA {
				if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN AAAA %s", q.Name, ip.String())); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			}
			// The other family deliberately gets an empty NOERROR.
			h.logQuery(start, clientIP, accountName, proto, domain, "Custom Record", "CUSTOM", false)
			return m
		}
	}

	// 4. Rule matcher (honoring per-client policy exceptions if configured)
	var action matcher.Action
	var ruleName string
	if activeClient != nil {
		// The subscriber's own profile_plan decides which categories may
		// proxy for them — not the whole allowed-plans union.
		action, ruleName = h.matcher.MatchForClientProfile(domain, activeClient.ProfilePlan, activeClient.CustomPolicies)
	} else {
		action, ruleName = h.matcher.Match(domain)
	}

	// directOverride: this name resolves direct even though
	// the matcher proxies it (learned SRV/CNAME target, or
	// quota direct-only below). filterBailiwick must know,
	// or it strips the real A record it just fetched for
	// being "proxied" and the client gets an empty NOERROR.
	directOverride := false
	if action == matcher.ActionProxy && h.isSRVDirectTarget(domain, clientIP) {
		action = matcher.ActionDirect
		ruleName = "SRV direct target (unrelayable port)"
		directOverride = true
	}
	if action == matcher.ActionProxy && h.isCNAMEDirectTarget(domain, clientIP) {
		action = matcher.ActionDirect
		ruleName = "CNAME direct target (forced-direct chain)"
		directOverride = true
	}
	// Round 74: quota refuses only the A leg. SRV discovery and
	// AAAA/HTTPS sinks must keep their normal answers; REFUSED
	// there hard-closed game login and some stubs treat it as
	// resolver failure.
	// Round 75: even the A leg is no longer REFUSED. With
	// Secondary empty by design, REFUSED on proxied names
	// still killed game login/device checks that only needed
	// SOME answer; an exhausted allowance degrades to
	// direct-only -- the real upstream A, no relay (the relay
	// itself stays quota-closed in the proxy) -- so the
	// device stays alive on its own line.
	quotaDirect := false
	if quotaExceeded && action == matcher.ActionProxy && q.Qtype == dns.TypeA {
		action = matcher.ActionDirect
		ruleName = "Traffic quota exceeded (direct-only)"
		directOverride = true
		quotaDirect = true
	}

	// logAction overrides the action label for the one proxied qtype
	// that is answered from upstream (SRV, below).
	logAction := ""
	if quotaDirect {
		logAction = "QUOTA_DIRECT"
	}
	switch action {
	case matcher.ActionBlock:
		m := new(dns.Msg)
		m.SetReply(r)
		if q.Qtype == dns.TypeA {
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 0.0.0.0", q.Name))
			if rr != nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "BLOCK", false)
		return m

	case matcher.ActionProxy:
		// SRV is discovery, not traffic (round 48). Sinking it empty
		// broke every service that finds its endpoint by SRV inside a
		// proxied zone — _xmpp-client._tcp for game chat above all:
		// the client never learned the host/port, so it never connected,
		// while the HTTPS names beside it worked. The SRV record itself
		// (target name + port) goes upstream and is answered for real;
		// what must not ride along is the target's real address in the
		// additional section, which filterBailiwick strips when the
		// target is proxied/blocked for this client. The client's next
		// query — the target's A — gets the ordinary proxy answer.
		if q.Qtype == dns.TypeSRV {
			logAction = "PROXY_SRV"
			break
		}
		publicIP := h.publicIP.Load().(string)
		// No usable public IP: fail closed. Falling through would hand the
		// client the real upstream address and silently bypass the proxy.
		if q.Qtype == dns.TypeA && publicIP == "" {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY_FAILED", false)
			return m
		}
		// HTTPS/SVCB records carry ipv4hint/ipv6hint that point clients straight
		// at the real host. Answer empty NOERROR so they fall back to the
		// proxied A record.
		if q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB {
			m := new(dns.Msg)
			m.SetReply(r)
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY_SVCB_SINK", false)
			return m
		}
		if q.Qtype == dns.TypeA && publicIP != "" {
			m := new(dns.Msg)
			m.SetReply(r)
			rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, publicIP))
			if err != nil {
				// Unreachable while SetPublicIP validates, but a distinct action
				// here means a future regression can never masquerade as a
				// successful proxy answer again (v2.1.0 B-13 remediation).
				h.proxyFailLog.Printf("[DNS] Could not build proxied A record for %s from public IP %q: %v", q.Name, publicIP, err)
				h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY_FAILED", false)
				m.SetRcode(r, dns.RcodeServerFailure)
				return m
			}
			m.Answer = append(m.Answer, rr)
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY", false)
			return m
		}
		if q.Qtype == dns.TypeAAAA {
			// Prevent IPv6 leak bypass: Return clean NOERROR without AAAA answer,
			// forcing client operating systems to use the proxied IPv4 A record.
			m := new(dns.Msg)
			m.SetReply(r)
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY_IPV6_SINK", false)
			return m
		}
		// Every remaining qtype (TXT/MX/CNAME/PTR/...) sinks
		// empty too. Falling through to upstream handed back the
		// REAL records of a proxied name — CNAME target, mail and
		// text records included — defeating the proxy entirely.
		// SRV is the one exception, handled at the top of this case.
		m := new(dns.Msg)
		m.SetReply(r)
		h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "PROXY_QTYPE_SINK", false)
		return m

	case matcher.ActionDirect:
		// Forced-direct names (STUN/TURN, voice media, unproxyable
		// ports — matcher/realtime.go) resolve A upstream to their
		// real server, which is what NAT traversal needs. Their
		// AAAA/HTTPS/SVCB answers are sunk empty instead: this is an
		// IPv4 relay product on a single DNS, and a real AAAA (or an
		// SVCB ipv6hint) sends the console's NAT test down an IPv6
		// path the subscriber's hotspot/line may not carry, where it
		// times out instead of falling back to the working IPv4
		// binding request. Empty NOERROR is the same answer the
		// proxy path gives, and stub resolvers treat it as "no IPv6
		// here, use the A record" rather than an error. Every other
		// qtype — A, SRV (_stun._udp), TXT — still goes upstream
		// untouched below.
		// Round 61: veto-direct bulk names sink AAAA/HTTPS/SVCB
		// too -- a real AAAA or SVCB ipv6hint/h3 sent the console
		// down a broken IPv6/QUIC leg on the leg that was
		// supposed to be the fast direct one.
		// Round 64: every direct name sinks AAAA/HTTPS/SVCB (IPv4 single-DNS product; real AAAA/h3 sent consoles down broken IPv6/QUIC legs).
		if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB {
			m := new(dns.Msg)
			m.SetReply(r)
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, "DIRECT_IPV6_SINK", false)
			return m
		}
	}

	// 5. Cache, consulted only on the DIRECT path. When the lookup ran before
	// the matcher, a client whose policy resolved to DIRECT populated an entry
	// that was then served to clients whose policy said PROXY or BLOCK,
	// silently bypassing their rules.
	//
	// Lookup, not Get: an entry that has just expired is still served, with a short
	// TTL, while it is refreshed behind the scenes, and an entry approaching expiry
	// is refreshed early. Either way nobody waits on an upstream for a name the
	// resolver already knows.
	if h.cache != nil {
		// LookupRequest, not a bare question lookup: the entry is chosen by
		// this request's DO/CD variant and the reply's OPT record and AD/CD
		// bits are rebuilt from this request, so nothing from the exchange
		// that fetched the answer — an ECS echo, a DO bit, an AD the client
		// never asked to see — is replayed to this client.
		if cachedResp, stale := h.cache.LookupRequest(r); cachedResp != nil {
			// Round 48: the cache key carries no client policy, but
			// filterBailiwick's verdict does. An answer cached for a
			// client whose policy sends a CNAME target (or an SRV/MX
			// additional address) direct carries the real address;
			// serving it verbatim to a client whose policy proxies
			// that target bypassed their rules entirely. Re-filter
			// every hit for the client asking: a full cached chain
			// truncates at the CNAME for a proxy-policy client, and
			// a truncated cached chain still gives a direct-policy
			// client the CNAME to re-query. Same for a forced-direct
			// name's additional AAAA cached from upstream.
			h.filterBailiwickFor(cachedResp, r, activeClient, directOverride)
			stripSuspectSinkholes(cachedResp, ruleName)
			// Round 71: every SRV answer teaches its
			// unrelayable proxied targets, whatever the
			// qname's verdict (see learnSRVDirectTargets).
			// After the filter, so only records actually
			// served teach, with the served TTL.
			if q.Qtype == dns.TypeSRV {
				h.learnSRVDirectTargets(cachedResp, activeClient, clientIP)
			}
			h.learnCNAMEDirectTargets(cachedResp, domain, activeClient, clientIP, directOverride)
			rule, act := "Cached", "CACHED"
			if logAction != "" {
				act = logAction + "_CACHED"
			}
			if stale {
				// Logged apart from a live hit: the client's experience is
				// identical, but an operator seeing a lot of these is looking at an
				// upstream that has stopped answering, not at a healthy cache.
				rule, act = "Cached (stale, refreshing)", "STALE"
			}
			h.logQuery(start, clientIP, accountName, proto, domain, rule, act, true)
			return cachedResp
		}
	}

	// 6. Query Upstream Resolver Pool (Fastest Racing), coalescing
	// identical concurrent misses and short-caching SERVFAILs.
	resp, shared, negCached, meta, err := h.exchangeCoalesced(r)
	if negCached {
		act := "SERVFAIL"
		if logAction != "" {
			act = logAction
		}
		h.logQuery(start, clientIP, accountName, proto, domain, "SERVFAIL (negative cache)", act, true)
		return resp
	}
	if err != nil {
		if !shared {
			h.upstreamErrLog.Printf("[DNS] Upstream query error for %s: %v", domain, err)
		}
		if logAction != "" {
			h.logQuery(start, clientIP, accountName, proto, domain, ruleName, logAction, shared)
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		return m
	}

	// Cache successful and authoritative-negative answers. NXDOMAIN was
	// excluded here, so every miss for a non-existent name re-queried upstream.
	// TC=1 messages are never cached (v2.1.0 B-01 remediation): a truncated
	// reply is an instruction to retry over TCP, not an answer — caching it
	// served the same partial to every client for a full TTL, and a TC=1 over
	// a connection transport is a protocol violation. The racer now refuses to
	// hand one back as a winner; this gate is the second fence.
	// Round 87: judge suspect BEFORE the strip. A sinkhole
	// in Additional (SRV/CNAME target, round 87 upstream)
	// made the answer suspect, the strip then removed the
	// private address, and the cache gate below re-judged
	// the cleaned remainder as trustworthy and cached an
	// answer only a filtered upstream vouched for. The
	// stripped answer still serves as the fallback it is;
	// it just never enters the cache. Custom Direct is
	// exempt, as with the strip itself: the operator
	// pointed that name at a private address on purpose,
	// so its answer is theirs to cache.
	suspectOrigin := false
	if resp != nil {
		h.filterBailiwickFor(resp, r, activeClient, directOverride)
		suspectOrigin = upstream.SuspectAnswer(resp) &&
			ruleName != matcher.RuleCustomDirect
		stripSuspectSinkholes(resp, ruleName)
	}
	// Round 83: a suspect negative answer may enter the
	// cache ONLY as a two-upstream consensus (same negative
	// class from two distinct upstreams) carrying an SOA,
	// and then only for 30-60s. A single suspect answer --
	// one filtered resolver's NXDOMAIN/NODATA -- is served
	// as fallback but never cached, exactly as before. The
	// shape is re-checked here, after bailiwick filtering,
	// so a stripped SOA or a surviving answer record
	// disqualifies it.
	consensusNegative := meta.ConsensusNegative &&
		upstream.SuspectAnswer(resp) && negativeWithSOA(resp)
	if !shared && h.cache != nil && resp != nil && !resp.Truncated &&
		(!suspectOrigin || consensusNegative) &&
		(resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
		// PutRequest keys the entry by this request's DO/CD variant and
		// strips the OPT record (ECS echo included) from the stored copy.
		// It runs before normalizeUpstreamReply below, which gates the AD
		// bit for this client: the cache must keep the upstream's raw AD,
		// or a later client that does ask for it would never see it.
		if consensusNegative {
			h.cache.PutRequestNegativeConsensus(r, resp)
			cache.CapTTLs(resp, 60)
		} else {
			h.cache.PutRequest(r, resp)
			// The cached copy is clamped to the configured TTL window; clamp the
			// answer this client gets too, so the first requester is not the one
			// client told to hold the record for longer than the cache will.
			h.cache.ClampTTLs(resp)
		}
	}

	// A stream client (TCP/DoT/DoH) must never receive TC=1 (RFC 7766 §4.2.2):
	// the whole point of a connection transport is that the answer fits. If a
	// truncated answer somehow survived the racer, answer SERVFAIL instead of
	// sending clients into a retry loop over a connection that cannot carry
	// the "please retry" flag usefully.
	if proto != "UDP" && resp != nil && resp.Truncated {
		h.tcLog.Printf("[DNS] upstream returned TC=1 on %s for %s; answering SERVFAIL", proto, domain)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		return m
	}

	if shared && h.cache != nil && resp != nil {
		h.cache.ClampTTLs(resp)
	}
	// Round 71: learn SRV direct targets from the exact
	// answer being served — after bailiwick filtering and
	// TTL clamping, for every SRV qname verdict — so the
	// learning window equals the served TTL (capped at
	// srvServedTTLMax inside).
	if resp != nil && q.Qtype == dns.TypeSRV {
		h.learnSRVDirectTargets(resp, activeClient, clientIP)
	}
	if resp != nil {
		h.learnCNAMEDirectTargets(resp, domain, activeClient, clientIP, directOverride)
	}
	normalizeUpstreamReply(resp, r)
	if logAction == "" {
		logAction = action.String()
	}
	h.logQuery(start, clientIP, accountName, proto, domain, ruleName, logAction, shared)
	return resp
}

// matchForClient is the matcher verdict for one name under one
// client's policy (the global verdict when there is no client, e.g.
// a background cache refresh). Every per-client filtering decision
// in filterBailiwick goes through it, so the chain, answer and
// additional checks cannot disagree about whose policy applies.
func (h *Handler) matchForClient(domain string, activeClient *database.Client) (matcher.Action, string) {
	if h.matcher == nil {
		return matcher.ActionDirect, "Direct"
	}
	if activeClient != nil {
		return h.matcher.MatchForClientProfile(domain, activeClient.ProfilePlan, activeClient.CustomPolicies)
	}
	return h.matcher.Match(domain)
}

// svcTarget is the TargetName of an HTTPS/SVCB record, the
// name its hints and ECH config actually describe.
func svcTarget(rr dns.RR) (string, bool) {
	switch t := rr.(type) {
	case *dns.HTTPS:
		return t.Target, true
	case *dns.SVCB:
		return t.Target, true
	}
	return "", false
}

// filterBailiwick strips records an upstream answer has no
// business carrying for this question (round 4): answer records
// outside the qname/CNAME chain, authority records that are not a
// parent-zone SOA/NS, and additional records nobody referenced.
// A CNAME chain that lands on a proxied/blocked name is truncated
// at the CNAME — the client re-queries the target and gets the
// sink/proxy answer instead of the real address riding along.
//
// Round 48 extends the same per-client policy to address records
// wherever they ride: an A/AAAA/HTTPS/SVCB record whose owner is
// proxied or blocked for this client is dropped from the answer
// and additional sections alike (the additional A behind an
// SRV/MX target was a straight bypass around the relay, and a
// proxied SRV answer must not carry the target's real address),
// and a forced-direct name never carries AAAA/HTTPS/SVCB in any
// section — sinking only the AAAA *query* left the additional
// section handing the console the IPv6 path the sink exists to
// withhold. It runs on fresh upstream answers, on cache hits
// (whose stored form was filtered for whoever fetched it, under
// their policy, not this client's) and on background refreshes.
func (h *Handler) filterBailiwick(resp, req *dns.Msg, activeClient *database.Client) {
	h.filterBailiwickFor(resp, req, activeClient, false)
}

// filterBailiwickFor is filterBailiwick with the round-75
// directOverride: the qname itself resolves direct for this
// client despite a proxy verdict (learned SRV/CNAME target,
// quota direct-only), so its chain/address records are kept
// like a forced-direct name's. Block verdicts still strip.
func (h *Handler) filterBailiwickFor(resp, req *dns.Msg, activeClient *database.Client, directOverride bool) {
	if resp == nil || len(req.Question) != 1 {
		return
	}
	norm := func(s string) string { return strings.ToLower(dns.Fqdn(s)) }
	_, qRule := h.matchForClient(strings.TrimSuffix(norm(req.Question[0].Name), "."), activeClient)
	qForcedDirect := matcher.IsForcedDirectRule(qRule) ||
		qRule == matcher.RuleDownloads || directOverride
	// addressAllowed reports whether an address-bearing record may
	// reach this client. Non-address records are not its business.
	// Verdicts are memoised per owner: a CDN answer carries many
	// address records under one name.
	type verdict struct {
		act  matcher.Action
		rule string
	}
	verdicts := map[string]verdict{}
	verdictFor := func(name string) verdict {
		v, ok := verdicts[name]
		if !ok {
			v.act, v.rule = h.matchForClient(name, activeClient)
			verdicts[name] = v
		}
		return v
	}
	addressAllowed := func(rr dns.RR) bool {
		switch rr.Header().Rrtype {
		case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
		default:
			return true
		}
		owner := strings.TrimSuffix(norm(rr.Header().Name), ".")
		v := verdictFor(owner)
		act := v.act
		// Round 74: a forced-direct/downloads-veto qname keeps
		// its verdict through its CNAME chain. The chain target
		// often sits under a proxied wildcard zone; truncating
		// there sent the console back for the target alone and
		// it got the node IP -- upload/presence/game legs the
		// relay cannot carry went straight back into it.
		if act == matcher.ActionBlock ||
			(act == matcher.ActionProxy && !qForcedDirect) {
			return false
		}
		// Round 68: IPv4 single-DNS product -- AAAA/HTTPS/
		// SVCB never ride along in Answer/Additional for ANY
		// direct name. Sinking only the AAAA query (round 64)
		// left the Additional section handing the console
		// the broken IPv6/QUIC leg the sink exists to withhold.
		if rr.Header().Rrtype != dns.TypeA {
			return false
		}
		// Round 62: an HTTPS/SVCB record is judged by its
		// TARGET as well as its owner. A direct qname whose
		// ServiceMode/AliasMode target is proxied for this
		// client carried the target's real ipv4hint/ipv6hint
		// (and ECH config) straight past the relay: the A
		// path truncated at the CNAME and steered here, the
		// HTTPS path connected direct and region-blocked.
		// Dropping the record makes the stub fall back to
		// the A query, which is the steered path. A "."
		// target is the owner itself, already judged above.
		if target, ok := svcTarget(rr); ok && target != "." && target != "" {
			tv := verdictFor(strings.TrimSuffix(norm(target), "."))
			if tv.act == matcher.ActionProxy ||
				tv.act == matcher.ActionBlock {
				return false
			}
			if (matcher.IsForcedDirectRule(tv.rule) ||
				tv.rule == matcher.RuleDownloads) &&
				rr.Header().Rrtype != dns.TypeA {
				return false
			}
		}
		return true
	}
	chain := map[string]bool{norm(req.Question[0].Name): true}
	// Expand the CNAME chain from the answer itself, truncating
	// where it crosses into proxy/block territory for this client.
	for {
		grew := false
		for _, rr := range resp.Answer {
			cn, ok := rr.(*dns.CNAME)
			if !ok || !chain[norm(cn.Hdr.Name)] {
				continue
			}
			target := norm(cn.Target)
			if chain[target] {
				continue
			}
			targetDomain := strings.TrimSuffix(target, ".")
			act, _ := h.matchForClient(targetDomain, activeClient)
			if act == matcher.ActionBlock ||
				(act == matcher.ActionProxy && !qForcedDirect) {
				continue // do not admit the target into the chain
			}
			chain[target] = true
			grew = true
		}
		if !grew {
			break
		}
	}
	answer := resp.Answer[:0]
	referenced := map[string]bool{}
	for name := range chain {
		referenced[name] = true
	}
	for _, rr := range resp.Answer {
		if !chain[norm(rr.Header().Name)] {
			continue
		}
		if !addressAllowed(rr) {
			continue
		}
		answer = append(answer, rr)
		switch t := rr.(type) {
		case *dns.MX:
			referenced[norm(t.Mx)] = true
		case *dns.NS:
			referenced[norm(t.Ns)] = true
		case *dns.SRV:
			referenced[norm(t.Target)] = true
		}
	}
	resp.Answer = answer
	ns := resp.Ns[:0]
	for _, rr := range resp.Ns {
		owner := norm(rr.Header().Name)
		keep := false
		if rr.Header().Rrtype == dns.TypeSOA || rr.Header().Rrtype == dns.TypeNS {
			for name := range chain {
				if name == owner || strings.HasSuffix(name, "."+owner) {
					keep = true
					break
				}
			}
		}
		if keep {
			ns = append(ns, rr)
			if t, ok := rr.(*dns.NS); ok {
				referenced[norm(t.Ns)] = true
			}
		}
	}
	resp.Ns = ns
	extra := resp.Extra[:0]
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			extra = append(extra, rr)
			continue
		}
		if !referenced[norm(rr.Header().Name)] {
			continue
		}
		if !addressAllowed(rr) {
			continue
		}
		// An additional CNAME whose target is proxied/blocked for
		// this client is the same bypass one hop removed: a stub
		// that follows it lands on the real chain without ever
		// asking this resolver about the target.
		if cn, ok := rr.(*dns.CNAME); ok {
			act, _ := h.matchForClient(strings.TrimSuffix(norm(cn.Target), "."), activeClient)
			if act == matcher.ActionProxy || act == matcher.ActionBlock {
				continue
			}
		}
		extra = append(extra, rr)
	}
	resp.Extra = extra
}

// normalizeUpstreamReply rebuilds the parts of a fresh upstream reply that
// describe the upstream exchange rather than the answer, for the client that
// actually asked. The cached path gets the same treatment from
// cache.LookupRequest; without it here the first client got whatever the
// upstream sent and every later client got the rebuilt form.
//
//   - CD mirrors the request; AD survives only when the client asked to hear
//     about authentication (AD or DO in the query, RFC 4035 §3.2.3) and did
//     not disable checking.
//   - An OPT record is present exactly when the request carried one
//     (RFC 6891 §6.1.1), with the request's DO bit. Other options (an EDE
//     explaining a refusal, say) are kept; an ECS option is not — it echoes
//     the subnet this resolver advertised upstream, which is the operator's
//     configuration, not the client's business.
//   - An extended rcode cannot be delivered to a client that sent no OPT, so
//     that reply becomes SERVFAIL rather than a NOERROR with the interesting
//     bits silently dropped.
func normalizeUpstreamReply(resp, req *dns.Msg) {
	if resp == nil || req == nil {
		return
	}
	reqOpt := req.IsEdns0()
	do := reqOpt != nil && reqOpt.Do()

	resp.CheckingDisabled = req.CheckingDisabled
	resp.AuthenticatedData = resp.AuthenticatedData && !req.CheckingDisabled && (req.AuthenticatedData || do)

	respOpt := resp.IsEdns0()
	if reqOpt == nil {
		if respOpt != nil && respOpt.ExtendedRcode() != 0 {
			// SetRcode does not clear the sections, and a SERVFAIL carrying
			// the answer it is disowning (OPT included) is worse than bare.
			resp.Answer, resp.Ns, resp.Extra = nil, nil, nil
			resp.SetRcode(req, dns.RcodeServerFailure)
			return
		}
		resp.Answer = withoutOPT(resp.Answer)
		resp.Ns = withoutOPT(resp.Ns)
		resp.Extra = withoutOPT(resp.Extra)
		return
	}
	if respOpt == nil {
		resp.SetEdns0(1232, do)
		return
	}
	respOpt.SetDo(do)
	kept := respOpt.Option[:0]
	for _, o := range respOpt.Option {
		if o.Option() != dns.EDNS0SUBNET {
			kept = append(kept, o)
		}
	}
	for i := len(kept); i < len(respOpt.Option); i++ {
		respOpt.Option[i] = nil
	}
	respOpt.Option = kept
}

// withoutOPT drops OPT records from a section. The cache has its own copy for
// the stored form; this one is for a reply on its way to a client that never
// sent OPT.
func withoutOPT(rrs []dns.RR) []dns.RR {
	kept := rrs[:0]
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeOPT {
			kept = append(kept, rr)
		}
	}
	for i := len(kept); i < len(rrs); i++ {
		rrs[i] = nil
	}
	return kept
}

func (h *Handler) logQuery(start time.Time, ip, account, proto, domain, rule, action string, cached bool) {
	if h.telemetry == nil {
		return
	}
	h.telemetry.PushQueryLog(database.QueryLogItem{
		Timestamp:   start,
		ClientIP:    ip,
		AccountName: account,
		Protocol:    proto,
		Domain:      domain,
		RuleMatched: rule,
		Action:      action,
		LatencyMs:   float64(time.Since(start).Microseconds()) / 1000.0,
		Cached:      cached,
	})
}
