package upstream

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type UpstreamPool struct {
	mu          sync.RWMutex
	upstreams   []string
	timeout     time.Duration
	udpClient   *dns.Client
	tcpClient   *dns.Client
	racing      bool
	ecsClientIP net.IP
	stats       map[string]*upstreamStatInternal
	// exchangeSem bounds concurrent upstream exchanges (round 6).
	// Per-tenant pools each had no ceiling at all, so tenant count
	// multiplied upstream sockets/goroutines; the agent installs
	// ONE shared semaphore on every pool. Atomic (round 7): the
	// budget can be swapped while exchanges run, and a plain field
	// raced — worse, acquire read one channel and the deferred
	// release read the field again, releasing into the NEW
	// semaphore (slot theft, or a deadlock when it was empty).
	exchangeSem atomic.Pointer[exchangeSemaphore]
	// cnameCache memoises LookupCNAMEChain for relay
	// admission: most direct names have no chain, and the
	// relay re-checks admission every sever sweep, so an
	// uncached lookup would tax the pool per connection for
	// a refusal. 60s TTL, size-capped, empty results cached.
	cnameMu    sync.Mutex
	cnameCache map[string]cnameCacheEntry
	// ipCache memoises LookupIP for relay targets (round
	// 62): every relay connection used to re-resolve its
	// target uncached and uncoalesced, so a store/asset
	// burst multiplied into twice as many upstream
	// exchanges and drained the shared attempt budget the
	// subscriber DNS path needs. TTL-clamped, size-capped,
	// errors never cached; ipInflight coalesces concurrent
	// lookups of one host into a single upstream exchange.
	ipMu       sync.Mutex
	ipCache    map[string]ipCacheEntry
	ipInflight map[string]*ipCall
	// lookupIPFunc is the uncached lookup, replaceable in
	// tests. Nil means lookupIPUncached.
	lookupIPFunc func(ctx context.Context, host string) ([]netip.Addr, time.Duration, error)
}

type ipCacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type ipCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

type cnameCacheEntry struct {
	chain []string
	at    time.Time
}

// upstreamCacheCap bounds ipCache and cnameCache.
const upstreamCacheCap = 4096

// trimUpstreamCache makes room for one new entry in a full
// cache (round 80). Both caches used to clear wholesale at the
// cap, so the 4097th distinct relay target evicted every warm
// entry at once and the next burst re-resolved the whole working
// set through the shared upstream budget -- the thundering herd
// the caches exist to prevent, self-inflicted once per cap
// cycle. Now expired entries go first, and if the cache is
// still full a quarter of it goes (map iteration order is
// randomised, so the quarter is an arbitrary sample rather than
// a correlated slice of the working set). Caller holds the
// cache's mutex and calls only when inserting a new key.
func trimUpstreamCache[V any](m map[string]V, expired func(V) bool) {
	if len(m) < upstreamCacheCap {
		return
	}
	for k, v := range m {
		if expired(v) {
			delete(m, k)
		}
	}
	if len(m) < upstreamCacheCap {
		return
	}
	drop := len(m) / 4
	for k := range m {
		if drop == 0 {
			break
		}
		delete(m, k)
		drop--
	}
}

// exchangeSemaphore wraps the channel so atomic.Pointer can hold it.
type exchangeSemaphore struct{ ch chan struct{} }

// DefaultExchangeConcurrency is one pool's exchange ceiling when
// no shared budget is installed.
const DefaultExchangeConcurrency = 512

// MaxUpstreams caps the pool size (round 8): the list was
// unbounded, so a pasted/configured list of thousands multiplied
// racing goroutines, benchmark probes and stats without limit.
const MaxUpstreams = 32

// SetExchangeBudget installs a shared exchange semaphore (the
// node agent passes the same channel to every tenant pool).
func (p *UpstreamPool) SetExchangeBudget(sem chan struct{}) {
	if sem != nil {
		p.exchangeSem.Store(&exchangeSemaphore{ch: sem})
	}
}

type upstreamStatInternal struct {
	mu          sync.Mutex
	avgLatency  time.Duration
	hits        uint64
	errors      uint64
	lastUpdated time.Time
}

// normalizeUpstreams cleans a raw upstream list: trims blanks, appends the
// default DNS port when missing, drops entries that are not a usable
// host:port, and de-duplicates. An upstream without a port silently fails
// every exchange, so normalizing here is what keeps a typo from taking the
// whole resolver offline.
func normalizeUpstreams(list []string) []string {
	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		host, port, err := net.SplitHostPort(u)
		if err != nil {
			// No port (or an IPv6 literal without brackets) — try adding :53.
			candidate := net.JoinHostPort(u, "53")
			if h, p, err2 := net.SplitHostPort(candidate); err2 == nil {
				host, port = h, p
			} else {
				continue
			}
		}
		host = strings.TrimSpace(host)
		if host == "" || port == "" {
			continue
		}
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			continue
		}
		if !validUpstreamHost(host) {
			continue
		}
		addr := net.JoinHostPort(host, port)
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
		if len(out) >= MaxUpstreams {
			break
		}
	}
	return out
}

// validUpstreamHost reports whether host is an IP literal or a plausible DNS
// name. Without this check net.JoinHostPort accepted anything that was not
// already host:port — "8.8.8.8:53:53" became "[8.8.8.8:53:53]:53", and
// "1.1.1.1 8.8.8.8" became a single bracketed host — so a config typo was stored
// as a real upstream that then failed every exchange. From the dashboard that
// looks like a dead resolver rather than a line the operator mistyped.
func validUpstreamHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	// SplitSeq rather than Split: this runs on every upstream the operator saves
	// and the labels are only inspected, never kept, so there is no reason to
	// allocate a slice for them.
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// parseECSClientIP validates the operator's configured EDNS Client Subnet
// address. It is a single address for the whole resolver on purpose — see the
// note on attachECS — so getting it wrong is a silent, resolver-wide mistake, and
// the two ways to get it wrong both used to pass without a word:
//
//   - An unparseable value became "no ECS at all". The operator configured a
//     feature, the daemon disabled it, and nothing said so.
//   - A private, loopback or link-local address was sent verbatim. No upstream can
//     geolocate 192.168.1.10; RFC 7871 §5 says to treat such an address as
//     unroutable, so the option is either ignored (the good case) or answered from
//     the resolver's own location while the operator believes otherwise. Either
//     way it is inert configuration that looks active.
//
// Rejecting loudly and running without ECS is the honest outcome: the resolver
// still answers every query, and the log line says exactly what was discarded.
func parseECSClientIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	ip := net.ParseIP(raw)
	if ip == nil {
		log.Printf("[Upstream] Ignoring ecs_client_ip %q: not an IP address. EDNS Client Subnet is disabled.", raw)
		return nil
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		log.Printf("[Upstream] Ignoring ecs_client_ip %s: not a public address, so no upstream can locate it. EDNS Client Subnet is disabled.", ip)
		return nil
	}

	// Log what is actually advertised, not what was configured: the address is
	// masked to /24 or /56 before it leaves, and an operator checking whether they
	// leaked a subscriber's exact address should be able to read the answer here.
	if v4 := ip.To4(); v4 != nil {
		log.Printf("[Upstream] EDNS Client Subnet advertising %s/24", v4.Mask(net.CIDRMask(24, 32)))
	} else {
		log.Printf("[Upstream] EDNS Client Subnet advertising %s/56", ip.Mask(net.CIDRMask(56, 128)))
	}
	return ip
}

func NewUpstreamPool(upstreams []string, timeout time.Duration, racing bool, ecsIP string) *UpstreamPool {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}

	normalized := normalizeUpstreams(upstreams)

	pool := &UpstreamPool{
		upstreams:   normalized,
		timeout:     timeout,
		racing:      racing,
		ecsClientIP: parseECSClientIP(ecsIP),
		stats:       make(map[string]*upstreamStatInternal),
		udpClient: &dns.Client{
			Net:     "udp",
			Timeout: timeout,
		},
		tcpClient: &dns.Client{
			Net:     "tcp",
			Timeout: timeout,
		},
	}

	pool.exchangeSem.Store(&exchangeSemaphore{
		ch: make(chan struct{}, DefaultExchangeConcurrency)})
	for _, u := range normalized {
		pool.stats[u] = &upstreamStatInternal{
			avgLatency:  12 * time.Millisecond,
			lastUpdated: time.Now(),
		}
	}

	// No probe from here. Latency is pre-seeded above, so the pool is usable the
	// instant it is built, and the caller decides when to spend network I/O on
	// measuring it: the daemon fires BenchmarkAll once at startup, the dashboard
	// and the TUI fire it on demand. A probe launched from the constructor had no
	// handle to cancel or await, which made every test that reads these stats race
	// an unstoppable goroutine and put ~65 real DNS queries into a unit-test run.
	return pool
}

func (p *UpstreamPool) recordStat(addr string, latency time.Duration, success bool) {
	p.mu.RLock()
	stat, ok := p.stats[addr]
	p.mu.RUnlock()

	if !ok {
		return
	}

	stat.mu.Lock()
	defer stat.mu.Unlock()

	if success {
		stat.hits++
		if stat.avgLatency == 0 {
			stat.avgLatency = latency
		} else {
			stat.avgLatency = (stat.avgLatency*7 + latency*3) / 10
		}
	} else {
		stat.errors++
		// Round 68: a dead upstream kept its seeded 12ms
		// forever (errors never touched avgLatency) and the
		// score penalty capped at 2x, so it launched first
		// on every miss and taxed each one a hedge delay.
		if latency > stat.avgLatency {
			stat.avgLatency = (stat.avgLatency*7 + latency*3) / 10
		}
	}
	stat.lastUpdated = time.Now()
}

// BenchmarkAll probes every upstream once and folds the round-trip time into its
// latency estimate. Only a resolver that actually answers the probe counts:
// scoring a refusal by its round-trip time alone ranked an instantly-refusing
// resolver as the fastest in the pool, which is exactly the one the dashboard
// should not be recommending — and the same goes for one that answers a question
// nobody asked.
func (p *UpstreamPool) BenchmarkAll() {
	m := new(dns.Msg)
	m.SetQuestion("cloudflare.com.", dns.TypeA)

	p.mu.RLock()
	servers := make([]string, len(p.upstreams))
	copy(servers, p.upstreams)
	p.mu.RUnlock()

	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			release, aerr := p.acquireAttempt(context.Background())
			if aerr != nil {
				return
			}
			defer release()
			start := time.Now()
			// Round 86: never share one message (one transaction
			// ID) across concurrent attempts.
			resp, _, err := p.udpClient.Exchange(attemptQuery(m), addr)
			dur := time.Since(start)
			p.recordStat(addr, dur, err == nil && usableRcode(resp) && answersTheQuestion(m, resp))
		}(s)
	}
	wg.Wait()
}

// Exchange is the client-facing exchange: the operator's
// ecs_client_ip (the subscriber subnet) may ride along, so a
// direct name's CDN answer is placed near the subscriber who
// will connect to it directly.
func (p *UpstreamPool) Exchange(req *dns.Msg) (*dns.Msg, time.Duration, string, error) {
	resp, dur, addr, _, err := p.exchange(req, true)
	return resp, dur, addr, err
}

// ExchangeMeta is what the exchange learned beyond the answer
// itself (round 83): how many DISTINCT upstreams independently
// returned the same suspect-negative class (NXDOMAIN, or
// filtered NODATA) as the answer being served, and whether
// that is a two-member consensus carrying an SOA. Only a
// consensus negative may enter the cache (30-60s); a single
// suspect answer never does -- one filtered resolver must not
// poison a name for every subscriber.
type ExchangeMeta struct {
	NegativeVotes     int
	ConsensusNegative bool
}

// ExchangeWithMeta is Exchange plus the consensus metadata
// for the handler's negative-cache gate.
func (p *UpstreamPool) ExchangeWithMeta(req *dns.Msg) (*dns.Msg, time.Duration, string, ExchangeMeta, error) {
	return p.exchange(req, true)
}

// negativeClass names the suspect-negative shape of resp:
// "nxdomain", "nodata" (NOERROR, empty answer, suspect for
// the qtype), or "" for anything else (positive, sinkhole,
// error). Votes only count within one class: an NXDOMAIN
// plus a NODATA is disagreement, not consensus.
func negativeClass(resp *dns.Msg) string {
	if resp == nil || resp.Truncated {
		return ""
	}
	switch {
	case resp.Rcode == dns.RcodeNameError:
		return "nxdomain"
	case resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 0 &&
		suspectAnswer(resp):
		return "nodata"
	}
	return ""
}

func hasSOARecord(resp *dns.Msg) bool {
	if resp == nil {
		return false
	}
	for _, rr := range resp.Ns {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

// consensusMeta folds the per-class vote counts into the
// metadata for the fallback answer being served.
func consensusMeta(fallback *dns.Msg, votes map[string]int) ExchangeMeta {
	class := negativeClass(fallback)
	if class == "" {
		return ExchangeMeta{}
	}
	n := votes[class]
	return ExchangeMeta{
		NegativeVotes:     n,
		ConsensusNegative: n >= 2 && hasSOARecord(fallback),
	}
}

// exchangeWithoutECS is for the relay's own target lookups
// (round 77): the node dials that target itself, so
// advertising the subscriber subnet placed the CDN edge near
// the subscriber and the relay then dialled across the
// continent to it. No ECS = placement by the resolver's own
// location, the leg the bytes actually travel. (On the node
// the pool is built with no ECS at all; this binds the
// standalone shape where an operator configured one.)
func (p *UpstreamPool) exchangeWithoutECS(req *dns.Msg) (*dns.Msg, time.Duration, string, error) {
	resp, dur, addr, _, err := p.exchange(req, false)
	return resp, dur, addr, err
}

func (p *UpstreamPool) exchange(req *dns.Msg, withECS bool) (*dns.Msg, time.Duration, string, ExchangeMeta, error) {
	if req == nil {
		return nil, 0, "", ExchangeMeta{}, errors.New("nil dns request")
	}

	p.mu.RLock()
	upstreams := make([]string, len(p.upstreams))
	copy(upstreams, p.upstreams)
	racing := p.racing
	timeout := p.timeout
	ecs := p.ecsClientIP
	p.mu.RUnlock()
	if !withECS {
		ecs = nil
	}

	if len(upstreams) == 0 {
		return nil, 0, "", ExchangeMeta{}, errors.New("no upstream resolvers configured")
	}

	// Round 67: launch order by measured latency/error, not
	// list order -- a slow/filtered head upstream taxed
	// every query a hedge (or a full timeout sequential).
	upstreams = p.orderByLatency(upstreams)

	// No per-exchange slot (round 8): the semaphore counts
	// ATTEMPTS (sockets), acquired in queryOne — one exchange
	// racing N upstreams with TCP retries holds N+ sockets, and
	// counting it as one let the real socket count multiply past
	// the budget by the pool size.
	queryMsg := p.prepareQuery(req, ecs)

	if racing && len(upstreams) > 1 {
		return p.exchangeRacing(queryMsg, upstreams, timeout)
	}

	return p.exchangeSequential(queryMsg, upstreams, timeout)
}

// usableRcode reports whether an answer is one the client can be given as final.
//
// Only NOERROR and NXDOMAIN are: NXDOMAIN is an authoritative "this name does
// not exist" and must never be retried elsewhere. SERVFAIL, REFUSED, NOTIMP and
// FORMERR are that particular resolver declining, not an answer — and on a
// filtered network they are the normal reply for exactly the domains this
// resolver exists to reach. Treating them as answers meant the fastest upstream
// won the race with a REFUSED while a working upstream was still in flight, so a
// game launcher got a hard failure that a plain public resolver would have
// answered.
func usableRcode(resp *dns.Msg) bool {
	if resp == nil {
		return false
	}
	// A TC=1 answer is a POINTER, not an answer (v2.1.0 B-01 remediation): the
	// payload is deliberately clipped and the client is told to re-ask over
	// TCP. Treating it as usable let a partial beat a complete answer from a
	// slower upstream in racing mode, land in the cache for a full TTL, and —
	// worst of all — be served with TC=1 over TCP/DoT/DoH, which RFC 7766
	// §4.2.2 forbids on a connection transport. The UDP retry in exchange()
	// already re-asks over TCP; if that retry also fails, the honest result is
	// a failure, and "clipped beats nothing" no longer poisons the cache.
	if resp.Truncated {
		return false
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return true
	default:
		return false
	}
}

// suspectAnswer is a usable-but-untrusted answer (round 67):
// NXDOMAIN or a sinkhole address (0.0.0.0/private/CGNAT/
// loopback) from a filtered resolver. It must not win the
// race or enter the cache while another upstream may answer
// for real; it is held as fallback and only served when no
// upstream gives a real answer (consensus by exhaustion).
func suspectAnswer(resp *dns.Msg) bool {
	if resp == nil {
		return false
	}
	if resp.Rcode == dns.RcodeNameError {
		return true
	}
	if resp.Rcode != dns.RcodeSuccess {
		return false
	}
	// Round 68: filtered NODATA -- NOERROR with no address
	// for an A/AAAA question -- won the race and was cached.
	// Round 71: a CNAME-only answer is NOT that. A CDN name
	// legitimately answers A with just the CNAME (the target's
	// address is a separate lookup, suspect-checked on its
	// own); calling it suspect held every such answer as
	// fallback, kept it out of the cache, and let a slower
	// upstream's answer win over a real one.
	if len(resp.Question) == 1 &&
		(resp.Question[0].Qtype == dns.TypeA ||
			resp.Question[0].Qtype == dns.TypeAAAA) {
		hasAddr := false
		for _, rr := range resp.Answer {
			switch rr.(type) {
			case *dns.A, *dns.AAAA, *dns.CNAME:
				hasAddr = true
			}
		}
		if !hasAddr {
			return true
		}
	}
	// Round 77: the same filtered-NODATA shape for SRV.
	// Game chat/presence discovery (_xmpp-client._tcp, PS
	// service SRV) answered empty by a filtered upstream won
	// the race and was cached, so the client never learned
	// the endpoint while every HTTPS name beside it worked.
	// A CNAME-only SRV answer is real (the target's SRV is a
	// separate lookup), exactly as for A above. Genuine SRV
	// NODATA still serves as fallback/consensus -- it just
	// cannot beat a real answer or enter the cache.
	if len(resp.Question) == 1 &&
		resp.Question[0].Qtype == dns.TypeSRV {
		hasSRV := false
		for _, rr := range resp.Answer {
			switch rr.(type) {
			case *dns.SRV, *dns.CNAME:
				hasSRV = true
			}
		}
		if !hasSRV {
			return true
		}
	}
	// Round 87: a sinkhole address in the ADDITIONAL
	// section makes the answer suspect exactly like one in
	// the answer section. The SRV/CNAME early return above
	// used to declare the answer real without ever looking
	// at Additional, so a filtered upstream's SRV answer
	// carrying a private/CGNAT target address in Additional
	// won the race, was cached, and handed the console a
	// blackhole endpoint beside a perfectly real SRV
	// record -- the handler's strip only ran on answers
	// already judged suspect, which this never was. The
	// same held for a CNAME-only A answer and for a public
	// A answer with a private Additional riding along.
	for _, section := range [][]dns.RR{resp.Answer, resp.Extra} {
		for _, rr := range section {
			if ip, ok := rrAddress(rr); ok && sinkholeAddr(ip) {
				return true
			}
		}
	}
	return false
}

// rrAddress is the address an A/AAAA record carries.
func rrAddress(rr dns.RR) (net.IP, bool) {
	switch t := rr.(type) {
	case *dns.A:
		return t.A, true
	case *dns.AAAA:
		return t.AAAA, true
	default:
		return nil, false
	}
}

// sinkholeAddr is the filtered-resolver address shape:
// unspecified, loopback, private, link-local or CGNAT. A
// public upstream has no business answering a public name
// with one of these.
//
// Round 85: the non-routable IPv4 blocks join the list —
// 198.18.0.0/15 above all, the benchmarking range that
// fake-IP resolvers (Clash/sing-box) and some filtered
// upstreams answer with. The relay's target guard already
// refused to dial these ranges; the DNS path still let a
// fast fake-IP answer win the race, enter the cache and
// send the console to a blackhole. Documentation ranges
// (192.0.2.0/24 and friends) stay out on purpose: they are
// this codebase's own test-fixture "public" addresses and
// no filter answers with them.
func sinkholeAddr(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		switch {
		case b[0] == 100 && b[1]&0xc0 == 64: // CGNAT 100.64.0.0/10
			return true
		case b[0] == 198 && b[1]&0xfe == 18: // benchmarking/fake-IP 198.18.0.0/15
			return true
		case b[0] == 192 && b[1] == 0 && b[2] == 0: // IETF protocol assignments 192.0.0.0/24
			return true
		case b[0] >= 240: // reserved 240.0.0.0/4 + broadcast
			return true
		}
	}
	return false
}

// SuspectAnswer is suspectAnswer for the DNS handler's cache
// gate (round 68: a suspect fallback must never be cached).
func SuspectAnswer(resp *dns.Msg) bool { return suspectAnswer(resp) }

// StripSinkholeAddresses removes sinkhole A/AAAA records
// (round 79) from a suspect fallback that also carries a
// real answer: the mixed public+private answer was served
// verbatim on the direct path, so the client was handed a
// private address to dial beside the real one and
// happy-eyeballs could pick the blackhole. Round 87: a
// real SRV/CNAME (or any non-address) answer counts as
// the real part too -- its Additional section carrying a
// private/CGNAT target address is stripped while the
// SRV/CNAME itself is kept, where before the strip
// required a public address in the answer section and
// left the blackhole target untouched. Only the mixed
// shape is touched -- a pure-sinkhole address fallback
// keeps serving as the consensus answer it is.
// Reports whether anything was stripped.
func StripSinkholeAddresses(resp *dns.Msg) bool {
	if resp == nil {
		return false
	}
	hasReal := false
	for _, rr := range resp.Answer {
		if ip, ok := rrAddress(rr); ok {
			if !sinkholeAddr(ip) {
				hasReal = true
				break
			}
			continue
		}
		// A discovery/chain answer record is a real answer
		// whose sinkhole Additional must not ride along.
		switch rr.(type) {
		case *dns.SRV, *dns.CNAME, *dns.MX, *dns.NS,
			*dns.PTR, *dns.TXT, *dns.SOA:
			hasReal = true
		}
		if hasReal {
			break
		}
	}
	if !hasReal {
		return false
	}
	strip := func(rrs []dns.RR) ([]dns.RR, bool) {
		out := rrs[:0]
		removed := false
		for _, rr := range rrs {
			if ip, ok := rrAddress(rr); ok && sinkholeAddr(ip) {
				removed = true
				continue
			}
			out = append(out, rr)
		}
		return out, removed
	}
	var removedAnswer, removedExtra bool
	resp.Answer, removedAnswer = strip(resp.Answer)
	resp.Extra, removedExtra = strip(resp.Extra)
	return removedAnswer || removedExtra
}

func (p *UpstreamPool) orderByLatency(upstreams []string) []string {
	if len(upstreams) < 2 {
		return upstreams
	}
	type scored struct {
		addr  string
		score float64
		idx   int
	}
	p.mu.RLock()
	out := make([]scored, len(upstreams))
	for i, addr := range upstreams {
		score := float64(12 * time.Millisecond)
		if st, ok := p.stats[addr]; ok {
			st.mu.Lock()
			score = float64(st.avgLatency)
			if total := st.hits + st.errors; total > 0 {
				score *= 1 + 9*float64(st.errors)/float64(total)
			}
			st.mu.Unlock()
		}
		out[i] = scored{addr, score, i}
	}
	p.mu.RUnlock()
	slices.SortStableFunc(out, func(a, b scored) int {
		if a.score != b.score {
			if a.score < b.score {
				return -1
			}
			return 1
		}
		return a.idx - b.idx
	})
	ordered := make([]string, len(out))
	for i, o := range out {
		ordered[i] = o.addr
	}
	return ordered
}

// ErrQuestionMismatch is an upstream reply that answers something other than what
// was asked. It is a failure, not an answer: the caller must try another upstream.
var ErrQuestionMismatch = errors.New("upstream answered a different question")

// answersTheQuestion reports whether a reply belongs to req.
//
// miekg/dns correlates a reply to a query by transaction ID and nothing else, and
// usableRcode looks only at the rcode, so without this check an answer for some
// other name is accepted — and the handler then stores it in the cache under the
// name the client asked for, where every later client is served it too. That is
// cache poisoning, and over plaintext UDP the ID plus the source port is the whole
// of what an off-path attacker has to guess. Every production resolver (BIND,
// Unbound, dnsmasq) makes this check; dropping the reply costs one lost race,
// because the caller treats a mismatch like any other upstream failure and the
// next upstream answers.
func answersTheQuestion(req, resp *dns.Msg) bool {
	if req == nil || resp == nil {
		return false
	}
	// Anything other than exactly one question on both sides is uncorrelatable: this
	// resolver only ever forwards a single-question query, so a reply carrying none
	// or several is not one of ours to match.
	if len(req.Question) != 1 || len(resp.Question) != 1 {
		return false
	}
	// Round 85: QR and opcode are part of the correlation.
	// miekg's client checks the transaction ID only, so a
	// query-shaped packet (QR=0, or a NOTIFY/UPDATE frame)
	// that guessed ID+port was accepted as the answer,
	// served to the stub with QR=0 — which every stub
	// discards — and cached for a full TTL.
	if !resp.Response || resp.Opcode != req.Opcode {
		return false
	}
	asked, answered := req.Question[0], resp.Question[0]

	// Case-insensitively, per RFC 4343. A byte comparison would be wrong even absent
	// an attacker: an upstream may echo the name in any case, and 0x20-encoding — the
	// anti-spoofing trick of randomising that case on purpose — depends on it.
	return answered.Qtype == asked.Qtype &&
		answered.Qclass == asked.Qclass &&
		strings.EqualFold(answered.Name, asked.Name)
}

// questionSummary names a message's question for a log line, including the case
// where there is nothing to name.
func questionSummary(m *dns.Msg) string {
	if m == nil {
		return "no reply"
	}
	if len(m.Question) == 0 {
		return "no question"
	}
	q := m.Question[0]
	return q.Name + " " + dns.Type(q.Qtype).String()
}

// queryOne sends one query to one upstream, retrying over TCP when the answer
// comes back truncated so large RRsets (many A records, DNSSEC) are not silently
// clipped. A failed TCP retry leaves the truncated UDP answer in place — clipped
// beats nothing. Whatever comes back has to answer the question that was asked.
// acquireAttempt takes one socket slot from the shared budget.
// Brief queue, then refuse: an unbounded wait would just move the
// pile-up into handler goroutines. The returned release must be
// called exactly once.
func (p *UpstreamPool) acquireAttempt(ctx context.Context) (func(), error) {
	sem := p.exchangeSem.Load()
	if sem == nil {
		return func() {}, nil
	}
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case sem.ch <- struct{}{}:
		return func() { <-sem.ch }, nil
	case <-timer.C:
		return nil, errors.New("upstream concurrency budget exhausted")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// attemptQuery copies req with a fresh random transaction ID
// (round 86). The client's own ID used to ride upstream
// verbatim on every racing/sequential/TCP-retry attempt: an
// off-path attacker who could see or guess one client's ID
// (it is chosen by the stub, often sequentially) knew the
// exact ID every upstream answer had to carry, halving the
// spoofing search space for cache poisoning. Each attempt
// now carries an independent random ID; queryOne restores
// the caller's ID on the answer before handing it back, so
// racing, TCP retry and the SRV/CNAME lookups built on
// exchange() all inherit it.
func attemptQuery(req *dns.Msg) *dns.Msg {
	q := req.Copy()
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		q.Id = binary.BigEndian.Uint16(b[:])
	} else {
		q.Id = dns.Id()
	}
	if q.Id == req.Id {
		q.Id++
	}
	return q
}

func (p *UpstreamPool) queryOne(ctx context.Context, req *dns.Msg, addr string) (*dns.Msg, time.Duration, error) {
	release, err := p.acquireAttempt(ctx)
	if err != nil {
		return nil, 0, err
	}
	attempt := attemptQuery(req)
	resp, rtt, err := p.udpClient.ExchangeContext(ctx, attempt, addr)
	release()
	// Round 79: a UDP *error* (ICMP refused, malformed reply,
	// UDP/53 filtered on the path to this upstream) retries
	// over TCP inside the same ctx budget, exactly like the
	// truncated case. Before, only TC=1 earned the retry, so
	// an upstream reachable over TCP but not UDP counted as
	// dead. A cancelled/expired ctx (a racing winner landed,
	// or the budget is spent) skips it: the retry must never
	// outlive the exchange deadline. A failed TCP retry
	// leaves the original UDP result in place.
	if (err != nil && ctx.Err() == nil) ||
		(err == nil && resp != nil && resp.Truncated) {
		// The TCP retry is a second socket: its own slot.
		if releaseTCP, aerr := p.acquireAttempt(ctx); aerr == nil {
			tcpResp, tcpRTT, tcpErr := p.tcpClient.ExchangeContext(ctx, attemptQuery(req), addr)
			releaseTCP()
			if tcpErr == nil && tcpResp != nil {
				resp, rtt, err = tcpResp, tcpRTT, nil
			}
		}
	}
	if err == nil && resp != nil {
		// Restore the caller's transaction ID: the answer
		// carries this attempt's random upstream ID, which
		// must never reach the client (or the cache).
		resp.Id = req.Id
	}
	if err == nil && !answersTheQuestion(req, resp) {
		// Returned as an error rather than as a fallback so that neither exchange path
		// can hand this message to the client or the cache.
		return nil, rtt, fmt.Errorf("%w: asked %s of %s, got %s",
			ErrQuestionMismatch, questionSummary(req), addr, questionSummary(resp))
	}
	return resp, rtt, err
}

func (p *UpstreamPool) exchangeRacing(req *dns.Msg, upstreams []string, timeout time.Duration) (*dns.Msg, time.Duration, string, ExchangeMeta, error) {
	type result struct {
		resp     *dns.Msg
		duration time.Duration
		upstream string
		err      error
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	resChan := make(chan result, len(upstreams))

	launch := func(addr string) {
		go func() {
			start := time.Now()
			resp, rtt, err := p.queryOne(ctx, req, addr)
			dur := time.Since(start)
			if err == nil || !errors.Is(err, context.Canceled) {
				p.recordStat(addr, dur, err == nil &&
					usableRcode(resp) && !suspectAnswer(resp))
			}
			select {
			case resChan <- result{resp: resp, duration: rtt, upstream: addr, err: err}:
			case <-ctx.Done():
			}
		}()
	}

	// Hedged racing: the first upstream goes immediately, the next
	// only after a hedge delay (or when every launched attempt has
	// failed). Firing at every upstream on every query multiplied
	// upstream traffic and goroutines by the pool size for a win
	// the fastest resolver usually delivers alone.
	hedge := timeout / 4
	if hedge > 200*time.Millisecond {
		hedge = 200 * time.Millisecond
	}
	if hedge < 20*time.Millisecond {
		hedge = 20 * time.Millisecond
	}
	launched, finished := 0, 0
	launchNext := func() {
		if launched < len(upstreams) {
			launch(upstreams[launched])
			launched++
		}
	}
	launchNext()
	hedgeTimer := time.NewTimer(hedge)
	defer hedgeTimer.Stop()

	var (
		lastErr      error
		fallback     *result
		suspectVotes int
		negVotes     = map[string]int{}
	)
	// Round 79: suspect consensus is declared only once every
	// upstream has been launched AND the attempts still in
	// flight have had a short grace to answer for real. Two
	// fast filtered votes used to return at once, sidelining
	// a healthy third upstream that had not even launched yet
	// (hedge) or was mid-flight.
	var consensusTimer *time.Timer
	var consensusC <-chan time.Time
	defer func() {
		if consensusTimer != nil {
			consensusTimer.Stop()
		}
	}()
	armConsensus := func() {
		if consensusTimer == nil && suspectVotes >= 2 &&
			launched >= len(upstreams) && finished < launched {
			consensusTimer = time.NewTimer(hedge)
			consensusC = consensusTimer.C
		}
	}
collect:
	for finished < len(upstreams) {
		select {
		case <-consensusC:
			// Grace spent, still no real answer: the suspect
			// consensus stands without waiting out a silent
			// upstream's full timeout.
			cancel()
			return fallback.resp, fallback.duration,
				fallback.upstream,
				consensusMeta(fallback.resp, negVotes), nil
		case <-hedgeTimer.C:
			if launched < len(upstreams) {
				launchNext()
				hedgeTimer.Reset(hedge)
			}
		case res := <-resChan:
			finished++
			if res.err == nil && usableRcode(res.resp) &&
				!suspectAnswer(res.resp) {
				cancel()
				return res.resp, res.duration, res.upstream,
					ExchangeMeta{}, nil
			}
			if res.err == nil && suspectAnswer(res.resp) {
				suspectVotes++
				if class := negativeClass(res.resp); class != "" {
					negVotes[class]++
				}
				if fallback == nil {
					held := res
					fallback = &held
				}
				// Round 79: the first suspect launches every
				// remaining upstream at once -- a filtered
				// answer is exactly when the healthy resolver
				// behind the hedge is needed now, not a hedge
				// delay from now. Consensus (two votes, round
				// 68) then waits for the in-flight grace above
				// instead of returning over a live attempt.
				for launched < len(upstreams) {
					launchNext()
				}
				if !hedgeTimer.Stop() {
					select {
					case <-hedgeTimer.C:
					default:
					}
				}
				armConsensus()
			}
			if res.err != nil {
				lastErr = res.err
			}
			// Round 68: REFUSED/FORMERR/NOTIMP from upstream
			// is not a fallback answer; passing it through
			// made it indistinguishable from the node's own
			// not-registered REFUSED. It becomes SERVFAIL.
			// Everything in flight failed: do not wait out the
			// hedge delay for the next upstream.
			if finished >= launched && launched < len(upstreams) {
				launchNext()
				if !hedgeTimer.Stop() {
					select {
					case <-hedgeTimer.C:
					default:
					}
				}
				hedgeTimer.Reset(hedge)
			}
		case <-ctx.Done():
			break collect
		}
	}

	if fallback != nil {
		return fallback.resp, fallback.duration, fallback.upstream,
			consensusMeta(fallback.resp, negVotes), nil
	}
	if lastErr != nil {
		return nil, 0, "", ExchangeMeta{}, lastErr
	}
	if ctx.Err() != nil {
		return nil, 0, "", ExchangeMeta{},
			errors.New("upstream query timed out")
	}
	return nil, 0, "", ExchangeMeta{},
		errors.New("all upstream servers failed to respond")
}

// exchangeSequential tries each upstream in order. The whole walk shares one
// deadline (matching the racing path) so a long upstream list cannot stall a
// client for len(upstreams) × timeout. The first upstream always gets an
// attempt; later ones are skipped once the budget is spent.
func (p *UpstreamPool) exchangeSequential(req *dns.Msg, upstreams []string, timeout time.Duration) (*dns.Msg, time.Duration, string, ExchangeMeta, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var (
		lastErr      error
		fallback     *dns.Msg
		fallbackRTT  time.Duration
		fallbackAddr string
		negVotes     = map[string]int{}
	)
	for i, u := range upstreams {
		if i > 0 && ctx.Err() != nil {
			break
		}
		start := time.Now()
		resp, rtt, err := p.queryOne(ctx, req, u)
		ok := err == nil && usableRcode(resp) &&
			!suspectAnswer(resp)
		p.recordStat(u, time.Since(start), ok)
		if ok {
			return resp, rtt, u, ExchangeMeta{}, nil
		}
		if err == nil && suspectAnswer(resp) {
			if class := negativeClass(resp); class != "" {
				negVotes[class]++
			}
		}
		if err == nil && suspectAnswer(resp) && fallback == nil {
			fallback, fallbackRTT, fallbackAddr = resp, rtt, u
			continue
		}
		// A SERVFAIL or REFUSED used to end the walk here, so a single filtered
		// resolver at the head of the list meant the ones behind it were never
		// tried at all.
		if err != nil {
			lastErr = err
			continue
		}
		// Round 68: non-usable rcode is not a fallback (above).
		if lastErr == nil {
			lastErr = errors.New("upstream refused the query")
		}
	}
	if fallback != nil {
		return fallback, fallbackRTT, fallbackAddr,
			consensusMeta(fallback, negVotes), nil
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream servers failed to respond")
	}
	return nil, 0, "", ExchangeMeta{}, lastErr
}

// UpstreamStat is an exported, read-only snapshot of a single upstream server health.
type UpstreamStat struct {
	Address   string  `json:"address"`
	LatencyNs int64   `json:"latency"` // nanoseconds (frontend divides by 1e6)
	LatencyMs float64 `json:"latency_ms"`
	Hits      uint64  `json:"hits"`
	Errors    uint64  `json:"errors"`
}

// GetUpstreamStats returns a snapshot of latency/health stats for all upstreams, sorted by latency.
func (p *UpstreamPool) GetUpstreamStats() []UpstreamStat {
	type snapshot struct {
		latency time.Duration
		hits    uint64
		errors  uint64
	}

	p.mu.RLock()
	addrs := make([]string, len(p.upstreams))
	copy(addrs, p.upstreams)
	stats := make(map[string]snapshot, len(p.stats))
	for addr, st := range p.stats {
		st.mu.Lock()
		stats[addr] = snapshot{latency: st.avgLatency, hits: st.hits, errors: st.errors}
		st.mu.Unlock()
	}
	p.mu.RUnlock()

	out := make([]UpstreamStat, 0, len(addrs))
	for _, addr := range addrs {
		s := UpstreamStat{Address: addr, LatencyNs: int64(12 * time.Millisecond)}
		if raw, ok := stats[addr]; ok {
			s.LatencyNs = int64(raw.latency)
			s.Hits = raw.hits
			s.Errors = raw.errors
		}
		s.LatencyMs = float64(s.LatencyNs) / 1e6
		out = append(out, s)
	}

	slices.SortFunc(out, func(a, b UpstreamStat) int {
		if a.LatencyNs != b.LatencyNs {
			return cmp.Compare(a.LatencyNs, b.LatencyNs)
		}
		// Equal latencies are the normal state right after a restart — every
		// upstream starts at the same seeded 12ms — and an unstable sort made the
		// dashboard's resolver list reshuffle itself on every refresh.
		return strings.Compare(a.Address, b.Address)
	})
	return out
}

// SetUpstreams atomically replaces the upstream server list (thread-safe, live reload).
func (p *UpstreamPool) SetUpstreams(list []string) {
	normalized := normalizeUpstreams(list)

	p.mu.Lock()
	defer p.mu.Unlock()

	p.upstreams = normalized
	for _, u := range p.upstreams {
		if _, ok := p.stats[u]; !ok {
			p.stats[u] = &upstreamStatInternal{
				avgLatency:  12 * time.Millisecond,
				lastUpdated: time.Now(),
			}
		}
	}
	// Drop stats for removed upstreams
	keep := make(map[string]struct{}, len(p.upstreams))
	for _, u := range p.upstreams {
		keep[u] = struct{}{}
	}
	for addr := range p.stats {
		if _, ok := keep[addr]; !ok {
			delete(p.stats, addr)
		}
	}
	// Answers fetched through the old resolver list must not
	// outlive it (round 62): a target cached from a removed
	// upstream would keep steering the relay there.
	p.cnameMu.Lock()
	p.cnameCache = nil
	p.cnameMu.Unlock()
	p.ipMu.Lock()
	p.ipCache = nil
	p.ipMu.Unlock()
}

// GetUpstreams returns a copy of the active upstream list.
func (p *UpstreamPool) GetUpstreams() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.upstreams))
	copy(out, p.upstreams)
	return out
}

// prepareQuery builds the message actually sent upstream from a client's
// query. The client's own ECS never goes upstream: it identifies the client's
// network to every resolver in the pool, and the answer it produces is cached
// under a key with no subnet in it, so one client's scoped answer would be
// served to everyone. The only ECS that leaves is the operator-configured one
// (see attachECS); with none configured, no ECS leaves at all. The copy is
// made only when there is something to strip or attach, so the common path
// still sends the caller's message as-is — and the caller's message is never
// mutated either way.
func (p *UpstreamPool) prepareQuery(req *dns.Msg, ecs net.IP) *dns.Msg {
	// Round 62: never ask an upstream for a datagram above
	// 1232 bytes, whatever the client advertised. The reply
	// is truncated to 1232 for the client anyway; a 4096-byte
	// upstream answer only risks fragmentation on the node
	// leg and the loss/retry that follows it.
	oversized := false
	if opt := req.IsEdns0(); opt != nil && opt.UDPSize() > 1232 {
		oversized = true
	}
	if ecs == nil && !hasECS(req) && !oversized {
		return req
	}
	queryMsg := req.Copy()
	stripECS(queryMsg)
	if opt := queryMsg.IsEdns0(); opt != nil && opt.UDPSize() > 1232 {
		opt.SetUDPSize(1232)
	}
	if ecs != nil {
		p.attachECS(queryMsg, ecs)
	}
	return queryMsg
}

// hasECS reports whether a message carries a client-subnet option.
func hasECS(msg *dns.Msg) bool {
	opt := msg.IsEdns0()
	if opt == nil {
		return false
	}
	for _, o := range opt.Option {
		if o.Option() == dns.EDNS0SUBNET {
			return true
		}
	}
	return false
}

// stripECS removes every client-subnet option, leaving the OPT record itself
// (and its DO bit and other options) in place: the query is still an EDNS0
// query, it just no longer says where the client sits.
func stripECS(msg *dns.Msg) {
	opt := msg.IsEdns0()
	if opt == nil {
		return
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if o.Option() != dns.EDNS0SUBNET {
			kept = append(kept, o)
		}
	}
	for i := len(kept); i < len(opt.Option); i++ {
		opt.Option[i] = nil
	}
	opt.Option = kept
}

// attachECS adds an EDNS0 Client Subnet option scoped to the configured
// netmask. The address is masked first: sending all four octets with a /24
// source netmask would leak the exact client host to every upstream.
//
// One subnet for the whole resolver, chosen by the operator, rather than each
// client's own — and that is a decision, not a shortcut. The cache is keyed by
// (type, class, DO/CD variant, name) and no subnet, so a per-client subnet
// would have every CDN answer fetched for one subscriber's city served to
// every other subscriber from then on: worse routing than sending no ECS at
// all, and silently wrong.
// Doing it properly means an RFC 7871 subnet cache — an entry per (name, scope)
// with the upstream's returned SourceScope deciding what may be shared — which
// multiplies entry count by the number of distinct client networks and cuts the
// hit rate this resolver's latency depends on. For a VPS serving one region, one
// operator-chosen subnet gets the same CDN placement at none of that cost.
func (p *UpstreamPool) attachECS(msg *dns.Msg, clientIP net.IP) {
	var ecs *dns.EDNS0_SUBNET
	if ipv4 := clientIP.To4(); ipv4 != nil {
		const bits = 24
		ecs = &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Address:       ipv4.Mask(net.CIDRMask(bits, 32)),
			Family:        1,
			SourceNetmask: bits,
			SourceScope:   0,
		}
	} else if ipv6 := clientIP.To16(); ipv6 != nil {
		const bits = 56
		ecs = &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Address:       ipv6.Mask(net.CIDRMask(bits, 128)),
			Family:        2,
			SourceNetmask: bits,
			SourceScope:   0,
		}
	}
	if ecs == nil {
		return
	}

	opt := msg.IsEdns0()
	if opt == nil {
		msg.SetEdns0(1232, false) // round 63: ECS must not reopen fragmentation
		opt = msg.IsEdns0()
		if opt == nil {
			return
		}
	}
	// Replace any subnet option already present instead of appending a second one.
	for i, o := range opt.Option {
		if o.Option() == dns.EDNS0SUBNET {
			opt.Option[i] = ecs
			return
		}
	}
	opt.Option = append(opt.Option, ecs)
}

// LookupIP resolves host through THIS pool — the same
// upstreams, racing and timeout the DNS handler answers
// subscribers with — instead of the host's /etc/resolv.conf.
//
// The SNI relay used net.DefaultResolver for its target: a
// node whose system resolver is the provider's filtered/slow
// DNS (or a stub pointing back at a dead local service)
// answered the subscriber's query with the node IP from its
// own pool, accepted the TCP connection, then failed to
// resolve the very name it had just proxied and dropped the
// TLS handshake. "DNS connects, game does not" with every
// panel verdict green. One resolver of record for both legs
// removes that split. A and AAAA race in parallel; either
// family answering is enough (the dialer races families),
// both failing is an error.
func (p *UpstreamPool) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("upstream: empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	// Round 62: cache + coalesce. A console store screen or
	// a Roblox asset burst opens hundreds of relay
	// connections to a handful of hosts; uncached, each one
	// fired A+AAAA through the racing pool and the shared
	// attempt budget ran dry, refusing connections DNS had
	// already steered to the node.
	key := strings.ToLower(host)
	p.ipMu.Lock()
	if e, ok := p.ipCache[key]; ok && time.Now().Before(e.expires) {
		addrs := e.addrs
		p.ipMu.Unlock()
		return addrs, nil
	}
	if p.ipInflight == nil {
		p.ipInflight = map[string]*ipCall{}
	}
	if call, ok := p.ipInflight[key]; ok {
		p.ipMu.Unlock()
		select {
		case <-call.done:
			return call.addrs, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &ipCall{done: make(chan struct{})}
	p.ipInflight[key] = call
	p.ipMu.Unlock()

	lookup := p.lookupIPFunc
	if lookup == nil {
		lookup = p.lookupIPUncached
	}
	addrs, ttl, err := lookup(ctx, host)

	p.ipMu.Lock()
	delete(p.ipInflight, key)
	if err == nil && len(addrs) > 0 {
		if ttl <= 0 {
			ttl = 30 * time.Second
		}
		ttl = min(max(ttl, 5*time.Second), 30*time.Second)
		if p.ipCache == nil {
			p.ipCache = map[string]ipCacheEntry{}
		}
		if _, exists := p.ipCache[key]; !exists {
			now := time.Now()
			trimUpstreamCache(p.ipCache, func(e ipCacheEntry) bool {
				return !now.Before(e.expires)
			})
		}
		p.ipCache[key] = ipCacheEntry{addrs: addrs, expires: time.Now().Add(ttl)}
	}
	call.addrs, call.err = addrs, err
	close(call.done)
	p.ipMu.Unlock()
	return addrs, err
}

// InvalidateIP drops a cached relay target (round 67): a
// dead CDN address must not be re-dialed for the cache TTL.
func (p *UpstreamPool) InvalidateIP(host string) {
	key := strings.ToLower(
		strings.TrimSuffix(strings.TrimSpace(host), "."))
	p.ipMu.Lock()
	delete(p.ipCache, key)
	p.ipMu.Unlock()
}

func (p *UpstreamPool) lookupIPUncached(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	type result struct {
		addrs []netip.Addr
		ttl   time.Duration
		err   error
	}
	results := make(chan result, 2)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		go func(qtype uint16) {
			addrs, ttl, err := p.lookupAddrs(ctx, host, qtype)
			results <- result{addrs, ttl, err}
		}(qtype)
	}
	// Round 50: return on the FIRST family that answers.
	// Waiting for both meant a dropped AAAA leg delayed
	// every relay connection by the full pool timeout
	// even though A had already answered.
	var out []netip.Addr
	var outTTL time.Duration
	var lastErr error
	seen := map[netip.Addr]bool{}
	collect := func(r result) {
		if r.err != nil {
			lastErr = r.err
			return
		}
		if len(r.addrs) > 0 && r.ttl > 0 && (outTTL == 0 || r.ttl < outTTL) {
			outTTL = r.ttl
		}
		for _, a := range r.addrs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	for remaining := 2; remaining > 0; remaining-- {
		r := <-results
		collect(r)
		if len(out) == 0 {
			continue
		}
		hasV4 := false
		for _, a := range out {
			if a.Is4() || a.Is4In6() {
				hasV4 = true
			}
		}
		if hasV4 {
			return out, outTTL, nil
		}
		// Round 57: AAAA answered first and alone. Returning
		// immediately (round 50) handed the dialer only IPv6
		// on nodes whose IPv6 egress is broken, while the A
		// leg that would have worked was still in flight --
		// DNS steered the game to the node and the relay
		// dial died there. Give the A leg a short grace;
		// a v4-first answer still returns at once, and a
		// genuinely v6-only name pays at most the grace.
		if remaining > 1 {
			select {
			case r2 := <-results:
				collect(r2)
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		return out, outTTL, nil
	}
	if len(out) == 0 {
		if lastErr != nil {
			return nil, 0, fmt.Errorf("upstream: resolving %s: %w", host, lastErr)
		}
		return nil, 0, fmt.Errorf("upstream: %s has no A/AAAA records", host)
	}
	return out, outTTL, nil
}

// lookupAddrs is one A or AAAA question through the pool,
// following a CNAME-only answer to its target (bounded) the
// way a stub resolver would: a CDN name that answers
// CNAME-only to the first question must still resolve.
// answerChain expands the CNAME chain an answer carries for
// name: the set of owners reachable from name through served
// CNAMEs (name itself included), and the final target in
// chain order. Round 85: the relay's target lookups used to
// collect address/SRV records of ANY owner in the answer, so
// an upstream (or a spoofed reply that guessed ID+port)
// could make the relay dial an unrelated address under the
// game's SNI/Host. Only chain-owned records are the answer
// to the question that was asked — the same bailiwick rule
// the DNS handler applies for subscribers.
func answerChain(resp *dns.Msg, name string) (map[string]bool, string) {
	norm := func(s string) string {
		return strings.TrimSuffix(strings.ToLower(s), ".")
	}
	chain := map[string]bool{norm(name): true}
	final := norm(name)
	for {
		grew := false
		for _, rr := range resp.Answer {
			cn, ok := rr.(*dns.CNAME)
			if !ok || !chain[norm(cn.Hdr.Name)] {
				continue
			}
			target := norm(cn.Target)
			if target == "" || chain[target] {
				continue
			}
			chain[target] = true
			final = target
			grew = true
		}
		if !grew {
			return chain, final
		}
	}
}

func (p *UpstreamPool) lookupAddrs(ctx context.Context, host string, qtype uint16) ([]netip.Addr, time.Duration, error) {
	name := host
	var minTTL time.Duration
	seen := map[string]bool{strings.ToLower(name): true}
	for hop := 0; hop < 8; hop++ {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), qtype)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, false)
		resp, _, _, err := p.exchangeWithoutECS(msg)
		if err != nil {
			return nil, 0, err
		}
		if resp == nil || resp.Rcode != dns.RcodeSuccess {
			rcode := "no response"
			if resp != nil {
				rcode = dns.RcodeToString[resp.Rcode]
			}
			return nil, 0, fmt.Errorf("%s %s: %s", name, dns.Type(qtype), rcode)
		}
		chain, final := answerChain(resp, name)
		var addrs []netip.Addr
		for _, rr := range resp.Answer {
			owner := strings.TrimSuffix(
				strings.ToLower(rr.Header().Name), ".")
			if !chain[owner] {
				continue // unrelated owner: not this answer
			}
			if ttl := time.Duration(rr.Header().Ttl) * time.Second; ttl > 0 &&
				(minTTL == 0 || ttl < minTTL) {
				minTTL = ttl
			}
			switch t := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(t.A); ok {
					addrs = append(addrs, a.Unmap())
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(t.AAAA); ok {
					addrs = append(addrs, a.Unmap())
				}
			}
		}
		if len(addrs) > 0 {
			return addrs, minTTL, nil
		}
		if final == strings.ToLower(name) || seen[final] {
			return nil, 0, nil // NODATA for this family
		}
		seen[final] = true
		name = final
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, fmt.Errorf("upstream: CNAME chain too long for %s", host)
}

// LookupSRV resolves _service._proto.host through this pool
// (round 63): XMPP chat discovery used the system resolver
// and only the first record, so a filtered resolv.conf or a
// dead first target killed chat while DNS/HTTPS worked.
func (p *UpstreamPool) LookupSRV(ctx context.Context, service, proto, host string) ([]*net.SRV, error) {
	name := "_" + service + "._" + proto + "." + strings.TrimSuffix(strings.TrimSpace(host), ".")
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeSRV)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	resp, _, _, err := p.exchangeWithoutECS(msg)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("upstream: SRV %s failed", name)
	}
	// Round 85: only SRV records owned by the queried name
	// or its in-answer CNAME chain are this service's
	// endpoints (see answerChain).
	chain, _ := answerChain(resp, name)
	var out []*net.SRV
	for _, rr := range resp.Answer {
		owner := strings.TrimSuffix(
			strings.ToLower(rr.Header().Name), ".")
		if !chain[owner] {
			continue
		}
		if srv, ok := rr.(*dns.SRV); ok {
			out = append(out, &net.SRV{Target: srv.Target, Port: srv.Port, Priority: srv.Priority, Weight: srv.Weight})
		}
	}
	slices.SortStableFunc(out, func(a, b *net.SRV) int {
		if a.Priority != b.Priority {
			return int(a.Priority) - int(b.Priority)
		}
		return int(b.Weight) - int(a.Weight)
	})
	return out, nil
}

// LookupCNAMEChain returns the CNAME targets host chains
// through (excluding host itself), in order, resolved through
// this pool. The relay admission uses it: the DNS handler
// truncates a direct name's answer where its chain crosses
// into a proxied name and the client re-queries the target,
// gets the node IP, then opens TLS with the ORIGINAL name as
// SNI — which the matcher alone calls direct, so the relay
// dropped a connection DNS had deliberately steered here.
func (p *UpstreamPool) LookupCNAMEChain(ctx context.Context, host string) ([]string, error) {
	name := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if name == "" {
		return nil, errors.New("upstream: empty host")
	}
	key := strings.ToLower(name)
	p.cnameMu.Lock()
	if e, ok := p.cnameCache[key]; ok && time.Since(e.at) < 60*time.Second {
		chain := e.chain
		p.cnameMu.Unlock()
		return chain, nil
	}
	p.cnameMu.Unlock()
	chain, err := p.lookupCNAMEChain(ctx, name)
	if err == nil {
		p.cnameMu.Lock()
		if p.cnameCache == nil {
			p.cnameCache = map[string]cnameCacheEntry{}
		}
		if _, exists := p.cnameCache[key]; !exists {
			trimUpstreamCache(p.cnameCache, func(e cnameCacheEntry) bool {
				return time.Since(e.at) >= 60*time.Second
			})
		}
		p.cnameCache[key] = cnameCacheEntry{chain: chain, at: time.Now()}
		p.cnameMu.Unlock()
	}
	return chain, err
}

func (p *UpstreamPool) lookupCNAMEChain(ctx context.Context, name string) ([]string, error) {
	var chain []string
	seen := map[string]bool{strings.ToLower(name): true}
	for hop := 0; hop < 8; hop++ {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, false)
		resp, _, _, err := p.exchangeWithoutECS(msg)
		if err != nil {
			return chain, err
		}
		if resp == nil || resp.Rcode != dns.RcodeSuccess {
			// Round 67: a negative/error chain is NOT
			// cacheable -- caching the empty chain refused
			// relay admission for 60s after one upstream
			// hiccup. Error = caller treats as no chain,
			// next connection re-resolves.
			return chain, fmt.Errorf(
				"upstream: CNAME chain %s rcode %v", name, resp)
		}
		next := ""
		for _, rr := range resp.Answer {
			if cn, ok := rr.(*dns.CNAME); ok &&
				strings.EqualFold(strings.TrimSuffix(cn.Hdr.Name, "."), name) {
				next = strings.TrimSuffix(cn.Target, ".")
			}
		}
		if next == "" || seen[strings.ToLower(next)] {
			return chain, nil
		}
		seen[strings.ToLower(next)] = true
		chain = append(chain, next)
		name = next
		if err := ctx.Err(); err != nil {
			return chain, err
		}
	}
	return chain, nil
}
