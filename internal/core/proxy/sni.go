package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/logsample"
)

const (
	// handshakeBufSize holds the opening TLS record or HTTP request line. A
	// ClientHello carrying post-quantum key shares runs past 2 KiB, and it may
	// arrive split across TCP segments, so the buffer covers a full TLS record
	// and the read below loops until the record is complete.
	handshakeBufSize = 64 * 1024
	relayBufSize     = 32 * 1024

	// maxConcurrentRelays caps how many relays run at once. Each one holds two
	// sockets, two goroutines and a relay buffer, and nothing in the protocol
	// stops a client from opening connections until the host runs out of file
	// descriptors.
	maxConcurrentRelays = 4096

	// maxPendingHandshakes caps connections accepted but not yet carrying a
	// destination. They are kept apart from relay slots, so silent connections
	// can delay new handshakes for at most handshakeTimeout but never starve
	// established relays.
	maxPendingHandshakes = 2048

	// Per-tenant caps (round 4): the global pools alone let one
	// tenant (or one source address) fill every relay/handshake
	// slot and starve the rest of the gateway.
	maxRelaysPerTenant  = 512
	maxPendingPerSource = 64
	// maxRelaysPerSource caps established relays from one source
	// address (round 9): the pending cap alone let one address
	// convert handshakes into the whole tenant/global pool.
	maxRelaysPerSource = 256

	// relayRevalidateInterval is how often established relays are
	// re-checked against access/quota/policy: a revoke, disable,
	// delete or expiry must sever live relays, not just refuse
	// the next connection.
	relayRevalidateInterval = 30 * time.Second

	// handshakeTimeout bounds how long a connection may sit without producing a
	// parseable ClientHello or Host header.
	handshakeTimeout = 5 * time.Second

	// minIdleTimeout is the shortest inactivity window a relay may be
	// reaped on, and the default when settings.Timeout is unset. Round 48:
	// the old 120 s killed long-lived game presence/chat sessions that are
	// legitimately silent for minutes at a time (TCP keepalive probes do
	// not count as relay activity, so a healthy peer was severed anyway).
	// The floor applies to a configured value too: every shipped wiring
	// hard-coded 120 s, so honouring a smaller setting would keep the bug
	// on exactly the installs that never chose it. Established relays are
	// still bounded by the per-tenant/source caps and revalidated every
	// relayRevalidateInterval, so a longer idle window does not pin a
	// revoked or over-quota session.
	// Round 70: 15m still severed PSN/Roblox presence sessions
	// silent longer than that (keepalive is not activity), and
	// the next game login then hung re-authenticating. One
	// hour, still bounded by caps + 30s revalidation.
	minIdleTimeout     = time.Hour
	defaultIdleTimeout = minIdleTimeout
	// maxIdleTimeout bounds a configured value so a relay slot cannot be
	// held idle for an unbounded (or deadline-overflowing) span.
	maxIdleTimeout = time.Hour

	// meterFlushBytes is how much one relay may carry
	// unreported before its bytes are flushed to the quota
	// ledger on their own. Accounting only at close would
	// leave a long-lived stream invisible until it ended,
	// so a quota could be overshot by however much a single
	// connection managed to carry.
	meterFlushBytes = 1 << 20

	// aggregateFlushBytes bounds the WHOLE tenant's
	// unreported bytes (round 87). The per-relay threshold
	// alone multiplied by the relay caps: 256 relays from
	// one source x 2 directions x 1 MiB held ~512 MiB
	// unreported, and 512 tenant relays ~1 GiB, all of it
	// invisible to the quota check in report and to the
	// sever sweep (both saw only the ledger). Carried bytes
	// now land in a per-entry pending counter the moment
	// they are written, and whichever relay pushes the
	// tenant aggregate past this threshold flushes EVERY
	// relay's pending bytes into the ledger and runs the
	// quota check before carrying more -- so enforcement
	// overshoot stays near this threshold plus the chunks
	// already in flight, whatever the relay count. The
	// flush is one registry walk per threshold of tenant
	// traffic; per-chunk accounting is two atomic adds.
	aggregateFlushBytes = 256 << 10

	// unreadableLogSample is how often a connection that named no destination is
	// logged. One line per connection would let a port scanner — or a load
	// balancer's TCP health check, which connects and says nothing — fill the log,
	// so the event is sampled instead of dropped or reported in full.
	unreadableLogSample = 64
)

var errUnreadableHandshake = errors.New("unreadable handshake framing")

var (
	handshakeBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, handshakeBufSize)
			return &b
		},
	}
	relayBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, relayBufSize)
			return &b
		},
	}
)

type AccessValidator interface {
	IsIPAllowed(ip string) (*database.Client, bool)
	IsAllowAll() bool
}

// TrafficMeter accounts relayed bytes against a client and reports whether that
// client has spent its allowance. It is optional: NewServer asks the access
// validator for it by type assertion, so a validator that only knows about IP
// checks keeps compiling and simply meters nothing.
type TrafficMeter interface {
	AddTraffic(clientID string, n uint64)
	QuotaExceeded(c *database.Client) bool
}

// ChallengeResponder answers an ACME HTTP-01 challenge on the proxy's plain
// HTTP port. SetChallengeResponder wires it (nil on installs with no ACME);
// the narrowness is deliberate — it is the only thing this interface can do,
// so wiring it can never widen into a general "answer HTTP locally" backdoor.
//
// The host of the validation request is passed through: the responder (the
// ACME manager) is the authority on which domain an in-flight token is
// proving, because a domain saved from the dashboard changes the name mid-
// process while this proxy's own captured copy would go stale.
type ChallengeResponder interface {
	// ChallengeResponse returns the body for a challenge token presented to
	// the named host, or ok=false when no issuance is proving that pair.
	ChallengeResponse(host, token string) (string, bool)
}

// acmeChallengePrefix is the path prefix HTTP-01 validators request. Kept as a
// constant beside the code that compares it, not imported from a package the
// relay has no other reason to depend on.
const acmeChallengePrefix = "/.well-known/acme-challenge/"

// Route is one logical tenant's relay policy, chosen per connection by a
// Router. It carries everything handleConnection otherwise reads from the
// Server's single-tenant fields, so a shared gateway listener (one IP,
// standard 80/443) can serve many logical nodes without any of them
// binding the same address twice: the router maps the registered source
// IP (disambiguated by the SNI/Host destination when an address is
// registered under several tenants) to exactly one tenant, and that
// tenant's access table, quota meter and plan policy govern the relay.
type Route struct {
	TenantID string
	Access   AccessValidator
	// Meter is optional; nil derives it from Access by assertion, exactly
	// as NewServer does for the single-tenant path.
	Meter               TrafficMeter
	ClientDomainAllowed func(*database.Client, string) bool
	PublicDomainAllowed func(string) bool
	// OnTraffic receives every accounted byte (handshake plus both relay
	// directions) for per-tenant usage reporting. Must be concurrency-safe
	// and cheap: it runs on the relay path.
	OnTraffic func(delta uint64)
	// OnRelayStart/OnRelayEnd bracket an established relay for per-tenant
	// active-relay counts.
	OnRelayStart func()
	OnRelayEnd   func()
	// LookupIP resolves the relay target for this tenant
	// (its upstream pool). Nil falls back to the server's
	// lookup, then the system resolver.
	LookupIP  LookupIPFunc
	LookupSRV LookupSRVFunc
	// InvalidateIP drops this tenant pool's cached target
	// for a host whose every dialed address just failed
	// (round 75); nil = no cache to invalidate.
	InvalidateIP func(host string)
	// LocalHTTP, when set on a plain-HTTP connection, serves the request
	// locally instead of relaying it. The gateway uses it for the
	// subscription portal on the tenant/gateway domain (Host match):
	// the same standard port 80 carries relay traffic for proxied names
	// and the portal for the node's own name.
	LocalHTTP http.Handler
}

// Router chooses the tenant for one connection after its destination
// (SNI or Host) is known. ok=false refuses the connection: unknown source,
// disabled tenant, or an address registered under several tenants whose
// destination does not disambiguate to exactly one of them.
type Router interface {
	Route(clientIP, hostname string, isTLS bool, listenPort int) (*Route, bool)
}

// RevalidatingRouter is implemented by routers whose admission
// path is rate-limited: revalidating an ESTABLISHED relay must
// not consume the new-connection budget, or a DNS flood that
// drains that budget severs healthy game relays (round 52).
type RevalidatingRouter interface {
	RevalidateRoute(clientIP, hostname string, isTLS bool, listenPort int) (*Route, bool)
}

type Server struct {
	settings database.SNIProxySettings
	bindHost string
	domain   string
	access   AccessValidator
	// Set before Start: anonymous connections in public mode may relay only
	// destinations the active DNS policy actually points at this server.
	publicDomainAllowed func(string) bool
	// clientDomainAllowed, when set, narrows a recognised subscriber to
	// the destinations their profile_plan may proxy (matcher decision).
	clientDomainAllowed func(*database.Client, string) bool
	// Revalidation twins (round 77, single-tenant path): the
	// sever sweep's policy may differ from admission's -- a
	// CNAME-chain lookup error fail-opens an ESTABLISHED relay
	// but must fail-close a new connection. Nil = reuse the
	// admission policy, as before. Gateway mode does this
	// through RevalidateRoute instead.
	publicDomainRevalidate func(string) bool
	clientDomainRevalidate func(*database.Client, string) bool
	meter                  TrafficMeter
	// router, when set, replaces the single-tenant access/meter/policy
	// fields per connection (shared gateway mode). Set before Start.
	router Router
	// lookupIP is the single-tenant target resolver (the
	// daemon's upstream pool); gateway mode overrides it per
	// connection through Route.LookupIP.
	lookupIP  LookupIPFunc
	lookupSRV LookupSRVFunc
	// invalidateIP is the single-tenant twin of
	// Route.InvalidateIP (round 75).
	invalidateIP func(host string)
	// dialFunc is the vetted-address dialer; a field so tests
	// can relay to a loopback target the SSRF guard rightly
	// refuses to resolve to. Nil = dialVetted.
	dialFunc     func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error)
	acme         ChallengeResponder
	acmeAnswered atomic.Uint64
	activeRelays atomic.Int64
	totalRelays  atomic.Uint64
	bytesSent    atomic.Uint64
	bytesRecv    atomic.Uint64
	// refused and unreadable are disjoint drop counters, so their sum is every
	// connection that was accepted and never relayed. refused covers the decisions
	// this proxy makes about a destination it managed to read (quota spent, relay
	// table full, target blocked or pointing back at this host); unreadable covers
	// the connections whose opening bytes named no destination at all. See
	// GuardStats for why the distinction is the one an operator needs.
	refused    atomic.Uint64
	unreadable atomic.Uint64
	// refusedLog samples guard-refusal lines (round 6).
	refusedLog *logsample.Sampler
	listeners  []net.Listener
	// boundPorts/bindErrors are the REAL bind outcome of the
	// last start (round 71), guarded by mu: configured is not
	// bound — an optional PlayStation port another service
	// holds used to vanish into one warning line while DNS
	// kept steering clients to the node address on it.
	boundPorts []int
	bindErrors map[int]string
	mu         sync.Mutex
	cancel     context.CancelFunc
	running    bool

	guard *targetGuard
	// slots is a counting semaphore: a relay takes one for its lifetime.
	slots chan struct{}
	// pending is the semaphore for connections still in the handshake.
	pending chan struct{}

	// Established-relay registry for periodic severing and
	// per-tenant caps.
	relaysMu      sync.Mutex
	relays        map[*relayEntry]struct{}
	tenantRelays  map[string]int
	sourceRelays  map[string]int
	sourcePending map[string]int
	// tenantPending is each tenant's aggregate
	// carried-but-unreported byte counter (round 87),
	// created with the tenant's first relay and dropped
	// with its last. Entries hold their own pointer, so a
	// late chunk from a just-unregistered relay still
	// accounts against the right aggregate.
	tenantPending map[string]*tenantPending
}

// tenantPending is one tenant's unreported-byte aggregate
// plus the mutex that serialises aggregate flushes: a
// relay that crosses the threshold while a flush is
// running waits for its quota verdict instead of carrying
// on past it.
type tenantPending struct {
	pending atomic.Uint64
	flushMu sync.Mutex
	// entries is this tenant's registered relays, guarded
	// by Server.relaysMu, so an aggregate flush walks at
	// most the tenant's own relays (<= maxRelaysPerTenant)
	// instead of the whole registry per threshold of
	// traffic.
	entries map[*relayEntry]struct{}
}

// relayEntry is one established relay's revalidation context.
type relayEntry struct {
	tenantKey  string
	clientIP   string
	hostname   string
	isTLS      bool
	listenPort int
	clientID   string // "" = anonymous allow-all
	// stateMu guards the revalidation/metering state below:
	// the sever sweep adopts the CURRENT route's access,
	// meter and traffic callback (round 83 -- a tenant
	// deleted and recreated under the same id must govern
	// and meter its established relays, not the dead
	// incarnation captured at admission), while the relay
	// report closure reads them per chunk.
	stateMu             sync.Mutex
	access              AccessValidator
	meter               TrafficMeter
	onTraffic           func(uint64)
	clientDomainAllowed func(*database.Client, string) bool
	publicDomainAllowed func(string) bool
	clientConn          net.Conn
	// client is the account captured at admission (nil =
	// anonymous); the aggregate flush re-resolves it
	// through access when it can and falls back to this
	// copy for the quota check.
	client *database.Client
	// pending is this relay's carried-but-unreported bytes
	// (round 87): both directions add every written chunk
	// here, and a flush claims the whole counter with one
	// Swap, so a byte is reported exactly once whoever
	// flushes -- this relay, a sibling relay crossing the
	// tenant aggregate, the sever sweep, or relay end.
	pending atomic.Uint64
	// tenantPending is the tenant aggregate this entry's
	// pending feeds, assigned at registration.
	tenantPending *tenantPending
	// targetMu guards targetConn: the entry is registered (for
	// the cap reservation) before the dial fills it in, while
	// the sever sweep may read it concurrently.
	targetMu   sync.Mutex
	targetConn net.Conn
}

// adoptRoute moves the entry's revalidation and metering
// state onto a fresh route (round 83). A route without an
// Access (policy-only revalidation) leaves access/meter
// untouched; a route WITH one replaces both, deriving the
// meter from the access exactly as admission does, so a
// recreated tenant's quota and counters govern the relay
// from the next sweep/report on.
func (e *relayEntry) adoptRoute(route *Route) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if route.Access != nil {
		e.access = route.Access
		e.meter = route.Meter
		if e.meter == nil {
			if m, ok := route.Access.(TrafficMeter); ok {
				e.meter = m
			}
		}
	}
	e.onTraffic = route.OnTraffic
	if route.ClientDomainAllowed != nil {
		e.clientDomainAllowed = route.ClientDomainAllowed
	}
	if route.PublicDomainAllowed != nil {
		e.publicDomainAllowed = route.PublicDomainAllowed
	}
}

// meteringState snapshots the current access/meter/callback
// for the relay report closure.
func (e *relayEntry) meteringState() (AccessValidator, TrafficMeter, func(uint64)) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.access, e.meter, e.onTraffic
}

func (e *relayEntry) setTarget(c net.Conn) {
	e.targetMu.Lock()
	e.targetConn = c
	e.targetMu.Unlock()
}

func (e *relayEntry) sever() {
	_ = e.clientConn.Close()
	e.targetMu.Lock()
	target := e.targetConn
	e.targetMu.Unlock()
	if target != nil {
		_ = target.Close()
	}
}

// stillAllowed re-runs the admission decision for an established
// relay against current state.
func (s *Server) stillAllowed(e *relayEntry) bool {
	// Round 57: the fresh route's policy closures decide,
	// not the ones captured when the relay was admitted.
	// The entry closures close over the OLD matcher
	// snapshot, so removing a game from the plan (or adding
	// a custom-direct rule) never severed an established
	// relay -- it kept the old policy until idle timeout,
	// exactly what this sweep exists to prevent.
	e.stateMu.Lock()
	clientDomainAllowed := e.clientDomainAllowed
	publicDomainAllowed := e.publicDomainAllowed
	e.stateMu.Unlock()
	if s.router == nil {
		// Single-tenant revalidation policies (round 77):
		// fresher than the admission closures the entry
		// captured, and allowed to fail-open a chain lookup
		// error admission must fail-close.
		if s.clientDomainRevalidate != nil {
			clientDomainAllowed = s.clientDomainRevalidate
		}
		if s.publicDomainRevalidate != nil {
			publicDomainAllowed = s.publicDomainRevalidate
		}
	}
	if s.router != nil {
		routeFn := s.router.Route
		if rv, ok := s.router.(RevalidatingRouter); ok {
			routeFn = rv.RevalidateRoute
		}
		route, ok := routeFn(e.clientIP, e.hostname, e.isTLS, e.listenPort)
		if !ok || route == nil || route.TenantID != e.tenantKey {
			return false
		}
		// Round 83: the fresh route's access/meter decide
		// and meter from here on. The entry's captured
		// pair belongs to the tenant incarnation that
		// admitted the relay; after a delete+recreate
		// under the same tenant id it kept validating
		// against (and billing) the dead tenant's table.
		e.adoptRoute(route)
		if route.ClientDomainAllowed != nil {
			clientDomainAllowed = route.ClientDomainAllowed
		}
		if route.PublicDomainAllowed != nil {
			publicDomainAllowed = route.PublicDomainAllowed
		}
	}
	access, meter, _ := e.meteringState()
	if access == nil {
		return true
	}
	client, allowed := access.IsIPAllowed(e.clientIP)
	if !allowed {
		return false
	}
	if e.clientID != "" {
		if client == nil || client.ID != e.clientID {
			return false // revoked / deleted / address moved
		}
		if !client.Enabled || (!client.ExpiresAt.IsZero() && time.Now().After(client.ExpiresAt)) {
			return false
		}
		if meter != nil && meter.QuotaExceeded(client) {
			return false
		}
		if clientDomainAllowed != nil && !clientDomainAllowed(client, e.hostname) {
			return false
		}
		return true
	}
	// Anonymous allow-all relay: only while the name stays public.
	// Round 86: and only while the tenant cap has room — an
	// established anonymous relay used to outlive the cap
	// because the sever sweep only quota-checked named clients.
	if meter != nil && meter.QuotaExceeded(client) {
		return false
	}
	return publicDomainAllowed != nil && publicDomainAllowed(e.hostname)
}

func (s *Server) severLoop(ctx context.Context) {
	ticker := time.NewTicker(relayRevalidateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("[SNI] sever sweep panic recovered: %v", rec)
					}
				}()
				s.severSweep()
			}()
		}
	}
}

func (s *Server) severSweep() {
	// Round 87: flush every tenant's unreported bytes
	// first, so the quota check below judges the ledger
	// WITH what established relays have already carried,
	// not only what earlier flushes happened to report.
	// The flush itself severs over-quota relays; the
	// stillAllowed walk then re-checks access/policy.
	s.relaysMu.Lock()
	pendings := make([]*tenantPending, 0, len(s.tenantPending))
	for _, tp := range s.tenantPending {
		pendings = append(pendings, tp)
	}
	s.relaysMu.Unlock()
	for _, tp := range pendings {
		s.flushTenantPending(tp, nil, true)
	}
	s.relaysMu.Lock()
	entries := make([]*relayEntry, 0, len(s.relays))
	for e := range s.relays {
		entries = append(entries, e)
	}
	s.relaysMu.Unlock()
	for _, e := range entries {
		if !s.stillAllowed(e) {
			e.sever()
		}
	}
}

// accountCarried records delta bytes this relay just
// wrote (round 87). The bytes enter the entry's pending
// counter and the tenant aggregate immediately; crossing
// either threshold flushes the tenant's whole pending
// into the quota ledger and enforces quota before this
// direction carries more. Under both thresholds this is
// two atomic adds, so a healthy under-quota relay is
// never slowed or cut by the accounting itself.
func (s *Server) accountCarried(e *relayEntry, delta uint64) {
	if delta == 0 {
		return
	}
	own := e.pending.Add(delta)
	tp := e.tenantPending
	if tp == nil {
		// Unregistered entry (tests, or a relay whose
		// registration never assigned an aggregate):
		// flush its own pending at the per-relay
		// threshold through a throwaway aggregate.
		if own >= meterFlushBytes {
			s.flushTenantPending(&tenantPending{}, e, false)
		}
		return
	}
	if tp.pending.Add(delta) >= aggregateFlushBytes ||
		own >= meterFlushBytes {
		s.flushTenantPending(tp, e, false)
	}
}

// flushTenantPending claims every pending byte of one
// tenant's relays into the quota ledger (round 87) and
// severs the relays of any client -- or, for the tenant
// cap, the whole tenant -- whose quota the flushed bytes
// spent. trigger is the relay that crossed the threshold
// (nil from the sever sweep); it is flushed even if it
// has just been unregistered, so its last bytes are never
// stranded. Concurrent flushes serialise on tp.flushMu:
// a relay crossing the threshold mid-flush waits for the
// verdict, then re-checks the aggregate (the flush it
// waited on may already have claimed its bytes).
func (s *Server) flushTenantPending(tp *tenantPending, trigger *relayEntry, force bool) {
	tp.flushMu.Lock()
	defer tp.flushMu.Unlock()
	if !force && trigger != nil &&
		tp.pending.Load() < aggregateFlushBytes &&
		trigger.pending.Load() < meterFlushBytes {
		// The flush this relay waited on already claimed
		// the aggregate (its bytes included); nothing is
		// owed. The sever sweep (trigger nil) always
		// flushes whatever is pending.
		return
	}
	s.relaysMu.Lock()
	entries := make([]*relayEntry, 0, len(tp.entries))
	seen := map[*relayEntry]bool{}
	for e := range tp.entries {
		entries = append(entries, e)
		seen[e] = true
	}
	s.relaysMu.Unlock()
	if trigger != nil && !seen[trigger] {
		entries = append(entries, trigger)
	}
	// Claim and report. Each entry's pending is claimed
	// with one Swap, so concurrent chunk accounting lands
	// either in this flush or the next, never both and
	// never neither; the aggregate is decremented by
	// exactly what was claimed.
	var clients []*relayEntry
	checked := map[string]bool{}
	for _, e := range entries {
		claimed := e.pending.Swap(0)
		if claimed == 0 {
			continue
		}
		tp.pending.Add(^claimed + 1) // subtract claimed
		_, meter, onTraffic := e.meteringState()
		if onTraffic != nil {
			onTraffic(claimed)
		}
		if meter == nil {
			continue
		}
		if e.clientID != "" {
			meter.AddTraffic(e.clientID, claimed)
		}
		if !checked[e.clientID] {
			checked[e.clientID] = true
			clients = append(clients, e)
		}
	}
	// Enforce. A named client over quota loses ITS relays;
	// the tenant cap (QuotaExceeded(nil) on the node)
	// loses the tenant's relays whole. A relay under quota
	// is untouched: the flush only ever severs on a spent
	// quota the flushed bytes themselves proved.
	severTenant := false
	severClients := map[string]bool{}
	for _, e := range clients {
		access, meter, _ := e.meteringState()
		if meter == nil {
			continue
		}
		if e.clientID == "" {
			if meter.QuotaExceeded(nil) {
				severTenant = true
			}
			continue
		}
		cur := e.client
		if access != nil {
			if fresh, ok := access.IsIPAllowed(e.clientIP); ok && fresh != nil {
				cur = fresh
			}
		}
		if meter.QuotaExceeded(cur) {
			severClients[e.clientID] = true
		}
	}
	// The tenant cap also binds named clients' relays
	// (tenantAccess.QuotaExceeded folds it into the named
	// check), and an idle relay the flush had nothing to
	// claim from is still caught by the sever sweep's
	// stillAllowed quota check.
	if !severTenant && len(severClients) == 0 {
		return
	}
	for _, e := range entries {
		if severTenant || severClients[e.clientID] {
			e.sever()
		}
	}
}

// registerRelay reserves the tenant+source relay slots. It runs
// BEFORE resolve/dial (round 9): checking the tenant cap only
// after a successful dial wasted an outbound connection on every
// over-cap attempt and let parallel dials overshoot the work the
// cap exists to bound. The entry's targetConn is filled in after
// the dial; sever() already tolerates a nil target.
func (s *Server) registerRelay(e *relayEntry) bool {
	s.relaysMu.Lock()
	defer s.relaysMu.Unlock()
	if s.tenantRelays[e.tenantKey] >= maxRelaysPerTenant {
		return false
	}
	if s.sourceRelays[e.clientIP] >= maxRelaysPerSource {
		return false
	}
	if s.relays == nil {
		s.relays = map[*relayEntry]struct{}{}
		s.tenantRelays = map[string]int{}
		s.sourceRelays = map[string]int{}
	}
	if s.tenantPending == nil {
		s.tenantPending = map[string]*tenantPending{}
	}
	tp := s.tenantPending[e.tenantKey]
	if tp == nil {
		tp = &tenantPending{}
		s.tenantPending[e.tenantKey] = tp
	}
	e.tenantPending = tp
	if tp.entries == nil {
		tp.entries = map[*relayEntry]struct{}{}
	}
	tp.entries[e] = struct{}{}
	s.relays[e] = struct{}{}
	s.tenantRelays[e.tenantKey]++
	s.sourceRelays[e.clientIP]++
	return true
}

func (s *Server) unregisterRelay(e *relayEntry) {
	s.relaysMu.Lock()
	if _, ok := s.relays[e]; ok {
		delete(s.relays, e)
		if e.tenantPending != nil {
			delete(e.tenantPending.entries, e)
		}
		s.tenantRelays[e.tenantKey]--
		if s.tenantRelays[e.tenantKey] <= 0 {
			delete(s.tenantRelays, e.tenantKey)
			// The aggregate object lives on in the
			// entries that hold it; dropping the map
			// entry keeps a churn of tenant keys from
			// accumulating counters forever. A relay
			// registered later under the same key
			// starts a fresh aggregate -- its pending
			// is its own, and the old entries flush
			// through their held pointer.
			delete(s.tenantPending, e.tenantKey)
		}
		s.sourceRelays[e.clientIP]--
		if s.sourceRelays[e.clientIP] <= 0 {
			delete(s.sourceRelays, e.clientIP)
		}
	}
	s.relaysMu.Unlock()
	// Safety net (round 87): bytes still pending at
	// unregister -- a relay severed mid-flight whose
	// handler path never reached the relay-end flush --
	// are claimed and reported now, not stranded in the
	// aggregate where they would inflate every later
	// flush trigger and never reach the ledger.
	if e.pending.Load() > 0 && e.tenantPending != nil {
		s.flushTenantPending(e.tenantPending, e, true)
	}
}

// SetChallengeResponder attaches the ACME challenge source. Called once at
// wiring time, before listeners accept.
func (s *Server) SetChallengeResponder(r ChallengeResponder) {
	s.acme = r
}

// SetSelfAddrProvider tells the relay which public address clients reach it on,
// so a target resolving to it is refused even when no local interface holds it.
// Wire it before Start; the provider is read per connection.
func (s *Server) SetSelfAddrProvider(f func() string) {
	s.guard.publicAddr = f
}

// SetSelfAddrsProvider is SetSelfAddrProvider for a gateway
// that answers on several public addresses at once (round
// 85): primary, secondary and each panel connection's
// confirmed address are all self, and relaying to any of
// them loops into this listener. Wire it before Start; the
// provider is read per connection.
func (s *Server) SetSelfAddrsProvider(f func() []string) {
	s.guard.publicAddrs = f
}

// SetPublicDomainPolicy restricts anonymous public-mode relays to published
// DNS proxy rules. A nil policy fails closed for anonymous connections.
// Wire it before Start; the matcher behind the callback may update live.
func (s *Server) SetPublicDomainPolicy(allowed func(string) bool) {
	s.publicDomainAllowed = allowed
}

// SetClientDomainPolicy restricts a recognised subscriber's relays to
// destinations their profile_plan proxies, so connecting to the relay
// directly cannot walk around the DNS profile decision. Wire before Start.
func (s *Server) SetClientDomainPolicy(allowed func(*database.Client, string) bool) {
	s.clientDomainAllowed = allowed
}

// SetDomainRevalidatePolicies installs the sever sweep's
// domain policies for the single-tenant path (round 77).
// Either may be nil to reuse its admission twin. Wire before
// Start, like the admission policies.
func (s *Server) SetDomainRevalidatePolicies(public func(string) bool, client func(*database.Client, string) bool) {
	s.publicDomainRevalidate = public
	s.clientDomainRevalidate = client
}

// SetLookupIP installs the target resolver for the
// single-tenant path (the daemon's upstream pool, so relay
// targets resolve exactly as subscriber DNS answers did).
// Wire before Start.
func (s *Server) SetLookupIP(f LookupIPFunc) {
	s.lookupIP = f
}

func (s *Server) SetLookupSRV(f LookupSRVFunc) {
	s.lookupSRV = f
}

// SetInvalidateIP installs the cached-target invalidator for
// the single-tenant path (the daemon pool's InvalidateIP).
// Wire before Start.
func (s *Server) SetInvalidateIP(f func(host string)) {
	s.invalidateIP = f
}

// SetRouter installs the multi-tenant gateway router. Wire before Start;
// the router itself may swap its tenant table live (config updates), which
// is how tenants are added/disabled without rebinding the shared ports.
func (s *Server) SetRouter(r Router) {
	s.router = r
}

func NewServer(
	settings database.SNIProxySettings,
	bindHost string,
	domain string,
	access AccessValidator,
) *Server {
	s := &Server{
		settings:   settings,
		bindHost:   bindHost,
		domain:     domain,
		access:     access,
		guard:      newTargetGuard(),
		refusedLog: logsample.New(128),
		slots:      make(chan struct{}, maxConcurrentRelays),
		pending:    make(chan struct{}, maxPendingHandshakes),
	}
	if m, ok := access.(TrafficMeter); ok {
		s.meter = m
	}
	return s
}

// idleTimeout is the per-direction inactivity deadline for a relay.
// settings.Timeout was parsed from the config and stored but never applied, so a
// client could open a relay, fall silent and hold two sockets open forever.
func (s *Server) idleTimeout() time.Duration {
	if s.settings.Timeout <= 0 {
		return defaultIdleTimeout
	}
	return min(max(s.settings.Timeout, minIdleTimeout), maxIdleTimeout)
}

func (s *Server) Start() error { return s.start(false) }

// StartStrict is Start for the node agent: every required port must bind
// on the configured address or nothing stays up and the error names the
// conflicting address. Two logical nodes must never half-share an IP:port
// set with one of them silently missing 443. Optional ports (the
// PlayStation set) may fail to bind; that is degraded, not fatal, and
// is reported through BindErrors/BoundPorts (round 71) instead of
// being silently missing.
func (s *Server) StartStrict() error { return s.start(true) }

// BoundPorts returns the sorted TCP ports the last start
// actually bound (round 71). Empty when stopped or never
// started. This — not the configured set — is what DNS may
// treat as relayable.
func (s *Server) BoundPorts() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]int(nil), s.boundPorts...)
	sort.Ints(out)
	return out
}

// BindErrors returns the per-port bind failures of the last
// start (round 71): optional ports that could not bind while
// the rest serve, and the fatal one when a strict start
// failed. Kept after Stop so the failure stays reportable
// until the next start.
func (s *Server) BindErrors() map[int]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int]string, len(s.bindErrors))
	for port, msg := range s.bindErrors {
		out[port] = msg
	}
	return out
}

func (s *Server) start(strict bool) error {
	if !s.settings.Enabled {
		if strict {
			return fmt.Errorf("SNI proxy is disabled in settings")
		}
		return nil
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("SNI proxy already running")
	}
	s.running = true
	s.boundPorts = nil
	s.bindErrors = map[int]string{}
	s.mu.Unlock()
	fail := func(err error) error {
		s.Stop()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	go s.severLoop(ctx)

	host := s.bindHost
	if host == "" {
		host = "0.0.0.0"
	}

	ports := []struct {
		port     int
		isTLS    bool
		name     string
		optional bool
	}{
		{s.settings.HTTPSPort, true, "HTTPS SNI Proxy", false},
		{s.settings.HTTPPort, false, "HTTP Proxy", false},
		{s.settings.GameChatTLSPort, true, "Gaming Chat TLS", false},
		{s.settings.GameChatXMPPPort, false, "Gaming Chat XMPP", false},
		{s.settings.RiotRTMPort, true, "Riot PVP.net RTM", false},
		{s.settings.RiotPatcherPort, false, "Riot Patcher", false},
	}
	// Round 69: PlayStation TCP 3478-3480/8080, best-effort.
	// Framing is sniffed per connection in handleConnection.
	for _, port := range s.settings.PlayStationPorts {
		ports = append(ports, struct {
			port     int
			isTLS    bool
			name     string
			optional bool
		}{port, true, "PlayStation relay", true})
	}

	seenPorts := map[int]bool{}
	for _, p := range ports {
		if p.port <= 0 || seenPorts[p.port] {
			// A port named twice (e.g. 8080 as both the HTTP
			// port and a PlayStation port) binds once; the
			// second attempt would fail against ourselves
			// and record a phantom bind error (round 71).
			continue
		}
		seenPorts[p.port] = true
		addr := net.JoinHostPort(host, strconv.Itoa(p.port))
		// Dual-stack: an unspecified "0.0.0.0" binds IPv4 only, but a host
		// with AAAA records is validated over IPv6 by ACME (and reached over
		// IPv6 by every client whose resolver prefers it). The wildcard "::"
		// accepts both families on every mainstream stack, so an operator who
		// pointed both record types at this server — the normal v2.2 setup —
		// gets port 80/443 reachable on both. A host that explicitly names an
		// address family keeps exactly what it asked for.
		listenHost := host
		if host == "0.0.0.0" {
			listenHost = "::"
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(p.port)))
		if err != nil {
			s.mu.Lock()
			s.bindErrors[p.port] = err.Error()
			s.mu.Unlock()
			if strict && !p.optional {
				return fail(fmt.Errorf("bind %s %s: %w", p.name, addr, err))
			}
			// Degraded, honestly: this port is NOT relayable
			// and BoundPorts excludes it, so DNS stops
			// steering its traffic to the node address.
			log.Printf("[SNI Proxy] DEGRADED: failed to bind %s on %s: %v (port %d is not relayable until this is fixed)", p.name, addr, err, p.port)
			continue
		}
		s.mu.Lock()
		s.listeners = append(s.listeners, ln)
		s.boundPorts = append(s.boundPorts, p.port)
		s.mu.Unlock()

		go s.acceptLoop(ctx, ln, p.isTLS, p.port)
	}

	return nil
}

// SetEnabled flips the relay's desired switch so the default-node
// toggle can restart the same Server after a disable.
func (s *Server) SetEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings.Enabled = enabled
}

// Running reports whether the relay listeners are up.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running && len(s.listeners) > 0
}

// Stop closes every listener AND severs established relays: a
// stopped/disabled tenant must stop carrying traffic now, not at
// idle timeout. The same Server may be Started again afterwards.
func (s *Server) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.running = false
	listeners := s.listeners
	s.listeners = nil
	// Nothing is bound once stopped; bindErrors stays for
	// reporting until the next start replaces it.
	s.boundPorts = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	s.relaysMu.Lock()
	entries := make([]*relayEntry, 0, len(s.relays))
	for e := range s.relays {
		entries = append(entries, e)
	}
	s.relaysMu.Unlock()
	for _, e := range entries {
		e.sever()
	}
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener, isTLS bool, listenPort int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			// A closed listener never recovers, so the old unconditional retry
			// spun this goroutine at 20 Hz for the life of the process whenever
			// Stop() raced ahead of the context check above.
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}

		go s.handleConnection(ctx, conn, isTLS, listenPort)
	}
}

// isHTTPMethodStart reports whether buf can still be the start
// of an HTTP request line (round 74 binary fast-close).
func isHTTPMethodStart(buf []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ",
		"DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "} {
		n := len(buf)
		if n > len(m) {
			n = len(m)
		}
		if string(buf[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// readHandshake fills buf until the opening message is complete: a whole TLS
// record for TLS, or the end of the request headers for plain HTTP. A single
// Read was assumed to deliver the entire ClientHello, so a hello split across
// TCP segments — routine once post-quantum key shares push it past one segment —
// failed to parse and the connection was silently dropped.
func readHandshake(conn net.Conn, buf []byte, isTLS bool) (int, error) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		// Round 74: binary framing (game/PS presence legs that
		// landed on the relay) is neither TLS (0x16), HTTP, nor
		// XMPP ('<'); it never produces a blank line, so it sat
		// the full handshakeTimeout per retry -- the console's
		// "stuck on Logging in" shape. Close at once so the
		// client falls back fast instead of retrying into 5s
		// stalls.
		if total > 0 && buf[0] != 0x16 && buf[0] != '<' &&
			!isHTTPMethodStart(buf[:total]) {
			return total, errUnreadableHandshake
		}
		if total > 0 && handshakeComplete(buf[:total], isTLS) {
			return total, nil
		}
		if err != nil {
			if total > 0 {
				return total, nil
			}
			return 0, err
		}
	}
	return total, nil
}

// handleConnection relays one accepted connection. listenPort is the port this
// connection arrived on, and is also the port the relay dials on the far side: an
// SNI proxy substitutes the address, not the service, so a client that connected
// to 443 is talking to the real host's 443. That is why a name whose traffic runs
// on any other port cannot be proxied by this daemon at all.
func (s *Server) handleConnection(ctx context.Context, clientConn net.Conn, isTLS bool, listenPort int) {
	defer clientConn.Close()

	tuneTCP(clientConn)

	// Bound connections that have not yet named a destination. The slot is
	// released as soon as the handshake is read, not held for the relay.
	select {
	case s.pending <- struct{}{}:
	default:
		s.refused.Add(1)
		return
	}
	handshaking := true
	// Per-source pending cap: one address may not hold the whole
	// handshake pool (tenant is unknown until SNI is read, so the
	// source address is the finest key available here).
	srcIP, _, _ := net.SplitHostPort(clientConn.RemoteAddr().String())
	s.relaysMu.Lock()
	if s.sourcePending == nil {
		s.sourcePending = map[string]int{}
	}
	if s.sourcePending[srcIP] >= maxPendingPerSource {
		s.relaysMu.Unlock()
		<-s.pending
		s.refused.Add(1)
		return
	}
	s.sourcePending[srcIP]++
	s.relaysMu.Unlock()
	endHandshake := func() {
		if handshaking {
			handshaking = false
			<-s.pending
			s.relaysMu.Lock()
			s.sourcePending[srcIP]--
			if s.sourcePending[srcIP] <= 0 {
				delete(s.sourcePending, srcIP)
			}
			s.relaysMu.Unlock()
		}
	}
	defer endHandshake()

	// ACME HTTP-01 challenge serving (v2.2.0), before the access gate.
	//
	// The CA's validator is not a subscriber and never can be — it connects to
	// port 80 from wherever the CA validates from, moments after an issuance
	// was requested from the dashboard. Everything else this proxy does for a
	// connection still requires a registered, in-quota source; this is the one
	// deliberately carved-out path, and it is as narrow as the protocol allows:
	// plain HTTP, on the configured HTTP port, GET, a Host matching the
	// configured domain, and a token the ACME manager is actively proving (the
	// mapping exists only for the seconds a validation is in flight). A scanner
	// hitting the path gets the same relay-or-drop it always got, because no
	// token matches.
	//
	// The handshake is read here once; on a miss the bytes are handed to the
	// relay path below through earlyHandshake, so nothing is read twice.
	var earlyHandshake []byte
	var earlyN int
	if !isTLS && s.acme != nil && listenPort == s.settings.HTTPPort {
		bufPtr := handshakeBufPool.Get().(*[]byte)
		buf := *bufPtr
		n, err := readHandshake(clientConn, buf, isTLS)
		if err != nil || n == 0 {
			handshakeBufPool.Put(bufPtr)
			return
		}
		if s.maybeServeACMEChallenge(clientConn, buf[:n]) {
			handshakeBufPool.Put(bufPtr)
			return
		}
		earlyHandshake = buf[:n]
		earlyN = n
		defer func() { handshakeBufPool.Put(bufPtr) }()
	}

	// Access control. The client is resolved even in allow_all mode — where
	// IsIPAllowed reports true for everyone — because a recognised account still
	// has to be metered and quota-checked. An unknown source in that mode gets a
	// nil client and is relayed unmetered, which is what allow_all means.
	//
	// In gateway mode (router set) the tenant — and therefore the access
	// table — is only known once the SNI/Host destination is read, because
	// one registered address may belong to several logical nodes and the
	// destination disambiguates. Resolution then happens after the
	// handshake below; the pending-handshake semaphore still bounds how
	// many unidentified connections may sit in that state.
	clientIP, _, _ := net.SplitHostPort(clientConn.RemoteAddr().String())
	access := s.access
	meter := s.meter
	clientDomainAllowed := s.clientDomainAllowed
	publicDomainAllowed := s.publicDomainAllowed
	var onTraffic func(uint64)
	var onRelayStart, onRelayEnd func()
	var localHTTP http.Handler
	lookupIP := s.lookupIP
	lookupSRV := s.lookupSRV
	invalidateIP := s.invalidateIP
	tenantKey := "internal"
	var client *database.Client
	resolveClient := func() bool {
		if access != nil {
			c, allowed := access.IsIPAllowed(clientIP)
			if !allowed {
				return false
			}
			client = c
		}
		// A client that has spent its allowance is dropped before any work
		// is done on its behalf. Refusing rather than disabling the
		// account keeps the block reversible: raising the limit or
		// resetting the counter restores service without an operator
		// re-enabling anything by hand.
		// Round 86: client may be nil (anonymous allow_all);
		// QuotaExceeded(nil) is the tenant cap on the node and
		// false on the internal panel, so both shapes hold.
		if meter != nil && meter.QuotaExceeded(client) {
			s.refused.Add(1)
			return false
		}
		return true
	}
	if s.router == nil && !resolveClient() {
		return
	}

	bufPtr := handshakeBufPool.Get().(*[]byte)
	defer handshakeBufPool.Put(bufPtr)
	buf := *bufPtr

	var n int
	if earlyHandshake != nil {
		// The ACME pre-check already read the handshake; reuse those exact
		// bytes rather than reading (and consuming) a second time.
		n = earlyN
		copy(buf, earlyHandshake)
		earlyHandshake = nil
	} else {
		var err error
		n, err = readHandshake(clientConn, buf, isTLS)
		if err != nil || n == 0 {
			// Round 74: binary fast-close still counts as
			// unreadable (disjoint from refused), same as the
			// parser-miss path below.
			if errors.Is(err, errUnreadableHandshake) {
				s.unreadable.Add(1)
			}
			return
		}
	}

	var hostname string
	var err error
	isXMPP := false
	// Round 69: sniff framing on optional game ports (and as
	// a fallback everywhere): a TLS record opens 0x16, plain
	// HTTP/XMPP does not. The listen port alone no longer
	// decides, so PS 3478-3480/8080 carry either framing.
	if n > 0 {
		isTLS = buf[0] == 0x16
	}
	if isTLS {
		hostname, err = ExtractSNI(buf[:n])
	} else {
		hostname, err = ExtractHTTPHost(buf[:n])
		if err != nil {
			// Round 47: plain game chat is XMPP, not HTTP.
			if xmppHost, xmppErr := ExtractXMPPHost(buf[:n]); xmppErr == nil {
				hostname, err, isXMPP = xmppHost, nil, true
			}
		}
	}
	if err != nil || hostname == "" {
		// This used to return in complete silence: no counter, no log line. That
		// silence is how a preset can advertise a proxy path for a service whose
		// protocol this relay cannot read and have nobody find out — DNS answered,
		// TCP connected, and the client sits waiting for a peer that will never
		// speak. cm.steampowered.com was exactly that case (see
		// matcher/realtime.go), and it took a code audit to notice rather than a log.
		//
		// Counted here and *not* also in s.refused, so the two are disjoint and can
		// be added: every other drop site is a decision this proxy made about a
		// destination it knew, whereas this one never learned a destination at all.
		// Folding it into refused would leave an operator unable to tell "the guards
		// are working" from "a name is sending clients somewhere I cannot carry them".
		if s.unreadable.Add(1)%unreadableLogSample == 1 {
			log.Printf("[SNI Proxy] Port %d: %s sent no readable destination (%s, opens with %s); "+
				"a name resolving here whose traffic is not %s cannot be relayed",
				listenPort, clientIP, describeProto(isTLS), openingBytes(buf[:n]), describeProto(isTLS))
		}
		return
	}
	// Gateway routing: registered source IP (+ destination disambiguation)
	// picks exactly one logical tenant; that tenant's access, meter and
	// plan policy replace the single-tenant fields for this connection.
	if s.router != nil {
		route, ok := s.router.Route(clientIP, hostname, isTLS, listenPort)
		if !ok || route == nil || (route.Access == nil && route.LocalHTTP == nil) {
			s.refused.Add(1)
			return
		}
		tenantKey = route.TenantID
		access = route.Access
		meter = route.Meter
		if meter == nil {
			if m, isMeter := access.(TrafficMeter); isMeter {
				meter = m
			}
		}
		clientDomainAllowed = route.ClientDomainAllowed
		publicDomainAllowed = route.PublicDomainAllowed
		onTraffic = route.OnTraffic
		onRelayStart, onRelayEnd = route.OnRelayStart, route.OnRelayEnd
		localHTTP = route.LocalHTTP
		if route.LookupIP != nil {
			lookupIP = route.LookupIP
		}
		if route.LookupSRV != nil {
			lookupSRV = route.LookupSRV
		}
		if route.InvalidateIP != nil {
			invalidateIP = route.InvalidateIP
		}
		// A local portal request is how an unregistered subscriber
		// registers their address, so it must not pass the access gate
		// first; the portal handler does its own token+secret check.
		if localHTTP == nil || isTLS {
			if !resolveClient() {
				return
			}
		}
	}
	if localHTTP != nil && !isTLS {
		endHandshake()
		serveLocalHTTP(clientConn, buf[:n], localHTTP)
		return
	}
	// DNS makes the routing decision for normal clients, but an anonymous user
	// can connect to the relay IP directly and supply any public SNI/Host. With
	// allow_all enabled, the old source-IP gate admitted that as an unrestricted
	// public TCP relay. Accept only names which the current DNS policy proxies.
	if access != nil && client == nil && (publicDomainAllowed == nil || !publicDomainAllowed(hostname)) {
		s.refused.Add(1)
		return
	}
	if client != nil && clientDomainAllowed != nil && !clientDomainAllowed(client, hostname) {
		s.refused.Add(1)
		return
	}

	// The destination is known: leave the handshake pool and take a relay slot
	// before paying for a DNS lookup and a dial.
	endHandshake()

	// Reserve tenant+source relay capacity before resolve/dial
	// (round 9), not after a successful dial.
	entry := &relayEntry{
		tenantKey: tenantKey, clientIP: clientIP, hostname: hostname,
		isTLS: isTLS, listenPort: listenPort, access: access, meter: meter,
		onTraffic:           onTraffic,
		clientDomainAllowed: clientDomainAllowed, publicDomainAllowed: publicDomainAllowed,
		clientConn: clientConn,
	}
	if client != nil {
		entry.clientID = client.ID
		entry.client = client
	}
	if !s.registerRelay(entry) {
		s.refused.Add(1)
		return
	}
	defer s.unregisterRelay(entry)
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.refused.Add(1)
		return
	}

	// Resolve and vet before dialling, then dial the vetted address rather than
	// the name. The old code string-matched the hostname and handed the name to
	// the dialer, so any name that resolved to a private address — DNS rebinding,
	// or simply "internal.corp.example" — turned the relay into an SSRF pivot.
	// Round 47: an XMPP to= is a service domain, not necessarily
	// a host with an A record (Epic: prod.ol.epicgames.com ->
	// SRV xmpp-service-prod...). Follow _xmpp-client SRV to the
	// real host/port; policy above already judged the to= name.
	// Round 63: SRV through the tenant pool, every record
	// judged on its own, dial fallback across records. The
	// system resolver + first-record-only killed chat when
	// resolv.conf was filtered or the first target was dead.
	type dialCandidate struct {
		host string
		port int
	}
	candidates := []dialCandidate{{hostname, listenPort}}
	if isXMPP {
		srvCtx, srvCancel := context.WithTimeout(ctx, handshakeTimeout)
		var srvs []*net.SRV
		var srvErr error
		if lookupSRV != nil {
			srvs, srvErr = lookupSRV(srvCtx, "xmpp-client", "tcp", hostname)
		} else {
			_, srvs, srvErr = net.DefaultResolver.LookupSRV(srvCtx, "xmpp-client", "tcp", hostname)
		}
		srvCancel()
		if srvErr == nil && len(srvs) > 0 {
			var valid []dialCandidate
			for _, srv := range srvs {
				if srv.Target == "." || srv.Target == "" {
					continue
				}
				target := strings.TrimSuffix(srv.Target, ".")
				port := int(srv.Port)
				portOK := port == 5222 || port == 5223 || port == listenPort
				targetOK := sameRegistrableDomain(target, hostname) ||
					(client != nil && clientDomainAllowed != nil &&
						clientDomainAllowed(client, target)) ||
					(publicDomainAllowed != nil && publicDomainAllowed(target))
				if portOK && targetOK {
					if port <= 0 {
						port = listenPort
					}
					valid = append(valid, dialCandidate{target, port})
				} else {
					s.refusedLog.Printf("[SNI Proxy] Refused XMPP SRV %s:%d for %s", target, port, hostname)
				}
			}
			if len(valid) == 0 {
				s.refused.Add(1)
				return
			}
			candidates = valid
		}
	}
	dial := s.dialFunc
	if dial == nil {
		dial = s.dialVetted
	}
	var targetConn net.Conn
	for _, cand := range candidates {
		conn, rerr := s.dialCandidate(ctx, cand.host, cand.port,
			lookupIP, invalidateIP, dial)
		if rerr != nil {
			if !errors.Is(rerr, ErrTargetMalformed) {
				s.refusedLog.Printf("[SNI Proxy] Refused relay from %s: %v", clientIP, rerr)
			}
			continue
		}
		if conn == nil {
			continue
		}
		targetConn = conn
		break
	}
	if targetConn == nil {
		s.refused.Add(1)
		return
	}
	defer targetConn.Close()
	tuneTCP(targetConn)
	entry.setTarget(targetConn)

	s.activeRelays.Add(1)
	s.totalRelays.Add(1)
	defer s.activeRelays.Add(-1)
	if onRelayStart != nil {
		onRelayStart()
	}
	if onRelayEnd != nil {
		defer onRelayEnd()
	}

	idle := s.idleTimeout()
	_ = targetConn.SetWriteDeadline(time.Now().Add(idle))
	if isTLS && s.settings.EnableFragmentation && s.settings.FragmentSize > 0 {
		err = SendFragmented(targetConn, buf[:n], hostname, s.settings.FragmentSize, s.settings.FragmentDelayMs)
	} else {
		_, err = targetConn.Write(buf[:n])
	}
	_ = targetConn.SetWriteDeadline(time.Time{})
	if err != nil {
		return
	}
	// The handshake is the first thing the client spent, so it is counted like
	// any other relayed byte rather than being absorbed silently.
	s.bytesSent.Add(uint64(n))

	var report func(uint64)
	if meter != nil || onTraffic != nil || s.router != nil {
		// Round 87: every written chunk is accounted the
		// moment it is carried (accountCarried), not
		// accumulated privately per direction until a
		// 1 MiB flush. The flush that reports pending
		// bytes into the ledger -- this relay crossing
		// its own threshold, any sibling crossing the
		// tenant aggregate, the sever sweep, or relay
		// end -- meters against the CURRENT route state
		// (round 83: a tenant delete+recreate adopts the
		// new incarnation's access/meter/callback into
		// the entry and billing follows it), re-resolves
		// the account for the quota check (a flush
		// replaces access-table entries, so the captured
		// copy would report the total as it stood when
		// the relay opened), and severs on a spent quota
		// -- the anonymous tenant cap included (round
		// 86: QuotaExceeded(nil)).
		report = func(delta uint64) {
			s.accountCarried(entry, delta)
		}
		report(uint64(n))
	}

	s.relay(clientConn, targetConn, idle, report)
	// Relay end: claim whatever is still pending below
	// the thresholds so usage is exact at close and the
	// tenant aggregate never carries a dead relay's bytes.
	if report != nil && entry.tenantPending != nil {
		s.flushTenantPending(entry.tenantPending, entry, true)
	}
}

// serveLocalHTTP answers one plain-HTTP request locally. head is the
// already-read handshake bytes; the rest of the request (body) is read
// from the connection. One request per connection, Connection: close —
// the portal is a page and a small JSON API, not a keep-alive surface.
func serveLocalHTTP(conn net.Conn, head []byte, handler http.Handler) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReader(io.MultiReader(bytes.NewReader(head), conn))
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	req.RemoteAddr = conn.RemoteAddr().String()
	req.RequestURI = ""
	rec := &localResponseWriter{header: http.Header{}, status: http.StatusOK}
	handler.ServeHTTP(rec, req)
	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/1.1 %d %s\r\n", rec.status, http.StatusText(rec.status))
	rec.header.Set("Content-Length", strconv.Itoa(rec.body.Len()))
	rec.header.Set("Connection", "close")
	_ = rec.header.Write(&out)
	out.WriteString("\r\n")
	out.Write(rec.body.Bytes())
	_, _ = conn.Write(out.Bytes())
}

type localResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
	wrote  bool
}

func (w *localResponseWriter) Header() http.Header { return w.header }
func (w *localResponseWriter) WriteHeader(status int) {
	if !w.wrote {
		w.status = status
		w.wrote = true
	}
}
func (w *localResponseWriter) Write(p []byte) (int, error) {
	w.wrote = true
	if w.body.Len()+len(p) > 1<<20 {
		return 0, fmt.Errorf("local response too large")
	}
	return w.body.Write(p)
}

func (s *Server) publicRelayAllowed(hostname string) bool {
	return s.publicDomainAllowed != nil && s.publicDomainAllowed(hostname)
}

// dialStagger is how long one dial attempt runs alone before the next address
// is tried in parallel (RFC 8305 "connection attempt delay").
const dialStagger = 250 * time.Millisecond

// raceOrder puts IPv4 first and alternates families. Sites such as Facebook's CDN
// publish AAAA records, and a VPS whose IPv6 route is black-holed (common) would
// otherwise stall every connection for the full dial timeout before IPv4 is tried.
func raceOrder(addrs []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	out := make([]netip.Addr, 0, len(addrs))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}

type dialResult struct {
	conn net.Conn
	err  error
}

// drainDialResults closes connections from dial attempts that
// finished after the race was already decided (winner chosen or
// context cancelled), so no established socket is leaked.
func drainDialResults(results <-chan dialResult, n int) {
	for ; n > 0; n-- {
		if x := <-results; x.conn != nil {
			_ = x.conn.Close()
		}
	}
}

// dialCandidate resolves and dials one candidate host. Round
// 75: when dialing EVERY resolved address fails, the cached
// target is presumed dead -- invalidate it, resolve once
// fresh, and retry the dial exactly once. LookupIP caches
// for up to 30s, so a CDN address that died kept being
// re-dialed (and the connection dropped) for the whole TTL
// even though a fresh resolve already pointed elsewhere.
// The fresh answer goes through the same guard vetting; a
// resolve failure is returned as-is (no retry), a second
// dial failure returns (nil, nil) like the old loop.
// sameAddrSet reports whether fresh names no address outside
// prev (equal sets, or a subset): every fresh address was
// already dialled and failed in this attempt.
func sameAddrSet(prev, fresh []netip.Addr) bool {
	if len(fresh) == 0 {
		return true
	}
	seen := make(map[netip.Addr]bool, len(prev))
	for _, a := range prev {
		seen[a.Unmap()] = true
	}
	for _, a := range fresh {
		if !seen[a.Unmap()] {
			return false
		}
	}
	return true
}

func (s *Server) dialCandidate(ctx context.Context, host string, port int,
	lookupIP LookupIPFunc, invalidateIP func(string),
	dial func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error),
) (net.Conn, error) {
	resolve := func() ([]netip.Addr, error) {
		dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		_, addrs, err := s.guard.resolveWith(dialCtx, host, lookupIP)
		return addrs, err
	}
	addrs, err := resolve()
	if err != nil {
		return nil, err
	}
	conn, derr := dial(ctx, addrs, port)
	if derr == nil {
		return conn, nil
	}
	if invalidateIP != nil {
		invalidateIP(host)
	}
	fresh, err := resolve()
	if err != nil {
		return nil, err
	}
	// Round 86: a fresh answer naming only addresses that
	// just failed (the common case: the cache was not stale,
	// the target is simply dead/down) must not be dialled a
	// second time — every game-login attempt paid the full
	// dial timeout twice for the same dead set.
	if sameAddrSet(addrs, fresh) {
		return nil, nil
	}
	addrs = fresh
	conn, derr = dial(ctx, addrs, port)
	if derr != nil {
		return nil, nil
	}
	return conn, nil
}

// dialVetted connects to the first vetted address to answer, racing addresses
// with a short stagger so one dead address cannot hold a connection hostage.
// Passing addresses rather than a hostname closes the window in which a second
// lookup — the one the dialer would perform — could return an address the guard
// never saw.
func (s *Server) dialVetted(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
	ordered := raceOrder(addrs)
	if len(ordered) == 0 {
		return nil, errors.New("proxy: no target addresses to dial")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialer := &net.Dialer{Timeout: handshakeTimeout, KeepAlive: 30 * time.Second}
	results := make(chan dialResult, len(ordered))
	launch := func(a netip.Addr) {
		go func() {
			c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(port)))
			results <- dialResult{c, err}
		}()
	}

	launch(ordered[0])
	next, inflight := 1, 1
	timer := time.NewTimer(dialStagger)
	defer timer.Stop()
	var lastErr error
	for inflight > 0 {
		select {
		case r := <-results:
			inflight--
			if r.err == nil {
				// Close any attempt that also succeeded after the winner.
				go drainDialResults(results, inflight)
				return r.conn, nil
			}
			lastErr = r.err
			if next < len(ordered) {
				launch(ordered[next])
				next++
				inflight++
				timer.Reset(dialStagger)
			}
		case <-timer.C:
			if next < len(ordered) {
				launch(ordered[next])
				next++
				inflight++
				timer.Reset(dialStagger)
			}
		case <-ctx.Done():
			// Round 9: an attempt that connected just as the
			// context died would otherwise leak its socket —
			// the buffered result channel has no reader left.
			// Drain the in-flight attempts and close any
			// connection they produced.
			go drainDialResults(results, inflight)
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// relay shuttles bytes in both directions until either side finishes or falls
// idle. Each direction half-closes its peer on completion, so a server that
// replies and hangs up does not leave the opposite copy blocked on a socket that
// will never produce another byte. report, when non-nil, is called from both
// directions with each chunk of accounted traffic and must be safe for concurrent
// use.
// relayActivity is the ONE inactivity clock both relay
// directions share. Idle means "this connection carried
// nothing", not "this direction carried nothing": a game
// download, a store page or a patch stream is one-directional
// at the application layer for minutes at a time (the client
// sends nothing but TCP ACKs, which no Read ever sees), so a
// per-direction deadline half-closed the target socket one
// idle window into every long download — the server read the FIN as the
// client leaving and aborted, and the subscriber saw a
// download that reliably died at two minutes. Either
// direction moving bytes now refreshes the shared clock; the
// connection is reaped only when BOTH have been silent for
// the whole idle window.
type relayActivity struct {
	last atomic.Int64 // unix nanos of the last byte either way
}

func (a *relayActivity) touch() {
	if a != nil {
		a.last.Store(time.Now().UnixNano())
	}
}

// deadline is when this connection is truly idle: last
// activity (either direction) plus the idle window.
func (a *relayActivity) deadline(idle time.Duration) time.Time {
	if a == nil {
		return time.Now().Add(idle)
	}
	return time.Unix(0, a.last.Load()).Add(idle)
}

func (s *Server) relay(clientConn, targetConn net.Conn, idle time.Duration, report func(uint64)) {
	activity := &relayActivity{}
	activity.touch()
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		b := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(b)
		s.bytesSent.Add(copyIdle(targetConn, clientConn, *b, idle, report, activity))
		closeWrite(targetConn)
	}()

	go func() {
		defer wg.Done()
		b := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(b)
		s.bytesRecv.Add(copyIdle(clientConn, targetConn, *b, idle, report, activity))
		closeWrite(clientConn)
	}()

	wg.Wait()
}

// copyIdle is io.CopyBuffer with an inactivity deadline refreshed per chunk. It
// reports every written chunk to report the moment it is carried (round 87):
// accumulating privately per direction until a flush threshold let parallel
// relays hold hundreds of MiB invisible to quota enforcement. The report
// callback itself decides when pending bytes flush to the ledger.
//
// The deadline is the SHARED relayActivity clock (see relay):
// a read timeout here only ends the copy when the other
// direction has also been silent for the full idle window.
// While the peer direction is moving bytes this direction
// simply re-arms and keeps waiting, so a one-way download is
// never half-closed out from under the server.
func copyIdle(dst, src net.Conn, buf []byte, idle time.Duration, report func(uint64), activity *relayActivity) uint64 {
	var total uint64

	for {
		if idle > 0 {
			_ = src.SetReadDeadline(activity.deadline(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			activity.touch()
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			written, werr := dst.Write(buf[:n])
			if written > 0 {
				total += uint64(written)
				if report != nil {
					report(uint64(written))
				}
			}
			if werr != nil {
				return total
			}
		}
		if rerr != nil {
			// A read deadline is only fatal when the whole
			// connection has been idle for the window; if the
			// other direction moved bytes meanwhile, re-arm.
			if idle > 0 && isTimeout(rerr) &&
				time.Now().Before(activity.deadline(idle)) {
				continue
			}
			return total
		}
	}
}

// isTimeout reports whether err is a network deadline expiry.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// describeProto names what a listener expects to read, for the log line above.
func describeProto(isTLS bool) string {
	if isTLS {
		return "TLS with SNI"
	}
	return "HTTP with a Host header"
}

// openingBytes renders the first few bytes of a connection that named no
// destination. It is the one piece of evidence that separates "a scanner
// connected" from "a real service is speaking a protocol this relay cannot read":
// a TLS handshake opens 16 03 01, an HTTP request opens with a method, and
// anything else is a binary protocol that has no destination to extract. Hex, and
// four bytes of it, so nothing from the wire reaches the log as text.
func openingBytes(buf []byte) string {
	if len(buf) == 0 {
		return "no bytes"
	}
	return hex.EncodeToString(buf[:min(len(buf), 4)])
}

func tuneTCP(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// Round 55: relay legs cross a high-RTT, lossy
		// mobile-hotspot path; small default socket
		// buffers collapse the TCP window and bulk
		// throughput fell to kbps. 1 MiB buffers let
		// autotuning reach a usable window.
		_ = tc.SetReadBuffer(1 << 20)
		_ = tc.SetWriteBuffer(1 << 20)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

// handshakeComplete reports whether buf already holds everything the parsers
// need, so readHandshake can stop instead of blocking for the full deadline.
func handshakeComplete(buf []byte, isTLS bool) bool {
	// Round 69: sniff framing from the first byte, not the
	// listen port. Plain HTTP on a PS port used to complete
	// on segment one (Host may be in segment two); TLS on a
	// plain port waited for a blank line that never comes.
	if len(buf) > 0 {
		isTLS = buf[0] == 0x16
	}
	if !isTLS {
		if bytes.Contains(buf, []byte("\r\n\r\n")) || bytes.Contains(buf, []byte("\n\n")) {
			return true
		}
		// XMPP stream header (round 47): complete at the closing
		// '>' of <stream:stream ...>, no blank line ever comes.
		if i := bytes.Index(buf, []byte("<stream:stream")); i >= 0 {
			return bytes.IndexByte(buf[i:], '>') >= 0
		}
		return false
	}
	// Round 26: complete only when the handshake payload (hsLen
	// from the first record) has fully arrived, across however
	// many TLS records carry it.
	payload, hsLen := 0, -1
	rest := buf
	for {
		if len(rest) < 5 {
			return false
		}
		if rest[0] != 0x16 {
			return true // not TLS: let the parser say so
		}
		recordLen := int(rest[3])<<8 | int(rest[4])
		if recordLen == 0 || recordLen > 1<<14 {
			return true
		}
		if len(rest) < 5+recordLen {
			return false
		}
		if hsLen < 0 {
			if recordLen < 4 || rest[5] != 0x01 {
				return true // not a ClientHello: parser decides
			}
			hsLen = int(rest[6])<<16 | int(rest[7])<<8 | int(rest[8])
		}
		payload += recordLen
		if payload >= 4+hsLen {
			return true
		}
		rest = rest[5+recordLen:]
		if len(rest) == 0 {
			return false
		}
	}
}

// GetStats reports active relays, the lifetime relay count and bytes relayed in
// each direction.
func (s *Server) GetStats() (int64, uint64, uint64, uint64) {
	return s.activeRelays.Load(),
		s.totalRelays.Load(),
		s.bytesSent.Load(),
		s.bytesRecv.Load()
}

// GuardStats reports the two ways a connection reaches this proxy and leaves
// again without ever becoming a relay, neither of which appears in GetStats. The
// two are disjoint, so their sum is every accepted-but-not-relayed connection:
//
//   - refused: this proxy read a destination and declined it — the client's quota
//     was spent, the relay table was already at maxConcurrentRelays, or the target
//     was blocked, malformed, or resolved back to this host. Mostly evidence that
//     the guards are working.
//   - unreadable: the opening bytes named no destination, so there was nothing to
//     dial. A port scanner looks exactly like this, so a handful on a public IP is
//     background noise. A count that climbs with real traffic is not: it means a
//     name is being answered with this server's address and the client then speaks
//     something this relay cannot read a destination out of — traffic that is UDP,
//     or TCP on a port this relay does not accept on, or TCP that is neither TLS
//     nor HTTP. The client cannot diagnose it either, because the substitution
//     happened in DNS.
//
// Both are lifetime totals since start.
func (s *Server) GuardStats() (refused, unreadable uint64) {
	return s.refused.Load(), s.unreadable.Load()
}

// sameRegistrableDomain reports whether two hostnames share
// their last two labels (example.com shape). Deliberately
// simple: it only gates XMPP SRV targets, where the real
// service host lives under the same registrable domain.
func sameRegistrableDomain(a, b string) bool {
	pa := strings.Split(strings.ToLower(strings.TrimSuffix(a, ".")), ".")
	pb := strings.Split(strings.ToLower(strings.TrimSuffix(b, ".")), ".")
	if len(pa) < 2 || len(pb) < 2 {
		return false
	}
	return pa[len(pa)-1] == pb[len(pb)-1] &&
		pa[len(pa)-2] == pb[len(pb)-2]
}
