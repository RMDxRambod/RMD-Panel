package service

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// ErrInvalidIP reports an address that an operator typed or pasted and that is not
// an IP at all. It is a sentinel so a handler can answer 400 rather than 500: bad
// input is not a server fault, and a 500 tells the dashboard to say "the server
// failed" when the honest answer is "that is not an address".
var ErrInvalidIP = errors.New("invalid IP address")

// ErrDuplicateIPConflict is database.ErrDuplicateIPConflict re-exported: the
// portal API answers it with 409 and never deactivates either account (C-04).
var ErrDuplicateIPConflict = database.ErrDuplicateIPConflict

// ErrRegisterSecretNotIssued: the account had NO registration secret
// stored (legacy record, old backup restore, import) when its owner
// tried to register an IP. RegisterIP issues one on the spot before
// returning this, so the seller can read it from the panel / bot
// card and hand it over; the portal answers with that exact
// instruction instead of the generic "wrong secret" dead end the
// buyer could never escape (they were never given a secret).
var ErrRegisterSecretNotIssued = errors.New("registration secret was not issued for this subscription")

// ClientEventHook, when set by the web layer, receives client
// lifecycle events ("client.created" / "client.renewed" /
// "client.deleted") for outbound webhooks. It must be fast and
// non-blocking (the web layer queues async delivery); a nil hook
// (tests, TUI) means no events. The client copy carries no token
// expectations — receivers get id/name/expiry only from the sender.
var ClientEventHook func(event string, client *database.Client, days int)

func emitClientEvent(event string, client *database.Client, days int) {
	if ClientEventHook != nil && client != nil {
		cp := *client
		ClientEventHook(event, &cp, days)
	}
}

// ErrInvalidTrafficCycle reports a quota cycle this daemon does not implement. It
// is a sentinel for the same reason ErrInvalidIP is: a rejected value the operator
// typed is a 400, and silently reading an unknown cycle as "never reset" would sell
// a recurring quota that never recurs.
var ErrInvalidTrafficCycle = errors.New("invalid traffic reset cycle")

// MaxValidityDays caps one create/renew/extend duration (round
// 13). time.Duration(days)*24*time.Hour overflows int64
// nanoseconds past ~106751 days, so a huge Days wrapped into a
// past (or otherwise wrong) expiry instead of failing. 36500
// days (100 years) matches the control layer's create bound and
// stays far from the overflow; 0 still means lifetime.
const MaxValidityDays = 36500

// ErrInvalidValidityDays is the sentinel for a duration outside
// the accepted range, so handlers answer a clear 400 instead of
// storing a wrapped expiry.
var ErrInvalidValidityDays = errors.New("validity days out of range")

func checkValidityDays(days int) error {
	if days < 0 || days > MaxValidityDays {
		return fmt.Errorf("%w: days must be between 0 and %d (0 means the account never expires)", ErrInvalidValidityDays, MaxValidityDays)
	}
	return nil
}

// addValidityDays adds a capped duration. AddDate avoids the
// duration multiplication entirely, and the result is checked so
// repeated renewals cannot walk the expiry out of the
// representable/sane range either.
func addValidityDays(base time.Time, days int) (time.Time, error) {
	if days < -MaxValidityDays || days > MaxValidityDays {
		return time.Time{}, fmt.Errorf("%w: days must be between %d and %d", ErrInvalidValidityDays, -MaxValidityDays, MaxValidityDays)
	}
	expiry := base.AddDate(0, 0, days)
	if expiry.Year() > 9999 || expiry.Year() < 1 {
		return time.Time{}, fmt.Errorf("%w: resulting expiry is out of range", ErrInvalidValidityDays)
	}
	return expiry, nil
}

// normalizeAllowedIP validates an operator-supplied address and returns it in the
// one form the resolver can actually match.
//
// Access control here is a string lookup, not an address comparison: indexLocked
// keys ipMap by this exact value and IsIPAllowed looks up the address the listener
// reports, which is always Go's canonical net.IP.String() form. Anything stored in
// another form silently whitelists nobody — and until now nothing checked, so
// " 203.0.113.9" with a pasted space, "::FFFF:203.0.113.9" in upper case, or the
// typo "203.0.113.999" were all accepted and displayed in the panel as the
// client's allowed IP while that client went on being refused. The operator's only
// symptom was a subscriber who could not resolve, with the dashboard insisting
// their address was whitelisted.
//
// An empty string is valid and means "no address on file": both UpdateClient and
// SetClientIP use it to clear the list.
// NormalizeAllowedIP canonicalises an address the way registration
// stores it (exported for the node portal's gateway-wide conflict
// check, which must compare like with like).
func NormalizeAllowedIP(raw string) (string, error) { return normalizeAllowedIP(raw) }

func normalizeAllowedIP(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	// "203.0.113.9:53" and "[2001:db8::1]:853" are what an address looks like when
	// it is copied out of a log line, so take the host half rather than refusing it.
	if host, _, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		trimmed = host
	}
	trimmed = strings.Trim(trimmed, "[]")
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidIP, raw)
	}
	// Round 68: the node binds IPv4 only (host parity, round
	// 67). A stored IPv6 reported success, evicted the working
	// IPv4 at cap=1 and then never matched a console query.
	if ip.To4() == nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidIP, raw)
	}
	// Round 17 decision, careful with existing deployments:
	// private, loopback, CGNAT and link-local addresses stay
	// valid — a node/panel on a LAN, a local test client, or a
	// subscriber behind carrier NAT legitimately registers one,
	// and rejecting them would break those installs and strand
	// stored records. What is refused is an address that can
	// never be the source of a DNS query, so whitelisting it can
	// only be a typo that silently matches nobody (or, for
	// multicast/broadcast, a group address no single subscriber
	// owns): unspecified, multicast, broadcast, and the reserved
	// 240.0.0.0/4 block.
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", fmt.Errorf("%w: %q", ErrInvalidIP, raw)
	}
	if v4 := ip.To4(); v4 != nil &&
		(v4[0] >= 240 || v4.Equal(net.IPv4bcast)) {
		return "", fmt.Errorf("%w: %q", ErrInvalidIP, raw)
	}
	// String() collapses a v4-mapped v6 address to its dotted quad, which is what a
	// dual-stack listener reports for an IPv4 peer, so no separate To4 branch is
	// needed to make the two sides agree.
	return ip.String(), nil
}

type UpdateClientRequest struct {
	Name     *string `json:"name"`
	Customer *string `json:"customer"`
	// AllowedIPs is the full registered-IP list (host parity);
	// AllowedIP stays the single-address legacy form. Both sent
	// must agree after normalisation.
	AllowedIPs      *[]string  `json:"allowed_ips"`
	DownloadEnabled *bool      `json:"download_enabled"`
	UUID            *string    `json:"uuid"`
	AllowedIP       *string    `json:"allowed_ip"`
	TrafficLimitGB  *float64   `json:"traffic_limit_gb"`
	ExpiresAt       *time.Time `json:"expires_at"`
	DaysToAdd       *int       `json:"days_to_add"`
	Enabled         *bool      `json:"enabled"`
	Note            *string    `json:"note"`
	CustomPolicies  *[]string  `json:"custom_policies"`
	NodeID          *string    `json:"node_id"`
	// ProfilePlan is gaming-only; legacy social/combined values are
	// rejected here and migrated to gaming on stored records instead.
	ProfilePlan *string `json:"profile_plan"`

	// TrafficResetCycle is "", "daily", "weekly" or "monthly". Switching a cycle on
	// anchors it at the moment of the request, so the first rollover is a whole
	// period away instead of immediate.
	TrafficResetCycle *string `json:"traffic_reset_cycle"`

	// MaxClients is the device/IP-binding cap (round 34: the master
	// client form edits it like the host panel). Explicit values
	// are 1..100; lowering the cap trims AllowedIPs to the newest
	// addresses. ClientLimit is the host-panel alias name; both
	// set to different values is refused, never silently resolved.
	MaxClients  *int `json:"max_clients"`
	ClientLimit *int `json:"client_limit"`
}

type ClientService struct {
	db       *database.DB
	allowAll bool
	idMap    map[string]*database.Client // in-memory fast ID lookup
	ipMap    map[string]*database.Client // in-memory fast IP lookup
	tokenMap map[string]*database.Client // in-memory fast Token lookup
	uuidMap  map[string]*database.Client // in-memory fast UUID lookup
	// bindMu serializes RegisterIP per token (v2.1.0 B-23 remediation): two
	// concurrent binds both read the cached record, both saved, and the
	// interleaving left the resolver index and the DB pointing at different
	// bindings until the next full reload.
	bindMu sync.Mutex
	bindWG map[string]*bindLockEntry
	mu     sync.RWMutex
	modeMu sync.Mutex // serializes durable access-mode changes without holding the query lock across disk I/O

	// traffic accumulates metered bytes between database writes; flushMu
	// serialises the read-modify-write that persists them against the reset that
	// zeroes them, so neither can overwrite the other's result.
	traffic *trafficLedger
	flushMu sync.Mutex

	// policyFilter drops per-client policies outside the active plans.
	// The daemon wires the matcher's filter; nil keeps the built-in
	// plan definitions.
	policyFilter func([]string) []string
	// profilePolicyFilter drops policies outside one subscriber profile.
	profilePolicyFilter func(profile string, policies []string) []string
	// createMu serialises ProvisionClient so concurrent creates cannot
	// interleave their writes.
	createMu sync.Mutex
	// nodeBump, when wired by the web layer, pushes a config re-pull
	// to the external gateway owning a logical node. Traffic resets
	// (manual and cycle rollover) originate here, below every HTTP
	// handler, so without this hook an external node never learns
	// the counter was zeroed and its next heartbeat resurrects the
	// pre-reset usage on the panel.
	nodeBump func(nodeID string) error
	// trafficSettle, when wired by the web layer, folds a client's
	// usage into its owning panel's billing BEFORE a reset or
	// delete erases the counter (round 16): a manual («دستی»)
	// panel's accumulator only learns consumption at sync time,
	// so resetting/deleting first gifted the whole delta since
	// the last sync. A settle error aborts the reset/delete.
	trafficSettle func(client *database.Client) error
	// deviceLinkInvalidate, when wired by the daemon, drops the
	// personal-DoH-link bind cache entry for a token (empty =
	// all) the moment account state changes (round 58). Without
	// it a regenerated secret / suspended / displaced bind kept
	// its cached trust for the cache TTL.
	deviceLinkInvalidate func(token string)
	// lastEligibilitySweep is the previous sweep instant, for
	// detecting reseller term/trial boundaries crossed since
	// (round 16 internal-index expiry).
	lastEligibilitySweep int64
}

// SetNodeBumpHook wires the external-gateway config bumper.
func (s *ClientService) SetNodeBumpHook(fn func(nodeID string) error) {
	if s != nil {
		s.nodeBump = fn
	}
}

// SetTrafficSettleHook wires the pre-reset/pre-delete billing
// settle (round 16). Nil (node-local service, tests) is a no-op:
// manual-panel accounting lives on the panel, not the node.
func (s *ClientService) SetTrafficSettleHook(fn func(client *database.Client) error) {
	if s != nil {
		s.trafficSettle = fn
	}
}

// SetDeviceLinkInvalidator wires the personal-DoH-link bind
// cache invalidator (round 58). Nil (node-local service,
// tests) is a no-op; the short cache TTL remains the backstop.
func (s *ClientService) SetDeviceLinkInvalidator(fn func(token string)) {
	if s != nil {
		s.deviceLinkInvalidate = fn
	}
}

// invalidateDeviceLink drops cached personal-link trust for
// token (empty = every token). Callers must not hold s.mu:
// the invalidator takes the DoH handler's own lock, and the
// bind path never holds that lock while taking s.mu.
func (s *ClientService) invalidateDeviceLink(token string) {
	if s != nil && s.deviceLinkInvalidate != nil {
		s.deviceLinkInvalidate(token)
	}
}

// settleTrafficBeforeErase runs the settle hook for one client
// about to lose its counter (reset/delete/cycle rollover).
func (s *ClientService) settleTrafficBeforeErase(client *database.Client) error {
	if s == nil || s.trafficSettle == nil || client == nil || client.OwnerResellerID == "" {
		return nil
	}
	return s.trafficSettle(client)
}

// bumpNodeForReset notifies the owning gateway after a traffic
// reset. A nil hook (node-local service, tests) is a no-op; a bump
// failure is returned so callers do not claim a reset the external
// node will never see.
func (s *ClientService) bumpNodeForReset(nodeID string) error {
	if s == nil || s.nodeBump == nil || nodeID == "" {
		return nil
	}
	return s.nodeBump(nodeID)
}

// nextManualResetAt is a strictly increasing reset stamp: the node
// applies a reset only when the stamp advances, so two resets in
// the same wall-clock second must still produce a larger value.
func nextManualResetAt(prev int64, now time.Time) int64 {
	stamp := now.Unix()
	if stamp <= prev {
		stamp = prev + 1
	}
	return stamp
}

func NewClientService(db *database.DB, allowAll bool) *ClientService {
	s := &ClientService{
		db:       db,
		allowAll: allowAll,
		idMap:    make(map[string]*database.Client),
		ipMap:    make(map[string]*database.Client),
		tokenMap: make(map[string]*database.Client),
		uuidMap:  make(map[string]*database.Client),
		traffic:  newTrafficLedger(),
	}
	s.reloadCache()
	// Phase B (Mantis C-03) migration: records written before the registration
	// secret existed get one now, so every account is enrolable the moment the
	// daemon starts. Idempotent; the log line names how many legacy records it
	// upgraded.
	s.ensureRegisterSecrets()
	return s
}

// ensureRegisterSecrets gives every stored account that lacks one a registration
// secret, persisting the backfill. A record that already carries a secret is left
// exactly as it is, the same way ensureAdminPath never regenerates a chosen path.
// A failed write is skipped, not fatal: the record stays secretless and the next
// start (or Reload, or the owner's first portal attempt) retries, rather than the
// daemon refusing to boot over one bad record. Idempotent: a second pass issues
// nothing and never rotates a secret a buyer may already hold.
func (s *ClientService) ensureRegisterSecrets() {
	if s == nil || s.db == nil {
		return
	}
	clients, err := s.db.ListClients()
	if err != nil {
		return
	}
	backfilled := 0
	for i := range clients {
		if clients[i].RegisterSecret != "" {
			continue
		}
		if _, err := s.EnsureRegisterSecret(clients[i].ID); err == nil {
			backfilled++
		}
	}
	if backfilled > 0 {
		log.Printf("[Main] Issued register secrets for %d existing subscriber account(s)", backfilled)
	}
}

// EnsureRegisterSecret returns the account's registration secret,
// issuing and persisting one first when the stored record has none
// (legacy account, backup restore, import). The issue runs inside
// MutateClient's transaction against the fresh record, so a
// concurrent regeneration is never overwritten and two callers
// racing to issue converge on the one stored value. An account
// that already has a secret keeps it byte-for-byte.
func (s *ClientService) EnsureRegisterSecret(id string) (string, error) {
	if s == nil || s.db == nil || id == "" {
		return "", database.ErrClientNotFound
	}
	issued := false
	client, err := s.db.MutateClient(id, func(c *database.Client) error {
		if c.RegisterSecret == "" {
			c.RegisterSecret = GenerateRegisterSecret()
			issued = true
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if issued {
		s.mu.Lock()
		if cur, ok := s.idMap[id]; ok {
			cur.RegisterSecret = client.RegisterSecret
		}
		s.mu.Unlock()
		// Round 58: a just-issued secret must work on the
		// next personal-link query, not after a cache TTL.
		if client.Token != "" {
			s.invalidateDeviceLink(client.Token)
		}
	}
	return client.RegisterSecret, nil
}

// GenerateRegisterSecret returns the out-of-band half of the IP-registration
// credential: 24 hex characters (96 bits) from crypto/rand. It travels a
// different channel than the portal link — shown once at creation and
// regenerable from the panel — which is what makes a leaked link read-only
// (Mantis C-03).
func GenerateRegisterSecret() string {
	// 8 readable chars: buyers type this by hand from the
	// delivery card; 24 hex chars was the top support pain.
	// Registration attempts are rate-limited per token/IP.
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// internalEligibility decides which accounts the PANEL's internal
// engine may serve (round 4): only accounts assigned to the
// internal node (or unassigned legacy), owned by master or by an
// active reseller authorised for that node. Before this, the
// internal engine served every enabled account in the DB —
// external-node users, suspended/disabled resellers' users, and
// own-mode resellers' users all resolved on the panel itself.
// A node-local tenant DB has no internal gateway record and keeps
// serving its own snapshot clients exactly as before.
type internalEligibility struct {
	panelMode bool
	// broken: tenancy state could not be read, so no reseller
	// account may be served (a missing wallet must not read as
	// "legacy, exempt").
	broken    bool
	resellers map[string]*database.Reseller
	wallets   map[string]*database.ResellerWallet
	now       int64
}

func (s *ClientService) loadEligibility(now time.Time) internalEligibility {
	e := internalEligibility{now: now.Unix()}
	if s.db == nil {
		return e
	}
	if _, err := s.db.GetGateway(database.DefaultInternalGatewayID); err != nil {
		if errors.Is(err, database.ErrGatewayNotFound) {
			return e // node-local tenant DB: no panel tenancy here
		}
		// A corrupt/unreadable internal gateway must fail CLOSED:
		// treating it as "node-local" served every account in the
		// DB (external-node and suspended-reseller users included).
		log.Printf("[Clients] default internal gateway unreadable (%v); serving master internal accounts only", err)
		e.broken = true
	}
	e.panelMode = true
	e.resellers = map[string]*database.Reseller{}
	if list, err := s.db.ListResellers(); err == nil {
		for i := range list {
			e.resellers[list[i].ID] = &list[i]
		}
	} else {
		log.Printf("[Clients] reseller list unreadable (%v); reseller accounts are not served by the internal engine", err)
		e.broken = true
	}
	e.wallets = map[string]*database.ResellerWallet{}
	if list, err := s.db.ListResellerWallets(); err == nil {
		for i := range list {
			e.wallets[list[i].ResellerID] = &list[i]
		}
	} else {
		log.Printf("[Clients] wallet list unreadable (%v); reseller accounts are not served by the internal engine", err)
		e.broken = true
	}
	return e
}

func (e internalEligibility) eligible(c *database.Client) bool {
	if !e.panelMode {
		return true
	}
	if c.NodeID != "" && !database.IsDefaultInternalNode(c.NodeID) {
		return false // assigned to an external node: not ours to serve
	}
	if c.OwnerResellerID == "" {
		return true
	}
	if e.broken {
		return false
	}
	r := e.resellers[c.OwnerResellerID]
	if r == nil || !database.ResellerServiceActive(r, e.wallets[c.OwnerResellerID], e.now) {
		return false
	}
	if database.NormalizeNodeMode(r.NodeMode) != database.NodeModeMaster {
		return false // own-mode reseller: their node serves, not ours
	}
	for _, id := range r.AllowedNodeIDs {
		if database.IsDefaultInternalNode(id) {
			return true
		}
	}
	return false
}

// reloadCache loads all clients from DB into in-memory fast lookup tables
func (s *ClientService) reloadCache() {
	clients, err := s.db.ListClients()
	if err != nil {
		return
	}
	now := time.Now()
	elig := s.loadEligibility(now)

	// Build the new index outside the write lock and swap it in:
	// indexing under the lock stalled every DNS query for the
	// whole rebuild.
	idMap := make(map[string]*database.Client, len(clients))
	ipMap := make(map[string]*database.Client, len(clients))
	tokenMap := make(map[string]*database.Client, len(clients))
	uuidMap := make(map[string]*database.Client, len(clients))

	// Ambiguous IPs (same address on two eligible accounts) serve
	// NOBODY: last-writer-wins silently billed/served the wrong
	// tenant. Panel writes reject duplicates; this is the fence
	// for records that already exist.
	ipOwner := map[string]string{}
	ambiguous := map[string]bool{}
	for i := range clients {
		c := &clients[i]
		if !c.Enabled || (!c.ExpiresAt.IsZero() && now.After(c.ExpiresAt)) || !elig.eligible(c) {
			continue
		}
		for _, ip := range c.AllowedIPs {
			if ip == "" {
				continue
			}
			if owner, seen := ipOwner[ip]; seen && owner != c.ID {
				ambiguous[ip] = true
			} else {
				ipOwner[ip] = c.ID
			}
		}
	}
	for ip := range ambiguous {
		log.Printf("[ClientService] IP %s is registered to multiple eligible accounts; refusing it until the duplicate is removed", ip)
	}
	for i := range clients {
		indexInto(idMap, ipMap, tokenMap, uuidMap, &clients[i], now, elig, ambiguous)
	}
	s.mu.Lock()
	s.idMap, s.ipMap, s.tokenMap, s.uuidMap = idMap, ipMap, tokenMap, uuidMap
	s.mu.Unlock()
	// Round 58: a full reload means account state may have
	// changed under any cached personal-link bind (edit,
	// delete, disable, IP change); drop them all so the next
	// query re-verifies instead of trusting the cache.
	s.invalidateDeviceLink("")
}

// indexLocked files one account into every lookup table. Callers hold s.mu.
//
// The token and UUID indexes deliberately include disabled and expired accounts:
// the portal has to resolve their credential in order to tell the subscriber that
// the subscription has run out. Only ipMap is restricted to accounts the resolver
// should currently answer for.
func (s *ClientService) indexLocked(c *database.Client, now time.Time) {
	s.indexLockedElig(c, now, s.loadEligibility(now), nil)
}

func (s *ClientService) indexLockedElig(c *database.Client, now time.Time, elig internalEligibility, ambiguous map[string]bool) {
	indexInto(s.idMap, s.ipMap, s.tokenMap, s.uuidMap, c, now, elig, ambiguous)
}

func indexInto(idMap, ipMap, tokenMap, uuidMap map[string]*database.Client, c *database.Client, now time.Time, elig internalEligibility, ambiguous map[string]bool) {
	if c == nil || c.ID == "" {
		return
	}
	idMap[c.ID] = c
	if c.Token != "" {
		tokenMap[c.Token] = c
	}
	if c.UUID != "" {
		uuidMap[c.UUID] = c
	}
	if !c.Enabled {
		return
	}
	if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
		return
	}
	if !elig.eligible(c) {
		return
	}
	for _, ip := range c.AllowedIPs {
		if ip != "" && !ambiguous[ip] {
			ipMap[ip] = c
		}
	}
}

// deindexLocked removes one previously indexed record. Callers hold s.mu.
//
// Every deletion is conditional on the entry still pointing at this exact record,
// so an account that has since claimed the same address — the normal case when a
// subscriber's address moves between two accounts — keeps its own entry.
func (s *ClientService) deindexLocked(old *database.Client) {
	if old == nil {
		return
	}
	if s.idMap[old.ID] == old {
		delete(s.idMap, old.ID)
	}
	if old.Token != "" && s.tokenMap[old.Token] == old {
		delete(s.tokenMap, old.Token)
	}
	if old.UUID != "" && s.uuidMap[old.UUID] == old {
		delete(s.uuidMap, old.UUID)
	}
	for _, ip := range old.AllowedIPs {
		if s.ipMap[ip] == old {
			delete(s.ipMap, ip)
		}
	}
}

// refreshClientIndex re-files a single account without the full-database rescan
// reloadCache performs.
//
// The subscriber portal reaches RegisterIP on every visit, and rebuilding all
// three indexes there cost a decrypt of every stored record — measured at ~5.6ms
// and 2.4MB of garbage per request with a thousand accounts — held under the same
// write lock every DNS query needs in order to read. One subscriber refreshing a
// page stalled resolution for everybody.
func (s *ClientService) refreshClientIndex(c *database.Client) {
	if c == nil || c.ID == "" {
		return
	}

	// Index a private copy: the caller keeps its own pointer, and a later mutation
	// of the record it was handed must not silently rewrite what the resolver sees.
	stored := *c
	stored.AllowedIPs = slices.Clone(c.AllowedIPs)
	stored.CustomPolicies = slices.Clone(c.CustomPolicies)

	// Eligibility reads the store; doing it under the write lock
	// (indexLocked did) stalled every query behind disk I/O.
	now := time.Now()
	elig := s.loadEligibility(now)
	s.mu.Lock()
	s.deindexLocked(s.idMap[stored.ID])
	// Ambiguous-IP fence for this account's addresses (round 80):
	// the single-account refresh used to index with no fence at
	// all, so re-filing one account overwrote ipMap over another
	// live owner of the same address -- the exact last-writer-wins
	// reloadCache and RefreshClients refuse. Recompute the fence
	// over the live index for just these IPs: an address another
	// eligible account also claims serves nobody, so its entry is
	// deleted and this account is indexed without it.
	var ambiguous map[string]bool
	if stored.Enabled && (stored.ExpiresAt.IsZero() || !now.After(stored.ExpiresAt)) && elig.eligible(&stored) {
		for _, ip := range stored.AllowedIPs {
			if ip == "" {
				continue
			}
			for _, other := range s.idMap {
				if other == nil || other.ID == stored.ID || !other.Enabled ||
					(!other.ExpiresAt.IsZero() && now.After(other.ExpiresAt)) ||
					!elig.eligible(other) {
					continue
				}
				if slices.Contains(other.AllowedIPs, ip) {
					if ambiguous == nil {
						ambiguous = map[string]bool{}
					}
					if !ambiguous[ip] {
						ambiguous[ip] = true
						log.Printf("[ClientService] IP %s is registered to multiple eligible accounts; refusing it until the duplicate is removed", ip)
					}
					delete(s.ipMap, ip)
					break
				}
			}
		}
	}
	s.indexLockedElig(&stored, now, elig, ambiguous)
	s.mu.Unlock()
	// Round 58: this account's state just changed (bind,
	// toggle, expiry sweep, traffic reset); a cached
	// personal-link bind for it must re-verify next query.
	// When the change IS the bind itself the cache entry is
	// stored after the binder returns, so this cannot evict
	// the entry being created. (Empty token must not reach
	// the invalidator: there it means "clear everything".)
	if stored.Token != "" {
		s.invalidateDeviceLink(stored.Token)
	}
}

// RefreshClients re-files changed accounts and drops deleted ones
// without the full-database rescan reloadCache performs (round 6:
// tenant config sync used to ReplaceClients every account, Reload
// (decrypt all) and ListClients again on every snapshot). The
// ambiguous-IP fence is recomputed over the in-memory index, so an
// address claimed by two eligible accounts still serves nobody.
func (s *ClientService) RefreshClients(changed []database.Client, deletedIDs []string) {
	if s == nil || (len(changed) == 0 && len(deletedIDs) == 0) {
		return
	}
	now := time.Now()
	elig := s.loadEligibility(now)
	// Round 58: tokens whose cached personal-link bind this
	// sync invalidates (changed + deleted accounts).
	var invalidate []string
	s.mu.Lock()
	for _, id := range deletedIDs {
		if old := s.idMap[id]; old != nil && old.Token != "" {
			invalidate = append(invalidate, old.Token)
		}
		s.deindexLocked(s.idMap[id])
	}
	for i := range changed {
		stored := changed[i]
		stored.AllowedIPs = slices.Clone(changed[i].AllowedIPs)
		stored.CustomPolicies = slices.Clone(changed[i].CustomPolicies)
		if stored.Token != "" {
			invalidate = append(invalidate, stored.Token)
		}
		s.deindexLocked(s.idMap[stored.ID])
		indexInto(s.idMap, s.ipMap, s.tokenMap, s.uuidMap, &stored, now, elig, nil)
	}
	// Ambiguous-IP fence over the live index (memory only).
	owner := map[string]string{}
	for _, c := range s.idMap {
		if c == nil || !c.Enabled || (!c.ExpiresAt.IsZero() && now.After(c.ExpiresAt)) || !elig.eligible(c) {
			continue
		}
		for _, ip := range c.AllowedIPs {
			if ip == "" {
				continue
			}
			if prev, seen := owner[ip]; seen && prev != c.ID {
				if s.ipMap[ip] != nil {
					log.Printf("[ClientService] IP %s is registered to multiple eligible accounts; refusing it until the duplicate is removed", ip)
					delete(s.ipMap, ip)
				}
			} else {
				owner[ip] = c.ID
			}
		}
	}
	s.mu.Unlock()
	for _, token := range invalidate {
		s.invalidateDeviceLink(token)
	}
}

// ListClientsWindow returns one sorted-by-id window of accounts
// from the in-memory index plus the total count, with pending
// (unflushed) traffic folded in. Heartbeat usage paging uses it so
// a 2000-entry window no longer costs a full DB decrypt + full
// ClientUsage build for every tenant first (round 6).
func (s *ClientService) ListClientsWindow(offset, limit int) ([]database.Client, int) {
	if s == nil {
		return nil, 0
	}
	s.mu.RLock()
	ids := make([]string, 0, len(s.idMap))
	for id := range s.idMap {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	total := len(ids)
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	end := total
	if limit >= 0 && offset+limit < end {
		end = offset + limit
	}
	out := make([]database.Client, 0, end-offset)
	for _, id := range ids[offset:end] {
		c := *s.idMap[id]
		c.AllowedIPs = slices.Clone(c.AllowedIPs)
		c.CustomPolicies = slices.Clone(c.CustomPolicies)
		out = append(out, c)
	}
	s.mu.RUnlock()
	for i := range out {
		out[i].TrafficUsedBytes += s.traffic.get(out[i].ID)
		s.migrateStoredProfile(&out[i])
	}
	return out, total
}

// IsIPAllowed resolves a source address to its subscriber account.
//
// It is one map lookup behind a read lock — measured at 15–18ns on a 1000-account
// index, allocation-free — which is the whole reason the index exists: the
// alternative is a decrypt of every stored record on every query. It is not
// lock-free, and concurrent callers do contend: the parallel figure is 30–32ns per
// lookup across 12 threads, i.e. worse per operation than serial, because readers
// share one RWMutex.
// Count returns the number of provisioned subscriber accounts, straight from
// the in-memory index — O(1), no database walk. The console header reads it
// on every redraw.
func (s *ClientService) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.idMap)
}

func (s *ClientService) IsIPAllowed(ip string) (*database.Client, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.allowAll {
		client := s.ipMap[ip]
		// Round 68: an expired/disabled account must not keep
		// its profile/quota under allow_all; it is anonymous.
		if client != nil && (!client.Enabled ||
			(!client.ExpiresAt.IsZero() && time.Now().After(client.ExpiresAt))) {
			return nil, true
		}
		return client, true
	}

	client, ok := s.ipMap[ip]
	if !ok || client == nil {
		return nil, false
	}
	// The index is rebuilt on mutations, but expiry is time-based:
	// an account that expired since the last reload must stop
	// resolving now, not at the next panel edit.
	if !client.Enabled || (!client.ExpiresAt.IsZero() && time.Now().After(client.ExpiresAt)) {
		return nil, false
	}
	return client, true
}

// IPOwnerLive reports whether a live (enabled, unexpired) account
// other than excludeID holds ip in this service's index. The node
// portal uses it for the gateway-wide conflict check: each tenant
// has its own database, so the per-DB duplicate check inside
// RegisterIP cannot see another tenant's binding — and binding the
// same address under two tenants makes gateway routing ambiguous,
// cutting the victim off (round 6).
func (s *ClientService) IPOwnerLive(ip string, excludeID string) bool {
	if s == nil || ip == "" {
		return false
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.idMap {
		if c == nil || c.ID == excludeID || !c.Enabled {
			continue
		}
		if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			continue
		}
		for _, bound := range c.AllowedIPs {
			if bound == ip {
				return true
			}
		}
	}
	return false
}

func (s *ClientService) IsAllowAll() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allowAll
}

func (s *ClientService) SetAllowAll(allow bool) error {
	s.modeMu.Lock()
	defer s.modeMu.Unlock()
	if err := s.db.SetSetting("allow_all", allow); err != nil {
		return err
	}
	s.mu.Lock()
	s.allowAll = allow
	s.mu.Unlock()
	return nil
}

// CreateClientRequest is everything an operator can settle at the moment a
// subscriber account is created.
//
// It exists because both front-ends used to create the account and then
// immediately update it to attach the quota, the cycle, the note and the policies —
// two writes, with the second one's error swallowed so the request could still
// answer 201. A reseller who sold a 50 GB monthly plan and hit a write failure in
// that gap was handed a live account with no limit at all, which is worse than
// having been told the create failed. One write cannot half-succeed.
type CreateClientRequest struct {
	Name string
	// Customer is the display/customer name (host parity).
	Customer string
	Days     int
	// Months is calendar months (Tehran, clamped) added before Days.
	Months int
	IP     string
	// IPs is the full initial registered-IP list (host parity);
	// IP is merged into it. Bounded by MaxClients when set.
	IPs []string
	// Enabled nil keeps the enabled default; explicit false
	// creates a disabled account (host API parity).
	Enabled *bool
	// DownloadEnabled nil leaves the policy list as sent (bot
	// buyers still get the host default); explicit true/false
	// adds/removes the enable_downloads policy.
	DownloadEnabled *bool

	// ExpiresAt is the absolute moment the plan ends. Set, it wins over Days —
	// the panel's picker answers an exact date, and rounding it into whole days
	// would silently move the expiry. Zero keeps the Days behaviour.
	ExpiresAt time.Time

	// TrafficResetCycle is "", "daily", "weekly" or "monthly", validated here so a
	// typo writes nothing rather than leaving an account behind. A cycle is anchored
	// at creation, so the first rollover is a whole period away.
	TrafficLimitGB    float64
	TrafficResetCycle string

	Note           string
	CustomPolicies []string
	// NodeID assigns the account to a logical node (the default
	// internal node or an external node's). Empty keeps the legacy
	// unassigned state, which the internal engine serves; the
	// dashboard always sends an explicit node.
	NodeID string
	// MaxClients is the IP-binding cap (host panel client_limit).
	// 0 keeps the default single-IP behaviour.
	MaxClients int
	// ProfilePlan is the sold profile: gaming only. Empty defaults to
	// gaming; legacy social/combined values are rejected for fresh
	// creation (stored records migrate to gaming instead).
	ProfilePlan string
}

// SetPolicyFilter attaches the plan-aware per-client policy filter.
func (s *ClientService) SetPolicyFilter(f func([]string) []string) { s.policyFilter = f }

// SetProfilePolicyFilter attaches the per-profile policy filter.
func (s *ClientService) SetProfilePolicyFilter(f func(string, []string) []string) {
	s.profilePolicyFilter = f
}

// ErrProfileNotAllowed is returned when a fresh subscriber profile is
// not gaming. Legacy social/combined values are only migrated on
// stored records; they cannot be created or selected any more.
var ErrProfileNotAllowed = errors.New("profile_plan is not gaming")

func (s *ClientService) resolveProfile(requested string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		return matcher.PlanGaming, nil
	}
	if strings.EqualFold(strings.TrimSpace(requested), matcher.PlanGaming) {
		return matcher.PlanGaming, nil
	}
	return "", fmt.Errorf("%w: %q (use gaming)", ErrProfileNotAllowed, requested)
}

// migrateStoredProfile rewrites a stored record to gaming-only in
// place: a legacy social/combined (or empty) profile_plan becomes
// gaming and social/locked custom policies are stripped. An unknown
// profile is left alone (it proxies nothing; migration must not grant
// it gaming). Reports whether anything changed.
func (s *ClientService) migrateStoredProfile(c *database.Client) bool {
	changed := false
	if strings.TrimSpace(c.ProfilePlan) == "" || matcher.IsLegacyPlan(c.ProfilePlan) {
		c.ProfilePlan = matcher.PlanGaming
		changed = true
	}
	filtered := s.filterPoliciesForProfile(matcher.PlanGaming, c.CustomPolicies)
	if len(filtered) != len(c.CustomPolicies) {
		changed = true
	} else {
		for i := range filtered {
			if filtered[i] != c.CustomPolicies[i] {
				changed = true
				break
			}
		}
	}
	if changed {
		c.CustomPolicies = filtered
	}
	return changed
}

func (s *ClientService) filterPolicies(in []string) []string {
	if s.policyFilter != nil {
		return s.policyFilter(in)
	}
	return matcher.FilterClientPolicies(in)
}

// FilterPoliciesForPlan is the exported form for the reseller edit
// path, which must strip locked/non-gaming policies exactly like
// create does.
func (s *ClientService) FilterPoliciesForPlan(profile string, in []string) []string {
	return s.filterPoliciesForProfile(profile, in)
}

func (s *ClientService) filterPoliciesForProfile(profile string, in []string) []string {
	if s.profilePolicyFilter != nil {
		return s.profilePolicyFilter(profile, in)
	}
	return matcher.FilterClientPoliciesForPlan(profile, in)
}

// gameDownloadsPolicy is the per-client download switch (matcher
// downloads.go): present in CustomPolicies, game download/update
// domains are relayed under their game category; absent, they go
// direct. The host panel defaults it OPEN for every user
// (download_enabled, default open); the server sales bot provisioned
// buyers with the bare plan keys, so server-bot buyers silently got
// downloads closed (round 9).
const gameDownloadsPolicy = "enable_downloads"

// botProvisionedNote reports whether a client note carries the sales
// bot's own provisioning marker ("tg-order:<id>" / "tg-trial:<uid>",
// written by provisionOrder and the trial path in the web layer).
// It is the one signal available here that separates a bot buyer —
// who never saw a downloads switch and gets the host default — from
// an admin-created client, whose form switch choice (including off)
// must be stored exactly as sent.
func botProvisionedNote(note string) bool {
	for _, field := range strings.Fields(note) {
		if strings.HasPrefix(field, "tg-order:") || strings.HasPrefix(field, "tg-trial:") {
			return true
		}
	}
	return false
}

func hasGameDownloads(policies []string) bool {
	for _, p := range policies {
		if strings.TrimSpace(p) == gameDownloadsPolicy {
			return true
		}
	}
	return false
}

// withBotGameDownloadsDefault appends the downloads switch to a bot
// buyer's policy list when it is not already there.
func withBotGameDownloadsDefault(note string, policies []string) []string {
	if !botProvisionedNote(note) || hasGameDownloads(policies) {
		return policies
	}
	return append(slices.Clone(policies), gameDownloadsPolicy)
}

// EnsureProfilePlans migrates stored accounts to gaming-only: empty
// and legacy social/combined profile_plan values become gaming and
// social custom policies are stripped, persisted in place. The allowed
// argument is normalised the same way (legacy allowed_plans collapse
// to ["gaming"]); gaming is the only target either way.
func (s *ClientService) EnsureProfilePlans(allowed []string) int {
	_ = matcher.NormalizePlans(allowed)
	if s.db == nil {
		return 0
	}
	clients, err := s.db.ListClients()
	if err != nil {
		return 0
	}
	fixed := 0
	for i := range clients {
		if !s.migrateStoredProfile(&clients[i]) {
			continue
		}
		if err := s.db.SaveClient(clients[i]); err == nil {
			fixed++
		}
	}
	if fixed > 0 {
		s.reloadCache()
		log.Printf("[Main] Migrated %d subscriber account(s) to gaming-only profile_plan", fixed)
	}
	return fixed
}

// Reload rebuilds the in-memory indexes from the database (transfer import,
// backup restore). It also backfills registration secrets: a restore of an
// old archive used to bring secretless accounts back into a RUNNING panel
// whose startup backfill had already passed, so those buyers hit the portal
// secret prompt with no secret ever issued until the next restart.
func (s *ClientService) Reload() {
	s.reloadCache()
	s.ensureRegisterSecrets()
}

// ReloadCacheOnly rebuilds indexes without the register-secret
// backfill scan (round 72: heartbeat usage batches called full
// Reload, listing+decrypting every client twice per heartbeat).
func (s *ClientService) ReloadCacheOnly() {
	s.reloadCache()
}

// ProvisionClient creates a subscriber account from a full plan in a single write.
// validateNodeID checks an explicit node assignment exists. Empty
// is allowed (legacy/internal-served); a named node must be real so
// an account can never be silently assigned to nothing.
func (s *ClientService) validateNodeID(nodeID string) error {
	if nodeID == "" || s.db == nil {
		return nil
	}
	if _, err := s.db.GetLogicalNode(nodeID); err != nil {
		return fmt.Errorf("نود انتخاب‌شده پیدا نشد")
	}
	return nil
}

// checkDuplicateIPs rejects an address already registered to a
// different account. Two tenants sharing one IP makes resolver
// attribution ambiguous (who is served/billed) and lets one
// reseller DoS another's user by claiming their address.
func (s *ClientService) checkDuplicateIPs(excludeID string, ips []string) error {
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if found, owner := s.db.IPOwner(ip, excludeID); found {
			return fmt.Errorf("%w: already bound to account %s", ErrDuplicateIPConflict, owner)
		}
	}
	return nil
}

func (s *ClientService) ProvisionClient(req CreateClientRequest) (*database.Client, error) {
	s.createMu.Lock()
	defer s.createMu.Unlock()
	if strings.TrimSpace(req.Name) == "" || len([]rune(strings.TrimSpace(req.Name))) > 80 {
		return nil, fmt.Errorf("name is required (max 80 characters)")
	}
	if len([]rune(strings.TrimSpace(req.Customer))) > 80 {
		return nil, fmt.Errorf("customer is too long (max 80 characters)")
	}
	if len([]rune(req.Note)) > 500 {
		return nil, fmt.Errorf("note is too long (max 500 characters)")
	}
	// Negative values read as their opposite here: a limit below zero failed
	// every comparison and behaved as unlimited, a negative validity ran
	// lifetime. A typo'd "-50" must not silently invert the plan's meaning.
	if err := checkValidityDays(req.Days); err != nil {
		return nil, err
	}
	if req.Months < 0 || req.Months > 1200 {
		return nil, fmt.Errorf("months must be between 0 and 1200")
	}
	if req.TrafficLimitGB < 0 {
		return nil, fmt.Errorf("traffic limit cannot be negative (0 means unlimited)")
	}
	if req.MaxClients < 0 || req.MaxClients > 16 {
		return nil, fmt.Errorf("client_limit must be between 0 and 16")
	}
	cycle, ok := NormalizeTrafficCycle(req.TrafficResetCycle)
	if !ok {
		return nil, fmt.Errorf("%w: %q (use daily, weekly, monthly, or an empty value for none)",
			ErrInvalidTrafficCycle, req.TrafficResetCycle)
	}

	// 32 bytes (64 hex chars) — the same entropy class as session tokens. The
	// 8-byte form gave the UUID an offline brute-force target of 2^64 once the
	// UUID was visible (v2.1.0 A-02 remediation), and the token IS the
	// credential, so its length should not be the weakest link anywhere.
	tokBytes := make([]byte, 32)
	_, _ = rand.Read(tokBytes)
	token := hex.EncodeToString(tokBytes)

	// The out-of-band half of the registration credential (Phase B, Mantis
	// C-03): shown once to the operator at creation, regenerable from the
	// panel, and required by /ip/<token> before it will move a binding.
	registerSecret := GenerateRegisterSecret()

	id := ""
	for attempt := 0; attempt < 8; attempt++ {
		idBytes := make([]byte, 5)
		_, _ = rand.Read(idBytes)
		candidate := fmt.Sprintf("%d%s", time.Now().Unix()%100000, hex.EncodeToString(idBytes))
		// SaveClient is an upsert: a colliding id would silently
		// overwrite the existing subscriber's record.
		if _, err := s.db.GetClient(candidate); err != nil {
			id = candidate
			break
		}
	}
	if id == "" {
		return nil, fmt.Errorf("could not allocate a unique client id")
	}

	now := time.Now()
	var expiresAt time.Time
	if !req.ExpiresAt.IsZero() {
		expiresAt = req.ExpiresAt
	} else if req.Days > 0 || req.Months > 0 {
		expiresAt = AddCalendarDuration(now, req.Months, req.Days)
	}

	// A cycle is anchored at creation rather than left zero: the sweep would anchor it
	// on its next pass anyway, and doing it here means the record is complete the
	// moment the operator sees it in the panel.
	var anchor time.Time
	if cycle != TrafficCycleNone {
		anchor = now
	}

	// Initialised, not nil: this slice is JSON-encoded straight to the dashboard, and a
	// subscriber created without an IP used to arrive as "allowed_ips": null. Every
	// clearing path below already writes []string{} for exactly that reason.
	ips := []string{}
	seenIP := map[string]bool{}
	for _, raw := range append([]string{req.IP}, req.IPs...) {
		normalized, err := normalizeAllowedIP(raw)
		if err != nil {
			return nil, err
		}
		if normalized != "" && !seenIP[normalized] {
			seenIP[normalized] = true
			ips = append(ips, normalized)
		}
	}
	if len(ips) > 100 {
		return nil, fmt.Errorf("too many initial IPs (max 100)")
	}
	if req.MaxClients > 0 && len(ips) > req.MaxClients {
		return nil, fmt.Errorf("registered IPs exceed the client cap")
	}
	if err := s.checkDuplicateIPs("", ips); err != nil {
		return nil, err
	}

	// Same reason as ips above: an omitted custom_policies must not come back as null.
	// unpackClient already normalises it on the way out, so without this the create
	// response and a later GET of the same record described the field two ways.
	// Locked (non-game) categories are stripped on write: an account must
	// never be sold a policy the matcher is built to refuse.
	profile, err := s.resolveProfile(req.ProfilePlan)
	if err != nil {
		return nil, err
	}
	if err := s.validateNodeID(req.NodeID); err != nil {
		return nil, err
	}
	policies := s.filterPoliciesForProfile(profile, req.CustomPolicies)
	if req.DownloadEnabled != nil {
		kept := policies[:0]
		for _, p := range policies {
			if p != gameDownloadsPolicy {
				kept = append(kept, p)
			}
		}
		policies = kept
		if *req.DownloadEnabled {
			policies = append(policies, gameDownloadsPolicy)
		}
	} else {
		// Sales-bot buyers get game downloads open by default, like
		// the host panel; admin-created clients keep their choice.
		policies = withBotGameDownloadsDefault(req.Note, policies)
	}
	if policies == nil {
		policies = []string{}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	client := database.Client{
		ID:             id,
		UUID:           database.GenerateUUID(),
		Name:           req.Name,
		Customer:       strings.TrimSpace(req.Customer),
		Token:          token,
		AllowedIPs:     ips,
		TrafficLimitGB: req.TrafficLimitGB,
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
		Enabled:        enabled,
		Note:           req.Note,
		CustomPolicies: policies,
		ProfilePlan:    profile,
		NodeID:         req.NodeID,

		RegisterSecret: registerSecret,
		MaxClients:     req.MaxClients,

		TrafficResetCycle:  cycle,
		TrafficResetAnchor: anchor,
	}

	if err := s.db.SaveClient(client); err != nil {
		return nil, err
	}

	s.reloadCache()
	emitClientEvent("client.created", &client, req.Days)
	return &client, nil
}

// CreateClient provisions an account from nothing but a name, a duration and an
// optional address. It is the shape the TUI and the older callers ask for, and it is
// deliberately still here rather than replaced: most accounts are created with no
// quota at all, and those callers should not have to name a plan to say so.
func (s *ClientService) CreateClient(name string, days int, ip string) (*database.Client, error) {
	return s.ProvisionClient(CreateClientRequest{Name: name, Days: days, IP: ip})
}

func (s *ClientService) UpdateClient(id string, req UpdateClientRequest) (*database.Client, error) {
	// Validate the duration before mutating anything: a refused
	// edit must not half-apply (round 13).
	if req.DaysToAdd != nil {
		if _, err := addValidityDays(time.Now(), *req.DaysToAdd); err != nil {
			return nil, err
		}
	}
	if req.MaxClients != nil && req.ClientLimit != nil &&
		*req.MaxClients != *req.ClientLimit {
		return nil, fmt.Errorf("max_clients and client_limit disagree")
	}
	maxClients := req.MaxClients
	if maxClients == nil {
		maxClients = req.ClientLimit
	}
	if maxClients != nil && (*maxClients < 1 || *maxClients > 16) {
		return nil, fmt.Errorf("max_clients must be between 1 and 16")
	}
	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	// Any write migrates a legacy social/combined record to gaming.
	s.migrateStoredProfile(client)

	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		if len([]rune(strings.TrimSpace(*req.Name))) > 80 {
			return nil, fmt.Errorf("name is too long (max 80 characters)")
		}
		client.Name = strings.TrimSpace(*req.Name)
	}
	if req.Customer != nil {
		if len([]rune(strings.TrimSpace(*req.Customer))) > 80 {
			return nil, fmt.Errorf("customer is too long (max 80 characters)")
		}
		client.Customer = strings.TrimSpace(*req.Customer)
	}
	if req.Note != nil && len([]rune(*req.Note)) > 500 {
		return nil, fmt.Errorf("note is too long (max 500 characters)")
	}
	if req.UUID != nil && *req.UUID != "" && *req.UUID != client.UUID {
		// UUID is a lookup credential (uuidMap): two accounts sharing
		// one would shadow each other nondeterministically.
		if other, err := s.FindClientByUUID(*req.UUID); err == nil && other != nil && other.ID != client.ID {
			return nil, fmt.Errorf("uuid is already used by another client")
		}
		client.UUID = *req.UUID
	}
	if req.AllowedIPs != nil {
		ips := []string{}
		seen := map[string]bool{}
		for _, raw := range *req.AllowedIPs {
			normalized, err := normalizeAllowedIP(raw)
			if err != nil {
				return nil, err
			}
			if normalized != "" && !seen[normalized] {
				seen[normalized] = true
				ips = append(ips, normalized)
			}
		}
		if len(ips) > 100 {
			return nil, fmt.Errorf("too many IPs (max 100)")
		}
		effectiveCap := client.MaxClients
		if maxClients != nil {
			effectiveCap = *maxClients
		}
		if effectiveCap > 0 && len(ips) > effectiveCap {
			return nil, fmt.Errorf("registered IPs exceed the client cap")
		}
		if err := s.checkDuplicateIPs(client.ID, ips); err != nil {
			return nil, err
		}
		if req.AllowedIP != nil {
			single, err := normalizeAllowedIP(*req.AllowedIP)
			if err != nil {
				return nil, err
			}
			if single != "" && !seen[single] {
				return nil, fmt.Errorf("allowed_ip and allowed_ips disagree")
			}
		}
		client.AllowedIPs = ips
	} else if req.AllowedIP != nil {
		normalized, err := normalizeAllowedIP(*req.AllowedIP)
		if err != nil {
			return nil, err
		}
		if normalized == "" {
			client.AllowedIPs = []string{}
		} else {
			if err := s.checkDuplicateIPs(client.ID, []string{normalized}); err != nil {
				return nil, err
			}
			client.AllowedIPs = []string{normalized}
		}
	}
	if req.TrafficLimitGB != nil {
		if *req.TrafficLimitGB < 0 {
			return nil, fmt.Errorf("traffic limit cannot be negative (0 means unlimited)")
		}
		client.TrafficLimitGB = *req.TrafficLimitGB
	}
	if req.TrafficResetCycle != nil {
		cycle, ok := NormalizeTrafficCycle(*req.TrafficResetCycle)
		if !ok {
			return nil, fmt.Errorf("%w: %q (use daily, weekly, monthly, or an empty value for none)",
				ErrInvalidTrafficCycle, *req.TrafficResetCycle)
		}
		// Anchored only when the cycle actually changes. Re-sending the same cycle as
		// part of an unrelated edit must not restart the period, or a subscriber whose
		// note happens to be edited every month would never reach a rollover at all.
		if cycle != TrafficCycleNone && client.TrafficResetCycle != cycle {
			client.TrafficResetAnchor = time.Now()
			client.TrafficResetCount = 0
		}
		client.TrafficResetCycle = cycle
	}
	if req.ExpiresAt != nil {
		client.ExpiresAt = *req.ExpiresAt
	}
	// A zero expiry is a lifetime plan: adding days must never
	// turn it into a dated (expiring) one.
	if req.DaysToAdd != nil && *req.DaysToAdd != 0 && !client.ExpiresAt.IsZero() {
		base := client.ExpiresAt
		if time.Now().After(base) {
			base = time.Now()
		}
		expiry, err := addValidityDays(base, *req.DaysToAdd)
		if err != nil {
			return nil, err
		}
		client.ExpiresAt = expiry
	}
	if req.Enabled != nil {
		client.Enabled = *req.Enabled
	}
	if req.NodeID != nil {
		if err := s.validateNodeID(*req.NodeID); err != nil {
			return nil, err
		}
		client.NodeID = *req.NodeID
	}
	if req.Note != nil {
		client.Note = *req.Note
	}
	if req.ProfilePlan != nil {
		profile, err := s.resolveProfile(*req.ProfilePlan)
		if err != nil {
			return nil, err
		}
		client.ProfilePlan = profile
		// Policies sold under the old profile do not carry over.
		client.CustomPolicies = s.filterPoliciesForProfile(profile, client.CustomPolicies)
		if client.CustomPolicies == nil {
			client.CustomPolicies = []string{}
		}
	}
	if req.CustomPolicies != nil {
		hadDownloads := hasGameDownloads(client.CustomPolicies)
		client.CustomPolicies = s.filterPoliciesForProfile(client.ProfilePlan, *req.CustomPolicies)
		// A bot renewal rewrites the policy list to the bare plan
		// keys; that reset must not silently close the downloads
		// switch the buyer had open. An admin edit carries
		// name/uuid/note and is stored exactly as sent, so closing
		// the switch in the form still closes it — and a renewal
		// after that close does not reopen it.
		if hadDownloads && !hasGameDownloads(client.CustomPolicies) &&
			req.Name == nil && req.UUID == nil && req.Note == nil &&
			botProvisionedNote(client.Note) {
			client.CustomPolicies = append(client.CustomPolicies, gameDownloadsPolicy)
		}
		if client.CustomPolicies == nil {
			client.CustomPolicies = []string{}
		}
	}

	if req.DownloadEnabled != nil {
		kept := client.CustomPolicies[:0]
		for _, p := range client.CustomPolicies {
			if p != gameDownloadsPolicy {
				kept = append(kept, p)
			}
		}
		client.CustomPolicies = kept
		if *req.DownloadEnabled {
			client.CustomPolicies = append(client.CustomPolicies, gameDownloadsPolicy)
		}
		if client.CustomPolicies == nil {
			client.CustomPolicies = []string{}
		}
	}

	if maxClients != nil {
		client.MaxClients = *maxClients
		// Lowering the cap evicts the oldest bound addresses at
		// once (newest are the tail — registerIP appends), the
		// same trim the reseller path applies.
		if len(client.AllowedIPs) > client.MaxClients {
			client.AllowedIPs = append([]string(nil),
				client.AllowedIPs[len(client.AllowedIPs)-client.MaxClients:]...)
		}
	}

	if err := s.db.SaveClient(*client); err != nil {
		return nil, err
	}

	s.reloadCache()
	return client, nil
}

func (s *ClientService) RegenerateUUID(id string) (string, error) {
	client, err := s.db.GetClient(id)
	if err != nil {
		return "", err
	}
	newUUID := database.GenerateUUID()
	client.UUID = newUUID
	if err := s.db.SaveClient(*client); err != nil {
		return "", err
	}
	s.reloadCache()
	return newUUID, nil
}

// SetClientIP replaces the client's allowed address with one supplied by an
// operator. It replaces rather than appends by design: the resolver identifies a
// subscriber by their current address, which moves whenever their ISP reassigns
// it, so the list holds at most one entry — see registerIP, which does the same
// thing when the subscriber's own portal visit reports a new address.
func (s *ClientService) SetClientIP(id string, ip string) error {
	normalized, err := normalizeAllowedIP(ip)
	if err != nil {
		return err
	}
	client, err := s.db.GetClient(id)
	if err != nil {
		return err
	}
	if normalized == "" {
		client.AllowedIPs = []string{}
	} else {
		if err := s.checkDuplicateIPs(client.ID, []string{normalized}); err != nil {
			return err
		}
		client.AllowedIPs = []string{normalized}
	}
	client.LastSeen = time.Now()
	if err := s.db.SaveClient(*client); err != nil {
		return err
	}
	s.reloadCache()
	return nil
}

// RemoveClientIP drops one address from the client's list.
//
// The comparison is deliberately exact rather than normalised: records written
// before SetClientIP validated its input may hold a malformed entry, and this is
// the only route that can clear one. Normalising the argument would make those
// entries unremovable.
func (s *ClientService) RemoveClientIP(id string, ip string) error {
	client, err := s.db.GetClient(id)
	if err != nil {
		return err
	}
	// Non-nil even when it empties the list: a nil slice marshals as JSON null, and
	// the dashboard iterates this field. Every other write path here stores
	// []string{} for "no address", so this one should not be the odd one out.
	newIPs := []string{}
	for _, cur := range client.AllowedIPs {
		if cur != ip {
			newIPs = append(newIPs, cur)
		}
	}
	client.AllowedIPs = newIPs
	if err := s.db.SaveClient(*client); err != nil {
		return err
	}
	s.reloadCache()
	return nil
}

// applyRenewal extends one client record in memory (shared by the
// single and bulk renewal paths).
func applyRenewal(client *database.Client, days int) error {
	// A zero expiry is a lifetime plan: renewal re-enables it but
	// must never stamp a finite expiry onto it (a +30d renew used
	// to silently cap a lifetime subscription at 30 days).
	if !client.ExpiresAt.IsZero() {
		base := client.ExpiresAt
		if time.Now().After(base) {
			base = time.Now()
		}
		expiry, err := addValidityDays(base, days)
		if err != nil {
			return err
		}
		client.ExpiresAt = expiry
	}
	client.Enabled = true
	return nil
}

func (s *ClientService) RenewClient(id string, days int) error {
	if err := checkValidityDays(days); err != nil {
		return err
	}
	client, err := s.db.GetClient(id)
	if err != nil {
		return err
	}
	if err := applyRenewal(client, days); err != nil {
		return err
	}
	if err := s.db.SaveClient(*client); err != nil {
		return err
	}
	s.reloadCache()
	emitClientEvent("client.renewed", client, days)
	return nil
}

// RenewClientsBulkOnce renews many clients for one bulk batch,
// idempotently per client (round 15). The old bulk loop called
// RenewClient per subscription: a full cache reload (ListClients
// + index rebuild) and a webhook-queue rewrite per client, under
// salesBotMu — O(n^2) and a frozen bot. Here each client is saved
// once with the batch marker stamped on its own record, the
// cache reloads once at the end, and the renewed clients are
// returned for the caller to announce in one batched webhook
// emit. A client already carrying this batch's marker (crash
// after its save, before the caller's journal batch) counts as
// renewed and is NOT extended again. failed names the ids that
// could not be renewed (missing/invalid); they are not retried
// by the caller's journal, matching the old per-sub behaviour.
func (s *ClientService) RenewClientsBulkOnce(ids []string, days int, bulkKey string) (renewed []*database.Client, failed map[string]bool) {
	return s.renewClientsBulkOnce(ids, days, bulkKey, 0)
}

// RenewClientsBulkOnceCapped is the reseller-scope bulk renewal
// (round 52): expiry never passes capAt (the panel term the
// buyer paid for) and Enabled is left untouched, so a manually
// disabled user is not resurrected -- host-panel parity. The
// uncapped master path keeps applyRenewal semantics.
func (s *ClientService) RenewClientsBulkOnceCapped(ids []string, days int, bulkKey string, capAt int64) (renewed []*database.Client, failed map[string]bool) {
	return s.renewClientsBulkOnce(ids, days, bulkKey, capAt)
}

func (s *ClientService) renewClientsBulkOnce(ids []string, days int, bulkKey string, capAt int64) (renewed []*database.Client, failed map[string]bool) {
	failed = map[string]bool{}
	if err := checkValidityDays(days); err != nil {
		for _, id := range ids {
			failed[id] = true
		}
		return nil, failed
	}
	saved := false
	for _, id := range ids {
		sum := sha256.Sum256([]byte(bulkKey + ":" + id))
		marker := hex.EncodeToString(sum[:])
		client, err := s.db.GetClient(id)
		if err != nil || client == nil {
			failed[id] = true
			continue
		}
		if client.LastBulkRenewKey == marker {
			renewed = append(renewed, client)
			continue
		}
		if capAt > 0 {
			wasEnabled := client.Enabled
			if err := applyRenewal(client, days); err != nil {
				failed[id] = true
				continue
			}
			client.Enabled = wasEnabled
			if !client.ExpiresAt.IsZero() && client.ExpiresAt.Unix() > capAt {
				client.ExpiresAt = time.Unix(capAt, 0)
			}
		} else if err := applyRenewal(client, days); err != nil {
			failed[id] = true
			continue
		}
		client.LastBulkRenewKey = marker
		if err := s.db.SaveClient(*client); err != nil {
			failed[id] = true
			continue
		}
		saved = true
		renewed = append(renewed, client)
	}
	if saved {
		s.reloadCache()
	}
	return renewed, failed
}

// GetClient returns a stored client with its live traffic total. The write paths
// deliberately read through s.db instead, so a save never persists a figure that
// the next flush would add to a second time.
func (s *ClientService) GetClient(id string) (*database.Client, error) {
	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	client.TrafficUsedBytes += s.traffic.get(client.ID)
	s.migrateStoredProfile(client)
	return client, nil
}

func (s *ClientService) FindClientByUUID(uuid string) (*database.Client, error) {
	s.mu.RLock()
	c, ok := s.uuidMap[uuid]
	s.mu.RUnlock()
	if ok && c != nil {
		return c, nil
	}
	return nil, errors.New("client not found by UUID")
}

// RegisterIP binds newIP to the subscription named by token, gated on the
// out-of-band register secret (Phase B, Mantis C-03). The secret comparison is
// constant-time and runs BEFORE any state changes; a wrong or missing secret is
// indistinguishable from an unknown token from the caller's side (both answer
// ErrClientNotFound at the HTTP layer), so a prober holding only a leaked link
// learns nothing by probing secrets against it.
// FindClientByToken resolves a portal token (used only for the
// master opt-in no-password IP registration).
func (s *ClientService) FindClientByToken(token string) (*database.Client, error) {
	s.mu.RLock()
	c, ok := s.tokenMap[token]
	s.mu.RUnlock()
	if ok && c != nil {
		return c, nil
	}
	return nil, database.ErrClientNotFound
}

func (s *ClientService) RegisterIP(token, secret, newIP string) (*database.Client, bool, error) {
	return s.registerIP(token, secret, newIP, true)
}

// RegisterIPWithoutSecret is RegisterIP for the master opt-in
// "register IP without password": the subscription token alone
// authorizes the bind. Every other gate (quota, expiry,
// suspension, duplicate IP, device cap, normalization) is the
// same shared path; a legacy record with no secret issued also
// registers instead of dead-ending on a secret nobody handed out.
func (s *ClientService) RegisterIPWithoutSecret(token, newIP string) (*database.Client, bool, error) {
	return s.registerIP(token, "", newIP, false)
}

func (s *ClientService) registerIP(token, secret, newIP string, requireSecret bool) (*database.Client, bool, error) {
	// Resolve through the in-memory token index. The database fallback has to
	// walk every stored record, so an unauthenticated caller submitting bogus
	// tokens would otherwise pay for a full bucket scan per request.
	s.mu.RLock()
	cached, ok := s.tokenMap[token]
	s.mu.RUnlock()
	if !ok || cached == nil {
		return nil, false, database.ErrClientNotFound
	}

	// No secret was ever issued for this account (legacy record, old
	// backup, import): issue one NOW so the seller can read it from
	// the panel/bot card, and say exactly that. The old behaviour
	// answered the generic wrong-secret failure forever — the buyer
	// was asked for a secret nobody had given them and no retry
	// could ever pass. No address is bound here (no false success);
	// the retry with the handed-over secret binds normally. This
	// reveals nothing to a prober: it needs the valid portal token,
	// whose page already renders for its holder.
	if requireSecret && cached.RegisterSecret == "" {
		if _, err := s.EnsureRegisterSecret(cached.ID); err != nil {
			return nil, false, err
		}
		return nil, false, ErrRegisterSecretNotIssued
	}

	// Constant-time secret check, deliberately ahead of the IP normalization:
	// an attacker probing secrets must not get normalization feedback (a 400
	// vs 404 distinction) that tells them their token is live.
	if requireSecret && subtle.ConstantTimeCompare([]byte(cached.RegisterSecret), []byte(strings.TrimSpace(secret))) != 1 {
		return nil, false, database.ErrClientNotFound
	}

	// Round 65: no quota gate on registration. Round 64 made
	// quota exhaustion degrade to direct-only DNS, but this
	// gate (and the database twin) refused binding a fresh IP,
	// so after an address change even direct DNS REFUSED and
	// the whole device died on the single-DNS path. Quota is
	// enforced on the proxied/relay path, not on the bind.

	// Canonicalize before storing (v2.1.0 B-24 remediation): the self-service
	// path stored the raw header-derived string, and a non-canonical form such
	// as "::ffff:203.0.113.9" never matched the canonical ip.String() key the
	// listener reports — the bind silently failed. The operator path has run
	// this normalizer all along; the subscriber path now gets the same rules.
	normalized, err := normalizeAllowedIP(newIP)
	if err != nil {
		return nil, false, err
	}
	newIP = normalized

	// Serialize per token (v2.1.0 B-23 remediation): the read-modify-save plus
	// the index refresh below are one logical operation, and the interleaving
	// of two concurrent binds used to leave the index and the DB disagreeing
	// until the next full reload. Only binds for the SAME subscription wait;
	// different tokens never contend.
	lock, release := s.tokenBindLock(token)
	lock.Lock()
	defer func() {
		lock.Unlock()
		release()
	}()

	var client *database.Client
	var alreadyPresent bool
	if requireSecret {
		client, alreadyPresent, err = s.db.RegisterIPForClientSecret(cached.ID, strings.TrimSpace(secret), newIP)
	} else {
		client, alreadyPresent, err = s.db.RegisterIPForClient(cached.ID, newIP)
	}
	// An expired account is disabled on disk by that call, so the index has to be
	// updated even though an error came back — otherwise ipMap keeps serving the
	// account until the next unrelated write. A targeted refresh rather than
	// reloadCache: this is a public endpoint, and a full rescan here let one
	// subscriber's page refreshes hold the write lock against every DNS query.
	if err == nil || errors.Is(err, database.ErrClientExpired) {
		s.refreshClientIndex(client)
	}
	return client, alreadyPresent, err
}

// RegenerateRegisterSecret replaces an account's registration secret and
// persists it, returning the new value. Every outstanding copy of the old
// secret stops working the moment this returns — that immediacy is what makes
// a circulated secret revocable.
func (s *ClientService) RegenerateRegisterSecret(id string) (string, error) {
	// One transaction against the fresh record: Get+Save wrote a
	// stale whole record back and could resurrect a concurrent
	// disable / IP bind / traffic flush (round 6).
	client, err := s.db.MutateClient(id, func(c *database.Client) error {
		c.RegisterSecret = GenerateRegisterSecret()
		return nil
	})
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if cur, ok := s.idMap[id]; ok {
		cur.RegisterSecret = client.RegisterSecret
	}
	s.mu.Unlock()
	// Round 58: the old secret stops working NOW, including
	// on a personal DoH link whose bind is still cached --
	// drop that cache entry so the next query re-verifies
	// and the revoked secret is refused immediately.
	if client.Token != "" {
		s.invalidateDeviceLink(client.Token)
	}
	return client.RegisterSecret, nil
}

// RegisterSecretFor returns the current registration secret of one account,
// for the places that may show it: the operator's/reseller's panel and the
// buyer's own delivery card. A secretless legacy record gets one issued
// here, so a card rendered from it never shows an empty secret.
func (s *ClientService) RegisterSecretFor(id string) (string, error) {
	return s.EnsureRegisterSecret(id)
}

// LookupByToken resolves a subscription token without writing anything.
//
// It exists for the link-preview path. Opening a /sub/ link re-binds the account's
// allowed address, so when the fetch is a messenger's preview crawler or a browser
// prefetch rather than the subscriber, the page still has to render — a preview card
// reading "invalid link" is worse than no card — but the registration must not happen.
// See isLinkPreviewFetch in package web for what counts as one.
//
// An expired account comes back with ErrClientExpired and, unlike RegisterIP, is not
// disabled on disk: a crawler's fetch is not the event that should retire an account.
func (s *ClientService) LookupByToken(token string) (*database.Client, error) {
	s.mu.RLock()
	cached, ok := s.tokenMap[token]
	s.mu.RUnlock()
	if !ok || cached == nil {
		return nil, database.ErrClientNotFound
	}

	// A copy, because the index holds pointers into the cache the resolver reads on
	// every query and the caller is about to hand this to a template.
	client := *cached
	s.migrateStoredProfile(&client)
	if !client.ExpiresAt.IsZero() && time.Now().After(client.ExpiresAt) {
		return &client, database.ErrClientExpired
	}
	return &client, nil
}

// ListClients returns every stored client with its live traffic total, so the
// dashboard shows usage as it accrues rather than as of the last flush.
func (s *ClientService) ListClients() ([]database.Client, error) {
	clients, err := s.db.ListClients()
	if err != nil {
		return nil, err
	}
	for i := range clients {
		clients[i].TrafficUsedBytes += s.traffic.get(clients[i].ID)
		s.migrateStoredProfile(&clients[i])
	}
	return clients, nil
}

func (s *ClientService) DeleteClient(id string) error {
	before, _ := s.db.GetClient(id)
	// Round 16: fold the usage into the owning manual panel's
	// accumulator before the row (and its counter) disappears.
	if err := s.settleTrafficBeforeErase(before); err != nil {
		return err
	}
	err := s.db.DeleteClient(id)
	if err == nil {
		s.reloadCache()
		emitClientEvent("client.deleted", before, 0)
	}
	return err
}

func (s *ClientService) ToggleClient(id string, enabled bool) (*database.Client, error) {
	c, err := s.db.MutateClient(id, func(c *database.Client) error {
		c.Enabled = enabled
		c.StoredEnabled = enabled
		return nil
	})
	if err == nil {
		s.refreshClientIndex(c)
	}
	return c, err
}

// StartExpirationWatcher runs the periodic account sweep until the returned
// channel is closed.
func (s *ClientService) StartExpirationWatcher(interval time.Duration) chan struct{} {
	stopChan := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							log.Printf("[ClientService] expiration sweep panic recovered: %v", rec)
						}
					}()
					s.sweepClients(time.Now())
				}()
			case <-stopChan:
				return
			}
		}
	}()
	return stopChan
}

// sweepClients is one pass over every account: it deactivates the subscriptions
// that have run out and rolls over the quotas whose period has ended.
//
// Both jobs share the pass because both need the whole account list, and that list
// costs an AES-GCM open per stored record. Running them as two watchers would
// double that for no benefit — and would also mean two rebuilds of the resolver's
// index per tick, each one taking the write lock every DNS query needs to read.
//
// now is a parameter so the behaviour can be tested at a chosen date instead of
// only at whatever time the test happens to run.
func (s *ClientService) sweepClients(now time.Time) {
	clients, err := s.db.ListClients()
	if err != nil {
		return
	}
	changed := s.deactivateExpired(clients, now)
	changed += s.applyTrafficCycles(clients, now)
	s.reloadIndexOnEligibilityFlip(now)
	if changed > 0 {
		// Targeted refresh of the changed rows is done inside the
		// two passes; a full reload here re-decrypted every record
		// and rebuilt the index under the query lock each tick
		// that changed anything.
		_ = changed
	}
}

// reloadIndexOnEligibilityFlip rebuilds the internal index when
// a reseller term boundary crossed since the previous sweep
// (round 16): the purchased offer duration (PanelOfferExpiresAt),
// a legacy/manual expiry, or a trial end flips
// ResellerServiceActive with no write to any client row, so
// nothing else rebuilt the index and the internal engine kept
// serving the panel's users past the boundary until an
// unrelated reload. The first sweep only records the instant
// (boot already built the index with current eligibility).
func (s *ClientService) reloadIndexOnEligibilityFlip(now time.Time) {
	if s.db == nil {
		return
	}
	nowUnix := now.Unix()
	prev := s.lastEligibilitySweep
	s.lastEligibilitySweep = nowUnix
	if prev == 0 || nowUnix <= prev {
		return
	}
	crossed := func(at int64) bool { return at > prev && at <= nowUnix }
	flip := false
	if resellers, err := s.db.ListResellers(); err == nil {
		for i := range resellers {
			if crossed(resellers[i].PanelOfferExpiresAt) || crossed(resellers[i].ExpiresAt) {
				flip = true
				break
			}
		}
	}
	if !flip {
		if wallets, err := s.db.ListResellerWallets(); err == nil {
			for i := range wallets {
				if wallets[i].BillingMode == database.BillingTrial && crossed(wallets[i].TrialEndsAt) {
					flip = true
					break
				}
			}
		}
	}
	if flip {
		s.reloadCache()
	}
}

// deactivateExpired disables the accounts whose expiry has passed and reports how
// many it wrote.
//
// Each record is re-read before it is written. The listed copy was decrypted at the
// top of the sweep, and an operator renewing an account in that window would
// otherwise have their renewal overwritten by a one-field update carrying every
// other field's stale value — including the expiry that made the account look
// expired in the first place.
func (s *ClientService) deactivateExpired(clients []database.Client, now time.Time) int {
	// Collect candidates, re-read only those (renewal race), then
	// write the whole batch in one transaction instead of a
	// SaveClient fsync per expired account.
	var batch []database.Client
	for i := range clients {
		if c := &clients[i]; !c.Enabled || c.ExpiresAt.IsZero() || !now.After(c.ExpiresAt) {
			continue
		}
		id := clients[i].ID
		stored, err := s.db.GetClient(id)
		if err != nil || stored == nil {
			continue
		}
		if !stored.Enabled || stored.ExpiresAt.IsZero() || !now.After(stored.ExpiresAt) {
			continue // renewed or already disabled since the list was taken
		}
		stored.Enabled = false
		batch = append(batch, *stored)
	}
	if len(batch) == 0 {
		return 0
	}
	if err := s.db.ReplaceClients(batch, nil); err != nil {
		log.Printf("[ClientService] Could not deactivate %d expired accounts: %v", len(batch), err)
		return 0
	}
	for i := range batch {
		s.refreshClientIndex(&batch[i])
		log.Printf("[ClientService] Deactivated expired account: %s (%s)", batch[i].Name, batch[i].ID)
	}
	return len(batch)
}

func (s *ClientService) ResetClientTraffic(id string) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	// Round 16: settle first — the owning manual panel's
	// accumulator must fold the pre-reset total (stored +
	// pending) before either is zeroed, or the delta since the
	// last sync is free volume. A settle failure aborts the
	// reset instead of gifting it.
	if before, err := s.db.GetClient(id); err == nil && before != nil {
		if err := s.settleTrafficBeforeErase(before); err != nil {
			return err
		}
	}

	// Discard the unpersisted count first. Leaving it would let the next flush
	// add pre-reset bytes on top of the zero written here.
	s.traffic.reset(id)

	client, err := s.db.MutateClient(id, func(c *database.Client) error {
		c.TrafficUsedBytes = 0
		// The stamp is what the external node compares to zero its
		// own counter; without it the reset never left this panel.
		c.TrafficManualResetAt = nextManualResetAt(c.TrafficManualResetAt, time.Now())
		return nil
	})
	if err != nil {
		return err
	}
	s.refreshClientIndex(client)
	return s.bumpNodeForReset(client.NodeID)
}

type bindLockEntry struct {
	mu   sync.Mutex
	refs int
}

// tokenBindLock returns the per-token mutex that serializes IP
// registrations for one subscription, plus a release func. Entries
// are reference-counted and removed when idle: the map used to keep
// one entry per token forever, including deleted/rotated accounts.
func (s *ClientService) tokenBindLock(token string) (*sync.Mutex, func()) {
	s.bindMu.Lock()
	if s.bindWG == nil {
		s.bindWG = make(map[string]*bindLockEntry)
	}
	entry, ok := s.bindWG[token]
	if !ok {
		entry = &bindLockEntry{}
		s.bindWG[token] = entry
	}
	entry.refs++
	s.bindMu.Unlock()
	release := func() {
		s.bindMu.Lock()
		entry.refs--
		if entry.refs <= 0 && s.bindWG[token] == entry {
			delete(s.bindWG, token)
		}
		s.bindMu.Unlock()
	}
	return &entry.mu, release
}
