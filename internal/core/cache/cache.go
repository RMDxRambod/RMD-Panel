package cache

import (
	"encoding/binary"
	"hash/maphash"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const numShards = 64

// maxNameLen is the RFC 1035 limit on a presentation-format domain name. It sizes
// the stack scratch buffer in cacheKey.
const maxNameLen = 255

// shardSeed spreads keys across the shards. A per-process seed, rather than a
// fixed one, means an attacker cannot precompute a set of names that all land in
// the same shard and turn the sharding into a single contended lock.
//
// This replaced crypto/sha256, which cost ~120ns of the ~440ns a cache hit took
// and bought nothing: shard selection needs uniform spread and unpredictability,
// not collision resistance against an adversary who already knows the key.
var shardSeed = maphash.MakeSeed()

// Variant is the part of a query that changes what answer is correct, beyond
// the question itself. DO decides whether DNSSEC records belong in the answer
// at all, and CD tells the resolver to skip validation, so a CD answer may be
// one a validating client must never be served (and vice versa). Keying only
// on the question served whichever variant was fetched first to everyone.
//
// AD in the query is deliberately not part of the variant: it changes only
// whether the AD bit may be echoed back, not the records, so it is applied
// when a cached answer is rebuilt for a request (see LookupRequest).
type Variant struct {
	DO bool // EDNS0 DNSSEC OK
	CD bool // Checking Disabled
}

// VariantOf extracts the cache variant a request belongs to. A request with
// no OPT record is DO=0, exactly as a resolver upstream would read it.
func VariantOf(req *dns.Msg) Variant {
	if req == nil {
		return Variant{}
	}
	v := Variant{CD: req.CheckingDisabled}
	if opt := req.IsEdns0(); opt != nil {
		v.DO = opt.Do()
	}
	return v
}

func (v Variant) flags() byte {
	var f byte
	if v.DO {
		f |= 1
	}
	if v.CD {
		f |= 2
	}
	return f
}

type cacheEntry struct {
	// size is the estimated stored size (wire length + key +
	// overhead) for the byte budget.
	size int
	// msg is stored stripped of its OPT record and with AD/CD cleared: those
	// describe the exchange that fetched it, not the answer, and replaying
	// them handed one client's EDNS0 options (an ECS echo above all) and
	// validation bits to the next client. LookupRequest rebuilds them from
	// the request being answered.
	msg      *dns.Msg
	cachedAt time.Time
	expireAt time.Time
	origTTL  uint32

	// authenticated is the AD bit the upstream set, kept apart from msg so
	// it can be re-applied only to a request entitled to see it.
	authenticated bool
}

type cacheShard struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	bytes   int
}

type Cache struct {
	shards [numShards]*cacheShard
	// maxSize/maxBytes are atomic: the node agent rebalances the
	// global cache budget across tenants as they come and go
	// (round 6) while queries read the caps on the hot path.
	maxSize atomic.Int64
	// maxBytes bounds total stored bytes: an entry-count cap alone
	// let 20,000 huge TXT/DNSSEC answers pin gigabytes.
	maxBytes atomic.Int64
	minTTL   uint32
	maxTTL   uint32
	hits     atomic.Uint64
	misses   atomic.Uint64

	// staleFor is how long past its expiry an entry may still be served while a
	// replacement is fetched behind it. Written by SetStaleWindow during startup,
	// read on every lookup. See prefetch.go.
	staleFor time.Duration

	// refresh is the upstream re-resolution hook installed by SetRefresher.
	refresh atomic.Pointer[RefreshFunc]

	// inflight is the single-flight set for background refreshes, keyed by cache
	// key; refreshSem bounds how many run at once.
	// refreshFailUntil is the per-key failure backoff (round
	// 85): without it every lookup inside the prefetch/stale
	// window of a name whose refresh keeps failing fired a
	// fresh background exchange — single-flight coalesces
	// only concurrent attempts, not sequential ones.
	flightMu         sync.Mutex
	inflight         map[string]struct{}
	refreshFailUntil map[string]time.Time
	refreshSem       chan struct{}

	// generation is bumped by Flush and checked by runRefresh before it puts a
	// refreshed answer back (v2.1.0 B-14 remediation): an in-flight refresh that
	// completes after the flush used to re-insert the pre-flush answer, letting
	// it survive a full TTL — precisely when the operator flushed to make a
	// change take effect.
	generation atomic.Uint64

	staleServed    atomic.Uint64
	refreshes      atomic.Uint64
	refreshFailed  atomic.Uint64
	refreshDropped atomic.Uint64

	// stop ends cleanupLoop. The loop used to be a bare `for range ticker.C` with
	// no way out, which is harmless for the daemon's single long-lived cache but
	// leaks a goroutine and a live 1-per-30s timer for every other Cache ever
	// constructed. The web package's test helper builds one per test: fifty-four
	// immortal sweepers is how a package that passes in seconds takes minutes
	// under -race. closeOnce keeps a second Close from panicking on a closed
	// channel, so callers may pair it with defer without tracking ownership.
	stop      chan struct{}
	closeOnce sync.Once

	// Shared-sweeper state (round 8): touched only by the one
	// sweep goroutine after registration.
	sweepDue time.Time
}

func NewCache(maxSize int, minTTL, maxTTL uint32) *Cache {
	if minTTL == 0 {
		minTTL = 60
	}
	if maxTTL == 0 {
		maxTTL = 86400
	}
	if maxSize <= 0 {
		maxSize = 20000
	}

	c := &Cache{
		minTTL:     minTTL,
		maxTTL:     maxTTL,
		staleFor:   defaultStaleWindow,
		inflight:   make(map[string]struct{}),
		refreshSem: make(chan struct{}, maxRefreshWorkers),
		stop:       make(chan struct{}),
	}
	c.maxSize.Store(int64(maxSize))
	c.maxBytes.Store(int64(maxSize) * 2048)

	for i := range c.shards {
		c.shards[i] = &cacheShard{
			entries: make(map[string]*cacheEntry),
		}
	}

	registerCacheSweep(c)

	return c
}

// --- shared staggered sweep (round 8) ---------------------------------------
//
// Every tenant cache used to run its own 30s cleanupLoop goroutine
// and timer; N tenants = N sweepers waking in lockstep. Now one
// goroutine ticks every second and sweeps each cache every 30s at
// a staggered phase.

type cacheSweepRegistryT struct {
	mu      sync.Mutex
	caches  map[*Cache]struct{}
	started bool
	seq     uint64
}

var cacheSweepRegistry = &cacheSweepRegistryT{caches: map[*Cache]struct{}{}}

func registerCacheSweep(c *Cache) {
	cacheSweepRegistry.mu.Lock()
	defer cacheSweepRegistry.mu.Unlock()
	cacheSweepRegistry.seq++
	c.sweepDue = time.Now().Add(30*time.Second +
		time.Duration(cacheSweepRegistry.seq%30)*time.Second)
	cacheSweepRegistry.caches[c] = struct{}{}
	if !cacheSweepRegistry.started {
		cacheSweepRegistry.started = true
		go cacheSweepLoop()
	}
}

func unregisterCacheSweep(c *Cache) {
	cacheSweepRegistry.mu.Lock()
	delete(cacheSweepRegistry.caches, c)
	cacheSweepRegistry.mu.Unlock()
}

func cacheSweepLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for now := range ticker.C {
		cacheSweepRegistry.mu.Lock()
		var due []*Cache
		for c := range cacheSweepRegistry.caches {
			if !now.Before(c.sweepDue) {
				c.sweepDue = now.Add(30 * time.Second)
				due = append(due, c)
			}
		}
		cacheSweepRegistry.mu.Unlock()
		for _, c := range due {
			c.sweepOnce()
		}
	}
}

// SetMaxSize moves the entry/byte budget and trims shards that
// are now over it (earliest-expiry first, via the normal eviction
// path). The agent divides one global budget across tenants.
func (c *Cache) SetMaxSize(maxSize int) {
	if maxSize <= 0 {
		return
	}
	c.maxSize.Store(int64(maxSize))
	c.maxBytes.Store(int64(maxSize) * 2048)
	now := time.Now()
	for _, shard := range c.shards {
		shard.mu.Lock()
		c.evictLocked(shard, now, 1)
		shard.mu.Unlock()
	}
}

// MaxSize is the current entry budget.
func (c *Cache) MaxSize() int { return int(c.maxSize.Load()) }

func (c *Cache) getShard(key string) *cacheShard {
	return c.shards[maphash.String(shardSeed, key)%numShards]
}

// cacheKey normalizes the name to lower case. DNS names are case-insensitive,
// so keying on the raw name let a flood of case-varied spellings of one domain
// occupy an unbounded number of distinct entries.
//
// Type and class are written as their raw 16-bit values rather than looked up in
// dns.TypeToString/dns.ClassToString: two map lookups per query bought nothing
// but a human-readable key that nothing ever reads. They go in front of the name,
// not after it, so the fixed-width prefix can never be confused with part of
// a name and two different questions can never derive the same key. The last
// prefix byte is the DO/CD variant: the same question asked with DNSSEC records
// wanted, or with validation disabled, is a different answer and gets its own
// entry. strings.ToLower returns the original string untouched when there is no
// uppercase to fold. The scratch array is sized for the 255-byte DNS name limit
// plus the five prefix bytes, so on the lookup path — where the key is not
// retained — it stays on the stack.
func (c *Cache) cacheKey(q dns.Question, v Variant) string {
	name := strings.ToLower(q.Name)

	var scratch [maxNameLen + 5]byte
	var buf []byte
	if len(name) <= maxNameLen {
		buf = scratch[:0]
	} else {
		buf = make([]byte, 0, len(name)+5)
	}

	buf = binary.BigEndian.AppendUint16(buf, q.Qtype)
	buf = binary.BigEndian.AppendUint16(buf, q.Qclass)
	buf = append(buf, v.flags())
	buf = append(buf, name...)
	return string(buf)
}

// Get returns a cached DNS message if present and unexpired, with adjusted TTLs,
// for the plain (DO=0, CD=0) variant. GetVariant addresses the other variants,
// and LookupRequest is the one the resolver uses: it also rebuilds the OPT
// record and AD/CD bits for the request being answered.
//
// This is the strict lookup: an expired entry is a miss and is reclaimed on the
// spot. The resolver uses Lookup instead, which will serve an expired entry for a
// short grace window while a replacement is fetched — see prefetch.go.
func (c *Cache) Get(q dns.Question) *dns.Msg {
	return c.GetVariant(q, Variant{})
}

func (c *Cache) GetVariant(q dns.Question, v Variant) *dns.Msg {
	key := c.cacheKey(q, v)
	shard := c.getShard(key)

	shard.mu.RLock()
	entry, ok := shard.entries[key]
	if !ok {
		shard.mu.RUnlock()
		c.misses.Add(1)
		return nil
	}

	now := time.Now()
	if now.After(entry.expireAt) {
		shard.mu.RUnlock()
		c.reclaimExpired(shard, key, now)
		c.misses.Add(1)
		return nil
	}

	elapsed := uint32(now.Sub(entry.cachedAt).Seconds())
	// Clone while still holding the read lock so the stored message is never
	// read outside the shard's synchronization.
	resp := entry.msg.Copy()
	shard.mu.RUnlock()

	c.hits.Add(1)

	adjustRRs(resp.Answer, elapsed)
	adjustRRs(resp.Ns, elapsed)
	adjustRRs(resp.Extra, elapsed)

	return resp
}

// Put caches a DNS message under the plain (DO=0, CD=0) variant.
func (c *Cache) Put(q dns.Question, msg *dns.Msg) {
	c.PutVariant(q, Variant{}, msg)
}

// PutRequest caches the answer to req under req's own DO/CD variant. This is
// the resolver's write path: the variant comes from the query that produced
// the answer, never from the answer itself, whose OPT record describes the
// upstream exchange rather than what the client asked for.
func (c *Cache) PutRequest(req, msg *dns.Msg) {
	if req == nil || len(req.Question) != 1 {
		return
	}
	c.PutVariant(req.Question[0], VariantOf(req), msg)
}

// PutRequestNegativeConsensus caches a two-upstream consensus
// negative answer (NXDOMAIN/NODATA with SOA, round 83) for
// 30-60 seconds only, whatever lifetime the SOA claims: long
// enough to stop re-asking every upstream for a name that
// really is absent, short enough that a name created (or
// un-filtered) seconds later is not held down. The caller
// (handler) has already proven the consensus; a single
// suspect answer never reaches here.
func (c *Cache) PutRequestNegativeConsensus(req, msg *dns.Msg) {
	if req == nil || len(req.Question) != 1 {
		return
	}
	c.putVariant(req.Question[0], VariantOf(req), msg, true)
}

func (c *Cache) PutVariant(q dns.Question, v Variant, msg *dns.Msg) {
	c.putVariant(q, v, msg, false)
}

func (c *Cache) putVariant(q dns.Question, v Variant, msg *dns.Msg, consensusNegative bool) {
	if msg == nil || len(msg.Question) == 0 {
		return
	}
	// Do not cache errors except NXDOMAIN
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return
	}
	// A truncated answer is an incomplete answer. The client path never
	// caches one, but a background refresh can receive one when the TCP
	// retry also fails; storing it would poison the entry and every later
	// client — TCP included — would be served TC=1 from cache.
	if msg.Truncated {
		return
	}
	// A negative answer without an SOA carries no lifetime anyone vouched
	// for (RFC 2308 §5 derives it from the SOA). Caching one anyway held it
	// for the configured floor, so a name created seconds later — or a type
	// added to an existing name — kept answering "not there" on no authority
	// at all. Refusing costs one upstream query per repeat; guessing costs
	// correctness.
	if isNegative(msg) && !hasSOA(msg.Ns) {
		return
	}

	minTTL := c.getMinTTL(msg)
	if minTTL == 0 && !consensusNegative {
		return
	}

	if consensusNegative {
		// 30-60s window (round 83), independent of the
		// configured clamp and of a day-long SOA.
		minTTL = min(max(minTTL, 30), 60)
	} else {
		// Clamp into the configured [minTTL, maxTTL] window.
		minTTL = min(max(minTTL, c.minTTL), c.maxTTL)
	}

	key := c.cacheKey(q, v)
	shard := c.getShard(key)

	// Copy before clamping: the caller's message is the one being sent to the
	// client, and Put must not rewrite it as a side effect.
	stored := msg.Copy()
	if consensusNegative {
		CapTTLs(stored, 60)
	} else {
		c.ClampTTLs(stored)
	}

	// Strip what belongs to the fetching exchange, not the answer: the OPT
	// record (whose options include any ECS the upstream echoed, scoped to
	// whoever fetched it) and the AD/CD bits. LookupRequest rebuilds all of
	// it from the request being answered; the upstream's AD survives only as
	// the entry's authenticated flag. Nothing is lost with the OPT record
	// itself: only NOERROR/NXDOMAIN are cached, so its extended-rcode field
	// is zero by construction.
	stripOPT(stored)
	authenticated := stored.AuthenticatedData
	stored.AuthenticatedData = false
	stored.CheckingDisabled = false

	now := time.Now()
	entry := &cacheEntry{
		msg:           stored,
		cachedAt:      now,
		expireAt:      now.Add(time.Duration(minTTL) * time.Second),
		origTTL:       minTTL,
		authenticated: authenticated,
		size:          stored.Len() + len(key) + 128,
	}
	// Oversized answers are served, just not stored — see
	// maxEntrySize for where the line sits and why.
	if entry.size > c.maxEntrySize() {
		return
	}

	shard.mu.Lock()
	if old, exists := shard.entries[key]; exists {
		shard.bytes -= old.size
		delete(shard.entries, key)
	}
	c.evictLocked(shard, now, entry.size)
	shard.entries[key] = entry
	shard.bytes += entry.size
	shard.mu.Unlock()
}

// isNegative reports whether msg is a negative answer: NXDOMAIN, or a NOERROR
// with an empty answer section (NODATA). A NOERROR carrying records — a CNAME
// chain that ends elsewhere, say — is a positive answer with its own TTLs.
func isNegative(msg *dns.Msg) bool {
	return msg.Rcode == dns.RcodeNameError ||
		(msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0)
}

func hasSOA(rrs []dns.RR) bool {
	for _, rr := range rrs {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

// stripOPT removes every OPT record from a message, in whichever section a
// confused or hostile upstream put it. Only the additional section may carry
// one, but the cache is the wrong place to trust that.
func stripOPT(msg *dns.Msg) {
	msg.Answer = withoutOPT(msg.Answer)
	msg.Ns = withoutOPT(msg.Ns)
	msg.Extra = withoutOPT(msg.Extra)
}

func withoutOPT(rrs []dns.RR) []dns.RR {
	kept := rrs[:0]
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeOPT {
			kept = append(kept, rr)
		}
	}
	// Do not retain dropped records past the new length.
	for i := len(kept); i < len(rrs); i++ {
		rrs[i] = nil
	}
	return kept
}

// responseUDPSize is the EDNS0 buffer size advertised on a rebuilt OPT record.
// It is this resolver's receive size, not an echo of the client's or the
// upstream's: 1232 is the size that stays inside an ordinary path MTU.
const responseUDPSize = 1232

// rebuildForRequest turns a stored answer back into a reply to req: the
// transaction ID, question and RD come from the request, CD mirrors it, AD is
// set only when the upstream authenticated the answer AND this client asked
// to hear about it (AD or DO in the query, RFC 4035 §3.2.3) without disabling
// checking, and an OPT record is present exactly when the request carried
// one, with the request's DO bit and no options — an ECS scope or NSID from
// the fetching exchange never reaches another client.
func rebuildForRequest(resp, req *dns.Msg, authenticated bool) {
	resp.Id = req.Id
	// Round 85: stamp QR/opcode from the request. A stored
	// message that arrived QR=0 was served back as a query,
	// which every stub discards; the rebuilt message is a
	// response to this request by construction.
	resp.Response = true
	resp.Opcode = req.Opcode
	resp.Question = append([]dns.Question(nil), req.Question...)
	resp.RecursionDesired = req.RecursionDesired
	resp.CheckingDisabled = req.CheckingDisabled

	reqOpt := req.IsEdns0()
	do := reqOpt != nil && reqOpt.Do()
	resp.AuthenticatedData = authenticated && !req.CheckingDisabled && (req.AuthenticatedData || do)

	stripOPT(resp)
	if reqOpt != nil {
		resp.SetEdns0(responseUDPSize, do)
	}
}

// ClampTTLs pins every record's TTL into the configured [minTTL, maxTTL] window.
//
// Without this the cache served the TTL the authoritative server published while
// enforcing its own, much shorter, expiry: a record refreshed every maxTTL
// seconds was handed to the client carrying a 24-hour TTL, so every downstream
// stub and forwarder went on using a value this cache had already discarded, and
// maxTTL protected nothing beyond this process. Clamping upward matters too — an
// answer held for minTTL seconds must not tell the client to come back in five,
// because the re-query only re-reads the same entry.
//
// OPT records are skipped: EDNS0 stores the extended rcode and version in the
// TTL field, so "clamping" one corrupts the header.
func (c *Cache) ClampTTLs(msg *dns.Msg) {
	if msg == nil {
		return
	}
	c.clampRRs(msg.Answer)
	c.clampRRs(msg.Ns)
	c.clampRRs(msg.Extra)
}

// CapTTLs lowers every record TTL in msg to at most cap
// seconds (OPT skipped, as in ClampTTLs). Used for the
// consensus-negative answer handed to the client, so the
// stub does not hold it longer than the cache will.
func CapTTLs(msg *dns.Msg, cap uint32) {
	if msg == nil {
		return
	}
	for _, rrs := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > cap {
				h.Ttl = cap
			}
		}
	}
}

func (c *Cache) clampRRs(rrs []dns.RR) {
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == dns.TypeOPT {
			continue
		}
		// Zero-TTL exception (v2.1.0 B-10 remediation): TTL 0 is the source
		// saying "do not reuse this answer at all". Clamping it UP to minTTL
		// told clients to hold an answer the authority disowned (and handed
		// DoH clients a max-age instead of no-store). Down-clamping only.
		if h.Ttl == 0 {
			continue
		}
		h.Ttl = min(max(h.Ttl, c.minTTL), c.maxTTL)
	}
}

// shardCap is the per-shard entry ceiling. maxSize is a global budget, so each
// of the numShards maps gets an equal slice of it, with a floor of 1 so a very
// small configured cache still stores answers instead of evicting on every Put.
func (c *Cache) shardCap() int {
	return max(int(c.maxSize.Load())/numShards, 1)
}

func (c *Cache) shardByteCap() int {
	return max(int(c.maxBytes.Load())/numShards, 4096)
}

// maxEntrySize is the largest single answer the cache will store.
//
// The quarter-of-a-shard term keeps one answer from evicting a whole shard's
// worth of ordinary entries in a large cache. On its own it also scaled the
// admission line with the configured entry count, which is the wrong axis: in
// a 1,000-entry cache it sat at 8 KB, so a legitimate 14 KB answer (400 A
// records, ~6.4 KB compressed on the wire) was refused storage on every query
// and re-fetched from upstream forever, while the cache's total byte budget
// sat almost empty. A single answer up to the largest message DNS can carry
// (dns.MaxMsgSize) is therefore always admissible, bounded by the shard's own
// byte cap so eviction can still honour that cap exactly: the total stored
// bytes stay within numShards * shardByteCap either way, and the cost of a
// large answer is evicting its shard-mates, not unbounded memory.
func (c *Cache) maxEntrySize() int {
	shard := c.shardByteCap()
	return max(shard/4, min(dns.MaxMsgSize, shard))
}

func (shard *cacheShard) deleteLocked(key string) {
	if e, ok := shard.entries[key]; ok {
		shard.bytes -= e.size
		if shard.bytes < 0 {
			shard.bytes = 0
		}
		delete(shard.entries, key)
	}
}

// evictLocked frees room for one new entry. Expired entries are dropped first;
// if the shard is still at capacity the entries closest to expiry are removed.
// Without this the previous code deleted at most one *expired* entry and
// inserted regardless, so a stream of unique names grew the cache past maxSize
// without bound. Caller must hold shard.mu for writing.
func (c *Cache) evictLocked(shard *cacheShard, now time.Time, incoming int) {
	limit := c.shardCap()
	byteLimit := c.shardByteCap()
	if len(shard.entries) < limit && shard.bytes+incoming <= byteLimit {
		return
	}
	// Round 9: one sorted pass instead of rescanning the whole
	// shard for every victim (O(N^2) under the shard lock when
	// many entries had to go), and evict down to a headroom
	// target so the next Puts do not immediately rescan.
	// Earliest-expiry first: expired entries naturally lead.
	type candidate struct {
		key      string
		expireAt time.Time
	}
	candidates := make([]candidate, 0, len(shard.entries))
	for k, e := range shard.entries {
		candidates = append(candidates, candidate{k, e.expireAt})
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].expireAt.Before(candidates[j].expireAt)
	})
	countTarget := limit - max(1, limit/8)
	if countTarget < 0 {
		countTarget = 0
	}
	byteTarget := byteLimit - incoming
	if headroom := byteLimit * 7 / 8; byteTarget > headroom {
		byteTarget = headroom
	}
	if byteTarget < 0 {
		byteTarget = 0
	}
	for _, cand := range candidates {
		if len(shard.entries) <= countTarget && shard.bytes <= byteTarget {
			break
		}
		shard.deleteLocked(cand.key)
	}
}

func (c *Cache) getMinTTL(msg *dns.Msg) uint32 {
	var minTTL uint32 = 0xFFFFFFFF
	found := false

	check := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl < minTTL {
				minTTL = h.Ttl
				found = true
			}
		}
	}

	check(msg.Answer)
	check(msg.Ns)
	check(msg.Extra)

	// Negative answers carry their lifetime in the SOA (RFC 2308 §5): the
	// effective negative TTL is min(SOA header TTL, SOA.MINIMUM). Reading only
	// the header TTL cached an NXDOMAIN for min(SOA TTL)=86400 — clamped up to
	// maxTTL — so a freshly created domain could stay "does not exist" for a
	// day (v2.1.0 B-11 remediation).
	if msg.Rcode == dns.RcodeNameError || len(msg.Answer) == 0 {
		for _, rr := range msg.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				neg := min(soa.Hdr.Ttl, soa.Minttl)
				if !found || neg < minTTL {
					minTTL = neg
					found = true
				}
			}
		}
	}

	if !found {
		return c.minTTL
	}
	return minTTL
}

func adjustRRs(rrs []dns.RR, elapsed uint32) {
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == dns.TypeOPT {
			continue
		}
		if h.Ttl > elapsed {
			h.Ttl -= elapsed
		} else {
			h.Ttl = 1
		}
	}
}

func (c *Cache) Flush() {
	// Bump first, then clear: any refresh already past its generation check
	// still loses, because its Put re-checks and drops. A refresh that started
	// before the flush cannot resurrect a pre-flush answer.
	c.generation.Add(1)
	// A flush is the operator saying "ask again now": the
	// failure backoff must not hold the next refresh back.
	c.flightMu.Lock()
	c.refreshFailUntil = nil
	c.flightMu.Unlock()
	for i := range c.shards {
		c.shards[i].mu.Lock()
		c.shards[i].entries = make(map[string]*cacheEntry)
		c.shards[i].bytes = 0
		c.shards[i].mu.Unlock()
	}
}

func (c *Cache) Count() int {
	total := 0
	for i := range c.shards {
		c.shards[i].mu.RLock()
		total += len(c.shards[i].entries)
		c.shards[i].mu.RUnlock()
	}
	return total
}

// sweepOnce reclaims entries nothing will ask for again. It drops
// an entry only once it is past its expiry *and* past the
// serve-stale grace window: a sweep that went by expiry alone
// would delete an entry that Lookup was still entitled to serve,
// so a name that expired seconds before the sweep lost its grace
// window entirely and cost the next client a full upstream trip.
func (c *Cache) sweepOnce() {
	cutoff := time.Now().Add(-c.staleFor)
	for i := range c.shards {
		shard := c.shards[i]
		shard.mu.Lock()
		for k, e := range shard.entries {
			if cutoff.After(e.expireAt) {
				shard.deleteLocked(k)
			}
		}
		shard.mu.Unlock()
	}
}

// Close stops the background sweeper. The cache stays fully usable afterwards —
// entries are still served, stored and evicted on the Put path — it simply stops
// reclaiming in the background, which is the right trade for a cache whose owner
// is going away. Safe to call more than once, and safe to call concurrently with
// lookups.
//
// In-flight prefetch goroutines are deliberately not waited on: they hold only
// their own key and the semaphore slot they release on the way out, and blocking
// a shutdown on an upstream that is timing out is worse than letting them finish.
func (c *Cache) Close() {
	c.closeOnce.Do(func() {
		unregisterCacheSweep(c)
		close(c.stop)
	})
}

func (c *Cache) GetStats() (int, uint64, uint64) {
	return c.Count(), c.hits.Load(), c.misses.Load()
}
