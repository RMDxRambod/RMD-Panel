package proxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 87 (1): parallel relays must not hold quota bytes
// hostage. Each direction used to accumulate privately
// until a 1 MiB flush, so 256 relays from one source held
// ~512 MiB (512 tenant relays ~1 GiB) invisible to the
// quota check and the sever sweep. Carried bytes now land
// in a tenant aggregate the moment they are written and
// flush to the ledger at a small aggregate threshold.

type round87Meter struct {
	client  *database.Client
	traffic atomic.Uint64
	limit   uint64
}

func (m *round87Meter) IsIPAllowed(string) (*database.Client, bool) {
	return m.client, true
}
func (m *round87Meter) IsAllowAll() bool { return false }
func (m *round87Meter) AddTraffic(_ string, n uint64) {
	m.traffic.Add(n)
}
func (m *round87Meter) QuotaExceeded(*database.Client) bool {
	return m.limit > 0 && m.traffic.Load() >= m.limit
}

type round87Conn struct {
	closed atomic.Bool
}

func (c *round87Conn) Read([]byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return 0, errors.New("no data")
}
func (c *round87Conn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return len(b), nil
}
func (c *round87Conn) Close() error {
	c.closed.Store(true)
	return nil
}
func (c *round87Conn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *round87Conn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *round87Conn) SetDeadline(time.Time) error      { return nil }
func (c *round87Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *round87Conn) SetWriteDeadline(time.Time) error { return nil }

func round87Entries(t *testing.T, s *Server, meter *round87Meter, n int) []*relayEntry {
	t.Helper()
	entries := make([]*relayEntry, 0, n)
	for i := range n {
		e := &relayEntry{
			tenantKey:  "t1",
			clientIP:   "203.0.113.5",
			hostname:   "game.example.net",
			clientID:   meter.client.ID,
			client:     meter.client,
			access:     meter,
			meter:      meter,
			clientConn: &round87Conn{},
		}
		e.setTarget(&round87Conn{})
		if !s.registerRelay(e) {
			t.Fatalf("register relay %d refused", i)
		}
		entries = append(entries, e)
	}
	return entries
}

// Many relays each carrying far below the old per-relay
// 1 MiB flush: the ledger must still see the bytes once
// the tenant aggregate crosses its threshold, the
// aggregate must stay bounded, and a healthy under-quota
// relay must not be cut.
func TestRound87AggregateFlushBoundsUnreported(t *testing.T) {
	client := &database.Client{ID: "c1", Enabled: true}
	meter := &round87Meter{client: client, limit: 1 << 40}
	s := &Server{}
	entries := round87Entries(t, s, meter, 64)

	const chunk = 32 << 10
	var carried uint64
	// 64 relays x 8 chunks = 16 MiB total, 256 KiB per
	// relay: under the old accounting nothing at all was
	// reported (each direction below 1 MiB).
	for round := range 8 {
		_ = round
		for _, e := range entries {
			s.accountCarried(e, chunk)
			carried += chunk
			if pending := e.tenantPending.pending.Load(); pending >= aggregateFlushBytes {
				t.Fatalf("tenant aggregate pending = %d, want < %d after accounting",
					pending, aggregateFlushBytes)
			}
		}
	}
	if meter.traffic.Load() == 0 {
		t.Fatal("ledger saw nothing: parallel relays still hold bytes hostage")
	}
	for _, e := range entries {
		if e.clientConn.(*round87Conn).closed.Load() {
			t.Fatal("healthy under-quota relay was severed by accounting")
		}
	}
	// Relay-end force flush makes the total exact.
	s.flushTenantPending(entries[0].tenantPending, entries[0], true)
	if got := meter.traffic.Load(); got != carried {
		t.Fatalf("reported = %d, want exactly carried %d", got, carried)
	}
	if pending := entries[0].tenantPending.pending.Load(); pending != 0 {
		t.Fatalf("aggregate pending after flush = %d, want 0", pending)
	}
}

// Quota spent by parallel relays: enforcement lands
// within one aggregate threshold of the limit, not
// hundreds of MiB past it, and the client's relays sever.
func TestRound87ParallelQuotaOvershootBounded(t *testing.T) {
	client := &database.Client{ID: "c1", Enabled: true}
	const limit = 512 << 10
	meter := &round87Meter{client: client, limit: limit}
	s := &Server{}
	entries := round87Entries(t, s, meter, 32)

	const chunk = 32 << 10
	var carried uint64
	for !meter.QuotaExceeded(client) && carried < 64<<20 {
		for _, e := range entries {
			s.accountCarried(e, chunk)
			carried += chunk
			if meter.QuotaExceeded(client) {
				break
			}
		}
	}
	if !meter.QuotaExceeded(client) {
		t.Fatal("quota never enforced against parallel relays")
	}
	if over := meter.traffic.Load() - limit; over > aggregateFlushBytes {
		t.Fatalf("quota overshoot = %d bytes, want <= aggregate threshold %d",
			over, aggregateFlushBytes)
	}
	severed := 0
	for _, e := range entries {
		if e.clientConn.(*round87Conn).closed.Load() {
			severed++
		}
	}
	if severed == 0 {
		t.Fatal("over-quota client's relays were not severed")
	}
}

// Concurrent accounting plus sever sweeps: every carried
// byte is reported exactly once.
func TestRound87ConcurrentAccountingExact(t *testing.T) {
	client := &database.Client{ID: "c1", Enabled: true}
	meter := &round87Meter{client: client, limit: 1 << 40}
	s := &Server{}
	entries := round87Entries(t, s, meter, 32)

	const chunk = 32 << 10
	const rounds = 64
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Add(1)
		go func(e *relayEntry) {
			defer wg.Done()
			for range rounds {
				s.accountCarried(e, chunk)
			}
		}(e)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 16 {
			s.severSweep()
		}
	}()
	wg.Wait()
	s.flushTenantPending(entries[0].tenantPending, entries[0], true)
	want := uint64(len(entries) * rounds * chunk)
	if got := meter.traffic.Load(); got != want {
		t.Fatalf("reported = %d, want exactly %d (double-count or loss)", got, want)
	}
}

// Round 87 (3): the shared chain rule both relay wirings
// use -- veto on the presented name and on an earlier
// hop, plain-direct chain admission, fail-open only for
// revalidation lookup errors.
func TestRound87ChainProxiedVeto(t *testing.T) {
	proxied := map[string]bool{"cdn.example.net": true}
	vetoed := map[string]bool{
		"downloads.example.net": true,
		"blocked.example.net":   true,
	}
	match := func(name string) bool { return proxied[name] }
	veto := func(name string) bool { return vetoed[name] }
	chain := func(hops ...string) func(context.Context, string) ([]string, error) {
		return func(context.Context, string) ([]string, error) {
			return hops, nil
		}
	}

	// Vetoed presented name chaining into a proxied hop:
	// never relays (the internal node's old copy admitted).
	if ChainProxied(match, veto, chain("cdn.example.net"),
		"downloads.example.net", false) {
		t.Fatal("downloads-vetoed name admitted via proxied hop")
	}
	if ChainProxied(match, veto, chain("cdn.example.net"),
		"blocked.example.net", true) {
		t.Fatal("blocked name admitted via proxied hop on revalidation")
	}
	// Vetoed hop before the proxied hop: first decisive wins.
	if ChainProxied(match, veto,
		chain("blocked.example.net", "cdn.example.net"),
		"game.example.net", false) {
		t.Fatal("vetoed hop before proxied hop admitted")
	}
	// Plain direct name chaining into a proxied hop: admits.
	if !ChainProxied(match, veto, chain("cdn.example.net"),
		"game.example.net", false) {
		t.Fatal("plain direct name chaining into proxied hop refused")
	}
	// Lookup error: admission fail-closed, revalidation
	// fail-open; a veto still severs on revalidation.
	errLookup := func(context.Context, string) ([]string, error) {
		return nil, errors.New("upstream down")
	}
	if ChainProxied(match, veto, errLookup, "game.example.net", false) {
		t.Fatal("admission admitted on chain lookup error")
	}
	if !ChainProxied(match, veto, errLookup, "game.example.net", true) {
		t.Fatal("revalidation severed on chain lookup error")
	}
	if ChainProxied(match, veto, errLookup, "blocked.example.net", true) {
		t.Fatal("revalidation fail-open overrode a veto verdict")
	}
}
