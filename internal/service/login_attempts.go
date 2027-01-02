package service

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLoginAttemptWindow = 10 * time.Minute
	DefaultMaxFailedAttempts  = 3
	DefaultMaxTrackedIPs      = 4096
)

// LoginAttemptTracker is the daemon-owned login lockout state shared by every
// management surface that can authenticate or clear an operator address.
type LoginAttemptTracker struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	// Round 87: in-flight reservations. A login that passed the
	// lockout check but has not finished verifying (KDF queue,
	// LDAP round-trip) holds one slot, so a parallel batch cannot
	// turn "3 failures" into dozens of guesses that all checked
	// the lock before any of them recorded a failure.
	inflight         map[string]int
	overflowInflight int
	window           time.Duration
	maxFailures      int
	maxTracked       int
	// Round 9: lastSweep amortises the expiry sweep (it ran
	// O(N) on every failure once the cap was hit — quadratic
	// under a flood), and overflow counts failures from keys
	// that could not be tracked because the map is full of
	// unexpired entries. Live entries are never evicted to make
	// room: evicting non-locked entries let a distributed flood
	// erase partial lockouts and rotate fresh keys forever.
	lastSweep time.Time
	overflow  []time.Time
}

// loginOverflowLimit is how many untracked-key failures inside
// the window block further untracked addresses: the map being
// full of fresh failures plus continued guessing is an attack,
// so new addresses fail closed until entries expire. Tracked
// addresses keep their own per-address verdict.
const loginOverflowLimit = 30

// NewLoginAttemptTrackerWithLimit is for reauth/TOTP guessing,
// where a few missing-code prompts must not lock the operator out
// as fast as password login does.
func NewLoginAttemptTrackerWithLimit(maxFailures int) *LoginAttemptTracker {
	tr := NewLoginAttemptTracker()
	if maxFailures > 0 {
		tr.maxFailures = maxFailures
	}
	return tr
}

func NewLoginAttemptTracker() *LoginAttemptTracker {
	return &LoginAttemptTracker{
		attempts:    make(map[string][]time.Time),
		inflight:    make(map[string]int),
		window:      DefaultLoginAttemptWindow,
		maxFailures: DefaultMaxFailedAttempts,
		maxTracked:  DefaultMaxTrackedIPs,
	}
}

// lockoutKey folds an IPv6 address to its /64. One subscriber or attacker
// normally controls a whole /64, so per-address keys let them rotate addresses
// past the lockout. Unparseable input is kept as-is.
func lockoutKey(ip string) string {
	// Round 60: composite keys scope\x00ip\x00username keep a
	// successful low-privilege login from clearing another
	// account's failures; fold only the address part.
	if parts := strings.Split(ip, "\x00"); len(parts) == 3 {
		parts[1] = lockoutKey(parts[1])
		return strings.Join(parts, "\x00")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func (t *LoginAttemptTracker) IsBlocked(ip string) bool {
	if t == nil {
		return false
	}
	ip = lockoutKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.pruneLocked(ip, now)
	if len(t.attempts[ip]) >= t.maxFailures {
		return true
	}
	if _, tracked := t.attempts[ip]; !tracked {
		return t.overflowFreshLocked(now) >= loginOverflowLimit
	}
	return false
}

// LoginReservation is the verdict of ReserveAttempt.
type LoginReservation int

const (
	// LoginReserved: the caller holds one attempt slot and MUST
	// call the release func when verification finishes (after
	// RecordFailure/RecordSuccess, so the count never dips
	// between the verdict and the bookkeeping).
	LoginReserved LoginReservation = iota
	// LoginBlocked: recorded failures already exhaust the budget.
	LoginBlocked
	// LoginBusy: the budget is spoken for by in-flight attempts
	// that have not failed (yet). Not a lockout — a legitimate
	// user racing their own tabs retries in a moment instead of
	// being told the address is locked for the whole window.
	LoginBusy
)

// ReserveAttempt atomically claims one verification slot for ip
// BEFORE the caller runs any credential check (password KDF,
// LDAP bind, panel-admin verify). Recorded failures plus
// in-flight reservations may never exceed the failure budget, so
// no parallel batch gets more guesses than the sequential limit.
// A nil tracker reserves trivially, matching IsBlocked.
func (t *LoginAttemptTracker) ReserveAttempt(ip string) (release func(), verdict LoginReservation) {
	if t == nil {
		return func() {}, LoginReserved
	}
	ip = lockoutKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inflight == nil {
		t.inflight = make(map[string]int)
	}
	now := time.Now()
	t.pruneLocked(ip, now)
	failures := len(t.attempts[ip])
	if failures >= t.maxFailures {
		return nil, LoginBlocked
	}
	_, tracked := t.attempts[ip]
	if !tracked && t.inflight[ip] == 0 {
		// Untracked key: the same fail-closed overflow rule as
		// IsBlocked/RecordFailure, reservations included, so a
		// full map cannot be bypassed by guessing in parallel
		// from fresh addresses.
		if t.overflowFreshLocked(now) >= loginOverflowLimit {
			return nil, LoginBlocked
		}
		if len(t.attempts)+len(t.inflight) >= t.maxTracked {
			if now.Sub(t.lastSweep) >= t.window/20 {
				t.lastSweep = now
				t.sweepLocked(now)
			}
			if len(t.attempts)+len(t.inflight) >= t.maxTracked {
				if len(t.overflow)+t.overflowInflight >= loginOverflowLimit {
					return nil, LoginBusy
				}
				t.overflowInflight++
				var once sync.Once
				return func() {
					once.Do(func() {
						t.mu.Lock()
						if t.overflowInflight > 0 {
							t.overflowInflight--
						}
						t.mu.Unlock()
					})
				}, LoginReserved
			}
		}
	}
	if failures+t.inflight[ip] >= t.maxFailures {
		return nil, LoginBusy
	}
	t.inflight[ip]++
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			if t.inflight[ip] <= 1 {
				delete(t.inflight, ip)
			} else {
				t.inflight[ip]--
			}
			t.mu.Unlock()
		})
	}, LoginReserved
}

func (t *LoginAttemptTracker) overflowFreshLocked(now time.Time) int {
	cutoff := now.Add(-t.window)
	kept := t.overflow[:0]
	for _, ts := range t.overflow {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	t.overflow = kept
	return len(kept)
}

func (t *LoginAttemptTracker) RecordFailure(ip string) {
	if t == nil {
		return
	}
	ip = lockoutKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if _, tracked := t.attempts[ip]; !tracked && t.inflight[ip] == 0 && len(t.attempts) >= t.maxTracked {
		// Full: reclaim expired entries at most once per
		// sweep interval, never evict a live entry.
		if now.Sub(t.lastSweep) >= t.window/20 {
			t.lastSweep = now
			t.sweepLocked(now)
		}
		if len(t.attempts) >= t.maxTracked {
			t.overflowFreshLocked(now)
			if len(t.overflow) <= loginOverflowLimit {
				t.overflow = append(t.overflow, now)
			}
			return
		}
	}
	t.attempts[ip] = append(t.attempts[ip], now)
	t.pruneLocked(ip, now)
}

func (t *LoginAttemptTracker) RecordSuccess(ip string) {
	if t == nil {
		return
	}
	ip = lockoutKey(ip)
	t.mu.Lock()
	delete(t.attempts, ip)
	t.mu.Unlock()
}

// Reset clears one address and reports whether a record was removed.
func (t *LoginAttemptTracker) Reset(ip string) bool {
	if t == nil {
		return false
	}
	ip = lockoutKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	_, existed := t.attempts[ip]
	delete(t.attempts, ip)
	// Operator unlock by address clears every scoped key for it.
	for k := range t.attempts {
		if parts := strings.Split(k, "\x00"); len(parts) == 3 && parts[1] == ip {
			delete(t.attempts, k)
			existed = true
		}
	}
	return existed
}

func (t *LoginAttemptTracker) ResetAll() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.attempts)
	t.attempts = make(map[string][]time.Time)
	t.overflow = nil
	return n
}

func (t *LoginAttemptTracker) Count() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.lastSweep = now
	t.sweepLocked(now)
	return len(t.attempts)
}

func (t *LoginAttemptTracker) pruneLocked(ip string, now time.Time) {
	times, ok := t.attempts[ip]
	if !ok {
		return
	}
	cutoff := now.Add(-t.window)
	valid := times[:0]
	for _, ts := range times {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	if len(valid) == 0 {
		delete(t.attempts, ip)
		return
	}
	t.attempts[ip] = valid
}

func (t *LoginAttemptTracker) sweepLocked(now time.Time) {
	for ip := range t.attempts {
		t.pruneLocked(ip, now)
	}
}
