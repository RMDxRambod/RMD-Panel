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
	mu          sync.Mutex
	attempts    map[string][]time.Time
	window      time.Duration
	maxFailures int
	maxTracked  int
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
	if _, tracked := t.attempts[ip]; !tracked && len(t.attempts) >= t.maxTracked {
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
