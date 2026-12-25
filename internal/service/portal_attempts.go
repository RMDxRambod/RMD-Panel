package service

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Failure-based rate limiting for the subscriber portal (panel and node
// share this tracker; each process owns one instance).
//
// Only authentication failures count — an unknown token on a read, or an
// unknown token / wrong register secret on a registration. A subscriber
// reloading their portal, syncing, or registering successfully never
// spends budget, so the limit cannot lock out legitimate use the way a
// per-request cooldown (the node's old 1s/IP rule) could, and successes
// clear the per-token bucket they proved.
//
// Two buckets are kept for every failure:
//
//   - per source: the client address with IPv6 folded to its /64 (the
//     same lockoutKey the login tracker uses), capped generously. This
//     is what stops token enumeration and secret guessing spread across
//     many tokens or rotated inside one /64.
//   - per source + token: the folded source plus a SHA-256 of the
//     presented token (the raw token is a credential and is never kept
//     as a map key), capped tightly. This is what stops targeted
//     guessing against one subscription, without letting an attacker
//     who knows a victim's token lock the victim out — the victim
//     arrives from a different source and has a different bucket.
//
// The per-token bucket is also split by scope ("read" vs "register"):
// a successful portal read proves only the token, so it must not reset
// the budget for guessing the register secret with a leaked link. The
// per-source bucket is shared across scopes and is never cleared by a
// success, so an attacker holding one valid subscription cannot reset
// their enumeration budget by interleaving successful reads.

const (
	PortalFailureWindow        = 10 * time.Minute
	PortalMaxFailuresPerToken  = 10
	PortalMaxFailuresPerSource = 60
	portalMaxTrackedKeys       = 8192
	PortalScopeRead            = "read"
	PortalScopeRegister        = "register"
)

// PortalAttemptTracker is the portal failure state. The zero value is
// not usable; construct with NewPortalAttemptTracker. A nil tracker is
// a no-op (never blocks), matching LoginAttemptTracker, so harnesses
// that never wired one keep their old behaviour.
type PortalAttemptTracker struct {
	mu           sync.Mutex
	failures     map[string][]time.Time
	window       time.Duration
	maxPerToken  int
	maxPerSource int
	maxTracked   int
	// Round 9, same rule as the login tracker: amortised sweep,
	// no eviction of live buckets, and an overflow counter for
	// failures from sources that could not be tracked because
	// the map is full — sustained overflow blocks untracked
	// sources instead of letting a distributed flood rotate
	// fresh keys past every cap.
	lastSweep time.Time
	overflow  []time.Time
}

const portalOverflowLimit = 300

func NewPortalAttemptTracker() *PortalAttemptTracker {
	return &PortalAttemptTracker{
		failures:     make(map[string][]time.Time),
		window:       PortalFailureWindow,
		maxPerToken:  PortalMaxFailuresPerToken,
		maxPerSource: PortalMaxFailuresPerSource,
		maxTracked:   portalMaxTrackedKeys,
	}
}

func portalSourceKey(ip string) string {
	return "src:" + lockoutKey(ip)
}

func portalTokenKey(ip, token, scope string) string {
	sum := sha256.Sum256([]byte(token))
	return "tok:" + lockoutKey(ip) + "|" + scope + "|" + hex.EncodeToString(sum[:])
}

// Blocked reports whether this source (or this source+token+scope) has
// spent its failure budget inside the window. Call it before doing the
// credential check; a blocked caller gets 429 without learning whether
// the token or secret was right.
func (t *PortalAttemptTracker) Blocked(ip, token, scope string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	src := portalSourceKey(ip)
	tok := portalTokenKey(ip, token, scope)
	t.pruneLocked(src, now)
	t.pruneLocked(tok, now)
	if len(t.failures[src]) >= t.maxPerSource ||
		len(t.failures[tok]) >= t.maxPerToken {
		return true
	}
	if _, tracked := t.failures[src]; !tracked {
		return t.overflowFreshLocked(now) >= portalOverflowLimit
	}
	return false
}

func (t *PortalAttemptTracker) overflowFreshLocked(now time.Time) int {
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

// RecordFailure counts one authentication failure in both buckets.
func (t *PortalAttemptTracker) RecordFailure(ip, token, scope string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	src, tok := portalSourceKey(ip), portalTokenKey(ip, token, scope)
	_, srcTracked := t.failures[src]
	_, tokTracked := t.failures[tok]
	need := 0
	if !srcTracked {
		need++
	}
	if !tokTracked {
		need++
	}
	if need > 0 && len(t.failures)+need > t.maxTracked {
		if now.Sub(t.lastSweep) >= t.window/20 {
			t.lastSweep = now
			t.sweepLocked(now)
		}
		if len(t.failures)+need > t.maxTracked {
			// Full of live buckets: count the failure in the
			// overflow bucket; already-tracked buckets still
			// record normally.
			t.overflowFreshLocked(now)
			if len(t.overflow) <= portalOverflowLimit {
				t.overflow = append(t.overflow, now)
			}
			if srcTracked {
				t.failures[src] = append(t.failures[src], now)
				t.pruneLocked(src, now)
			}
			if tokTracked {
				t.failures[tok] = append(t.failures[tok], now)
				t.pruneLocked(tok, now)
			}
			return
		}
	}
	for _, key := range []string{src, tok} {
		t.failures[key] = append(t.failures[key], now)
		t.pruneLocked(key, now)
	}
}

// RecordSuccess clears the per-token bucket for the scope the caller
// just proved (token for a read, token+secret for a registration). The
// per-source bucket deliberately survives: it is the enumeration budget.
func (t *PortalAttemptTracker) RecordSuccess(ip, token, scope string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.failures, portalTokenKey(ip, token, scope))
	t.mu.Unlock()
}

func (t *PortalAttemptTracker) pruneLocked(key string, now time.Time) {
	times, ok := t.failures[key]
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
		delete(t.failures, key)
		return
	}
	t.failures[key] = valid
}

func (t *PortalAttemptTracker) sweepLocked(now time.Time) {
	for key := range t.failures {
		t.pruneLocked(key, now)
	}
}
