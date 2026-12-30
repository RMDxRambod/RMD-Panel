// Package publicapi holds the shared contract of the public REST API
// (1.0.36): scoped API keys, scope checks per route, and the per-key
// rate limiter. Both the legacy router (internal/api) and the new
// resource handlers (internal/web) enforce the same rules through
// here, so a scoped key means the same thing on every /api/v1|v2
// route. The legacy master key stays valid everywhere with the
// implicit "admin" scope.
package publicapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Scopes. "read" covers every GET; each write scope covers its
// resource's mutations (and reads of that resource); "admin" is all.
const (
	ScopeRead           = "read"
	ScopeClientsWrite   = "clients:write"
	ScopeResellersWrite = "resellers:write"
	ScopeWalletWrite    = "wallet:write"
	ScopeOrdersRead     = "orders:read"
	ScopeOrdersWrite    = "orders:write"
	ScopeTicketsRead    = "tickets:read"
	ScopeTicketsWrite   = "tickets:write"
	ScopeNodesWrite     = "nodes:write"
	ScopeWebhooksWrite  = "webhooks:write"
	ScopeCacheWrite     = "cache:write"
	ScopePoliciesWrite  = "policies:write"
	ScopePlansWrite     = "plans:write"
	ScopeAdmin          = "admin"
)

var AllScopes = []string{
	ScopeRead, ScopeClientsWrite, ScopeResellersWrite, ScopeWalletWrite,
	ScopeOrdersRead, ScopeOrdersWrite, ScopeTicketsRead, ScopeTicketsWrite,
	ScopeNodesWrite,
	ScopeWebhooksWrite, ScopeCacheWrite, ScopePoliciesWrite, ScopePlansWrite, ScopeAdmin,
}

func ValidScope(s string) bool {
	for _, v := range AllScopes {
		if v == s {
			return true
		}
	}
	return false
}

// NormalizeScopes validates and de-duplicates a requested scope list.
func NormalizeScopes(in []string) ([]string, bool) {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !ValidScope(s) {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, true
}

func HasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == ScopeAdmin || s == want {
			return true
		}
	}
	return false
}

// RequiredScope maps a public-API request to the scope it needs.
// path is the full URL path (admin prefix already stripped by the
// mux that mounted /api/v1|v2). Unknown mutations need admin, so a
// future route never silently inherits a weak scope.
func RequiredScope(method, path string) string {
	rest := path
	for _, p := range []string{"/api/v1", "/api/v2"} {
		if strings.HasPrefix(rest, p+"/") || rest == p {
			rest = strings.TrimPrefix(rest, p)
			break
		}
	}
	read := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	resource := ""
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) > 0 {
		resource = parts[0]
	}
	// Reseller wallet charges are wallet operations, not reseller
	// CRUD — but only the exact /resellers/{id}/wallet route. A
	// substring match let a wallet:write key reach reseller CRUD
	// through ids/segments merely containing "wallet"
	// (/resellers/wallet, /resellers/{id}/walletx, .../wallet/extra).
	if resource == "resellers" && !read {
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 3 && parts[2] == "wallet" {
			return ScopeWalletWrite
		}
		// Host-parity aliases (round 34):
		// /resellers/{id}/wallet/charge|adjust.
		if len(parts) == 4 && parts[2] == "wallet" &&
			(parts[3] == "charge" || parts[3] == "adjust") {
			return ScopeWalletWrite
		}
	}
	writeScope := map[string]string{
		"clients":   ScopeClientsWrite,
		"resellers": ScopeResellersWrite,
		"wallet":    ScopeWalletWrite,
		"orders":    ScopeOrdersWrite,
		"tickets":   ScopeTicketsWrite,
		"nodes":     ScopeNodesWrite,
		"gateways":  ScopeNodesWrite,
		"webhooks":  ScopeWebhooksWrite,
		"cache":     ScopeCacheWrite,
		"policies":  ScopePoliciesWrite,
		"plans":     ScopePlansWrite,
		"wallets":   ScopeWalletWrite,
	}[resource]
	if read {
		// Key/webhook management reads stay admin/webhooks-scoped:
		// listing keys is credential metadata, not plain read data.
		if resource == "api-keys" {
			return ScopeAdmin
		}
		if resource == "webhooks" {
			return ScopeWebhooksWrite
		}
		if resource == "api-key" || resource == "backup" {
			return ScopeAdmin
		}
		if resource == "orders" {
			return ScopeOrdersRead
		}
		if resource == "tickets" {
			return ScopeTicketsRead
		}
		// Round 63: blanket read must not read wallets.
		if resource == "wallet" || resource == "wallets" ||
			(len(parts) >= 3 && parts[0] == "resellers" && parts[2] == "wallet") {
			return ScopeWalletWrite
		}
		return ScopeRead
	}
	if writeScope != "" {
		return writeScope
	}
	return ScopeAdmin
}

// Allowed reports whether scopes may perform method+path. A write
// scope also reads its own resource (a bot that can renew clients
// can list them) even without the blanket read scope.
func Allowed(scopes []string, method, path string) bool {
	want := RequiredScope(method, path)
	if HasScope(scopes, want) {
		return true
	}
	// Host parity: blanket read, the resource read scope, or
	// its write scope may read orders/tickets.
	if want == ScopeOrdersRead {
		return HasScope(scopes, ScopeRead) || HasScope(scopes, ScopeOrdersWrite)
	}
	if want == ScopeTicketsRead {
		return HasScope(scopes, ScopeRead) || HasScope(scopes, ScopeTicketsWrite)
	}
	if want == ScopeRead {
		rest := path
		for _, p := range []string{"/api/v1", "/api/v2"} {
			rest = strings.TrimPrefix(rest, p)
		}
		resource := ""
		if parts := strings.Split(strings.Trim(rest, "/"), "/"); len(parts) > 0 {
			resource = parts[0]
		}
		if ws := RequiredScope(http.MethodPost, path); ws != ScopeAdmin && resource != "" {
			return HasScope(scopes, ws)
		}
	}
	return false
}

// KeyPrefix marks scoped keys (distinct from the master wpdns_live_
// prefix, so dashboard auth never mistakes one for a session/master).
const KeyPrefix = "rmd_live_"

// GenerateKey mints a scoped key: rmd_live_ + 48 hex chars (192 bit).
func GenerateKey() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return KeyPrefix + hex.EncodeToString(b)
}

// HashKey is the stored form of a presented key.
func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// KeyDisplayPrefix is the identifiable head stored/shown in lists.
func KeyDisplayPrefix(raw string) string {
	if len(raw) > len(KeyPrefix)+6 {
		return raw[:len(KeyPrefix)+6] + "…"
	}
	return KeyPrefix + "…"
}

// GenerateSecret mints a webhook signing secret.
func GenerateSecret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "whsec_" + hex.EncodeToString(b)
}

// --- per-key rate limiter (fixed minute window) ---------------------

const (
	DefaultRatePerMin = 120
	MasterRatePerMin  = 1200
	// MaxRatePerMin caps a scoped key's budget: a stored
	// rate_per_min of e.g. 2^31 used to be effectively unlimited.
	MaxRatePerMin = 100000
	// UnlimitedRate is the limiter sentinel for an explicitly
	// unlimited key (rate_per_min 0 at create/PATCH). A stored
	// legacy 0 still means DefaultRatePerMin.
	UnlimitedRate = -1
	// FailedAuthPerMin caps failed authentication attempts per
	// peer IP per minute (credential guessing brake). Only
	// failures count, so a valid user behind shared NAT is not
	// locked out by neighbours' successes.
	FailedAuthPerMin = 60
)

type rateWindow struct {
	start time.Time
	count int
}

// Hard caps on tracked windows (round 6). Auth-failure keys are
// attacker-controlled (one per source IP), so an unbounded map let
// a rotating-IP flood grow memory without limit — and the old
// opportunistic sweep scanned the whole map under the mutex on
// every new window once it passed 512 entries: O(N) per request,
// O(N^2) per flood, all serialised. Now: a hard entry cap, a
// sub-cap for authfail keys so they can never evict/starve real
// API-key windows, a shared overflow window once a cap is hit
// (rotating IPs then share one failure budget instead of each
// getting a fresh one), and bounded periodic sweeps.
const (
	maxRateWindows      = 8192
	maxAuthFailWindows  = 6144
	rateSweepInterval   = 15 * time.Second
	rateSweepMaxScan    = 512
	authFailPrefix      = "authfail:"
	authFailOverflowKey = "authfail:__overflow__"
	rateOverflowKey     = "__overflow__"
)

// KeyRateLimit resolves a stored key rate to a limiter budget.
func KeyRateLimit(unlimited bool, rate int) int {
	if unlimited {
		return UnlimitedRate
	}
	return rate
}

// Limiter is a process-wide fixed-window limiter keyed by API key id
// ("master" for the legacy key). Windows are per key, so one noisy
// integration cannot starve another.
type Limiter struct {
	mu        sync.Mutex
	windows   map[string]*rateWindow
	authFails int // live authfail:* entries (overflow excluded)
	lastSweep time.Time
	now       func() time.Time
}

func NewLimiter() *Limiter {
	return &Limiter{windows: map[string]*rateWindow{}, now: time.Now}
}

// sweepLocked deletes expired windows, scanning at most
// rateSweepMaxScan entries so the mutex is never held for an
// O(N) walk. Map iteration starts at a random bucket, so repeated
// bounded sweeps cover the whole table over time.
func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	scanned := 0
	for k, v := range l.windows {
		if scanned >= rateSweepMaxScan {
			return
		}
		scanned++
		if now.Sub(v.start) >= time.Minute {
			delete(l.windows, k)
			if strings.HasPrefix(k, authFailPrefix) && k != authFailOverflowKey && l.authFails > 0 {
				l.authFails--
			}
		}
	}
}

// Allow consumes one request for keyID. It returns the limit, the
// remaining allowance after this request, and the window reset time.
// limit==0 means the default; UnlimitedRate never blocks and
// reports limit/remaining 0 like the host panel.
func (l *Limiter) Allow(keyID string, limit int) (bool, int, int, time.Time) {
	if limit == UnlimitedRate {
		return true, 0, 0, l.now().Add(time.Minute)
	}
	if limit <= 0 {
		limit = DefaultRatePerMin
	}
	if limit > MaxRatePerMin {
		limit = MaxRatePerMin
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) >= rateSweepInterval {
		l.sweepLocked(now)
	}
	w := l.windows[keyID]
	if w == nil {
		// New key: enforce the hard caps before allocating.
		isAuthFail := strings.HasPrefix(keyID, authFailPrefix)
		if (isAuthFail && l.authFails >= maxAuthFailWindows) ||
			len(l.windows) >= maxRateWindows {
			// One bounded sweep may free expired entries; if the
			// table is still full the caller shares the overflow
			// window instead of growing the map.
			l.sweepLocked(now)
		}
		if isAuthFail && l.authFails >= maxAuthFailWindows {
			keyID = authFailOverflowKey
			w = l.windows[keyID]
		} else if len(l.windows) >= maxRateWindows {
			keyID = rateOverflowKey
			w = l.windows[keyID]
		}
		if w == nil {
			w = &rateWindow{start: now}
			l.windows[keyID] = w
			if isAuthFail && keyID != authFailOverflowKey {
				l.authFails++
			}
		}
	}
	if now.Sub(w.start) >= time.Minute {
		w.start = now
		w.count = 0
	}
	reset := w.start.Add(time.Minute)
	if w.count >= limit {
		return false, limit, 0, reset
	}
	w.count++
	return true, limit, limit - w.count, reset
}

// EnvelopeWanted reports the standard-envelope opt-in (1.0.37,
// identical on the host and server panels): header
// X-RMD-Envelope: 1 (also true/yes) or query ?envelope=1. With it,
// EVERY JSON answer of /api/v1|v2 -- legacy and new, success and
// error -- is {ok:true,data:...} / {ok:false,error:{code,message}}.
// Without it, historical shapes are byte-identical.
func EnvelopeWanted(r *http.Request) bool {
	for _, v := range []string{r.Header.Get("X-RMD-Envelope"),
		r.URL.Query().Get("envelope")} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes":
			return true
		}
	}
	return false
}

// SetRateHeaders writes X-RateLimit-* on every authenticated answer.
func SetRateHeaders(w http.ResponseWriter, limit, remaining int, reset time.Time) {
	h := w.Header()
	h.Set("X-RateLimit-Limit", strconv.Itoa(limit))
	h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
	h.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
}

// Shared is the limiter both routers use, so legacy and new routes
// draw from the same per-key budget.
var Shared = NewLimiter()

// NoteAuthFailure records one failed authentication from peer and
// reports whether the peer is still under the failure budget.
func NoteAuthFailure(peer string) bool {
	if peer == "" {
		peer = "unknown"
	}
	ok, _, _, _ := Shared.Allow("authfail:"+peer, FailedAuthPerMin)
	return ok
}
