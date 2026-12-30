package dns

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DeviceBinder points a subscriber's registered address at ip. It receives the
// subscription token and the out-of-band registration secret and must verify the
// secret itself (service.ClientService.RegisterIP does).
type DeviceBinder func(token, secret, ip string) error

// deviceBindTTL is how long a verified (credentials, address) pair is trusted
// before the binder is asked again. Round 58: it was 5 minutes, so a
// regenerated (revoked) secret kept working from the same address for up to
// 5 minutes -- defeating the immediacy RegenerateRegisterSecret promises --
// and a bind displaced by another registration (portal visit, admin IP
// change) was not re-asserted for up to 5 minutes, refusing a valid link.
// State changes now invalidate the entry immediately (InvalidateDeviceLink,
// wired from ClientService), and this TTL is only the backstop for changes
// that bypass those hooks (quota crossing on traffic accrual, direct DB
// edits). 15s still absorbs query bursts: the binder's repeat same-address
// path is a no-write transaction, so one call per device per window is
// negligible. A var so tests can shrink it.
var deviceBindTTL = 15 * time.Second

// maxDeviceCache caps remembered links so unauthenticated probing cannot grow it.
const maxDeviceCache = 4096

type deviceEntry struct {
	secret string
	ip     string
	at     time.Time
}

// deviceLinks identifies a device by its personal DoH link, /dns-query/<token>/<secret>.
// Plain DNS has no device identity — only the source address — so a phone whose
// address changes looks like a stranger until it registers again. A DoH request
// can carry a credential, so each one re-asserts "this address is that subscriber"
// and the binding follows the device.
type deviceLinks struct {
	mu     sync.Mutex
	binder DeviceBinder
	seen   map[string]deviceEntry
	gen    map[string]uint64
	allGen uint64
}

// SetDeviceBinder enables personal DoH links. Without it /dns-query/<token>/<secret> answers 404.
func (h *DoHHandler) SetDeviceBinder(b DeviceBinder) {
	h.devices.mu.Lock()
	h.devices.binder = b
	h.devices.seen = make(map[string]deviceEntry)
	h.devices.allGen++
	h.devices.mu.Unlock()
}

// InvalidateDeviceLink drops the cached bind for token (round 58) so the
// next personal-link query re-verifies against the binder immediately
// instead of trusting the cache: secret regeneration, suspension, expiry,
// deletion, IP displacement and every other account-state change funnel
// here via ClientService's invalidator hook. An empty token clears every
// entry (full index reload). Unknown tokens are a no-op.
func (h *DoHHandler) InvalidateDeviceLink(token string) {
	h.devices.mu.Lock()
	defer h.devices.mu.Unlock()
	if token == "" {
		h.devices.seen = make(map[string]deviceEntry)
		h.devices.allGen++
		return
	}
	delete(h.devices.seen, token)
	if h.devices.gen == nil {
		h.devices.gen = make(map[string]uint64)
	}
	h.devices.gen[token]++
}

// splitDevicePath extracts token and secret from /dns-query/<token>/<secret>.
func splitDevicePath(path string) (token, secret string, ok bool) {
	rest := strings.TrimPrefix(path, "/dns-query/")
	if rest == path {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// bind verifies the link and moves the subscriber's address to ip. It returns
// the HTTP status to answer with when the link cannot be honoured, or 0.
func (d *deviceLinks) bind(token, secret, ip string) int {
	d.mu.Lock()
	binder := d.binder
	if binder == nil {
		d.mu.Unlock()
		return http.StatusNotFound
	}
	if e, ok := d.seen[token]; ok && e.ip == ip &&
		subtle.ConstantTimeCompare([]byte(e.secret), []byte(secret)) == 1 &&
		time.Since(e.at) < deviceBindTTL {
		d.mu.Unlock()
		return 0
	}
	gen, allGen := d.gen[token], d.allGen
	d.mu.Unlock()

	if err := binder(token, secret, ip); err != nil {
		// No negative caching (round 58): a failure is never
		// remembered, so a fresh/changed link (new secret just
		// handed over, account just renewed) works on the very
		// next query instead of waiting out a negative TTL.
		// Probing stays bounded by the per-source rate limiter
		// in ServeHTTP.
		d.mu.Lock()
		if d.gen[token] == gen && d.allGen == allGen {
			delete(d.seen, token)
		}
		d.mu.Unlock()
		// One answer for unknown link, wrong secret, suspended, expired, out of
		// quota and address-in-use: the caller learns nothing about which.
		return http.StatusForbidden
	}
	d.mu.Lock()
	if d.gen[token] != gen || d.allGen != allGen {
		// Invalidated while binder ran: do not resurrect.
		d.mu.Unlock()
		return http.StatusForbidden
	}
	if len(d.seen) >= maxDeviceCache {
		d.seen = make(map[string]deviceEntry)
	}
	d.seen[token] = deviceEntry{secret: secret, ip: ip, at: time.Now()}
	d.mu.Unlock()
	return 0
}
