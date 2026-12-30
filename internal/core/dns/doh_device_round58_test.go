package dns

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

// Round 58: the 5-minute bind cache let a revoked secret keep
// working from the same address and never re-asserted a
// displaced bind, refusing a valid link for up to 5 minutes.

func TestRound58RevokedSecretStopsImmediatelyOnInvalidate(t *testing.T) {
	access := &switchingAccess{}
	h := newDoHHandler(t, access)
	current := "old-secret"
	h.SetDeviceBinder(func(token, secret, ip string) error {
		if secret != current {
			return errors.New("not found")
		}
		access.bound = ip
		return nil
	})
	if rec := deviceRequest(h, "/dns-query/tok/old-secret", "198.51.100.99:4000", t); rec.Code != http.StatusOK {
		t.Fatalf("initial bind = %d, want 200", rec.Code)
	}
	// Operator regenerates the secret; ClientService drops the
	// cached bind. The old secret must die on the next query,
	// not up to a TTL later, and the new one works at once.
	current = "new-secret"
	h.InvalidateDeviceLink("tok")
	if rec := deviceRequest(h, "/dns-query/tok/old-secret", "198.51.100.99:4001", t); rec.Code != http.StatusForbidden {
		t.Fatalf("revoked secret after invalidate = %d, want 403", rec.Code)
	}
	if rec := deviceRequest(h, "/dns-query/tok/new-secret", "198.51.100.99:4002", t); rec.Code != http.StatusOK {
		t.Fatalf("new secret = %d, want 200 immediately", rec.Code)
	}
}

func TestRound58DisplacedBindReassertedOnInvalidate(t *testing.T) {
	access := &switchingAccess{}
	h := newDoHHandler(t, access)
	calls := 0
	h.SetDeviceBinder(func(token, secret, ip string) error {
		calls++
		access.bound = ip
		return nil
	})
	if rec := deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4000", t); rec.Code != http.StatusOK {
		t.Fatalf("initial bind = %d, want 200", rec.Code)
	}
	// Another registration displaced this address (portal
	// visit from elsewhere / admin IP change): the access
	// layer no longer recognises .99. With the stale cache
	// the valid link was refused until TTL expiry; after
	// invalidation the next query re-binds and is served.
	access.bound = "203.0.113.7"
	h.InvalidateDeviceLink("tok")
	if rec := deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4001", t); rec.Code != http.StatusOK {
		t.Fatalf("displaced link after invalidate = %d, want 200", rec.Code)
	}
	if calls != 2 || access.bound != "198.51.100.99" {
		t.Fatalf("calls=%d bound=%q, want re-bind to 198.51.100.99", calls, access.bound)
	}
}

func TestRound58NoNegativeCaching(t *testing.T) {
	access := &switchingAccess{}
	h := newDoHHandler(t, access)
	usable := false
	h.SetDeviceBinder(func(token, secret, ip string) error {
		if !usable {
			return errors.New("expired")
		}
		access.bound = ip
		return nil
	})
	if rec := deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4000", t); rec.Code != http.StatusForbidden {
		t.Fatalf("unusable link = %d, want 403", rec.Code)
	}
	// Renewed a moment later: no negative entry may delay it.
	usable = true
	if rec := deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4001", t); rec.Code != http.StatusOK {
		t.Fatalf("renewed link = %d, want 200 immediately", rec.Code)
	}
}

func TestRound58BindTTLIsShortBackstop(t *testing.T) {
	if deviceBindTTL > 30*time.Second {
		t.Fatalf("deviceBindTTL = %v, want a short backstop (<=30s)", deviceBindTTL)
	}
	access := &switchingAccess{}
	h := newDoHHandler(t, access)
	calls := 0
	h.SetDeviceBinder(func(token, secret, ip string) error {
		calls++
		access.bound = ip
		return nil
	})
	old := deviceBindTTL
	deviceBindTTL = 20 * time.Millisecond
	defer func() { deviceBindTTL = old }()
	_ = deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4000", t)
	_ = deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4001", t)
	if calls != 1 {
		t.Fatalf("calls = %d within TTL, want 1 (burst absorption kept)", calls)
	}
	time.Sleep(40 * time.Millisecond)
	_ = deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4002", t)
	if calls != 2 {
		t.Fatalf("calls = %d after TTL, want re-verify", calls)
	}
	// Empty token clears everything (full reload); unknown
	// token is a no-op that keeps other entries cached.
	h.InvalidateDeviceLink("someone-else")
	_ = deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4003", t)
	if calls != 2 {
		t.Fatalf("calls = %d after unknown-token invalidate, want 2", calls)
	}
	h.InvalidateDeviceLink("")
	_ = deviceRequest(h, "/dns-query/tok/sec", "198.51.100.99:4004", t)
	if calls != 3 {
		t.Fatalf("calls = %d after clear-all, want 3", calls)
	}
}
