package publicapi

import (
	"net/http"
	"testing"
	"time"
)

func TestScopesAndRequiredScope(t *testing.T) {
	if _, ok := NormalizeScopes([]string{"read", "bogus"}); ok {
		t.Fatal("bogus scope accepted")
	}
	scopes, ok := NormalizeScopes([]string{"read", "read", "clients:write"})
	if !ok || len(scopes) != 2 {
		t.Fatalf("normalize = %v %v", scopes, ok)
	}
	cases := []struct {
		method, path, want string
	}{
		{"GET", "/api/v1/clients", ScopeRead},
		{"POST", "/api/v2/clients", ScopeClientsWrite},
		{"POST", "/api/v1/resellers/x/wallet", ScopeWalletWrite},
		{"POST", "/api/v1/wallet/123/adjust", ScopeWalletWrite},
		{"POST", "/api/v1/tickets/1/reply", ScopeTicketsWrite},
		{"GET", "/api/v1/api-keys", ScopeAdmin},
		{"GET", "/api/v1/webhooks", ScopeWebhooksWrite},
		{"POST", "/api/v1/policies", ScopePoliciesWrite},
		{"POST", "/api/v1/cache/flush", ScopeCacheWrite},
	}
	for _, c := range cases {
		if got := RequiredScope(c.method, c.path); got != c.want {
			t.Errorf("%s %s scope = %s, want %s", c.method, c.path, got, c.want)
		}
	}
	// A write scope reads its own resource, nothing else.
	if !Allowed([]string{ScopeClientsWrite}, "GET", "/api/v1/clients") {
		t.Error("clients:write should read clients")
	}
	if Allowed([]string{ScopeClientsWrite}, "GET", "/api/v1/orders") {
		t.Error("clients:write must not read orders")
	}
	if !Allowed([]string{ScopeAdmin}, "DELETE", "/api/v1/clients/x") {
		t.Error("admin must allow everything")
	}
}

func TestLimiterPerKey(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		ok, limit, remaining, _ := l.Allow("k1", 3)
		if !ok || limit != 3 || remaining != 2-i {
			t.Fatalf("allow %d = %v %d %d", i, ok, limit, remaining)
		}
	}
	if ok, _, remaining, _ := l.Allow("k1", 3); ok || remaining != 0 {
		t.Fatal("4th request in window must be refused")
	}
	if ok, _, _, _ := l.Allow("k2", 3); !ok {
		t.Fatal("another key has its own budget")
	}
	now = now.Add(61 * time.Second)
	if ok, _, _, _ := l.Allow("k1", 3); !ok {
		t.Fatal("window must reset after a minute")
	}
}

func TestKeyHashing(t *testing.T) {
	raw := GenerateKey()
	if len(raw) < 40 || raw[:len(KeyPrefix)] != KeyPrefix {
		t.Fatalf("key shape %q", raw)
	}
	if HashKey(raw) == raw || HashKey(raw) != HashKey(raw) {
		t.Fatal("hash must be stable and not the raw key")
	}
	_ = http.MethodGet
}
