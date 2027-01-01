package nodeagent

import (
	"context"
	"errors"
	"testing"
)

type fakeChainLookup struct {
	chain []string
	err   error
}

func (f fakeChainLookup) LookupCNAMEChain(
	context.Context, string) ([]string, error) {
	return f.chain, f.err
}

// Round 77: revalidating an established relay fail-opens a
// CNAME-chain lookup error (a transient upstream hiccup is
// not a policy change); initial admission stays fail-closed.
func TestRound77ChainProxiedFailOpenOnlyOnRevalidate(t *testing.T) {
	match := func(name string) bool {
		return name == "auth.np.ac.playstation.net"
	}
	boom := errors.New("upstream timeout")

	// Direct SNI name, lookup error, no chain: admission
	// refuses, revalidation keeps the established relay.
	pool := fakeChainLookup{err: boom}
	if chainProxied(match, nil, pool, "game.example.net", false) {
		t.Fatal("initial admission must fail closed on lookup error")
	}
	if !chainProxied(match, nil, pool, "game.example.net", true) {
		t.Fatal("revalidation must fail open on lookup error")
	}

	// A chain that resolves without a proxied hop severs on
	// revalidation too: fail-open is for errors, not policy.
	pool = fakeChainLookup{chain: []string{"cdn.example.net"}}
	if chainProxied(match, nil, pool, "game.example.net", true) {
		t.Fatal("resolved non-proxied chain must not fail open")
	}

	// A partial chain carrying a proxied hop admits either
	// way, error or not.
	pool = fakeChainLookup{
		chain: []string{"auth.np.ac.playstation.net"}, err: boom}
	if !chainProxied(match, nil, pool, "game.example.net", false) {
		t.Fatal("partial chain with proxied hop must admit")
	}

	// The host itself proxied: no lookup needed.
	if !chainProxied(match, nil, nil,
		"auth.np.ac.playstation.net", false) {
		t.Fatal("proxied host must admit without a pool")
	}
	if chainProxied(match, nil, nil, "game.example.net", true) {
		t.Fatal("no pool must not fail open")
	}
}
