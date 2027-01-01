package nodeagent

import (
	"errors"
	"slices"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// Round 78: the default upstream set is provider-independent.
// 1.0.0.1 is Cloudflare like 1.1.1.1, and the racer settles a
// query on two suspect votes -- one provider must not be able
// to supply both.
func TestRound78DefaultUpstreamsProviderIndependent(t *testing.T) {
	cfg := labConfig(t, map[string]any{"upstreams": nil})
	want := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	if !slices.Equal(cfg.Upstreams, want) {
		t.Fatalf("default upstreams = %v, want %v", cfg.Upstreams, want)
	}
}

// Round 78: relay admission consults the presented SNI/Host
// name's own verdict before the CNAME chain. A forced-direct
// or downloads-vetoed name chaining into a proxied zone is
// refused (the downloads veto cannot be walked around via
// CNAME); the plain-direct-name-to-proxied-target scenario
// the chain check exists for still admits.
func TestRound78ChainProxiedOwnVerdictVeto(t *testing.T) {
	m := matcher.NewMatcher()
	match := func(name string) bool {
		action, _ := m.Match(name)
		return action == matcher.ActionProxy
	}
	veto := func(name string) bool {
		action, rule := m.Match(name)
		return relayAdmissionVeto(action, rule)
	}
	// Every chain below lands on a proxied hop.
	pool := fakeChainLookup{chain: []string{"store.steampowered.com"}}

	// Downloads-vetoed SNI name: refused despite the proxied
	// hop, on admission and on revalidation alike.
	if chainProxied(match, veto, pool, "steamcontent.com", false) {
		t.Fatal("downloads-vetoed name admitted via CNAME chain")
	}
	if chainProxied(match, veto, pool, "steamcontent.com", true) {
		t.Fatal("downloads-vetoed name kept on revalidation via CNAME chain")
	}
	// Forced-direct (STUN) SNI name: same refusal.
	if chainProxied(match, veto, pool, "x.stun.playstation.net", false) {
		t.Fatal("forced-direct name admitted via CNAME chain")
	}
	// The veto wins even over the revalidation fail-open: a
	// lookup error does not resurrect a vetoed name.
	errPool := fakeChainLookup{err: errors.New("upstream timeout")}
	if chainProxied(match, veto, errPool, "steamcontent.com", true) {
		t.Fatal("vetoed name fail-opened on revalidation lookup error")
	}
	// Plain direct name chaining into a proxied name: the
	// documented direct-name-to-proxied-target scenario the
	// chain check exists for -- still admitted.
	if !chainProxied(match, veto, pool, "game.example.net", false) {
		t.Fatal("plain direct name chaining to proxied target must admit")
	}
	// The proxied host itself still admits with no chain.
	if !chainProxied(match, veto, nil, "store.steampowered.com", false) {
		t.Fatal("proxied host must admit")
	}
}
