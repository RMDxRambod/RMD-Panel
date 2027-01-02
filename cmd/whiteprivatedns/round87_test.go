package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// Round 87 (3): the internal default node's chain
// admission carries the same veto as the node gateway --
// a blocked, forced-direct or downloads-vetoed name
// chaining into a proxied zone is refused here too,
// while a plain direct name chaining into a proxied hop
// still admits.
func TestRound87InternalChainAdmissionVeto(t *testing.T) {
	m := matcher.NewMatcher()
	m.SetCustomRules(nil, []string{"blocked.example.net"}, nil, nil)
	verdict := func(name string) (matcher.Action, string) {
		return m.Match(name)
	}
	chain := func(context.Context, string) ([]string, error) {
		return []string{"store.steampowered.com"}, nil
	}

	if internalChainAdmission(verdict, chain, "steamcontent.com", false) {
		t.Fatal("downloads-vetoed name admitted via proxied hop on internal node")
	}
	if internalChainAdmission(verdict, chain, "x.stun.playstation.net", false) {
		t.Fatal("forced-direct name admitted via proxied hop on internal node")
	}
	if internalChainAdmission(verdict, chain, "blocked.example.net", false) {
		t.Fatal("blocked name admitted via proxied hop on internal node")
	}
	if internalChainAdmission(verdict, chain, "blocked.example.net", true) {
		t.Fatal("blocked name kept on revalidation via proxied hop")
	}
	if !internalChainAdmission(verdict, chain, "game.example.net", false) {
		t.Fatal("plain direct name chaining into proxied hop refused")
	}
	errLookup := func(context.Context, string) ([]string, error) {
		return nil, errors.New("upstream down")
	}
	if internalChainAdmission(verdict, errLookup, "game.example.net", false) {
		t.Fatal("admission admitted on chain lookup error")
	}
	if !internalChainAdmission(verdict, errLookup, "game.example.net", true) {
		t.Fatal("revalidation severed on chain lookup error")
	}
}

// Round 87 (4): the internal default node binds the
// PlayStation TCP ports like the node agent does.
func TestRound87DefaultPlayStationPorts(t *testing.T) {
	s := defaultSNIProxySettings()
	want := []int{3478, 3479, 3480, 8080}
	if !slices.Equal(s.PlayStationPorts, want) {
		t.Fatalf("PlayStationPorts = %v, want %v (node-agent parity)",
			s.PlayStationPorts, want)
	}
}
