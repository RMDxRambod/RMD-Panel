package web

import (
	"strings"
	"testing"

	"whiteprivatedns/internal/crypto"
)

// Round 24: unknown/disabled login names verify against a
// well-formed dummy at production cost (no timing oracle).
func TestRound24DummyVerifier(t *testing.T) {
	if !crypto.IsPasswordHash(crypto.DummyPasswordVerifier) {
		t.Fatal("dummy verifier is not a password hash")
	}
	if !strings.Contains(crypto.DummyPasswordVerifier, "$600000$") {
		t.Fatal("dummy verifier not at production cost")
	}
	if crypto.VerifyPassword(crypto.DummyPasswordVerifier, "x") {
		t.Fatal("dummy verifier matched a password")
	}
}

// Round 24: bound_ip canonical form matches stored IPv6.
func TestRound24NormalizeIPString(t *testing.T) {
	if got := normalizeIPString("2001:0db8:0000:0000:0000:0000:0000:0001"); got != "2001:db8::1" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeIPString(" 203.0.113.7 "); got != "203.0.113.7" {
		t.Fatalf("got %q", got)
	}
}
