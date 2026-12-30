package web

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"whiteprivatedns/internal/service"
)

// Round 58: fingerprint is derived from the key, never trusted
// from the node report.
func TestDeriveKeyFingerprintRound58(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	want := hex.EncodeToString(sum[:])
	if got := deriveKeyFingerprint(hex.EncodeToString(pub)); got != want {
		t.Fatalf("fingerprint = %s, want %s", got, want)
	}
	if got := deriveKeyFingerprint("not-hex"); got != "" {
		t.Fatalf("bad key fingerprint = %q, want empty", got)
	}
	if got := deriveKeyFingerprint(""); got != "" {
		t.Fatalf("empty key fingerprint = %q, want empty", got)
	}
}

// Round 58: a presented-but-invalid session token must not
// resolve to the primary admin identity.
func TestSessionIdentityInvalidTokenRound58(t *testing.T) {
	ws := &WebServer{sessions: service.NewSessionManager(0)}
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req.Header.Set("Authorization",
		"Bearer "+service.SessionTokenPrefix+"deadbeef")
	id := ws.sessionIdentity(req)
	if id.Primary || id.Role == roleAdmin {
		t.Fatalf("invalid session resolved to %+v", id)
	}
}
