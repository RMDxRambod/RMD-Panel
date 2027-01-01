package proxy

import (
	"errors"
	"net/netip"
	"testing"
)

// Round 85: ExtractXMPPHost searched for the substring
// "to='" anywhere in the stream tag. An attribute whose
// name merely ends in "to" (proto='...') was read as the
// destination, and the valid XML shape with spaces around
// '=' (to = 'host') was not read at all — the first
// misroutes chat, the second drops it after the handshake
// timeout while DNS had already steered the name here.
func TestRound85XMPPToAttributeParsing(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"<stream:stream proto='evil.example.com' to='prod.ol.epicgames.com' xmlns='jabber:client'>",
			"prod.ol.epicgames.com"},
		{"<stream:stream to = 'prod.ol.epicgames.com' xmlns='jabber:client'>",
			"prod.ol.epicgames.com"},
		{`<stream:stream xmlns:stream='http://etherx.jabber.org/streams' to="chat.example.com" version='1.0'>`,
			"chat.example.com"},
		{"<?xml version='1.0'?><stream:stream to='chat.example.com'>",
			"chat.example.com"},
	}
	for _, tc := range cases {
		got, err := ExtractXMPPHost([]byte(tc.in))
		if err != nil || got != tc.want {
			t.Errorf("ExtractXMPPHost(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	// No to= at all stays an error, even with a proto= decoy.
	if _, err := ExtractXMPPHost([]byte(
		"<stream:stream proto='evil.example.com'>")); err == nil {
		t.Error("ExtractXMPPHost accepted a stream header with no to attribute")
	}
}

// Round 85: duplicate Host headers that differ only in case
// are the same host (DNS names are case-insensitive), not
// the conflicting-Host ambiguity the parser refuses.
func TestRound85HTTPHostDuplicateCaseInsensitive(t *testing.T) {
	host, err := ExtractHTTPHost([]byte(
		"GET / HTTP/1.1\r\nHost: Game.Example.com\r\nHost: game.example.COM\r\n\r\n"))
	if err != nil {
		t.Fatalf("ExtractHTTPHost: %v", err)
	}
	if host != "Game.Example.com" && host != "game.example.COM" {
		t.Fatalf("host = %q, want one of the presented spellings", host)
	}
}

// Round 85: every public address the gateway answers on is
// self, not just the primary — relaying to the secondary
// (or a panel-confirmed) address loops into this listener.
func TestRound85GuardRefusesEverySelfAddress(t *testing.T) {
	g := testGuard(map[string][]string{}, nil)
	g.publicAddrs = func() []string {
		return []string{"45.33.20.20", "45.33.20.21", "45.33.20.99"}
	}
	for _, ip := range []string{"45.33.20.20", "45.33.20.21", "45.33.20.99"} {
		if err := g.vet("loop.example", netip.MustParseAddr(ip)); !errors.Is(err, ErrTargetSelf) {
			t.Errorf("vet(%s) = %v, want ErrTargetSelf", ip, err)
		}
	}
	if err := g.vet("ok.example", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Errorf("unrelated address refused: %v", err)
	}
}
