package proxy

import (
	"net/netip"
	"testing"
)

// Round 58: translation/tunnelling ranges blocked; XMPP SRV
// target domain relationship check.
func TestRound58BlockedSpecialRanges(t *testing.T) {
	for _, s := range []string{
		"64:ff9b:1:7f00:1::",                   // local NAT64 embedding 127.0.0.1-ish
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"2001:2::1",                            // benchmarking
		"2001:20::1",                           // ORCHIDv2
		"5f00::1",                              // SRv6
	} {
		if !IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s not blocked", s)
		}
	}
	if IsBlockedAddr(netip.MustParseAddr("203.0.114.1")) {
		t.Error("public address blocked")
	}
}

func TestSameRegistrableDomainRound58(t *testing.T) {
	if !sameRegistrableDomain(
		"xmpp-service-prod.ol.epicgames.com",
		"prod.ol.epicgames.com") {
		t.Error("epic shape rejected")
	}
	if sameRegistrableDomain("evil.example.net", "prod.ol.epicgames.com") {
		t.Error("foreign domain accepted")
	}
	if sameRegistrableDomain("localhost", "example.com") {
		t.Error("single label accepted")
	}
}
