package proxy

import "testing"

func TestRound47XMPPStreamHeader(t *testing.T) {
	head := []byte("<?xml version='1.0'?><stream:stream " +
		"to='prod.ol.epicgames.com' xmlns='jabber:client' " +
		"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
	host, err := ExtractXMPPHost(head)
	if err != nil || host != "prod.ol.epicgames.com" {
		t.Fatalf("host=%q err=%v", host, err)
	}
	if !handshakeComplete(head, false) {
		t.Fatal("XMPP header not complete")
	}
	if handshakeComplete(head[:len(head)-5], false) {
		t.Fatal("partial XMPP header complete")
	}
	if _, err := ExtractHTTPHost(head); err == nil {
		t.Fatal("HTTP parser accepted XMPP")
	}
}
