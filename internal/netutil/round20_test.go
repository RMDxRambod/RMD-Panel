package netutil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Round 20 bug 10: one canonical spelling per address.
func TestRound20CanonicalIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":                             "203.0.113.7",
		"::ffff:203.0.113.7":                      "203.0.113.7",
		"[::ffff:203.0.113.7]:443":                "203.0.113.7",
		"2001:0DB8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
		"fe80::1%eth0":                            "fe80::1",
		"[2001:db8::2]:853":                       "2001:db8::2",
		"not-an-ip":                               "",
		"":                                        "",
	}
	for in, want := range cases {
		if got := CanonicalIP(in); got != want {
			t.Errorf("CanonicalIP(%q) = %q, want %q", in, got, want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[::ffff:198.51.100.9]:1234"
	if got := PeerIP(req); got != "198.51.100.9" {
		t.Fatalf("PeerIP mapped-v6 = %q", got)
	}
	if got := ClientIP(req); got != "198.51.100.9" {
		t.Fatalf("ClientIP mapped-v6 = %q", got)
	}
}
