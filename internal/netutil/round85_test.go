package netutil

import (
	"net/http"
	"testing"
)

// Round 85: the XFF walk skipped unparseable entries and
// kept walking left — into attacker-prepended text. A
// declared proxy that appends "ip:port" (some load
// balancers do) or "unknown" therefore handed the client
// identity to whatever the client itself prepended: the
// DoH access check, rate limiter and device-link bind all
// key on ClientIP. An unparseable tail must stop the walk
// (identity falls back to the peer / X-Real-IP), never
// fall through to entries the client chose.
func TestRound85ClientIPForwardedForTail(t *testing.T) {
	SetTrustedProxies([]string{"127.0.0.1"})
	defer SetTrustedProxies(nil)

	cases := []struct {
		xff  string
		want string
	}{
		// Attacker prepends a victim address; the proxy
		// appends the real client with its source port.
		// ip:port is not an identity here, so the peer
		// stands — never the attacker's entry.
		{"5.6.7.8, 203.0.113.9:5678", "127.0.0.1"},
		// Unparseable tail: identity is the peer, never
		// the attacker-chosen entry to its left.
		{"5.6.7.8, unknown", "127.0.0.1"},
		{"5.6.7.8, garbage!!", "127.0.0.1"},
		// Ordinary chains keep working.
		{"5.6.7.8, 203.0.113.9", "203.0.113.9"},
		{"203.0.113.9, 127.0.0.1", "203.0.113.9"},
	}
	for _, tc := range cases {
		r := &http.Request{
			RemoteAddr: "127.0.0.1:8080",
			Header:     http.Header{"X-Forwarded-For": []string{tc.xff}},
		}
		if got := ClientIP(r); got != tc.want {
			t.Errorf("ClientIP(XFF %q) = %q, want %q", tc.xff, got, tc.want)
		}
	}
}
