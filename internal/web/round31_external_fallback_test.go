package web

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 31: the split-horizon fallback is the node's
// heartbeat-reported address first; the admin-entered
// ServerIP only when the node never reported one.
func TestRound31ExternalProbeFallbackIP(t *testing.T) {
	cases := []struct {
		name string
		gw   *database.Gateway
		want string
	}{
		{"reported wins", &database.Gateway{
			ServerIP: "198.51.100.9", LastReportedIP: "206.1.98.26"},
			"206.1.98.26"},
		{"server ip only when never reported", &database.Gateway{
			ServerIP: "198.51.100.9"}, "198.51.100.9"},
		{"blank reported falls back", &database.Gateway{
			ServerIP: "198.51.100.9", LastReportedIP: "  "},
			"198.51.100.9"},
		{"both empty", &database.Gateway{}, ""},
		{"nil gateway", nil, ""},
	}
	for _, tc := range cases {
		if got := externalProbeFallbackIP(tc.gw); got != tc.want {
			t.Errorf("%s: fallback = %q, want %q", tc.name, got, tc.want)
		}
	}
}
