package web

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 21: old shared multi-panel nodes bootstrap through the
// same-token reinstall directive; new shared nodes and single
// nodes keep the normal update directive.
func TestRound21MultiPanelUpdateBootstrapDecision(t *testing.T) {
	cases := []struct {
		name string
		g    *database.Gateway
		want bool
	}{
		{"old shared", &database.Gateway{Version: "v1.0.68", TransportShared: true}, true},
		{"new shared", &database.Gateway{Version: "1.0.71", TransportShared: true}, false},
		{"newer shared", &database.Gateway{Version: "1.0.72", TransportShared: true}, false},
		{"old single", &database.Gateway{Version: "1.0.68"}, false},
		{"ignored status", &database.Gateway{Version: "1.0.71", UpdateStatus: "ignored: multi-panel gateway updates are operator-managed"}, true},
		{"unknown version shared", &database.Gateway{Version: "", TransportShared: true}, false},
	}
	for _, tc := range cases {
		if got := needsMultiPanelUpdateBootstrap(tc.g); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
