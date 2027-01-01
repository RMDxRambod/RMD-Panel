package web

import "testing"

// Round 78: a panel-side IP registration landing between the
// heartbeat's client snapshot and its MutateClients write must
// not be overwritten by the node's older AllowedIPs report.
// The panel change wins; the report applies only against the
// exact snapshot the heartbeat started from.
func TestRound78HeartbeatReportedIPsPanelChangeWins(t *testing.T) {
	cases := []struct {
		name     string
		fresh    []string
		snapshot []string
		reported []string
		want     bool
	}{
		{
			name:     "unchanged row, new report applies",
			fresh:    []string{"198.51.100.1"},
			snapshot: []string{"198.51.100.1"},
			reported: []string{"198.51.100.2"},
			want:     true,
		},
		{
			name:     "unchanged row, identical report is a no-op",
			fresh:    []string{"198.51.100.1"},
			snapshot: []string{"198.51.100.1"},
			reported: []string{"198.51.100.1"},
			want:     false,
		},
		{
			// The race: snapshot had the old IP, the panel
			// registered a fresh one mid-heartbeat, and the
			// node still reports the old binding. The old
			// code overwrote the fresh registration.
			name:     "panel registration mid-heartbeat wins over stale report",
			fresh:    []string{"203.0.113.9"},
			snapshot: []string{"198.51.100.1"},
			reported: []string{"198.51.100.1"},
			want:     false,
		},
		{
			name:     "panel registration wins even over a different node report",
			fresh:    []string{"203.0.113.9"},
			snapshot: nil,
			reported: []string{"198.51.100.1"},
			want:     false,
		},
		{
			name:     "panel cleared the binding mid-heartbeat",
			fresh:    nil,
			snapshot: []string{"198.51.100.1"},
			reported: []string{"198.51.100.1"},
			want:     false,
		},
		{
			name:     "empty row, first report applies",
			fresh:    nil,
			snapshot: nil,
			reported: []string{"198.51.100.1"},
			want:     true,
		},
		{
			// Next heartbeat after a skipped report: the
			// snapshot is the panel binding, the node has
			// applied it from the config snapshot and
			// reports it back -- agreement, no write.
			name:     "node caught up with panel binding",
			fresh:    []string{"203.0.113.9"},
			snapshot: []string{"203.0.113.9"},
			reported: []string{"203.0.113.9"},
			want:     false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := heartbeatReportedIPsApply(tc.fresh, tc.snapshot, tc.reported); got != tc.want {
				t.Fatalf("heartbeatReportedIPsApply(fresh=%v snapshot=%v reported=%v) = %v, want %v",
					tc.fresh, tc.snapshot, tc.reported, got, tc.want)
			}
		})
	}
}
