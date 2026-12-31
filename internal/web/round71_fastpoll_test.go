package web

import "testing"

// Round 71 fast-poll: 5s while a config change or directive
// is in flight, 30s steady state.
func TestRound71HeartbeatFastPoll(t *testing.T) {
	cases := []struct {
		changed, directive bool
		want               int
	}{
		{false, false, 30},
		{true, false, 5},
		{false, true, 5},
		{true, true, 5},
	}
	for _, tc := range cases {
		if got := nodeHeartbeatIntervalFor(
			tc.changed, tc.directive); got != tc.want {
			t.Errorf("interval(changed=%v, directive=%v) = %d, want %d",
				tc.changed, tc.directive, got, tc.want)
		}
	}
}
