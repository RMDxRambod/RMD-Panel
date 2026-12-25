package upstream

import (
	"fmt"
	"testing"
	"time"
)

// Round 8: the upstream list is capped.
func TestRound8UpstreamCountCap(t *testing.T) {
	addrs := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		addrs = append(addrs, fmt.Sprintf("10.0.0.%d:53", i+1))
	}
	p := NewUpstreamPool(addrs, time.Second, false, "")
	if got := len(p.upstreams); got != MaxUpstreams {
		t.Fatalf("pool size = %d, want cap %d", got, MaxUpstreams)
	}
}
