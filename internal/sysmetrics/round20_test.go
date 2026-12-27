package sysmetrics

import (
	"testing"
	"time"
)

// Round 20 live check: CPU read 100% on the Turkey node while it
// was serving. The delta window between two near-simultaneous
// callers (two panel heartbeats / stats sampler) is a single
// /proc/stat jiffy, so the ratio is meaningless. Inside the
// minimum window the last computed value must come back and the
// baseline must not move.
func TestRound20CPUPercentMinimumWindow(t *testing.T) {
	mu.Lock()
	savedStat, savedTime, savedPct, savedHave := lastStat, lastTime, lastPct, havePct
	lastStat = []byte("cpu  100 0 100 800 0 0 0 0 0 0")
	lastTime = time.Now()
	lastPct, havePct = 12.5, true
	mu.Unlock()
	defer func() {
		mu.Lock()
		lastStat, lastTime, lastPct, havePct = savedStat, savedTime, savedPct, savedHave
		mu.Unlock()
	}()
	for i := 0; i < 5; i++ {
		if got := CPUPercent(); got != 12.5 {
			t.Fatalf("call %d inside window = %v, want cached 12.5", i, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if string(lastStat) != "cpu  100 0 100 800 0 0 0 0 0 0" {
		t.Fatalf("baseline moved inside window: %q", lastStat)
	}
}
