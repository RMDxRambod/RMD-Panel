package publicapi

import (
	"fmt"
	"testing"
)

// Round 6 bug 1: rotating authfail IPs must not grow the window
// map without bound, and must not starve real API keys.
func TestRound6LimiterCapsAuthFailFlood(t *testing.T) {
	l := NewLimiter()
	for i := 0; i < 20000; i++ {
		l.Allow(fmt.Sprintf("authfail:10.0.%d.%d", i/256, i%256), 5)
	}
	l.mu.Lock()
	n, authFails := len(l.windows), l.authFails
	l.mu.Unlock()
	if n > maxRateWindows {
		t.Fatalf("windows=%d over cap %d", n, maxRateWindows)
	}
	if authFails > maxAuthFailWindows {
		t.Fatalf("authFails=%d over cap %d", authFails, maxAuthFailWindows)
	}
	// A real key still gets its own window after the flood.
	ok, _, remaining, _ := l.Allow("real-key", 10)
	if !ok || remaining != 9 {
		t.Fatalf("real key after flood: ok=%v remaining=%d", ok, remaining)
	}
	// Overflow IPs share one budget: fresh rotating IPs do not
	// each get a new allowance once the cap is hit.
	denied := 0
	for i := 0; i < 50; i++ {
		if ok, _, _, _ := l.Allow(fmt.Sprintf("authfail:192.0.2.%d", i), 5); !ok {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("overflow authfail IPs each got a fresh budget")
	}
}
