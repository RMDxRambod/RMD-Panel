package dns

import (
	"net/http"
	"testing"
	"time"
)

// Round 60: invalidation while the binder runs must not let the
// stale bind resurrect in the cache.
func TestRound60DeviceBindInvalidationRace(t *testing.T) {
	h := &DoHHandler{}
	started := make(chan struct{})
	release := make(chan struct{})
	h.SetDeviceBinder(func(token, secret, ip string) error {
		close(started)
		<-release
		return nil
	})
	done := make(chan int, 1)
	go func() { done <- h.devices.bind("tok", "sec", "198.51.100.9") }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("binder never started")
	}
	h.InvalidateDeviceLink("tok")
	close(release)
	if code := <-done; code != http.StatusForbidden {
		t.Fatalf("bind code = %d, want 403", code)
	}
	h.devices.mu.Lock()
	_, cached := h.devices.seen["tok"]
	h.devices.mu.Unlock()
	if cached {
		t.Fatal("invalidated bind was cached")
	}
}
