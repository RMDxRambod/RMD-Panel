package service

import (
	"sync"
	"sync/atomic"
	"testing"
)

// Round 87: the lockout budget must hold against a parallel batch,
// not just sequential guesses. Reservations are claimed before
// verification, so failures + in-flight may never exceed the cap.
func TestRound87ReserveAttemptCapsParallelBatch(t *testing.T) {
	tr := NewLoginAttemptTracker()
	key := "admin\x00198.51.100.87\x00admin"

	var reserved atomic.Int32
	var busy atomic.Int32
	var blocked atomic.Int32
	releases := make(chan func(), 64)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, verdict := tr.ReserveAttempt(key)
			switch verdict {
			case LoginReserved:
				reserved.Add(1)
				releases <- release
			case LoginBusy:
				busy.Add(1)
			case LoginBlocked:
				blocked.Add(1)
			}
		}()
	}
	wg.Wait()
	close(releases)
	if got := reserved.Load(); got != DefaultMaxFailedAttempts {
		t.Fatalf("reserved = %d, want exactly the %d-attempt budget", got, DefaultMaxFailedAttempts)
	}
	if busy.Load()+blocked.Load() != 50-DefaultMaxFailedAttempts {
		t.Fatalf("busy=%d blocked=%d, want the rest refused", busy.Load(), blocked.Load())
	}
	// All three guesses fail: the budget is now a real lockout.
	for release := range releases {
		tr.RecordFailure(key)
		release()
	}
	if _, verdict := tr.ReserveAttempt(key); verdict != LoginBlocked {
		t.Fatalf("after %d failures verdict = %v, want LoginBlocked", DefaultMaxFailedAttempts, verdict)
	}
	if !tr.IsBlocked(key) {
		t.Fatal("IsBlocked must agree after the reserved failures land")
	}
	// A different account/address is unaffected.
	release, verdict := tr.ReserveAttempt("admin\x00198.51.100.88\x00admin")
	if verdict != LoginReserved {
		t.Fatalf("other key verdict = %v, want reserved", verdict)
	}
	release()
}

func TestRound87ReserveAttemptSuccessClearsAndBusyIsNotLockout(t *testing.T) {
	tr := NewLoginAttemptTracker()
	key := "reseller\x00203.0.113.87\x00shop"

	// Two recorded failures, one in-flight: the next attempt is
	// busy (retryable), not locked.
	tr.RecordFailure(key)
	tr.RecordFailure(key)
	release, verdict := tr.ReserveAttempt(key)
	if verdict != LoginReserved {
		t.Fatalf("third attempt verdict = %v, want reserved", verdict)
	}
	if _, verdict := tr.ReserveAttempt(key); verdict != LoginBusy {
		t.Fatalf("parallel attempt verdict = %v, want LoginBusy (not a lockout)", verdict)
	}
	// The in-flight attempt succeeds: counter clears, and the
	// legitimate user is not locked afterwards.
	tr.RecordSuccess(key)
	release()
	release() // idempotent: must not drive the count negative
	if tr.IsBlocked(key) {
		t.Fatal("success must clear the failure counter")
	}
	for i := 0; i < DefaultMaxFailedAttempts; i++ {
		r, v := tr.ReserveAttempt(key)
		if v != LoginReserved {
			t.Fatalf("post-success attempt %d verdict = %v, want reserved", i, v)
		}
		r()
	}
}
