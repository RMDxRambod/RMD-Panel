package update

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Round 58: a hung download body burned the whole 5-minute
// budget in one ReadAll and ctx expiry then suppressed every
// retry; Retry-After on 429/503 was ignored entirely.

func TestRound58HungBodyAbortsEarlyAndResumes(t *testing.T) {
	payload := []byte(strings.Repeat("installer-", 1000))
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			calls++
			if rng := r.Header.Get("Range"); rng != "" {
				var off int
				if _, err := fmt.Sscanf(rng, "bytes=%d-", &off); err != nil {
					t.Errorf("bad Range %q", rng)
				}
				w.Header().Set("Content-Range", fmt.Sprintf(
					"bytes %d-%d/%d", off, len(payload)-1, len(payload)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(payload[off:])
				return
			}
			// First lane: half the body, then hang forever
			// (until the client gives up on this attempt).
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			_, _ = w.Write(payload[:len(payload)/2])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))
	defer srv.Close()

	oldStall, oldBase := downloadStallTimeout, downloadRetryBase
	downloadStallTimeout = 150 * time.Millisecond
	downloadRetryBase = time.Millisecond
	defer func() {
		downloadStallTimeout, downloadRetryBase = oldStall, oldBase
	}()

	c := &Checker{downloadClient: srv.Client()}
	start := time.Now()
	got, err := c.get(context.Background(), srv.URL+"/install.sh", 1<<20)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("get after hung body: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("payload mismatch: %d bytes, want %d", len(got), len(payload))
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want stall abort + Range resume retry", calls)
	}
	// The stall watchdog (150ms), not the 5-minute budget,
	// must bound the hung attempt.
	if elapsed > 5*time.Second {
		t.Fatalf("hung body took %v; stall watchdog did not abort early", elapsed)
	}
}

func TestRound58RetryAfterHonouredOn429(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}))
	defer srv.Close()

	oldBase := downloadRetryBase
	downloadRetryBase = time.Millisecond
	defer func() { downloadRetryBase = oldBase }()

	c := &Checker{downloadClient: srv.Client()}
	start := time.Now()
	got, err := c.get(context.Background(), srv.URL+"/SHA256SUMS.txt", 1<<20)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != "ok" || calls != 2 {
		t.Fatalf("got %q after %d calls, want ok after 2", got, calls)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("retried after %v, want Retry-After: 1 honoured", elapsed)
	}
}

func TestRound58ParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 0},
		{"0", 0},
		{"-5", 0},
		{"garbage", 0},
		{"3", 3 * time.Second},
		// Capped: a mirror asking for an hour must not park
		// the updater for an hour.
		{"3600", downloadRetryAfterCap},
		{now.Add(10 * time.Second).Format(http.TimeFormat), 10 * time.Second},
		{now.Add(time.Hour).Format(http.TimeFormat), downloadRetryAfterCap},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	}
	for _, tc := range cases {
		if got := parseDownloadRetryAfter(tc.raw, now); got != tc.want {
			t.Errorf("parseDownloadRetryAfter(%q) = %v, want %v",
				tc.raw, got, tc.want)
		}
	}
}
