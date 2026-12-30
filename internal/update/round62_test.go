package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Round 62: a zero-byte 200 with no Content-Length returned
// empty success and died as a terminal checksum mismatch
// after one attempt; GitHub's 403 secondary rate limit was
// deterministic (no retry), unlike the host panel.

func TestRound62ZeroByteAnd403Retry(t *testing.T) {
	oldBase := downloadRetryBase
	downloadRetryBase = time.Millisecond
	defer func() { downloadRetryBase = oldBase }()

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			calls++
			switch calls {
			case 1:
				w.WriteHeader(http.StatusForbidden)
			case 2:
				// Chunked zero-byte body: no
				// Content-Length, clean EOF.
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			default:
				_, _ = w.Write([]byte("ok"))
			}
		}))
	defer srv.Close()

	c := &Checker{downloadClient: srv.Client()}
	got, err := c.get(context.Background(),
		srv.URL+"/install-rmd-panel.sh", 1<<20)
	if err != nil {
		t.Fatalf("get after 403 + zero-byte lanes: %v", err)
	}
	if string(got) != "ok" || calls != 3 {
		t.Fatalf("got %q after %d calls, want ok after 3",
			got, calls)
	}
}
