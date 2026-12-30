package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Round 62: a zero/short chunked body reached the checksum
// check and died non-retryable after one attempt, and
// GitHub's 403 secondary rate limit was deterministic.

func TestRound62ShortBodyAnd403Retry(t *testing.T) {
	oldBase := updateRetryBase
	updateRetryBase = time.Millisecond
	defer func() { updateRetryBase = oldBase }()

	payload := round10ELF(t)
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusForbidden)
			case 2:
				// Zero-byte chunked body.
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			default:
				_, _ = w.Write(payload)
			}
		}))
	defer srv.Close()

	agent := &Agent{cfg: &InstanceConfig{DataDir: t.TempDir()}}
	downloaded, err := agent.downloadUpdateBinary(
		context.Background(), srv.Client(), srv.URL, want)
	if err != nil {
		t.Fatalf("download after 403 + zero-byte lanes: %v", err)
	}
	if downloaded == "" || calls.Load() != 3 {
		t.Fatalf("downloaded=%q calls=%d, want staged after 3",
			downloaded, calls.Load())
	}
}
