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

// Round 53: the 30s metadata http.Client.Timeout (a total
// connect+headers+body budget) governed the installer-script
// download too, with no retry/resume, so a slow-but-alive
// GitHub lane died mid-body while curl succeeded. Downloads
// now use per-phase transport timeouts, a generous overall
// budget, retries and Range resume.

func TestRound53DownloadClientSplitFromMetadata(t *testing.T) {
	c, err := New("RMDxRambod/RMD-Panel", "v1.2.2")
	if err != nil {
		t.Fatal(err)
	}
	if c.client.Timeout != metadataTimeout {
		t.Fatalf("metadata timeout = %v, want %v",
			c.client.Timeout, metadataTimeout)
	}
	if c.downloadClient == nil {
		t.Fatal("downloadClient is nil")
	}
	if c.downloadClient.Timeout != 0 {
		t.Fatalf("download client total timeout = %v, want 0 "+
			"(per-phase transport timeouts instead)",
			c.downloadClient.Timeout)
	}
	tr, ok := c.downloadClient.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout == 0 ||
		tr.TLSHandshakeTimeout == 0 {
		t.Fatalf("download transport phases unbounded: %#v",
			c.downloadClient.Transport)
	}
}

func TestRound53GetRetriesAndResumes(t *testing.T) {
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
			// First lane: promise the whole body, deliver
			// half, then cut the connection.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("no hijacker")
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\n"+
				"Content-Length: %d\r\n\r\n", len(payload))
			_, _ = buf.Write(payload[:len(payload)/2])
			_ = buf.Flush()
			_ = conn.Close()
		}))
	defer srv.Close()

	oldBase := downloadRetryBase
	downloadRetryBase = time.Millisecond
	defer func() { downloadRetryBase = oldBase }()

	c := &Checker{
		client:         &http.Client{Timeout: time.Millisecond},
		downloadClient: srv.Client(),
	}
	got, err := c.get(context.Background(), srv.URL+"/install.sh",
		1<<20)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("payload mismatch: %d bytes, want %d",
			len(got), len(payload))
	}
	if calls < 2 {
		t.Fatalf("calls = %d, want a retry with Range resume", calls)
	}
}

func TestRound53SlowBodyOutlivesMetadataTimeout(t *testing.T) {
	payload := []byte(strings.Repeat("x", 4096))
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length",
				fmt.Sprint(len(payload)))
			_, _ = w.Write(payload[:100])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Stall far past the metadata budget, then
			// finish -- curl waits this out fine.
			time.Sleep(300 * time.Millisecond)
			_, _ = w.Write(payload[100:])
		}))
	defer srv.Close()

	c := &Checker{
		client:         &http.Client{Timeout: 50 * time.Millisecond},
		downloadClient: srv.Client(),
	}
	got, err := c.get(context.Background(), srv.URL+"/install.sh",
		1<<20)
	if err != nil {
		t.Fatalf("slow body download failed: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("payload mismatch: %d bytes", len(got))
	}
}
