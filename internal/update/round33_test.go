package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 33: api.github.com rate limit must not read as
// "no update"; the direct version asset discovers it.
func TestRound33LatestFallsBackToVersionAsset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/repos/") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.HasSuffix(r.URL.Path,
				"/latest/download/panel-version.json") {
				_, _ = w.Write([]byte(
					`{"version":"9.9.9"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
	defer srv.Close()
	c, err := New(DefaultRepository, "1.0.67")
	if err != nil {
		t.Fatal(err)
	}
	c.apiBase = srv.URL
	c.downloadBase = srv.URL + "/releases/download"
	rel, err := c.latest(context.Background())
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if rel.Tag != "v9.9.9" {
		t.Fatalf("tag = %q, want v9.9.9", rel.Tag)
	}
}
