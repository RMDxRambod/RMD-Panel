package update

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Round 13 bug 12: only the first 30 releases were read; the
// newest stable could fall off page 1 behind prereleases.
func TestRound13LatestPaginates(t *testing.T) {
	var page1 strings.Builder
	page1.WriteString("[")
	for i := 0; i < 100; i++ {
		if i > 0 {
			page1.WriteString(",")
		}
		fmt.Fprintf(&page1,
			`{"tag_name":"v2.4.0-beta.%d","prerelease":true}`, i+1)
	}
	page1.WriteString("]")
	c := newTest(t, "v2.2.0", http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			// Round 52: direct asset is tried first; this
			// test is about API pagination fallback.
			if !strings.Contains(r.URL.Path, "/repos/") {
				http.NotFound(w, r)
				return
			}
			if r.URL.Query().Get("per_page") != "100" {
				t.Errorf("per_page=%s", r.URL.Query().Get("per_page"))
			}
			if r.URL.Query().Get("page") == "2" {
				fmt.Fprint(w, `[{"tag_name":"v2.3.0","prerelease":false}]`)
				return
			}
			fmt.Fprint(w, page1.String())
		}))
	st, err := c.Check(context.Background())
	if err != nil || st.Latest != "v2.3.0" || !st.Available {
		t.Fatalf("got %+v, %v", st, err)
	}
}

// Round 13 bug 12: MarkHealthy load/save must run under the
// operation flock so it cannot overwrite a state written by
// a concurrent update, nor clear its guard.
func TestRound13MarkHealthyUnderOperationLock(t *testing.T) {
	c := newTest(t, "v2.3.0", http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {}))
	if err := c.saveState(UpdateState{
		TargetVersion: "v2.3.0", PreviousVersion: "v2.2.0",
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	locked := make(chan struct{})
	go func() {
		_ = c.withOperationLock(func() error {
			close(locked)
			// A concurrent update replaces the state while
			// MarkHealthy waits for the lock.
			_ = c.saveState(UpdateState{
				TargetVersion:   "v2.4.0",
				PreviousVersion: "v2.3.0",
			})
			time.Sleep(50 * time.Millisecond)
			return nil
		})
		close(done)
	}()
	<-locked
	c.MarkHealthy() // must block, then see v2.4.0 state
	<-done
	st, err := c.loadStateStrict()
	if err != nil {
		t.Fatal(err)
	}
	if st.TargetVersion != "v2.4.0" || st.Healthy {
		t.Fatalf("MarkHealthy overwrote concurrent state: %+v", st)
	}
}
