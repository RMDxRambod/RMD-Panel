package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Round 22: a non-JSON 503 (intermediary) is transient with a
// short Retry-After, never the long offline backoff.
func TestHeartbeatNonJSON503TransientRound22(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<html>busy</html>"))
	}))
	defer srv.Close()
	c := newCentralClient(srv.URL)
	_, err := c.Heartbeat(context.Background(),
		&Credential{Credential: "x"}, HeartbeatRequest{})
	var tr *heartbeatTransientError
	if !errors.As(err, &tr) {
		t.Fatalf("err = %v, want heartbeatTransientError", err)
	}
	if tr.retryAfter != 3*time.Second {
		t.Fatalf("retryAfter = %v", tr.retryAfter)
	}
}

func TestTerminalUpdateErrorRound22(t *testing.T) {
	for _, msg := range []string{
		"update sha256 malformed",
		`update version "banana" is not a release version`,
	} {
		if !isTerminalUpdateError(errors.New(msg)) {
			t.Fatalf("%q must be terminal", msg)
		}
	}
	if isTerminalUpdateError(errors.New("download: connection reset")) {
		t.Fatal("network error must stay retryable")
	}
}

// Round 22 blocker: a transient heartbeat failure (database_busy)
// recorded lastErr, and the next success -- a light
// ConfigUnchanged answer that applies no snapshot -- never
// cleared it, so every later heartbeat reported the stale error
// to the panel as current health.
func TestTransientHeartbeatErrorClearedOnConfigUnchangedRound22(t *testing.T) {
	var mu sync.Mutex
	code, body := 200, `{"status":"ok","enabled":true,"config_version":1,"config_unchanged":true,"config_hash":"h1"}`
	var hbReqs []HeartbeatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/node/join":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "joined", "node_id": "gw-1", "credential": "final-secret",
				"config": gatewayConfigV1(),
			})
		case "/api/node/heartbeat":
			var req HeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			hbReqs = append(hbReqs, req)
			c, b := code, body
			mu.Unlock()
			w.WriteHeader(c)
			_, _ = w.Write([]byte(b))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("node not serving after join")
	}

	// Transient panel failure: error recorded locally, cached
	// config keeps serving.
	mu.Lock()
	code, body = 503, `{"status":"error","error":"database_busy"}`
	mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err == nil {
		t.Fatal("database_busy heartbeat succeeded, want transient error")
	}
	agent.mu.Lock()
	lastErr, state := agent.lastErr, agent.state
	agent.mu.Unlock()
	if !strings.Contains(lastErr, "database_busy") {
		t.Fatalf("lastErr = %q, want database_busy recorded locally", lastErr)
	}
	if state != "serving" {
		t.Fatalf("state = %q, want serving cached config", state)
	}

	// Next heartbeat succeeds with ConfigUnchanged: the request
	// itself must not carry the stale error back to the panel,
	// and lastErr is cleared afterwards.
	mu.Lock()
	code, body = 200, `{"status":"ok","enabled":true,"config_version":1,"config_unchanged":true,"config_hash":"h1"}`
	hbReqs = nil
	mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatalf("ConfigUnchanged recovery heartbeat: %v", err)
	}
	mu.Lock()
	reqs := append([]HeartbeatRequest(nil), hbReqs...)
	mu.Unlock()
	if len(reqs) != 1 {
		t.Fatalf("captured %d heartbeat requests, want 1", len(reqs))
	}
	if reqs[0].Health.LastError != "" {
		t.Fatalf("heartbeat reported stale last_error %q", reqs[0].Health.LastError)
	}
	for _, alert := range reqs[0].Alerts {
		if alert == "last_error" {
			t.Fatalf("heartbeat carried stale last_error alert: %v", reqs[0].Alerts)
		}
	}
	agent.mu.Lock()
	lastErr, state = agent.lastErr, agent.state
	agent.mu.Unlock()
	if lastErr != "" || state != "serving" {
		t.Fatalf("after ConfigUnchanged success lastErr=%q state=%q, want cleared/serving", lastErr, state)
	}
}

// Round 22 blocker: a checksum mismatch was not terminal, so the
// same issuance re-downloaded the whole binary on every
// heartbeat. It must run once; a re-issue may retry.
func TestChecksumMismatchTerminalNoRedownloadRound22(t *testing.T) {
	var downloads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		_, _ = w.Write([]byte("not-the-directed-binary"))
	}))
	defer srv.Close()
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = srv.URL + "/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()
	oldTransport := updateTransport
	updateTransport = srv.Client().Transport
	defer func() { updateTransport = oldTransport }()

	agent := newAgent(labConfig(t, nil), newCentralClient(""))
	directive := &UpdateDirective{
		Version:  "1.0.30",
		URL:      srv.URL + "/releases/download/v1.0.30/rmd-panel-linux-" + runtime.GOARCH,
		SHA256:   strings.Repeat("a", 64),
		IssuedAt: 7,
	}
	agent.maybeStageUpdate(directive)
	deadline := time.Now().Add(10 * time.Second)
	for {
		agent.mu.Lock()
		status := agent.updateStatus
		agent.mu.Unlock()
		if strings.Contains(status, "checksum mismatch") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("update status = %q, want checksum mismatch failure", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	agent.mu.Lock()
	key := agent.updateKey
	agent.mu.Unlock()
	if key == "" {
		t.Fatal("checksum mismatch cleared the update key; next heartbeat would re-download")
	}
	// The same issuance on the next heartbeat: no new download.
	agent.maybeStageUpdate(directive)
	time.Sleep(150 * time.Millisecond)
	if got := downloads.Load(); got != 1 {
		t.Fatalf("downloads = %d, want exactly 1 for a checksum-mismatched issuance", got)
	}
}

// Round 22: already-on is neutral and leaves no stale status in
// later heartbeats, and directive validation (version, checksum
// shape, URL) runs before the already-on shortcut so a malformed
// directive is not masked as a neutral success.
func TestAlreadyOnStatusClearedAndValidationOrderRound22(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("x"))
	}))
	defer srv.Close()
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.30" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = srv.URL + "/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()

	agent := newAgent(labConfig(t, nil), newCentralClient(""))
	official := srv.URL + "/releases/download/v1.0.30/rmd-panel-linux-" + runtime.GOARCH
	good := strings.Repeat("b", 64)

	// Validation order: already-on version + malformed checksum
	// is a malformed directive, not already-on success.
	if _, err := agent.stageUpdate(context.Background(), &UpdateDirective{
		Version: "1.0.30", URL: official, SHA256: "zz",
	}); err == nil || !strings.Contains(err.Error(), "sha256 malformed") {
		t.Fatalf("already-on + malformed sha err = %v, want sha256 malformed", err)
	}
	// Version is parsed before the URL is bound to it.
	if _, err := agent.stageUpdate(context.Background(), &UpdateDirective{
		Version: "banana", URL: official, SHA256: good,
	}); err == nil || !strings.Contains(err.Error(), "is not a release version") {
		t.Fatalf("banana version err = %v, want not-a-release-version", err)
	}

	// A valid already-on directive clears any stale status and
	// is not re-run on the next heartbeat.
	agent.mu.Lock()
	agent.updateStatus = "failed: stale note from an older directive"
	agent.mu.Unlock()
	directive := &UpdateDirective{
		Version: "1.0.30", URL: official, SHA256: good, IssuedAt: 3,
	}
	agent.maybeStageUpdate(directive)
	deadline := time.Now().Add(10 * time.Second)
	for {
		agent.mu.Lock()
		status, key := agent.updateStatus, agent.updateKey
		agent.mu.Unlock()
		if status == "" && key != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("already-on left status=%q key=%q, want cleared status, kept key", status, key)
		}
		time.Sleep(10 * time.Millisecond)
	}
	agent.maybeStageUpdate(directive)
	agent.mu.Lock()
	status := agent.updateStatus
	agent.mu.Unlock()
	if status != "" {
		t.Fatalf("repeat already-on directive set status %q, want still cleared", status)
	}
}
