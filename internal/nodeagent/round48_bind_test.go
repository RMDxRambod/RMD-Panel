package nodeagent

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Round 48: a bind conflict (another service on the HTTP
// relay port) must not kill the daemon. It joins, heartbeats
// degraded with the bind error, and recovers serving once
// the port frees. A second daemon on the same data dir is
// refused by the daemon lock.
func TestRound48BindConflictDegradedHeartbeat(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1",
		"credential": "gw-credential",
		"config":     gatewayConfigV1(),
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()

	cfg := labConfig(t, nil)
	occupier, err := net.Listen("tcp",
		fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort))
	if err != nil {
		t.Fatal(err)
	}
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, "join-code-xyz") }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("Run did not stop")
		}
	}()

	// Heartbeat must arrive degraded, not serving, naming
	// the bind failure.
	deadline := time.Now().Add(15 * time.Second)
	var degraded *HeartbeatRequest
	for time.Now().Before(deadline) {
		central.mu.Lock()
		for i := range central.hbReqs {
			if central.hbReqs[i].State == "degraded" {
				req := central.hbReqs[i]
				degraded = &req
			}
		}
		central.mu.Unlock()
		if degraded != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if degraded == nil {
		t.Fatal("no degraded heartbeat under bind conflict")
	}
	if degraded.Serving {
		t.Fatalf("degraded heartbeat claims serving: %+v", degraded)
	}
	if !strings.Contains(degraded.Health.LastError, "bind") &&
		!strings.Contains(degraded.Health.LastError, "address already in use") {
		t.Fatalf("degraded heartbeat does not name bind error: %q",
			degraded.Health.LastError)
	}

	// A second daemon on the same data dir is refused.
	second := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if _, err := second.acquireDaemonLock(); err == nil {
		t.Fatal("second daemon lock acquired while first daemon runs")
	}

	// Port frees: reconcile recovers serving and clears the
	// stale bind error.
	_ = occupier.Close()
	agent.reconcileTick()
	agent.mu.Lock()
	serving, bindErr := agent.serving, agent.bindErr
	agent.mu.Unlock()
	if !serving || bindErr != "" {
		t.Fatalf("after port freed: serving=%v bindErr=%q", serving, bindErr)
	}
}
