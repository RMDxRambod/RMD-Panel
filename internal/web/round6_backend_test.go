package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 6 bug 4: config hash ignores volatile traffic counters,
// changes on real content.
func TestRound6GatewayConfigHashVolatile(t *testing.T) {
	mk := func(traffic int64, enabled bool) map[string]any {
		return map[string]any{"tenants": []map[string]any{
			{"tenant_id": "t1", "clients": []map[string]any{
				{"id": "c1", "traffic_used_bytes": traffic, "enabled": enabled},
			}},
		}}
	}
	if gatewayConfigHash(mk(100, true)) != gatewayConfigHash(mk(999999, true)) {
		t.Fatal("traffic counter changed the hash")
	}
	if gatewayConfigHash(mk(100, true)) == gatewayConfigHash(mk(100, false)) {
		t.Fatal("enabled flip did not change the hash")
	}
}

// Round 6 bug 4: volatile heartbeat telemetry is not material.
func TestRound6GatewayReportMaterialChange(t *testing.T) {
	before := &database.Gateway{ID: "g", LastReportedStatus: "serving", LastHeartbeatAt: 100}
	after := *before
	after.LastHeartbeatAt = 130
	after.CPUPercent = 55
	after.StatsJSON = "{}"
	if gatewayReportMaterialChange(before, &after) {
		t.Fatal("volatile telemetry counted as material")
	}
	after.LastReportedStatus = "degraded"
	if !gatewayReportMaterialChange(before, &after) {
		t.Fatal("status change not material")
	}
}

// Round 6 bug 8: KDF queue is bounded and nil-gate safe.
func TestRound6AcquireKDFBounded(t *testing.T) {
	ws := &WebServer{}
	release, ok := ws.acquireKDF(context.Background())
	if !ok {
		t.Fatal("nil gate did not initialise")
	}
	// Fill the gate, then a cancelled context must refuse fast.
	var releases []func()
	releases = append(releases, release)
	for {
		r, ok := ws.acquireKDF(context.Background())
		if !ok {
			break
		}
		releases = append(releases, r)
		if len(releases) > 8 {
			break
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, ok := ws.acquireKDF(ctx); ok {
		t.Fatal("full gate accepted")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancelled acquire blocked")
	}
	for _, r := range releases {
		r()
	}
}

// Round 6 bugs 5+13: broadcast enqueues only; server status lines
// carry name + online/offline only.
func TestRound6BroadcastEnqueueAndServerStatus(t *testing.T) {
	ws := &WebServer{}
	rt := &salesBotRuntime{ws: ws, state: &salesBotState{}, now: time.Now().Unix()}
	if !rt.enqueueBroadcast(42, "hello") {
		t.Fatal("enqueue refused")
	}
	if len(rt.state.BroadcastQueue) != 1 || rt.state.BroadcastQueue[0].ID == "" {
		t.Fatalf("queue: %+v", rt.state.BroadcastQueue)
	}
	if lines := ws.serverStatusLines(""); lines != nil {
		t.Fatalf("no-db status lines: %v", lines)
	}
	// Menu wiring: servers item exists in default order + button.
	found := false
	for _, k := range defaultMenuOrder {
		if k == "servers" {
			found = true
		}
	}
	if !found {
		t.Fatal("servers missing from defaultMenuOrder")
	}
	btn, ok := rt.menuItemButton("servers", "fa", 1)
	if !ok || !strings.Contains(btn["text"].(string), "وضعیت سرورها") {
		t.Fatalf("servers button: %v %v", btn, ok)
	}
	if btn["callback_data"] != "menu:servers" {
		t.Fatalf("callback: %v", btn)
	}
}
