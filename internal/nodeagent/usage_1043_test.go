package nodeagent

import (
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
)

// 1.0.43 regression: applying a fresh config snapshot must not rewind
// a client's local cumulative usage to the panel's stale snapshot
// value. The panel only knows the total from the last heartbeat;
// bytes relayed since then live only on the node. The old overwrite
// discarded them on every config apply, so panel usage could stall
// or stay 0 B while the subscriber was actively relaying.
func TestConfigApplyDoesNotRewindClientUsage(t *testing.T) {
	cfg := labConfig(t, nil)
	pool := upstream.NewUpstreamPool(cfg.Upstreams, time.Second, true, "")
	used := uint64(0)
	remote := RemoteTenant{
		TenantID: "turkey", Name: "ترکیه", Enabled: boolPtr(true),
		AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{
			ID: "c1", Name: "کاربر", AllowedIPs: []string{"198.51.100.7"},
			ProfilePlan: "gaming", Enabled: boolPtr(true),
			TrafficUsedBytes: &used,
		}},
	}
	tn, err := newTenantRuntime(cfg, pool, remote)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.close()
	if err := tn.applyRemote(pool, remote); err != nil {
		t.Fatal(err)
	}

	// Relay meters 5 MiB for the client (the SNI report path).
	tn.clients.AddTraffic("c1", 5<<20)
	if err := tn.clients.FlushTraffic(); err != nil {
		t.Fatal(err)
	}

	// Panel pushes a new config (e.g. after an admin edit) still
	// carrying the stale snapshot usage of 0.
	if err := tn.applyRemote(pool, remote); err != nil {
		t.Fatal(err)
	}

	u := tn.usage()
	if len(u.ClientUsage) != 1 || u.ClientUsage[0].TrafficUsedBytes != 5<<20 {
		t.Fatalf("client usage after config apply = %+v, want %d", u.ClientUsage, 5<<20)
	}

	// A manual reset from the panel still zeroes the counter.
	remote.Clients[0].TrafficResetAt = FlexUnix(time.Now().Unix() + 60)
	if err := tn.applyRemote(pool, remote); err != nil {
		t.Fatal(err)
	}
	u = tn.usage()
	if len(u.ClientUsage) != 1 || u.ClientUsage[0].TrafficUsedBytes != 0 {
		t.Fatalf("client usage after manual reset = %+v, want 0", u.ClientUsage)
	}
}
