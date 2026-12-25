package nodeagent

import (
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
)

// Panel-sent upstreams are validated (public IP, port 53) and applied
// per tenant with its own pool, so panels sharing one node cannot
// move each other's traffic.
func TestRemoteUpstreamsValidationAndPerTenantPool(t *testing.T) {
	bad := &RemoteConfig{ConfigVersion: 1, Tenants: []RemoteTenant{{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		Upstreams: []string{"192.168.1.1:53"},
	}}}
	if _, err := bad.normalize("t1", ModeGateway); err == nil ||
		!strings.Contains(err.Error(), "public IP") {
		t.Fatalf("private upstream error = %v", err)
	}
	bad.Tenants[0].Upstreams = []string{"1.1.1.1:5353"}
	if _, err := bad.normalize("t1", ModeGateway); err == nil ||
		!strings.Contains(err.Error(), "port 53") {
		t.Fatalf("non-53 upstream error = %v", err)
	}

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	mkTenant := func(id string, upstreams []string) *tenantRuntime {
		remote := RemoteTenant{
			TenantID: id, AllowedPlans: []string{"gaming"},
			Upstreams: upstreams,
			Clients: []RemoteClient{{
				ID: "c1", AllowedIPs: []string{"203.0.113.1"},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
			}},
		}
		tn, err := newTenantRuntime(cfg, shared, remote)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tn.close)
		if err := tn.applyRemote(shared, remote); err != nil {
			t.Fatal(err)
		}
		return tn
	}
	alpha := mkTenant("alpha", []string{"1.1.1.1:53"})
	beta := mkTenant("beta", []string{"8.8.8.8:53"})
	gamma := mkTenant("gamma", nil)
	if alpha.currentPool() == shared || beta.currentPool() == shared {
		t.Fatal("panel upstreams must not reuse the shared pool")
	}
	if alpha.currentPool() == beta.currentPool() {
		t.Fatal("tenants with different upstreams share a pool")
	}
	if gamma.currentPool() != shared {
		t.Fatal("tenant without upstreams must keep the shared pool")
	}
	// Re-applying the same list keeps the same pool; clearing the
	// list returns to the shared pool.
	poolBefore := alpha.currentPool()
	remote := alpha.remoteSnapshot()
	if err := alpha.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	if alpha.currentPool() != poolBefore {
		t.Fatal("same upstream list recreated the pool")
	}
	remote.Upstreams = nil
	if err := alpha.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	if alpha.currentPool() != shared {
		t.Fatal("cleared upstreams must return to the shared pool")
	}
}

// A panel manual usage reset (traffic_reset_at) zeroes the local
// cumulative counter once, syncs the note, and is a no-op when the
// same snapshot is re-applied.
func TestRemoteManualTrafficResetAndNote(t *testing.T) {
	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	used := uint64(12345)
	remote := RemoteTenant{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{
			ID: "c1", AllowedIPs: []string{"203.0.113.1"},
			ProfilePlan: "gaming", Enabled: boolPtr(true),
			TrafficUsedBytes: &used, Note: "vip",
			TrafficResetCycle: "weekly",
		}},
	}
	tn, err := newTenantRuntime(cfg, shared, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.close)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	client, err := tn.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if client.TrafficUsedBytes != 12345 || client.Note != "vip" ||
		client.TrafficResetCycle != "weekly" {
		t.Fatalf("synced client = %+v", client)
	}
	// Manual reset from the panel.
	remote.Clients[0].TrafficUsedBytes = nil
	remote.Clients[0].TrafficResetAt = FlexUnix(time.Now().Unix())
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	client, err = tn.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if client.TrafficUsedBytes != 0 ||
		client.TrafficManualResetAt == 0 {
		t.Fatalf("after reset = %+v", client)
	}
	// Usage accrues again; re-applying the same reset must not
	// zero it a second time.
	tn.clients.AddTraffic("c1", 777)
	if err := tn.clients.FlushTraffic(); err != nil {
		t.Fatal(err)
	}
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	client, err = tn.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if client.TrafficUsedBytes != 777 {
		t.Fatalf("re-applied reset zeroed usage again: %d",
			client.TrafficUsedBytes)
	}
}
