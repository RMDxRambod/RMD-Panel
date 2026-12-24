package nodeagent

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"whiteprivatedns/internal/core/upstream"
)

// Host-panel parity: per-user custom_policies (subset, explicit
// none sentinel) and the download flag survive normalize + tenant
// sync instead of being stripped as a locked category.
func TestRemoteCustomPoliciesAndDownloads(t *testing.T) {
	open := &RemoteConfig{ConfigVersion: 1, Tenants: []RemoteTenant{{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{
			{ID: "c1", AllowedIPs: []string{"203.0.113.1"},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
				CustomPolicies:  []string{"enable_riot", "enable_discord"},
				DownloadEnabled: boolPtr(true)},
			{ID: "c2", AllowedIPs: []string{"203.0.113.2"},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
				CustomPolicies:  []string{"enable_none"},
				DownloadEnabled: boolPtr(false)},
		},
	}}}
	norm, err := open.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	clients := norm.tenants[0].Clients
	if !slices.Contains(clients[0].CustomPolicies, "enable_riot") ||
		!slices.Contains(clients[0].CustomPolicies, "enable_downloads") ||
		slices.Contains(clients[0].CustomPolicies, "enable_discord") {
		t.Fatalf("open client policies = %v", clients[0].CustomPolicies)
	}
	if !slices.Equal(clients[1].CustomPolicies, []string{"enable_none"}) {
		t.Fatalf("none client policies = %v", clients[1].CustomPolicies)
	}

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	remote := norm.tenants[0]
	tn, err := newTenantRuntime(cfg, shared, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.close)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	stored, err := tn.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(stored.CustomPolicies, "enable_downloads") {
		t.Fatalf("stored policies lost downloads: %v",
			stored.CustomPolicies)
	}
	// Closing downloads removes the policy on the next snapshot.
	remote.Clients[0].DownloadEnabled = boolPtr(false)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	stored, err = tn.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(stored.CustomPolicies, "enable_downloads") {
		t.Fatalf("closed downloads kept policy: %v",
			stored.CustomPolicies)
	}
}

// The panel cache-flush command (cache_flush_seq) empties only the
// commanding panel's tenant caches, once per sequence advance.
func TestCacheFlushSeqCommand(t *testing.T) {
	bad := &RemoteConfig{ConfigVersion: 1, CacheFlushSeq: -1,
		Tenants: []RemoteTenant{{TenantID: "t1",
			AllowedPlans: []string{"gaming"}}}}
	if _, err := bad.normalize("t1", ModeGateway); err == nil {
		t.Fatal("negative cache_flush_seq accepted")
	}

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	remote := RemoteTenant{TenantID: "t1",
		AllowedPlans: []string{"gaming"}}
	tn, err := newTenantRuntime(cfg, shared, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.close)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	put := func() {
		q := dns.Question{Name: "flush.example.", Qtype: dns.TypeA,
			Qclass: dns.ClassINET}
		msg := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true},
			Question: []dns.Question{q},
			Answer: []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA,
					Class: dns.ClassINET, Ttl: 300},
				A: net.ParseIP("198.51.100.7")}}}
		tn.cache.Put(q, msg)
		if items, _, _ := tn.cache.GetStats(); items != 1 {
			t.Fatalf("cache items = %d, want 1", items)
		}
	}
	agent := &Agent{tenants: map[string]*tenantRuntime{"t1": tn}}
	conn := &panelConnection{tenantKeys: []string{"t1"}}
	put()
	agent.flushCachesLockedFor(conn, 0) // no command yet
	if items, _, _ := tn.cache.GetStats(); items != 1 {
		t.Fatal("seq 0 flushed the cache")
	}
	agent.flushCachesLockedFor(conn, 3)
	if items, _, _ := tn.cache.GetStats(); items != 0 {
		t.Fatalf("cache items after flush = %d", items)
	}
	put()
	agent.flushCachesLockedFor(conn, 3) // same seq: no re-flush
	if items, _, _ := tn.cache.GetStats(); items != 1 {
		t.Fatal("same seq flushed again")
	}
	agent.flushCachesLockedFor(conn, 4)
	if items, _, _ := tn.cache.GetStats(); items != 0 {
		t.Fatal("advanced seq did not flush")
	}
}
