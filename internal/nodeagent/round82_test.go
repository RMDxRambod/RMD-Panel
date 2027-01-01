package nodeagent

// Round 82: a node-portal IP registration must not silently
// revert. The panel refuses the node's IP report while its
// applied config version is stale (and the report can also
// miss a heartbeat whose usage window has not reached the
// account), so the next snapshot still carries the old
// address list; syncClients used to overwrite the confirmed
// registration with it and DNS refused the buyer who had
// just been told registration succeeded. Pending portal
// registrations are now re-applied over snapshots until the
// panel echoes them or they expire.

import (
	"slices"
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

func round82Client(id, ip string, maxClients int) RemoteClient {
	return RemoteClient{
		ID: id, AllowedIPs: []string{ip}, MaxClients: maxClients,
		ProfilePlan: "gaming", Enabled: boolPtr(true),
		Token: "tok-" + id, RegisterSecret: "sec-" + id,
	}
}

func round82Tenant(t *testing.T, clients []RemoteClient) (*tenantRuntime, *upstream.UpstreamPool, RemoteTenant) {
	t.Helper()
	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	remote := RemoteTenant{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		Clients: clients,
	}
	tn, err := newTenantRuntime(cfg, shared, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.close)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	return tn, shared, remote
}

// round82Register binds ip through the same service call
// the node portal makes, then notes it like the portal does.
func round82Register(t *testing.T, tn *tenantRuntime, id, ip string) {
	t.Helper()
	client, _, err := tn.clients.RegisterIP("tok-"+id, "sec-"+id, ip)
	if err != nil {
		t.Fatalf("register %s for %s: %v", ip, id, err)
	}
	tn.noteRegisteredIP(client)
}

func round82StoredIPs(t *testing.T, tn *tenantRuntime, id string) []string {
	t.Helper()
	client, err := tn.clients.GetClient(id)
	if err != nil {
		t.Fatal(err)
	}
	return client.AllowedIPs
}

func round82Pending(t *testing.T, tn *tenantRuntime, id string) bool {
	t.Helper()
	tn.portalIPMu.Lock()
	defer tn.portalIPMu.Unlock()
	_, ok := tn.pendingPortalIPs[id]
	return ok
}

// The reported scenario: config bumped on the panel, node
// has not applied it, buyer registers on the node portal,
// the heartbeat's IP report is refused as stale and the
// snapshot that comes back still lists the old address.
func TestRound82PendingPortalIPSurvivesStaleSnapshot(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
	})
	round82Register(t, tn, "c1", "203.0.113.9")
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Fatalf("after register stored = %v, want [203.0.113.9]", got)
	}

	// Stale snapshot: old address, unrelated change that
	// bumped the panel's config version.
	stale := remote
	stale.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 1)}
	stale.Clients[0].Name = "renamed"
	if err := tn.applyRemote(shared, stale); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Fatalf("stale snapshot reverted registration: stored = %v", got)
	}
	if c := tn.registeredClient("203.0.113.9"); c == nil || c.ID != "c1" {
		t.Fatalf("routing lost the registered IP: %+v", c)
	}
	if c := tn.registeredClient("203.0.113.1"); c != nil {
		t.Fatalf("old IP still routed after registration: %+v", c)
	}
	// The next heartbeat's usage report must carry the
	// registered address, or the panel can never accept it
	// (the usage_truncated variant of the same bug).
	usage := tn.usage()
	if len(usage.ClientUsage) != 1 ||
		!slices.Equal(usage.ClientUsage[0].AllowedIPs, []string{"203.0.113.9"}) {
		t.Fatalf("usage report = %+v, want allowed_ips [203.0.113.9]", usage.ClientUsage)
	}
	if !round82Pending(t, tn, "c1") {
		t.Fatal("pending cleared before the panel echoed the registration")
	}

	// A second stale snapshot (another bump before the
	// report landed) still must not revert it.
	stale.Clients[0].Name = "renamed again"
	if err := tn.applyRemote(shared, stale); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Fatalf("second stale snapshot reverted registration: stored = %v", got)
	}

	// The panel accepts the report and echoes the address:
	// pending clears, and from then on the panel's list is
	// authoritative again.
	echo := remote
	echo.Clients = []RemoteClient{round82Client("c1", "203.0.113.9", 1)}
	if err := tn.applyRemote(shared, echo); err != nil {
		t.Fatal(err)
	}
	if round82Pending(t, tn, "c1") {
		t.Fatal("pending not cleared after panel echo")
	}
	moved := remote
	moved.Clients = []RemoteClient{round82Client("c1", "203.0.113.10", 1)}
	if err := tn.applyRemote(shared, moved); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.10"}) {
		t.Fatalf("panel list not authoritative after echo: stored = %v", got)
	}
}

// Echo detection is order-insensitive, and the full
// registered list (not just the newest address) is what
// survives a stale snapshot.
func TestRound82PendingEchoOrderInsensitive(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 2),
	})
	round82Register(t, tn, "c1", "203.0.113.8")
	round82Register(t, tn, "c1", "203.0.113.9")
	// Cap 2: the second bind evicted .1, list is [.8 .9].
	stale := remote
	stale.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 2)}
	if err := tn.applyRemote(shared, stale); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.8", "203.0.113.9"}) {
		t.Fatalf("stale snapshot stored = %v, want [203.0.113.8 203.0.113.9]", got)
	}
	echo := remote
	c := round82Client("c1", "203.0.113.9", 2)
	c.AllowedIPs = []string{"203.0.113.9", "203.0.113.8"}
	echo.Clients = []RemoteClient{c}
	if err := tn.applyRemote(shared, echo); err != nil {
		t.Fatal(err)
	}
	if round82Pending(t, tn, "c1") {
		t.Fatal("pending not cleared by reordered echo")
	}
}

// After the TTL the snapshot wins again: defence is
// minutes, never indefinite.
func TestRound82PendingPortalIPExpires(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
	})
	round82Register(t, tn, "c1", "203.0.113.9")
	tn.portalIPMu.Lock()
	p := tn.pendingPortalIPs["c1"]
	p.deadline = time.Now().Add(-time.Second)
	tn.pendingPortalIPs["c1"] = p
	tn.portalIPMu.Unlock()

	stale := remote
	stale.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 1)}
	if err := tn.applyRemote(shared, stale); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.1"}) {
		t.Fatalf("expired pending still defended: stored = %v", got)
	}
	if round82Pending(t, tn, "c1") {
		t.Fatal("expired pending not pruned")
	}
}

// If the panel has given the pending address to another
// live account, the pending bind yields instead of fencing
// both accounts off as ambiguous.
func TestRound82PendingYieldsToOtherLiveClaim(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
		round82Client("c2", "203.0.113.2", 1),
	})
	round82Register(t, tn, "c1", "203.0.113.9")

	snap := remote
	snap.Clients = []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
		round82Client("c2", "203.0.113.9", 1),
	}
	if err := tn.applyRemote(shared, snap); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.1"}) {
		t.Fatalf("c1 stored = %v, want snapshot [203.0.113.1]", got)
	}
	if c := tn.registeredClient("203.0.113.9"); c == nil || c.ID != "c2" {
		t.Fatalf("claimed IP routed to %+v, want c2", c)
	}
	if round82Pending(t, tn, "c1") {
		t.Fatal("pending kept after yielding to another live claim")
	}
}

// A snapshot disabling the account drops the pending bind:
// it must not be reported back onto a suspended account or
// resurrect when the account is re-enabled.
func TestRound82PendingDroppedOnDisable(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
	})
	round82Register(t, tn, "c1", "203.0.113.9")

	disabled := remote
	c := round82Client("c1", "203.0.113.1", 1)
	c.Enabled = boolPtr(false)
	disabled.Clients = []RemoteClient{c}
	if err := tn.applyRemote(shared, disabled); err != nil {
		t.Fatal(err)
	}
	if round82Pending(t, tn, "c1") {
		t.Fatal("pending kept for a disabled account")
	}
	enabled := remote
	enabled.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 1)}
	if err := tn.applyRemote(shared, enabled); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.1"}) {
		t.Fatalf("pending resurrected after re-enable: stored = %v", got)
	}
}

// A cap lowered on the panel after registration trims the
// defended list to the newest addresses within the cap.
func TestRound82PendingTrimmedToSnapshotCap(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 2),
	})
	round82Register(t, tn, "c1", "203.0.113.8")
	round82Register(t, tn, "c1", "203.0.113.9")

	snap := remote
	snap.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 1)}
	if err := tn.applyRemote(shared, snap); err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Fatalf("stored = %v, want newest within lowered cap [203.0.113.9]", got)
	}
}

// The pending map is bounded: over the cap the oldest
// entry is evicted, never unbounded growth.
func TestRound82PendingBounded(t *testing.T) {
	old := maxPendingPortalIPs
	maxPendingPortalIPs = 3
	defer func() { maxPendingPortalIPs = old }()

	tn, _, _ := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
	})
	now := time.Now()
	for i, id := range []string{"x1", "x2", "x3"} {
		tn.noteRegisteredIP(&database.Client{
			ID: id, Enabled: true,
			AllowedIPs: []string{"203.0.113.5" + string(rune('0'+i))},
		})
		tn.portalIPMu.Lock()
		p := tn.pendingPortalIPs[id]
		p.deadline = now.Add(time.Duration(i+1) * time.Minute)
		tn.pendingPortalIPs[id] = p
		tn.portalIPMu.Unlock()
	}
	tn.noteRegisteredIP(&database.Client{
		ID: "x4", Enabled: true, AllowedIPs: []string{"203.0.113.54"},
	})
	tn.portalIPMu.Lock()
	defer tn.portalIPMu.Unlock()
	if len(tn.pendingPortalIPs) != 3 {
		t.Fatalf("pending len = %d, want cap 3", len(tn.pendingPortalIPs))
	}
	if _, ok := tn.pendingPortalIPs["x1"]; ok {
		t.Fatal("oldest pending entry was not evicted")
	}
	if _, ok := tn.pendingPortalIPs["x4"]; !ok {
		t.Fatal("newest pending entry missing")
	}
}

// A registration landing while a snapshot apply is in
// flight is serialised against syncClients: the apply
// cannot commit a batch built before the bind over it.
func TestRound82RegistrationDuringApplyNotOverwritten(t *testing.T) {
	tn, shared, remote := round82Tenant(t, []RemoteClient{
		round82Client("c1", "203.0.113.1", 1),
	})
	stale := remote
	stale.Clients = []RemoteClient{round82Client("c1", "203.0.113.1", 1)}
	stale.Clients[0].Name = "renamed"

	unlock := tn.beginPortalIPRegistration()
	done := make(chan error, 1)
	go func() { done <- tn.applyRemote(shared, stale) }()
	// The apply must wait inside syncClients while the
	// registration lock is held.
	select {
	case err := <-done:
		unlock()
		t.Fatalf("apply finished while registration lock held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	client, _, err := tn.clients.RegisterIP("tok-c1", "sec-c1", "203.0.113.9")
	if err != nil {
		unlock()
		t.Fatal(err)
	}
	tn.noteRegisteredIPLocked(client)
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := round82StoredIPs(t, tn, "c1"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Fatalf("apply overwrote concurrent registration: stored = %v", got)
	}
	if c := tn.registeredClient("203.0.113.9"); c == nil || c.ID != "c1" {
		t.Fatalf("routing lost concurrently registered IP: %+v", c)
	}
}
