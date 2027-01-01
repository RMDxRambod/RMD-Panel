package nodeagent

import "testing"

// Round 52: revalidating an established relay must not consume
// the pre-route budget -- a flood draining it severs healthy
// game relays otherwise.
func TestRound52RevalidateSkipsPreRouteBudget(t *testing.T) {
	a := &Agent{}
	a.table.Store(&routingTable{
		tenants: map[string]*tenantRuntime{},
	})
	limiter := newGlobalRateLimiter(0, 0)
	// Round 86: unregistered source -> unknown bucket.
	a.preRouteUnknownLimiter.Store(limiter)
	if _, ok := a.Route("203.0.113.7", "example.com", true, 443); ok {
		t.Fatal("drained budget must refuse new route")
	}
	dropped := a.droppedPreRoute.Load()
	if dropped == 0 {
		t.Fatal("new route must consume/refuse on the budget")
	}
	// Unknown tenant still refuses, but without touching the
	// budget: the sever sweep must not read a flood as revoke.
	if _, ok := a.RevalidateRoute("203.0.113.7", "example.com", true, 443); ok {
		t.Fatal("unknown tenant must not revalidate ok")
	}
	if got := a.droppedPreRoute.Load(); got != dropped {
		t.Fatalf("revalidate consumed pre-route budget: %d -> %d", dropped, got)
	}
}
