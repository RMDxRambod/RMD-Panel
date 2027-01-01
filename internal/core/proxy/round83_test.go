package proxy

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 83: an established relay whose tenant was deleted
// and recreated under the same id kept validating against
// (and metering into) the dead incarnation's access/meter.
// The sweep now adopts the fresh route's pair.

type round83Access struct {
	client  *database.Client
	allowed bool
	quota   bool
	traffic uint64
}

func (a *round83Access) IsIPAllowed(string) (*database.Client, bool) {
	return a.client, a.allowed
}
func (a *round83Access) IsAllowAll() bool { return false }
func (a *round83Access) AddTraffic(_ string, n uint64) {
	a.traffic += n
}
func (a *round83Access) QuotaExceeded(*database.Client) bool { return a.quota }

type round83Router struct{ route *Route }

func (r round83Router) Route(string, string, bool, int) (*Route, bool) {
	return r.route, r.route != nil
}

func TestRound83RelayAdoptsRecreatedTenant(t *testing.T) {
	client := &database.Client{ID: "c1", Enabled: true}
	// Dead incarnation: would refuse and has spent quota.
	oldAccess := &round83Access{client: client, allowed: false, quota: true}
	// Recreated tenant: same account id, allowed, quota free.
	newAccess := &round83Access{client: client, allowed: true}
	var newTraffic uint64
	e := &relayEntry{
		tenantKey: "t1", clientIP: "203.0.113.5",
		hostname: "game.example.net", clientID: "c1",
		access: oldAccess, meter: oldAccess,
	}
	s := &Server{router: round83Router{route: &Route{
		TenantID:  "t1",
		Access:    newAccess,
		OnTraffic: func(n uint64) { newTraffic += n },
		ClientDomainAllowed: func(*database.Client, string) bool {
			return true
		},
	}}}
	if !s.stillAllowed(e) {
		t.Fatal("relay severed by the dead tenant's access table")
	}
	access, meter, onTraffic := e.meteringState()
	if access != AccessValidator(newAccess) ||
		meter != TrafficMeter(newAccess) || onTraffic == nil {
		t.Fatal("entry did not adopt the recreated tenant's access/meter")
	}
	// Metering follows the new incarnation.
	meter.AddTraffic("c1", 100)
	onTraffic(100)
	if newAccess.traffic != 100 || newTraffic != 100 ||
		oldAccess.traffic != 0 {
		t.Fatalf("traffic metered to wrong tenant: new=%d cb=%d old=%d",
			newAccess.traffic, newTraffic, oldAccess.traffic)
	}
	// The new tenant's quota now governs: spent quota severs.
	newAccess.quota = true
	if s.stillAllowed(e) {
		t.Fatal("recreated tenant's spent quota did not sever relay")
	}
	// And its access table revoking the IP severs too.
	newAccess.quota = false
	newAccess.allowed = false
	if s.stillAllowed(e) {
		t.Fatal("recreated tenant's revocation did not sever relay")
	}
}
