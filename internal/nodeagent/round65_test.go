package nodeagent

import (
	"testing"
	"time"
)

// Round 65: an expired-but-enabled holder in snapshot
// normalisation must not claim the shared CGNAT address and
// drop it from the live account behind it.
func TestRound65ExpiredHolderDoesNotStarveLiveClient(t *testing.T) {
	past := FlexUnix(time.Now().Add(-time.Hour).Unix())
	enabled := true
	rc := &RemoteConfig{Tenants: []RemoteTenant{{
		TenantID: "t1",
		Clients: []RemoteClient{
			{ID: "dead", Enabled: &enabled, ExpiresAt: past,
				AllowedIPs: []string{"203.0.113.7"}},
			{ID: "live", Enabled: &enabled,
				AllowedIPs: []string{"203.0.113.7"}},
		},
	}}}
	out, err := rc.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	clients := out.tenants[0].Clients
	if len(clients[1].AllowedIPs) != 1 ||
		clients[1].AllowedIPs[0] != "203.0.113.7" {
		t.Fatalf("live client IPs = %v, want the shared address kept",
			clients[1].AllowedIPs)
	}
}
