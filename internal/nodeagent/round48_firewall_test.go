package nodeagent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Round 48: the relay ports (TCP 80/443 always, game relay
// 5222/5223/2099/8393 when enabled) are opened in the host
// firewall with the same safety rules as plain/DoT/DoH:
// --disable-extra-ports opens only 53/80/443, a port another
// service provably owns is skipped and named (never opened
// for that service), and a pre-relay persisted OK reads
// stale so the helper re-runs after the upgrade.

func round48RelayConfig(t *testing.T) *InstanceConfig {
	t.Helper()
	cfg := firewallTestConfig(t)
	cfg.HTTPPort, cfg.HTTPSPort = 80, 443
	cfg.GameChatXMPPPort, cfg.GameChatTLSPort = 5222, 5223
	cfg.RiotRTMPort, cfg.RiotPatcherPort = 2099, 8393
	return cfg
}

func TestRound48FirewallOpensRelayPorts(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true, "iptables": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := round48RelayConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"ufw allow 53/udp", "ufw allow 53/tcp",
		"ufw allow 80/tcp", "ufw allow 443/tcp",
		"ufw allow 5222/tcp", "ufw allow 5223/tcp",
		"ufw allow 2099/tcp", "ufw allow 8393/tcp",
		"ufw allow 853/tcp", "ufw allow 8443/tcp",
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 443",
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 5222",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in calls:\n%s", want, joined)
		}
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !st.PlainOK || !st.RelayOK {
		t.Fatalf("status not ok/plain/relay: %+v", st)
	}
	if len(st.RelayPorts) != 10 {
		t.Fatalf("relay ports = %v, want 10 (incl. PlayStation 3478-3480/8080)", st.RelayPorts)
	}
}

func TestRound48FirewallDisableExtraOpensOnlyCore(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := round48RelayConfig(t)
	cfg.TransportsDisabled = true
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"ufw allow 53/udp", "ufw allow 53/tcp",
		"ufw allow 80/tcp", "ufw allow 443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing core rule %q:\n%s", want, joined)
		}
	}
	for _, banned := range []string{
		"853", "8443", "5222", "5223", "2099", "8393",
	} {
		if strings.Contains(joined, banned) {
			t.Fatalf("extra port %s touched under --disable-extra-ports:\n%s",
				banned, joined)
		}
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !st.RelayOK || len(st.RelayPorts) != 2 {
		t.Fatalf("disable-extra status wrong: %+v", st)
	}
}

func TestRound48FirewallGamePortOffNotOpened(t *testing.T) {
	// A game port switched off with -1 normalises to 0 and
	// must never be opened, while the rest still are.
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := round48RelayConfig(t)
	cfg.GameChatXMPPPort = 0
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	if strings.Contains(joined, "5222") {
		t.Fatalf("disabled game port opened:\n%s", joined)
	}
	if !strings.Contains(joined, "ufw allow 5223/tcp") {
		t.Fatalf("enabled game port missing:\n%s", joined)
	}
}

func TestRound48FirewallForeignRelayOwnerSkipped(t *testing.T) {
	// nginx owns 443 on the bind IP: the rule is skipped
	// (never opened for nginx), the owner is named, overall
	// is not OK, but plain DNS still reads OK.
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := round48RelayConfig(t)
	cfg.BindIP = "203.0.113.7"
	e := firewallTestEnsurer(f)
	e.portOwner = func(_ context.Context, proto string, port int, _ string) (string, bool) {
		if proto == "tcp" && port == 443 {
			return "nginx", true
		}
		if proto == "tcp" && port == 80 {
			return "rmd-node", true // our own listener: fine
		}
		return "", false
	}
	err := e.ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "nginx") ||
		!strings.Contains(err.Error(), "443") {
		t.Fatalf("foreign relay owner not reported: %v", err)
	}
	joined := strings.Join(f.calls, "\n")
	if strings.Contains(joined, "allow 443/tcp") {
		t.Fatalf("foreign-owned 443 opened for nginx:\n%s", joined)
	}
	for _, want := range []string{"ufw allow 80/tcp", "ufw allow 53/udp"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	st := cfg.loadFirewallStatus()
	if st.OK || st.RelayOK || !st.PlainOK {
		t.Fatalf("verdicts wrong (want ok=false relay=false plain=true): %+v", st)
	}
	if !strings.Contains(st.RelayError, "nginx") {
		t.Fatalf("relay error does not name owner: %+v", st)
	}
}

func TestRound48FirewallPreRelayStatusStale(t *testing.T) {
	// A status persisted before relay rules existed (fresh,
	// plain+DoT/DoH OK, no relay fields) must read stale so
	// the root helper re-runs and opens the relay ports.
	cfg := round48RelayConfig(t)
	old := firewallStatus{
		OK: true, Ports: []int{853, 8443},
		PlainOK: true, PlainPort: 53,
		CheckedAt: time.Now().Unix(),
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.firewallStatusPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	st := cfg.loadFirewallStatus()
	if st.OK || !st.Stale || st.RelayOK {
		t.Fatalf("pre-relay status must read stale: %+v", st)
	}
	if !strings.Contains(st.Error, "relay") {
		t.Fatalf("stale reason must name relay: %q", st.Error)
	}
}
