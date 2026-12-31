package nodeagent

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Round 42 node side: structured listener heartbeat state with
// simultaneous errors (acmeCertErr never masks bind/defer), a
// stale firewall status never reads OK, and the root-helper
// request is written at boot and on an empty transports
// directive when the persisted desired state allows it.

func writeFirewallStatus42(t *testing.T, cfg *InstanceConfig, st firewallStatus) {
	t.Helper()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.firewallStatusPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRound42StaleFirewallStatusNeverOK(t *testing.T) {
	now := time.Now()
	// Round 48: a fresh OK must also prove the relay ports.
	fresh := firewallStatus{OK: true, Ports: []int{853, 8443},
		PlainOK: true, PlainPort: 53,
		RelayOK: true, RelayPorts: []int{80, 443, 2099, 3478, 3479, 3480, 5222, 5223, 8080, 8393},
		CheckedAt: now.Unix()}
	cfg := firewallTestConfig(t)
	writeFirewallStatus42(t, cfg, fresh)
	if st := cfg.loadFirewallStatus(); !st.OK || st.Stale {
		t.Fatalf("fresh status not ok: %+v", st)
	}

	cases := []struct {
		name string
		st   firewallStatus
	}{
		{"old", firewallStatus{OK: true, Ports: []int{853, 8443},
			CheckedAt: now.Add(-31 * time.Minute).Unix()}},
		{"future", firewallStatus{OK: true, Ports: []int{853, 8443},
			CheckedAt: now.Add(time.Hour).Unix()}},
		{"no stamp", firewallStatus{OK: true, Ports: []int{853, 8443}}},
		{"wrong ports", firewallStatus{OK: true, Ports: []int{853},
			PlainOK: true, PlainPort: 53, CheckedAt: now.Unix()}},
		{"pre-plain status", firewallStatus{OK: true,
			Ports: []int{853, 8443}, CheckedAt: now.Unix()}},
		{"pre-relay status", firewallStatus{OK: true,
			Ports: []int{853, 8443}, PlainOK: true, PlainPort: 53,
			CheckedAt: now.Unix()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := firewallTestConfig(t)
			writeFirewallStatus42(t, cfg, tc.st)
			st := cfg.loadFirewallStatus()
			if st.OK || !st.Stale || st.Error == "" ||
				!strings.Contains(st.Error, "stale") {
				t.Fatalf("stale status read ok/silent: %+v", st)
			}
		})
	}
}

func TestRound42FirewallHelperRequestBootAndEmptyTransports(t *testing.T) {
	// Missing desired file = fresh-install default (both on):
	// the boot/empty-directive request is written.
	cfg := firewallTestConfig(t)
	agent := &Agent{cfg: cfg}
	if !agent.requestFirewallHelper() {
		t.Fatal("boot helper request not written with default desired")
	}
	if _, err := os.Stat(cfg.firewallRequestPath()); err != nil {
		t.Fatalf("request file missing: %v", err)
	}

	// Both transports off in the persisted desired state:
	// the request IS written for the plain UDP+TCP 53 path
	// (ensure() itself never re-opens 853/8443).
	cfg2 := firewallTestConfig(t)
	raw, _ := json.Marshal(transportsDesired{DoH: false, DoT: false})
	if err := os.WriteFile(cfg2.transportsDesiredPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	agent2 := &Agent{cfg: cfg2}
	if !agent2.requestFirewallHelper() {
		t.Fatal("helper request not written for plain path with both transports off")
	}
	if _, err := os.Stat(cfg2.firewallRequestPath()); err != nil {
		t.Fatalf("request file missing with both off: %v", err)
	}

	// Corrupt desired state: the request is written and
	// ensure() reports the corrupt file without changing
	// any rule.
	cfg3 := firewallTestConfig(t)
	if err := os.WriteFile(cfg3.transportsDesiredPath(),
		[]byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !(&Agent{cfg: cfg3}).requestFirewallHelper() {
		t.Fatal("helper request not written with corrupt desired state")
	}

	// Transports disabled on the node: plain path still
	// requests the helper.
	cfg4 := firewallTestConfig(t)
	if !(&Agent{cfg: cfg4, transportsDisabled: true}).requestFirewallHelper() {
		t.Fatal("helper request not written for plain path with transports disabled")
	}

	// Empty transports directive (nil) still writes the
	// request from the persisted desired state.
	cfg5 := firewallTestConfig(t)
	agent5 := &Agent{cfg: cfg5,
		connections: []*panelConnection{{name: "panel-a"}}}
	agent5.applyTransportsForLocked(agent5.connections[0], nil)
	if _, err := os.Stat(cfg5.firewallRequestPath()); err != nil {
		t.Fatalf("empty transports directive wrote no request: %v", err)
	}
}

func TestRound42BootWritesFirewallRequest(t *testing.T) {
	cfg := labConfig(t, map[string]any{"domain": "dns.node.example"})
	writeManualPair36(t, cfg, "dns.node.example")
	agent := newAgent(cfg, &centralClient{
		baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if _, err := os.Stat(cfg.firewallRequestPath()); err != nil {
		t.Fatalf("prepare (boot) wrote no firewall helper request: %v", err)
	}
}

func TestRound42ListenerReportSimultaneousErrors(t *testing.T) {
	// Deferred listeners + acmeCertErr + transportsErr all
	// ride the same report; none masks another.
	cfg := labConfig(t, map[string]any{"domain": "dns.node.example"})
	ports := freeTCPPorts(t, 2)
	cfg.TLS = &TLSConfig{
		CertFile: filepath.Join(t.TempDir(), "missing.crt"),
		KeyFile:  filepath.Join(t.TempDir(), "missing.key"),
		DoTPort:  ports[0], DoHPort: ports[1],
	}
	agent := newAgent(cfg, &centralClient{
		baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.dnsServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent.dnsServer.Stop()
	agent.acmeCertErr = "ACME-CERT-CAUSE-42"
	agent.transportsErr = "TRANSPORTS-CAUSE-42"
	rep := agent.transportReportLocked()
	if len(rep.Listeners) != 2 {
		t.Fatalf("listeners = %+v", rep.Listeners)
	}
	for _, l := range rep.Listeners {
		if l.State != "deferred" || l.Serving ||
			l.CertHostname != "dns.node.example" ||
			l.DeferReason == "" ||
			!strings.Contains(l.DeferReason, "dns.node.example") {
			t.Fatalf("deferred listener report wrong: %+v", l)
		}
	}
	for _, want := range []string{
		"ACME-CERT-CAUSE-42", "TRANSPORTS-CAUSE-42",
		"DoT listener deferred", "DoH listener deferred",
	} {
		if !strings.Contains(rep.Error, want) {
			t.Fatalf("report error %q missing %q", rep.Error, want)
		}
	}

	// Bind failure + acmeCertErr simultaneously, with the
	// healthy sibling's real bind address reported.
	cfg2 := labConfig(t, map[string]any{"domain": "dns.node.example"})
	dotPort, dohPort := writeManualPair36(t, cfg2, "dns.node.example")
	occupier, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(dohPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer occupier.Close()
	agent2 := newAgent(cfg2, &centralClient{
		baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent2.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent2.shutdown()
	if err := agent2.dnsServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent2.dnsServer.Stop()
	agent2.acmeCertErr = "ACME-CERT-CAUSE-42"
	rep = agent2.transportReportLocked()
	byTransport := map[string]TransportListenerReport{}
	for _, l := range rep.Listeners {
		byTransport[l.Transport] = l
	}
	doh := byTransport["DoH"]
	if doh.State != "bind_failed" || doh.BindError == "" ||
		!strings.Contains(doh.BindError, strconv.Itoa(dohPort)) ||
		doh.CertHostname != "dns.node.example" {
		t.Fatalf("DoH bind_failed report wrong: %+v", doh)
	}
	dot := byTransport["DoT"]
	if dot.State != "serving" || !dot.Serving ||
		dot.BindAddress != net.JoinHostPort("127.0.0.1", strconv.Itoa(dotPort)) {
		t.Fatalf("DoT serving report wrong: %+v", dot)
	}
	for _, want := range []string{
		"ACME-CERT-CAUSE-42", "DoH listener could not bind",
	} {
		if !strings.Contains(rep.Error, want) {
			t.Fatalf("report error %q missing %q", rep.Error, want)
		}
	}
}

func TestRound42ExtraTLSBindHostsSelection(t *testing.T) {
	old := localInterfaceIPs
	localInterfaceIPs = func() []net.IP {
		return []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("45.33.20.9")}
	}
	t.Cleanup(func() { localInterfaceIPs = old })
	cfg := &InstanceConfig{
		BindIP:            "10.0.0.5",
		PublicIP:          "45.33.20.9", // assigned locally
		SecondaryBindIP:   "10.0.0.6",
		SecondaryPublicIP: "45.33.20.10", // NAT only, not assigned
	}
	got := extraTLSBindHosts(cfg)
	if len(got) != 2 || got[0] != "10.0.0.6" || got[1] != "45.33.20.9" {
		t.Fatalf("extra TLS hosts = %v", got)
	}
	// PublicIP equal to the primary bind adds nothing.
	cfg.PublicIP = "10.0.0.5"
	cfg.SecondaryBindIP = ""
	if got := extraTLSBindHosts(cfg); len(got) != 0 {
		t.Fatalf("extra TLS hosts = %v, want none", got)
	}
}
