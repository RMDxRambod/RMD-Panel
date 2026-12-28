package nodeagent

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Round 36 live shape (1.0.90): DoH ready in the panel, 8443
// refused from outside, DoT not ready, subscription hostname
// "—". Go-side causes fixed here: a valid MANUAL pair never
// recorded its hostname (report Hostname stayed empty), a
// manual pair whose SAN differed from the gateway domain
// deferred both listeners forever (no SAN adoption, unlike
// the stored ACME pair), a stale ACME claim whose owner
// panel was removed deferred both listeners forever, the
// manual defer reason was cleared by the first heartbeat
// directive, and a bind failure existed only in the node log.

// waitACMEState36 waits for adopt's async saveACMEState so
// its write cannot land in the TempDir during cleanup.
func waitACMEState36(t *testing.T, agent *Agent, domain string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(agent.acmeStatePath())
		if err == nil && strings.Contains(string(raw), domain) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("acme state for %s not persisted: %v %q",
				domain, err, raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func writeManualPair36(t *testing.T, cfg *InstanceConfig, domain string) (dotPort, dohPort int) {
	t.Helper()
	certPEM, keyPEM := testPair1038For(t, domain)
	dir := t.TempDir()
	crt := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(crt, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ports := freeTCPPorts(t, 2)
	cfg.TLS = &TLSConfig{CertFile: crt, KeyFile: key,
		DoTPort: ports[0], DoHPort: ports[1]}
	return ports[0], ports[1]
}

// A valid manual pair for dns.<domain> beside a gateway
// cfg.Domain must adopt its SAN, report the hostname, and
// bind both listeners -- not defer them forever.
func TestRound36ManualPairAdoptsSANAndBinds(t *testing.T) {
	cfg := labConfig(t, map[string]any{"domain": "gateway.example"})
	dotPort, dohPort := writeManualPair36(t, cfg, "dns.node.example")
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if agent.acmeDomain != "dns.node.example" {
		t.Fatalf("acmeDomain = %q, want adopted dns.node.example",
			agent.acmeDomain)
	}
	if agent.acmeStatus != "issued:dns.node.example" {
		t.Fatalf("acmeStatus = %q", agent.acmeStatus)
	}
	if got := agent.dnsServer.TransportCertStatus(); got != "valid" {
		t.Fatalf("transport cert status = %q, want valid", got)
	}
	rep := agent.transportReportLocked()
	if rep.Hostname != "dns.node.example" {
		t.Fatalf("report hostname = %q, want dns.node.example",
			rep.Hostname)
	}
	waitACMEState36(t, agent, "dns.node.example")
	if err := agent.dnsServer.StartStrict(); err != nil {
		t.Fatal(err)
	}
	defer agent.dnsServer.Stop()
	for _, port := range []int{dotPort, dohPort} {
		raw, err := net.DialTimeout("tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			3*time.Second)
		if err != nil {
			t.Fatalf("port %d refused after manual adopt: %v",
				port, err)
		}
		_ = raw.Close()
	}
}

// A valid manual pair covering the known domain must report
// that hostname (it stayed empty, so the subscription
// hostname read "—" on manual-cert nodes).
func TestRound36ManualPairReportsHostname(t *testing.T) {
	cfg := labConfig(t, map[string]any{"domain": "dns.node.example"})
	writeManualPair36(t, cfg, "dns.node.example")
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	rep := agent.transportReportLocked()
	if rep.Hostname != "dns.node.example" ||
		rep.ACMEStatus != "issued:dns.node.example" {
		t.Fatalf("report hostname/status = %q/%q",
			rep.Hostname, rep.ACMEStatus)
	}
}

// A stale persisted claim whose owner panel connection no
// longer exists must not defer both listeners forever; a
// claim whose owner is still connected is never overridden.
func TestRound36StaleClaimAdoption(t *testing.T) {
	certPEM, keyPEM := testPair1038For(t, "dns.node.example")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certLeaf(&pair)

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	agent.acmeDomain = "old.example"
	agent.transportDomainOwner = "gone-panel"
	if got := agent.adoptStoredACMEDomain(leaf); got != "dns.node.example" {
		t.Fatalf("stale claim adopt = %q, want dns.node.example", got)
	}
	if agent.transportDomainOwner != "" {
		t.Fatalf("stale owner not cleared: %q",
			agent.transportDomainOwner)
	}
	waitACMEState36(t, agent, "dns.node.example")

	cfg2 := labConfig(t, nil)
	agent2 := newAgent(cfg2, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	agent2.acmeDomain = "old.example"
	agent2.transportDomainOwner = "panel-a"
	agent2.connections = []*panelConnection{{name: "panel-a"}}
	if got := agent2.adoptStoredACMEDomain(leaf); got != "" {
		t.Fatalf("live owner claim overridden: %q", got)
	}
	if agent2.acmeDomain != "old.example" {
		t.Fatalf("live owner domain changed: %q", agent2.acmeDomain)
	}
}

// The manual defer reason must survive the per-heartbeat
// transportsErr clearing, and a bind failure must reach the
// heartbeat report instead of living only in the node log.
func TestRound36DeferAndBindReasonsReachReport(t *testing.T) {
	// Unloadable manual pair: reason survives applyTransports.
	cfg := labConfig(t, map[string]any{"domain": "dns.node.example"})
	ports := freeTCPPorts(t, 2)
	cfg.TLS = &TLSConfig{
		CertFile: filepath.Join(t.TempDir(), "missing.crt"),
		KeyFile:  filepath.Join(t.TempDir(), "missing.key"),
		DoTPort:  ports[0], DoHPort: ports[1],
	}
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	on := true
	agent.mu.Lock()
	agent.applyTransportsLocked(&RemoteTransports{
		DoHEnabled: &on, DoTEnabled: &on})
	agent.mu.Unlock()
	rep := agent.transportReportLocked()
	if !strings.Contains(rep.Error, "گواهی دستی") {
		t.Fatalf("manual defer reason lost after heartbeat directive: %q",
			rep.Error)
	}
	if rep.DoHRunning || rep.DoTRunning || rep.Available {
		t.Fatalf("deferred transports reported running: %+v", rep)
	}

	// Occupied DoH port: bind failure reaches the report.
	cfg2 := labConfig(t, map[string]any{"domain": "dns.node.example"})
	_, dohPort := writeManualPair36(t, cfg2, "dns.node.example")
	occupier, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(dohPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer occupier.Close()
	agent2 := newAgent(cfg2, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent2.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent2.shutdown()
	if err := agent2.dnsServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent2.dnsServer.Stop()
	rep = agent2.transportReportLocked()
	if !strings.Contains(rep.Error, "DoH listener could not bind") ||
		!strings.Contains(rep.Error, strconv.Itoa(dohPort)) {
		t.Fatalf("bind failure missing from report: %q", rep.Error)
	}
}
