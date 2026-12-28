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

	"whiteprivatedns/internal/core/dns"
)

func writeStoredPair35(t *testing.T, cfg *InstanceConfig, domain string) {
	t.Helper()
	certPEM, keyPEM := testPair1038For(t, domain)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "acme.crt"),
		certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "acme.key"),
		keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Round 35 live shape: panel+node current, plain DNS serving,
// certificate valid, yet BOTH 853/8443 connection-refused and
// the Private DNS hostname blank. A stored valid pair whose
// hostname is not the known transport domain (lost/empty ACME
// state, cfg.Domain naming the gateway instead) deferred both
// listeners forever with only a log line. Prepare must adopt
// the pair's own SAN and report issued:<san>.
func TestRound35PrepareAdoptsStoredPairSAN(t *testing.T) {
	cfg := labConfig(t, map[string]any{"domain": "gateway.example"})
	writeStoredPair35(t, cfg, "dns.node.example")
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
	if rep.Hostname != "dns.node.example" ||
		rep.ACMEStatus != "issued:dns.node.example" {
		t.Fatalf("report hostname/status = %q/%q",
			rep.Hostname, rep.ACMEStatus)
	}
	ports := agent.ports()
	if ports["dot"] != StandardDoTPort ||
		ports["doh"] != StandardDoHPort {
		t.Fatalf("ACME-only node ports = %v, want dot/doh reported",
			ports)
	}
}

// Round 35: registering the hostname from the panel WITHOUT an
// issuance seq bump, when a valid pair for it already sits on
// disk, must point the listeners at it and bind them — the old
// shape claimed the domain and returned, leaving both
// listeners deferred against the previous name.
func TestRound35RegisterHostnameWithoutSeqBindsListeners(t *testing.T) {
	cfg := labConfig(t, map[string]any{"domain": "gateway.example"})
	writeStoredPair35(t, cfg, "dns.node.example")
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	agent.gateway = &gatewayDNSHandler{agent: agent}
	ports := freeTCPPorts(t, 3)
	agent.dnsServer = dns.NewServer(agent.gateway,
		&tls.Config{MinVersion: tls.VersionTLS12},
		http.Handler(&dohHandler{gateway: agent.gateway}),
		"127.0.0.1", ports[0], ports[1], ports[2])
	agent.dnsServer.SetTransportHostname("gateway.example")
	if err := agent.dnsServer.StartStrict(); err != nil {
		t.Fatal(err)
	}
	defer agent.dnsServer.Stop()
	if doh, dot, _ := agent.dnsServer.TransportsState(); doh || dot {
		t.Fatalf("listeners up before hostname registration: doh=%v dot=%v",
			doh, dot)
	}
	conn := &panelConnection{name: "panel-a"}
	agent.connections = []*panelConnection{conn}
	agent.mu.Lock()
	agent.applyTransportsForLocked(conn, &RemoteTransports{
		ACMEDomain: "dns.node.example", ACMESeq: 0})
	agent.mu.Unlock()
	// TransportsState running also needs a fresh public probe
	// (impossible for a test hostname/CA); the bind itself is
	// the regression: both ports must accept TCP and the pair
	// must read valid for the registered hostname.
	if _, _, avail := agent.dnsServer.TransportsState(); !avail {
		t.Fatalf("transports not available after registration err=%q",
			agent.transportsErr)
	}
	if got := agent.dnsServer.TransportCertStatus(); got != "valid" {
		t.Fatalf("transport cert status = %q, want valid", got)
	}
	for _, port := range []int{ports[1], ports[2]} {
		var raw net.Conn
		var err error
		for deadline := time.Now().Add(5 * time.Second); ; {
			raw, err = net.DialTimeout("tcp",
				net.JoinHostPort("127.0.0.1",
					strconv.Itoa(port)), time.Second)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("port %d refused after registration: %v",
				port, err)
		}
		_ = raw.Close()
	}
	if agent.acmeStatus != "issued:dns.node.example" {
		t.Fatalf("acmeStatus = %q", agent.acmeStatus)
	}
	raw, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[1])),
		3*time.Second)
	if err != nil {
		t.Fatalf("DoT port refused after registration: %v", err)
	}
	_ = raw.Close()
	if got := agent.ports(); got["dot"] != ports[1] ||
		got["doh"] != ports[2] {
		t.Fatalf("reported ports = %v, want dot=%d doh=%d",
			got, ports[1], ports[2])
	}
}

// Round 35: a --disable-extra-ports node reports both
// transports disabled WITH the reason, not a generic
// not-running the panel toggle looks able to fix.
func TestRound35DisabledTransportsReportReason(t *testing.T) {
	cfg := labConfig(t, map[string]any{
		"transports_disabled": true})
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1", http: http.DefaultClient})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	rep := agent.transportReportLocked()
	if rep.DoHEnabled || rep.DoTEnabled {
		t.Fatalf("disabled transports reported enabled: %+v", rep)
	}
	if !strings.Contains(rep.Error, "--disable-extra-ports") {
		t.Fatalf("disabled reason missing: %q", rep.Error)
	}
	if ports := agent.ports(); ports["dot"] != 0 ||
		ports["doh"] != 0 {
		t.Fatalf("disabled node reports transport ports: %v", ports)
	}
}
