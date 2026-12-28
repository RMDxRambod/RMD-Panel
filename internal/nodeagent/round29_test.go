package nodeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 29: all active firewall backends, explicit detection
// errors, corrupt desired file, nft unrestricted-accept rule,
// status-write errors, prerelease anti-downgrade, and the
// update health gate (local DNS + transport handshake).

func TestRound29FirewallAllActiveBackends(t *testing.T) {
	ruleset := "table inet filter {\n\tchain input {\n" +
		"\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n"
	f := &fakeFirewall{
		tools: map[string]bool{"ufw": true, "firewall-cmd": true,
			"iptables": true, "ip6tables": true, "nft": true},
		outputs: map[string]string{
			"ufw status":           "Status: active",
			"firewall-cmd --state": "running",
			"nft list ruleset":     ruleset,
		},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"ufw allow 853/tcp", "firewall-cmd --add-port=853/tcp",
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 853",
		"ip6tables --wait 5 -I INPUT 1 -p tcp --dport 8443",
		"nft insert rule inet filter input tcp dport 853 accept",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("backend not applied, missing %q in:\n%s", want, joined)
		}
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || len(st.Backends) < 5 {
		t.Fatalf("status not all-backends ok: %+v", st)
	}
}

func TestRound29FirewallDetectionErrorExplicit(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true, "iptables": true},
		fail:    map[string]bool{"ufw status": true},
		outputs: map[string]string{},
	}
	cfg := firewallTestConfig(t)
	// Round 31 (Turkey node live): ufw status exit 1 while
	// iptables really opened the ports is OK with an explicit
	// warning naming the ufw problem, not a permanent hard
	// error. Other backends are still applied.
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatalf("ufw detection failure with iptables open must be OK+warning: %v", err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "iptables") {
		t.Fatalf("iptables not applied after ufw detection error: %v", f.calls)
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !strings.Contains(st.Warning, "تشخیص وضعیت ufw") {
		t.Fatalf("status = %+v, want OK with explicit ufw warning", st)
	}
	// firewalld detection garbage is explicit too.
	f2 := &fakeFirewall{
		tools:   map[string]bool{"firewall-cmd": true, "iptables": true},
		outputs: map[string]string{"firewall-cmd --state": "???"},
	}
	if err := firewallTestEnsurer(f2).ensure(context.Background(), firewallTestConfig(t)); err == nil ||
		!strings.Contains(err.Error(), "تشخیص وضعیت firewalld") {
		t.Fatalf("firewalld detection failure not explicit: %v", err)
	}
}

func TestRound29FirewallInactiveManagerPlusActiveBackend(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true, "iptables": true},
		outputs: map[string]string{"ufw status": "Status: inactive"},
	}
	if err := firewallTestEnsurer(f).ensure(context.Background(), firewallTestConfig(t)); err != nil {
		t.Fatalf("inactive ufw + active iptables should be OK: %v", err)
	}
	// Inactive alone still honest error.
	f2 := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: inactive"},
	}
	if err := firewallTestEnsurer(f2).ensure(context.Background(), firewallTestConfig(t)); err == nil {
		t.Fatal("inactive ufw alone read OK")
	}
}

func TestRound29FirewallCorruptDesiredNoChange(t *testing.T) {
	cfg := firewallTestConfig(t)
	if err := os.WriteFile(cfg.transportsDesiredPath(), []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	err := firewallTestEnsurer(f).ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "خراب") {
		t.Fatalf("corrupt desired not an error: %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("firewall touched on corrupt desired: %v", f.calls)
	}
	if st := cfg.loadFirewallStatus(); st.OK || st.Error == "" {
		t.Fatalf("corrupt desired failure not persisted: %+v", st)
	}
}

func TestRound29FirewallStatusWriteErrorNotSwallowed(t *testing.T) {
	cfg := firewallTestConfig(t)
	// firewall-status.json as a directory: atomic rename onto
	// it fails.
	if err := os.Mkdir(cfg.firewallStatusPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeFirewall{tools: map[string]bool{"iptables": true}}
	err := firewallTestEnsurer(f).ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "ثبت وضعیت فایروال") {
		t.Fatalf("status write error swallowed: %v", err)
	}
}

func TestRound29NftRulePresentUnrestrictedOnly(t *testing.T) {
	ch := nftChain{"inet", "filter", "input"}
	mk := func(rules ...string) string {
		return "table inet filter {\n\tchain input {\n" +
			"\t\ttype filter hook input priority 0; policy drop;\n" +
			strings.Join(rules, "\n") + "\n\t}\n}\n"
	}
	cases := []struct {
		name  string
		rules []string
		want  bool
	}{
		{"bare accept", []string{"\t\ttcp dport 853 accept"}, true},
		{"counter set", []string{"\t\ttcp dport { 853, 8443 } counter accept"}, true},
		{"range", []string{"\t\ttcp dport 850-860 accept"}, true},
		{"comment", []string{"\t\ttcp dport 853 accept comment \"rmd\""}, true},
		{"restricted saddr", []string{"\t\tip saddr 10.0.0.0/8 tcp dport 853 accept"}, false},
		{"restricted iif", []string{`\t\tiifname "eth0" tcp dport 853 accept`}, false},
		{"restricted state", []string{"\t\tct state new tcp dport 853 accept"}, false},
		{"drop before accept", []string{"\t\ttcp dport 853 drop", "\t\ttcp dport 853 accept"}, false},
		{"reject before accept", []string{"\t\ttcp dport { 853 } reject", "\t\ttcp dport 853 accept"}, false},
		{"accept before drop", []string{"\t\ttcp dport 853 accept", "\t\ttcp dport 853 drop"}, true},
		{"other port", []string{"\t\ttcp dport 8443 accept"}, false},
		{"no rule", nil, false},
	}
	for _, tc := range cases {
		if got := nftRulePresent(mk(tc.rules...), ch, 853); got != tc.want {
			t.Errorf("%s: nftRulePresent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRound29PrereleaseVersions(t *testing.T) {
	ordered := []string{
		"v1.0.79-alpha", "v1.0.79-alpha.1", "v1.0.79-alpha.beta",
		"v1.0.79-beta", "v1.0.79-beta.2", "v1.0.79-beta.11",
		"v1.0.79-rc.1", "v1.0.79", "v1.0.80-beta.1",
	}
	for i := 0; i+1 < len(ordered); i++ {
		if !updateVersionNewer(ordered[i+1], ordered[i]) {
			t.Errorf("%s must be newer than %s", ordered[i+1], ordered[i])
		}
		if updateVersionNewer(ordered[i], ordered[i+1]) {
			t.Errorf("%s must not be newer than %s (downgrade)", ordered[i], ordered[i+1])
		}
	}
	for _, v := range []string{"v1.0.79", "1.0.79-beta.1", "v1.0.79-rc.2+build.5"} {
		if _, ok := parseUpdateVersion(v); !ok {
			t.Errorf("parseUpdateVersion(%q) not ok", v)
		}
	}
	for _, v := range []string{"v1.0", "v1.0.79-", "v1.0.79-beta..1", "v1.0.79-beta_1", "vx.0.79", ""} {
		if _, ok := parseUpdateVersion(v); ok {
			t.Errorf("parseUpdateVersion(%q) ok, want invalid", v)
		}
	}
	// Anti-downgrade shape: prerelease over its release refused,
	// release over prerelease allowed, equal refused.
	if updateVersionNewer("v1.0.79-beta.1", "v1.0.79") {
		t.Error("prerelease over release allowed")
	}
	if !updateVersionNewer("v1.0.79", "v1.0.79-beta.1") {
		t.Error("release over prerelease refused")
	}
	if updateVersionNewer("v1.0.79-beta.1", "v1.0.79-beta.1") {
		t.Error("equal prerelease read newer")
	}
	// Status display matching.
	if !updateVersionMatchesStatus("v1.0.79-beta.1", "v1.0.79-beta.1") ||
		updateVersionMatchesStatus("v1.0.79-beta.1", "v1.0.79") ||
		!updateVersionMatchesStatus("v1.0.79", "v1.0.79-stable") {
		t.Error("status version matching wrong for prerelease")
	}
}

// --- health gate fixtures ---

func round29CA(t *testing.T, host string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "round29-ca"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, cert
}

func round29DNSAnswer(t *testing.T, raw []byte) []byte {
	t.Helper()
	req := new(dns.Msg)
	if err := req.Unpack(raw); err != nil {
		panic(err)
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeRefused
	out, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRound29UpdateHealthGate(t *testing.T) {
	host := "dot.example.ir"
	pool, cert := round29CA(t, host)

	// Local UDP DNS listener.
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(round29DNSAnswer(t, buf[:n]), addr)
		}
	}()
	dnsPort := udp.LocalAddr().(*net.UDPAddr).Port
	// TCP twin on the same port (the health query's fallback;
	// some sandboxes filter UDP loopback entirely).
	tcpDNS, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpDNS.Close()
	go func() {
		for {
			conn, err := tcpDNS.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				raw := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
				if _, err := io.ReadFull(conn, raw); err != nil {
					return
				}
				answer := round29DNSAnswer(t, raw)
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(answer)))
				_, _ = conn.Write(append(lenBuf[:], answer...))
			}(conn)
		}
	}()

	// Local DoT TLS listener.
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	go func() {
		for {
			conn, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				raw := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
				if _, err := io.ReadFull(conn, raw); err != nil {
					return
				}
				answer := round29DNSAnswer(t, raw)
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(answer)))
				_, _ = conn.Write(append(lenBuf[:], answer...))
			}(conn)
		}
	}()
	dotPort := dotLn.Addr().(*net.TCPAddr).Port

	// Local DoH HTTPS listener.
	dohLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer dohLn.Close()
	go func() {
		_ = http.Serve(dohLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := decodeDoHQuery(r)
			if err != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(round29DNSAnswer(t, raw))
		}))
	}()
	dohPort := dohLn.Addr().(*net.TCPAddr).Port

	cfg := &InstanceConfig{DataDir: t.TempDir(), BindIP: "127.0.0.1", DNSPort: dnsPort,
		TLS: &TLSConfig{DoTPort: dotPort, DoHPort: dohPort}}
	a := &stagedUpdateApplier{cfg: cfg, now: time.Now, healthRootCAs: pool}
	now := time.Now().Unix()
	serving := func(rep *TransportReport) *Status {
		return &Status{State: "serving", Transports: rep}
	}
	active := &TransportReport{DoHEnabled: true, DoTEnabled: true,
		DoHRunning: true, DoTRunning: true, Available: true,
		Hostname: host, CertExpiry: now + 86400}
	// Real local DNS + handshakes pass (stale probe verdict).
	if err := a.realLocalHealth(context.Background(), serving(active)); err != nil {
		t.Fatalf("healthy local node failed health gate: %v", err)
	}
	// Fresh probe verdict passes without handshake listeners
	// for transports (DNS still required and present).
	fresh := *active
	fresh.DoTProbeOK, fresh.DoHProbeOK, fresh.ProbeCheckedAt = true, true, now
	a2 := &stagedUpdateApplier{cfg: &InstanceConfig{DataDir: cfg.DataDir,
		BindIP: "127.0.0.1", DNSPort: dnsPort,
		TLS: &TLSConfig{DoTPort: 1, DoHPort: 2}}, now: time.Now, healthRootCAs: pool}
	if !a2.localHealthOK(context.Background(), serving(&fresh)) {
		t.Fatal("fresh probe verdict did not satisfy health gate")
	}
	// Round 31 gate order: Running=false here only means the
	// PUBLIC probe was refused (TransportsState folds it in);
	// the local listener answers with a valid certificate, so
	// the update is healthy — the public verdict must not
	// roll back a good binary.
	down := *active
	down.DoTRunning, down.DoHRunning = false, false
	down.DoTProbeOK, down.DoHProbeOK, down.ProbeCheckedAt = false, false, now
	if !a.localHealthOK(context.Background(), serving(&down)) {
		t.Fatal("local handshake healthy but public-probe refusal vetoed update health")
	}
	// Enabled+cert but the local listener really is dead:
	// unhealthy, Running flag or not.
	deadTLS := &stagedUpdateApplier{cfg: &InstanceConfig{DataDir: cfg.DataDir,
		BindIP: "127.0.0.1", DNSPort: dnsPort,
		TLS: &TLSConfig{DoTPort: freeUDPPort(t), DoHPort: dohPort}},
		now: time.Now, healthRootCAs: pool}
	if deadTLS.localHealthOK(context.Background(), serving(&down)) {
		t.Fatal("dead local DoT listener read healthy")
	}
	// Transports off: exempt (DNS still answers).
	off := *active
	off.DoHEnabled, off.DoTEnabled = false, false
	off.DoHRunning, off.DoTRunning = false, false
	if !a.localHealthOK(context.Background(), serving(&off)) {
		t.Fatal("switched-off transports not exempt")
	}
	// No certificate: exempt.
	noCert := *active
	noCert.Available, noCert.CertExpiry = false, 0
	noCert.DoHRunning, noCert.DoTRunning = false, false
	if !a.localHealthOK(context.Background(), serving(&noCert)) {
		t.Fatal("no-certificate transports not exempt")
	}
	// Dead local DNS: unhealthy even with transports fine.
	dead := &stagedUpdateApplier{cfg: &InstanceConfig{DataDir: cfg.DataDir,
		BindIP: "127.0.0.1", DNSPort: freeUDPPort(t),
		TLS: &TLSConfig{DoTPort: dotPort, DoHPort: dohPort}},
		now: time.Now, healthRootCAs: pool}
	if dead.localHealthOK(context.Background(), serving(active)) {
		t.Fatal("dead local DNS read healthy")
	}
	// Legacy status (no transports field) and non-serving
	// states are exempt.
	if !a.localHealthOK(context.Background(), &Status{State: "serving"}) {
		t.Fatal("legacy status not exempt")
	}
	if !a.localHealthOK(context.Background(), &Status{State: "disabled", Transports: active}) {
		t.Fatal("disabled state not exempt")
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return port
}

func decodeDoHQuery(r *http.Request) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
}
