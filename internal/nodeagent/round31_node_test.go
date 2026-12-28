package nodeagent

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 31 node fixes: firewall rule ORDER (deny/drop/reject
// ahead of allow/accept), ufw status exit 1 not wedging the
// whole ensure, expired/incomplete manual TLS deferring
// instead of killing the node, transports_disabled winning
// over a tls block.

// --- firewall ordering ---

func TestRound31UFWActiveDenyBeforeAllowInsertsHead(t *testing.T) {
	f := &fakeFirewall{
		tools: map[string]bool{"ufw": true},
		outputs: map[string]string{
			"ufw status": "Status: active",
			"ufw status numbered": "Status: active\n" +
				"     To                         Action      From\n" +
				"     --                         ------      ----\n" +
				"[ 1] 853/tcp                    DENY IN     Anywhere\n" +
				"[ 2] 853/tcp                    ALLOW IN    Anywhere\n" +
				"[ 3] 8443/tcp                   ALLOW IN    Anywhere\n" +
				"[ 4] 8443/tcp                   DENY IN     Anywhere\n",
		},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	// 853: deny ahead of allow -> head insert. 8443: allow
	// already ahead -> plain allow, no needless insert.
	if !strings.Contains(joined, "ufw insert 1 allow 853/tcp") {
		t.Fatalf("deny-before-allow not head-inserted:\n%s", joined)
	}
	if strings.Contains(joined, "ufw insert 1 allow 8443/tcp") ||
		!strings.Contains(joined, "ufw allow 8443/tcp") {
		t.Fatalf("allow-before-deny mishandled:\n%s", joined)
	}
	if st := cfg.loadFirewallStatus(); !st.OK {
		t.Fatalf("status not ok: %+v", st)
	}
}

func TestRound31UFWGenericDenyAndV6(t *testing.T) {
	numbered := "[ 1] Anywhere                   DENY IN     Anywhere\n" +
		"[ 2] 853/tcp (v6)               ALLOW IN    Anywhere (v6)\n"
	if !ufwDenyBeforeAllow(numbered, 853) {
		t.Fatal("generic v4 deny ahead of v6-only allow not a blocker")
	}
	allowFirst := "[ 1] 853/tcp                    ALLOW IN    Anywhere\n" +
		"[ 2] 853/tcp (v6)               ALLOW IN    Anywhere (v6)\n" +
		"[ 3] Anywhere                   DENY IN     Anywhere\n"
	if ufwDenyBeforeAllow(allowFirst, 853) {
		t.Fatal("allow ahead in both families read as blocked")
	}
}

func TestRound31IptablesBlockerBeforeAcceptInsertsHead(t *testing.T) {
	listing := "-P INPUT ACCEPT\n" +
		"-A INPUT -p tcp -m tcp --dport 853 -j DROP\n" +
		"-A INPUT -p tcp -m tcp --dport 853 -m comment --comment rmd-node-dot-doh -j ACCEPT\n" +
		"-A INPUT -p tcp -m tcp --dport 8443 -j ACCEPT\n" +
		"-A INPUT -j DROP\n"
	if iptablesPortOpen(listing, 853) {
		t.Fatal("DROP ahead of ACCEPT read as open")
	}
	if !iptablesPortOpen(listing, 8443) {
		t.Fatal("ACCEPT ahead of generic DROP read as closed")
	}
	f := &fakeFirewall{
		tools:   map[string]bool{"iptables": true},
		outputs: map[string]string{"iptables --wait 5 -S INPUT": listing},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "iptables --wait 5 -I INPUT 1 -p tcp --dport 853") {
		t.Fatalf("blocked 853 not head-inserted:\n%s", joined)
	}
	if strings.Contains(joined, "--dport 8443") &&
		strings.Contains(joined, "-I INPUT 1 -p tcp --dport 8443") {
		t.Fatalf("already-open 8443 re-inserted:\n%s", joined)
	}
	for _, banned := range []string{"-F", "--flush", "-P INPUT", "-D "} {
		if strings.Contains(joined, banned) {
			t.Fatalf("destructive iptables call %q:\n%s", banned, joined)
		}
	}
}

func TestRound31IptablesOrderingCases(t *testing.T) {
	cases := []struct {
		name    string
		listing string
		port    int
		open    bool
	}{
		{"generic reject first", "-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, false},
		{"jump first", "-P INPUT ACCEPT\n-A INPUT -j ufw-before-input\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, false},
		{"log first ok", "-P INPUT DROP\n-A INPUT -j LOG --log-prefix \"x \"\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, true},
		{"restricted accept only", "-P INPUT DROP\n-A INPUT -p tcp -s 1.2.3.4 --dport 853 -j ACCEPT\n", 853, false},
		{"udp drop not blocker", "-P INPUT DROP\n-A INPUT -p udp --dport 853 -j DROP\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, true},
		{"other port drop", "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j DROP\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, true},
		{"multiport accept", "-P INPUT DROP\n-A INPUT -p tcp -m multiport --dports 853,8443 -j ACCEPT\n", 8443, true},
		{"return under drop policy", "-P INPUT DROP\n-A INPUT -j RETURN\n-A INPUT -p tcp --dport 853 -j ACCEPT\n", 853, false},
		{"comment cannot fake verdict", "-P INPUT DROP\n-A INPUT -p tcp --dport 853 -m comment --comment \"-j DROP\" -j ACCEPT\n", 853, true},
		{"no accept", "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", 853, false},
	}
	for _, tc := range cases {
		if got := iptablesPortOpen(tc.listing, tc.port); got != tc.open {
			t.Errorf("%s: open=%v want %v", tc.name, got, tc.open)
		}
	}
}

func TestRound31NftGenericBlockers(t *testing.T) {
	ch := nftChain{"inet", "filter", "input"}
	mk := func(rules string) string {
		return "table inet filter {\n\tchain input {\n" +
			"\t\ttype filter hook input priority 0; policy drop;\n" +
			rules + "\t}\n}\n"
	}
	if nftRulePresent(mk("\t\tdrop\n\t\ttcp dport 853 accept\n"), ch, 853) {
		t.Fatal("generic drop ahead of accept read present")
	}
	if nftRulePresent(mk("\t\tjump fail2ban\n\t\ttcp dport 853 accept\n"), ch, 853) {
		t.Fatal("generic jump ahead of accept read present")
	}
	if nftRulePresent(mk("\t\ttcp dport 853 jump custom\n\t\ttcp dport 853 accept\n"), ch, 853) {
		t.Fatal("port jump ahead of accept read present")
	}
	if !nftRulePresent(mk("\t\ttcp dport 22 drop\n\t\ttcp dport 853 accept\n"), ch, 853) {
		t.Fatal("other-port drop read as blocker")
	}
	if !nftRulePresent(mk("\t\ttcp dport != 853 drop\n\t\ttcp dport 853 accept\n"), ch, 853) {
		t.Fatal("negated dport drop read as blocker")
	}
	if !nftRulePresent(mk("\t\tct state established,related accept\n\t\ttcp dport 853 accept\n\t\tdrop\n"), ch, 853) {
		t.Fatal("accept ahead of drop read absent")
	}
}

// --- ufw status exit 1 (live Turkey node) ---

func TestRound31UFWStatusExit1ConfInactiveIptablesOpen(t *testing.T) {
	f := &fakeFirewall{
		tools:       map[string]bool{"ufw": true, "iptables": true},
		fail:        map[string]bool{"ufw status": true},
		failOutputs: map[string]string{"ufw status": "ERROR: problem running ufw-init"},
		ufwConf:     []byte("# /etc/ufw/ufw.conf\nENABLED=no\nLOGLEVEL=low\n"),
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatalf("ufw exit1 + conf inactive + iptables open must be OK: %v", err)
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !strings.Contains(st.Warning, "ENABLED=no") ||
		!strings.Contains(st.Warning, "هشدار") {
		t.Fatalf("status = %+v, want OK + explicit ufw warning", st)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "iptables --wait 5 -I INPUT 1") {
		t.Fatalf("iptables head rule not applied:\n%s", joined)
	}
}

func TestRound31UFWStatusExit1ConfActiveInsertApplied(t *testing.T) {
	f := &fakeFirewall{
		tools:       map[string]bool{"ufw": true},
		fail:        map[string]bool{"ufw status": true},
		failOutputs: map[string]string{"ufw status": "ERROR: problem running"},
		ufwConf:     []byte("ENABLED=yes\n"),
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatalf("conf active + insert applied must be OK: %v", err)
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !strings.Contains(st.Warning, "ENABLED=yes") {
		t.Fatalf("status = %+v, want OK + warning", st)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "ufw insert 1 allow 853/tcp") {
		t.Fatalf("head allow not attempted: %v", f.calls)
	}
}

func TestRound31UFWStatusExit1UnknownNoOtherBackend(t *testing.T) {
	f := &fakeFirewall{
		tools:       map[string]bool{"ufw": true},
		fail:        map[string]bool{"ufw status": true},
		failOutputs: map[string]string{"ufw status": "ERROR: permission denied (you must be root)"},
		// ufwConf nil: unreadable.
	}
	cfg := firewallTestConfig(t)
	err := firewallTestEnsurer(f).ensure(context.Background(), cfg)
	if err == nil {
		t.Fatal("unknown ufw alone read OK")
	}
	// Cause + next step, not a bare exit status.
	for _, want := range []string{"NET_ADMIN", "قدم بعدی", "853"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	if st := cfg.loadFirewallStatus(); st.OK || st.Error == "" {
		t.Fatalf("failure not persisted: %+v", st)
	}
}

func TestRound31UFWBrokenInstallClassified(t *testing.T) {
	msg := classifyUFWFailure("Traceback (most recent call last): ModuleNotFoundError: No module named 'ufw'",
		fmt.Errorf("exit status 1"))
	if !strings.Contains(msg, "خراب") || !strings.Contains(msg, "قدم بعدی") {
		t.Fatalf("broken install not classified: %q", msg)
	}
	msg = classifyUFWFailure("", fmt.Errorf("exit status 1"))
	if !strings.Contains(msg, "ufw status verbose") {
		t.Fatalf("empty-output failure lacks next step: %q", msg)
	}
	if enabled, known := parseUFWConfEnabled([]byte("ENABLED=yes\n")); !enabled || !known {
		t.Fatal("ENABLED=yes not parsed")
	}
	if enabled, known := parseUFWConfEnabled([]byte("#ENABLED=yes\nENABLED=no\n")); enabled || !known {
		t.Fatal("ENABLED=no not parsed")
	}
	if _, known := parseUFWConfEnabled([]byte("LOGLEVEL=low\n")); known {
		t.Fatal("missing ENABLED read as known")
	}
}

// --- manual TLS deferral (item 2) ---

func round31TLSConfig(t *testing.T, certPEM, keyPEM []byte, extra map[string]any) (string, string) {
	t.Helper()
	fields := map[string]any{
		"mode": "gateway", "bind_ip": "127.0.0.1",
		"dns_port": 0, "allow_nonstandard_ports": true,
		"tls": map[string]any{
			"cert_file": "certs/node.crt", "key_file": "certs/node.key",
			"dot_port": 1853, "doh_port": 18443,
		},
	}
	// Real free ports for the plain listeners.
	ports := freeTCPPorts(t, 3)
	fields["dns_port"], fields["http_port"], fields["https_port"] =
		ports[0], ports[1], ports[2]
	fields["game_chat_tls_port"] = -1
	fields["game_chat_xmpp_port"] = -1
	fields["riot_rtm_port"] = -1
	fields["riot_patcher_port"] = -1
	for k, v := range extra {
		fields[k] = v
	}
	path := writeInstanceConfig(t, fields)
	dir := filepath.Dir(path)
	if certPEM != nil {
		if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "certs", "node.crt"), certPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if keyPEM != nil {
			if err := os.WriteFile(filepath.Join(dir, "certs", "node.key"), keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return path, dir
}

func TestRound31ExpiredManualCertNodeSurvives(t *testing.T) {
	certPEM, keyPEM := round16Pair(t,
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	path, _ := round31TLSConfig(t, certPEM, keyPEM, nil)
	cfg, err := LoadInstanceConfig(path)
	if err != nil {
		t.Fatalf("expired manual cert killed config load: %v", err)
	}
	if !strings.Contains(cfg.TLSCertError, "expired") {
		t.Fatalf("TLSCertError = %q", cfg.TLSCertError)
	}
	// Deferred transports are not preflighted.
	for _, spec := range cfg.BindSpecs() {
		if spec.What == "DoT" || spec.What == "DoH" {
			t.Fatalf("deferred transport in BindSpecs: %+v", spec)
		}
	}
	// Repair paths load the same config: ensure-firewall must
	// reach the firewall logic, not die on the certificate.
	// (Non-root test env: the root error proves it got there;
	// a cert error would name the certificate instead.)
	var out, errOut strings.Builder
	code := RunCLI([]string{"ensure-firewall", "-config", path}, &out, &errOut)
	if code == 0 && os.Geteuid() != 0 {
		t.Fatal("ensure-firewall succeeded without root?")
	}
	if strings.Contains(errOut.String(), "expired") ||
		strings.Contains(errOut.String(), "tls cert") {
		t.Fatalf("repair path died on certificate: %s", errOut.String())
	}
	// The agent prepares and plain DNS serves.
	agent := NewAgent(cfg)
	if err := agent.prepare(); err != nil {
		t.Fatalf("prepare died on expired manual cert: %v", err)
	}
	defer agent.shutdown()
	if !strings.Contains(agent.transportsErr, "expired") {
		t.Fatalf("transportsErr = %q, want deferred reason", agent.transportsErr)
	}
	if agent.certNotAfter == 0 || agent.certNotAfter > time.Now().Unix() {
		t.Fatalf("certNotAfter = %d, want the real expired date", agent.certNotAfter)
	}
	if err := agent.dnsServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent.dnsServer.Stop()
	_ = queryDNS(t, cfg.DNSPort, "example.com")
	// DoT/DoH deferred: nothing on 1853/18443.
	for _, p := range []int{1853, 18443} {
		conn, err := net.DialTimeout("tcp",
			fmt.Sprintf("127.0.0.1:%d", p), 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("deferred transport bound on %d", p)
		}
	}
}

func TestRound31MissingManualCertDefers(t *testing.T) {
	path, _ := round31TLSConfig(t, nil, nil, nil)
	cfg, err := LoadInstanceConfig(path)
	if err != nil {
		t.Fatalf("missing manual cert killed config load: %v", err)
	}
	if cfg.TLSCertError == "" {
		t.Fatal("missing pair recorded no deferral reason")
	}
	agent := NewAgent(cfg)
	if err := agent.prepare(); err != nil {
		t.Fatalf("prepare died on missing manual cert: %v", err)
	}
	defer agent.shutdown()
	if agent.transportsErr == "" {
		t.Fatal("missing pair reported no transport error")
	}
	// Incomplete tls block (empty key_file) also defers.
	path2, _ := round31TLSConfig(t, nil, nil, map[string]any{
		"tls": map[string]any{"cert_file": "certs/node.crt", "key_file": "",
			"dot_port": 1853, "doh_port": 18443},
	})
	cfg2, err := LoadInstanceConfig(path2)
	if err != nil || cfg2.TLSCertError == "" {
		t.Fatalf("incomplete tls block: cfg=%+v err=%v", cfg2, err)
	}
}

// --- transports_disabled wins over tls block (item 6) ---

func TestRound31TransportsDisabledWinsOverTLSBlock(t *testing.T) {
	certPEM, keyPEM := testPair1038(t) // valid for dns.example.com
	dotPort, dohPort := freeTCPPorts(t, 2)[0], freeTCPPorts(t, 1)[0]
	path, _ := round31TLSConfig(t, certPEM, keyPEM, map[string]any{
		"domain":              "dns.example.com",
		"transports_disabled": true,
		"tls": map[string]any{
			"cert_file": "certs/node.crt", "key_file": "certs/node.key",
			"dot_port": dotPort, "doh_port": dohPort,
		},
	})
	cfg, err := LoadInstanceConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	agent := NewAgent(cfg)
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.dnsServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent.dnsServer.Stop()
	// A panel directive enabling both must not bind either.
	on := true
	agent.mu.Lock()
	agent.applyTransportsLocked(&RemoteTransports{
		DoHEnabled: &on, DoTEnabled: &on})
	agent.mu.Unlock()
	if err := agent.dnsServer.EnsureTLSListeners(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{dotPort, dohPort} {
		conn, err := net.DialTimeout("tcp",
			fmt.Sprintf("127.0.0.1:%d", p), 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("transports_disabled node bound %d", p)
		}
	}
	rep := agent.transportReportLocked()
	if rep.DoHEnabled || rep.DoTEnabled || rep.DoHRunning || rep.DoTRunning {
		t.Fatalf("disabled transports reported enabled/running: %+v", rep)
	}
}
