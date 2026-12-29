package nodeagent

import (
	"context"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/core/dns"
)

// Plain-path regression (node side): the firewall helper
// opens UDP+TCP 53 exactly like 853/8443 in every backend,
// a foreign owner of 53 is reported and never opened for,
// proto ordering is exact (a UDP deny never blocks TCP),
// and the heartbeat plain report never leaks one panel's
// activity to another panel on a multi-panel gateway.

func TestFirewallPlainRulesAllBackends(t *testing.T) {
	// ufw
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"ufw allow 53/udp", "ufw allow 53/tcp",
		"ufw allow 853/tcp", "ufw allow 8443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	if st := cfg.loadFirewallStatus(); !st.OK || !st.PlainOK ||
		st.PlainPort != 53 {
		t.Fatalf("plain status not ok: %+v", st)
	}

	// firewalld
	f = &fakeFirewall{
		tools:   map[string]bool{"firewall-cmd": true},
		outputs: map[string]string{"firewall-cmd --state": "running"},
	}
	if err := firewallTestEnsurer(f).ensure(
		context.Background(), firewallTestConfig(t)); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(f.calls, "\n")
	for _, want := range []string{
		"firewall-cmd --add-port=53/udp",
		"firewall-cmd --permanent --add-port=53/udp",
		"firewall-cmd --add-port=53/tcp",
		"firewall-cmd --permanent --add-port=53/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "--reload") {
		t.Fatalf("firewalld reload used:\n%s", joined)
	}

	// iptables + ip6tables, exact rules, no flush/policy.
	f = &fakeFirewall{tools: map[string]bool{
		"iptables": true, "ip6tables": true}}
	if err := firewallTestEnsurer(f).ensure(
		context.Background(), firewallTestConfig(t)); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(f.calls, "\n")
	for _, want := range []string{
		"iptables --wait 5 -I INPUT 1 -p udp --dport 53",
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 53",
		"ip6tables --wait 5 -I INPUT 1 -p udp --dport 53",
		"ip6tables --wait 5 -I INPUT 1 -p tcp --dport 53",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	for _, banned := range []string{"-F", "--flush", "-P INPUT", "-D "} {
		if strings.Contains(joined, banned) {
			t.Fatalf("destructive iptables call %q:\n%s", banned, joined)
		}
	}

	// nftables input chain only.
	ruleset := "table inet filter {\n" +
		"\tchain input {\n" +
		"\t\ttype filter hook input priority 0; policy drop;\n" +
		"\t}\n}\n"
	f = &fakeFirewall{
		tools:   map[string]bool{"nft": true},
		outputs: map[string]string{"nft list ruleset": ruleset},
	}
	if err := firewallTestEnsurer(f).ensure(
		context.Background(), firewallTestConfig(t)); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(f.calls, "\n")
	for _, want := range []string{
		"nft insert rule inet filter input udp dport 53 accept",
		"nft insert rule inet filter input tcp dport 53 accept",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
}

func TestFirewallPlainForeignOwnerSkippedAndReported(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	e := firewallTestEnsurer(f)
	e.portOwner = func(_ context.Context, proto string, port int, bindIP string) (string, bool) {
		if proto == "udp" && port == 53 {
			return "systemd-resolve", true
		}
		return "", false
	}
	cfg := firewallTestConfig(t)
	err := e.ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "systemd-resolve") {
		t.Fatalf("foreign owner not reported: %v", err)
	}
	joined := strings.Join(f.calls, "\n")
	// Round 48 per-rule preflight: only the foreign-owned
	// UDP rule is skipped; TCP 53 (no proven foreign owner)
	// is still opened for the node itself.
	if strings.Contains(joined, "allow 53/udp") {
		t.Fatalf("plain UDP opened for foreign service:\n%s", joined)
	}
	if !strings.Contains(joined, "ufw allow 53/tcp") {
		t.Fatalf("plain TCP rule skipped too:\n%s", joined)
	}
	// Transport rules still applied.
	if !strings.Contains(joined, "ufw allow 853/tcp") {
		t.Fatalf("transport rules skipped too:\n%s", joined)
	}
	st := cfg.loadFirewallStatus()
	if st.OK || st.PlainOK || !strings.Contains(st.PlainError, "systemd-resolve") {
		t.Fatalf("plain verdict not honest: %+v", st)
	}
}

func TestParseSSPortOwner(t *testing.T) {
	out := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:((\"systemd-resolve\",pid=10,fd=13))\n" +
		"udp UNCONN 0 0 45.33.20.9:53 0.0.0.0:* users:((\"rmd-node\",pid=20,fd=8))\n" +
		"tcp LISTEN 0 4096 0.0.0.0:53 0.0.0.0:* users:((\"named\",pid=30,fd=9))\n"
	// Stub resolver on 127.0.0.53 does not own the public bind.
	if owner, known := parseSSPortOwner(out, "udp", 53, "45.33.20.9"); !known || owner != "rmd-node" {
		t.Fatalf("udp owner = %q known=%t", owner, known)
	}
	// Wildcard TCP owner covers the bind.
	if owner, known := parseSSPortOwner(out, "tcp", 53, "45.33.20.9"); !known || owner != "named" {
		t.Fatalf("tcp owner = %q known=%t", owner, known)
	}
	if _, known := parseSSPortOwner(out, "tcp", 853, "45.33.20.9"); known {
		t.Fatal("phantom owner for 853")
	}
}

func TestFirewallProtoOrderingExact(t *testing.T) {
	// ufw: a UDP deny ahead does not force head-insert for
	// TCP, and a 53/udp allow does not open TCP 53.
	numbered := "[ 1] 53/udp DENY IN Anywhere\n" +
		"[ 2] 53/tcp ALLOW IN Anywhere\n"
	if ufwDenyBeforeAllowRule(numbered, fwRule{"tcp", 53}) {
		t.Fatal("udp deny read as tcp blocker")
	}
	if !ufwDenyBeforeAllowRule(numbered, fwRule{"udp", 53}) {
		t.Fatal("udp deny not seen for udp")
	}
	if ufwToMatchesRule("53/udp", fwRule{"tcp", 53}) {
		t.Fatal("53/udp read as tcp")
	}
	if !ufwToMatchesRule("53", fwRule{"udp", 53}) ||
		!ufwToMatchesRule("53", fwRule{"tcp", 53}) {
		t.Fatal("bare 53 must select both protocols")
	}
	// iptables: udp accept does not open tcp; udp drop does
	// not block tcp.
	listing := "-P INPUT DROP\n" +
		"-A INPUT -p udp -m udp --dport 53 -j ACCEPT\n"
	if iptablesRuleOpen(listing, fwRule{"tcp", 53}) {
		t.Fatal("udp accept read as tcp open")
	}
	if !iptablesRuleOpen(listing, fwRule{"udp", 53}) {
		t.Fatal("udp accept not recognised")
	}
	// nft: same exactness.
	ruleset := "table inet filter {\n\tchain input {\n" +
		"\t\ttype filter hook input priority 0; policy drop;\n" +
		"\t\tudp dport 53 accept\n\t}\n}\n"
	ch := nftChain{"inet", "filter", "input"}
	if nftRulePresentProto(ruleset, ch, "tcp", 53) {
		t.Fatal("nft udp accept read as tcp present")
	}
	if !nftRulePresentProto(ruleset, ch, "udp", 53) {
		t.Fatal("nft udp accept not recognised")
	}
}

func TestPlainReportScopeIsolation(t *testing.T) {
	cfg := firewallTestConfig(t)
	now := time.Now()
	agent := &Agent{cfg: cfg, tenants: map[string]*tenantRuntime{}}
	// Gateway-wide activity (another panel's customer).
	agent.plainActivity.RecordRefused("203.0.113.77", "UDP", now)
	// This panel's tenant activity.
	tenant := &tenantRuntime{}
	tenant.plainActivity.RecordRefused("203.0.113.88", "TCP", now)
	agent.tenants["alpha/t1"] = tenant
	conn := &panelConnection{name: "alpha",
		tenantKeys: []string{"alpha/t1"}}

	// Multi-panel: only tenant activity, never the gateway's.
	agent.connections = []*panelConnection{conn, {name: "beta"}}
	rep := agent.plainDNSReportLocked(conn, firewallStatus{})
	if rep.Scope != "tenant" || rep.LastRefusedIP != "203.0.113.88" {
		t.Fatalf("multi-panel report leaked gateway activity: %+v", rep)
	}
	// Single panel: gateway record (unregistered routing
	// refusals are visible).
	agent.connections = []*panelConnection{conn}
	rep = agent.plainDNSReportLocked(conn, firewallStatus{})
	if rep.Scope != "gateway" || rep.LastRefusedIP != "203.0.113.77" {
		t.Fatalf("single-panel report missing gateway activity: %+v", rep)
	}
	_ = dns.PlainDNSActivity{}
}
