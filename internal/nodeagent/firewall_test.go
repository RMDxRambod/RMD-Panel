package nodeagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 24: install/update/reinstall opens exactly TCP 853/8443
// in whichever firewall the host runs, idempotently, and a
// failure is reported honestly instead of a false ready.

type fakeFirewall struct {
	tools   map[string]bool
	outputs map[string]string
	fail    map[string]bool
	calls   []string
}

func (f *fakeFirewall) lookPath(name string) (string, error) {
	if f.tools[name] {
		return "/usr/sbin/" + name, nil
	}
	return "", fmt.Errorf("not found")
}

func (f *fakeFirewall) run(_ context.Context, name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	for prefix := range f.fail {
		if strings.HasPrefix(call, prefix) {
			return "", fmt.Errorf("boom")
		}
	}
	for prefix, out := range f.outputs {
		if strings.HasPrefix(call, prefix) {
			return out, nil
		}
	}
	// iptables -C: rule absent unless a test says otherwise.
	if strings.Contains(call, " -C INPUT ") {
		return "", fmt.Errorf("no rule")
	}
	return "", nil
}

func firewallTestEnsurer(f *fakeFirewall) *firewallEnsurer {
	return &firewallEnsurer{
		run: f.run, lookPath: f.lookPath,
		euid: func() int { return 0 }, now: time.Now,
	}
}

func firewallTestConfig(t *testing.T) *InstanceConfig {
	t.Helper()
	return &InstanceConfig{DataDir: t.TempDir()}
}

func TestFirewallUFWActiveOpensExactPorts(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"ufw": true, "iptables": true},
		outputs: map[string]string{"ufw status": "Status: active"},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{"ufw allow 853/tcp", "ufw allow 8443/tcp"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in calls:\n%s", want, joined)
		}
	}
	// Round 29: every active backend is applied — raw
	// iptables beside active ufw is checked/applied too, not
	// skipped on the first manager's success.
	if !strings.Contains(joined, "iptables --wait 5 -I INPUT 1 -p tcp --dport 853") {
		t.Fatalf("raw iptables not applied beside active ufw:\n%s", joined)
	}
	if st := cfg.loadFirewallStatus(); !st.OK || len(st.Ports) != 2 {
		t.Fatalf("status not persisted ok: %+v", st)
	}
}

func TestFirewalldRunningRuntimeAndPermanentNoReload(t *testing.T) {
	f := &fakeFirewall{
		tools:   map[string]bool{"firewall-cmd": true},
		outputs: map[string]string{"firewall-cmd --state": "running"},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"firewall-cmd --add-port=853/tcp",
		"firewall-cmd --permanent --add-port=853/tcp",
		"firewall-cmd --add-port=8443/tcp",
		"firewall-cmd --permanent --add-port=8443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in calls:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "--reload") {
		t.Fatalf("firewalld reload would drop runtime rules:\n%s", joined)
	}
}

func TestFirewallIptablesIdempotentExactRule(t *testing.T) {
	f := &fakeFirewall{tools: map[string]bool{
		"iptables": true, "ip6tables": true}}
	cfg := firewallTestConfig(t)
	e := firewallTestEnsurer(f)
	if err := e.ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 853",
		"iptables --wait 5 -I INPUT 1 -p tcp --dport 8443",
		"ip6tables --wait 5 -I INPUT 1 -p tcp --dport 853",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in calls:\n%s", want, joined)
		}
	}
	for _, banned := range []string{"-F", "--flush", "-P INPUT", "-D "} {
		if strings.Contains(joined, banned) {
			t.Fatalf("destructive iptables call %q:\n%s", banned, joined)
		}
	}
	// Second run with the rules present adds nothing.
	f2 := &fakeFirewall{
		tools:   map[string]bool{"iptables": true, "ip6tables": true},
		outputs: map[string]string{"iptables --wait 5 -C": "", "ip6tables --wait 5 -C": ""},
	}
	if err := firewallTestEnsurer(f2).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f2.calls, "\n"), "-I INPUT") {
		t.Fatalf("duplicate rule inserted: %v", f2.calls)
	}
}

func TestFirewallNftablesOnlyInputChain(t *testing.T) {
	ruleset := "table inet filter {\n" +
		"\tchain input {\n" +
		"\t\ttype filter hook input priority 0; policy drop;\n" +
		"\t\ttcp dport 22 accept\n" +
		"\t}\n" +
		"\tchain output {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\ttcp dport 853 accept\n" +
		"\t}\n" +
		"\tchain forward {\n" +
		"\t\ttype filter hook forward priority 0; policy drop;\n" +
		"\t}\n}\n"
	f := &fakeFirewall{
		tools:   map[string]bool{"nft": true},
		outputs: map[string]string{"nft list ruleset": ruleset},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"nft insert rule inet filter input tcp dport 853 accept",
		"nft insert rule inet filter input tcp dport 8443 accept",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in calls:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "forward") ||
		strings.Contains(joined, "flush") ||
		strings.Contains(joined, "policy") {
		t.Fatalf("nft touched more than the input rules:\n%s", joined)
	}
}

func TestFirewallNoToolHonestError(t *testing.T) {
	f := &fakeFirewall{tools: map[string]bool{}}
	cfg := firewallTestConfig(t)
	err := firewallTestEnsurer(f).ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "853") {
		t.Fatalf("want honest no-tool error naming ports, got %v", err)
	}
	if st := cfg.loadFirewallStatus(); st.OK || st.Error == "" {
		t.Fatalf("failure not persisted: %+v", st)
	}
}

func TestFirewallDisabledTransportsTouchNothing(t *testing.T) {
	f := &fakeFirewall{tools: map[string]bool{"ufw": true},
		outputs: map[string]string{"ufw status": "Status: active"}}
	cfg := firewallTestConfig(t)
	cfg.TransportsDisabled = true
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("firewall touched with transports disabled: %v", f.calls)
	}
	// Both transports switched off in the panel: same.
	cfg2 := firewallTestConfig(t)
	raw := []byte(`{"doh":false,"dot":false}`)
	if err := os.WriteFile(filepath.Join(cfg2.DataDir,
		"transports-desired.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg2); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("firewall touched with both transports off: %v", f.calls)
	}
}

func TestFirewallNonRootHonestError(t *testing.T) {
	f := &fakeFirewall{tools: map[string]bool{"ufw": true}}
	e := firewallTestEnsurer(f)
	e.euid = func() int { return 1000 }
	cfg := firewallTestConfig(t)
	err := e.ensure(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("want root error, got %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("firewall tool run without root: %v", f.calls)
	}
}

// Round 27: counter/set nft rules are recognised, no duplicates.
func TestRound27NftCounterSetRulePresent(t *testing.T) {
	ruleset := "table inet filter {\n\tchain input {\n" +
		"\t\ttype filter hook input priority 0; policy drop;\n" +
		"\t\ttcp dport { 853, 8443 } counter accept\n\t}\n}\n"
	ch := nftChain{"inet", "filter", "input"}
	for _, p := range []int{853, 8443} {
		if !nftRulePresent(ruleset, ch, p) {
			t.Fatalf("port %d rule not recognised", p)
		}
	}
	if nftRulePresent(ruleset, ch, 22) {
		t.Fatal("phantom rule recognised")
	}
}
