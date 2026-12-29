package nodeagent

import (
	"context"
	"strings"
	"testing"
)

// Round 47 live failure (Turkey node): ufw inactive with an
// empty stored rule list. Every rule was recorded with
// `ufw insert 1 allow ...`, which ufw refuses when the list
// is empty, so the node reported «ثبت قانون UDP 53 در ufw
// غیرفعال ناموفق بود» even though inactive ufw blocks
// nothing. The first rule must append; later rules may
// head-insert once the list is non-empty.
func TestRound47UFWInactiveEmptyListAppendsFirstRule(t *testing.T) {
	f := &fakeFirewall{
		tools: map[string]bool{"ufw": true, "iptables": true},
		outputs: map[string]string{
			"ufw status":     "Status: inactive",
			"ufw show added": "Added user rules (see 'ufw status' for running firewall):",
		},
		// Real ufw refuses insert into an empty list.
		fail: map[string]bool{"ufw insert 1 allow 53/udp": true},
		failOutputs: map[string]string{
			"ufw insert 1 allow 53/udp": "ERROR: Invalid position '1'",
		},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatalf("inactive ufw with empty list must not fail: %v\ncalls:\n%s",
			err, strings.Join(f.calls, "\n"))
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "ufw allow 53/udp") {
		t.Fatalf("first plain rule not appended:\n%s", joined)
	}
	if strings.Contains(joined, "ufw insert 1 allow 53/udp") {
		t.Fatalf("insert into empty list attempted:\n%s", joined)
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !st.PlainOK {
		t.Fatalf("status must be ok via iptables + recorded ufw: %+v", st)
	}
	if strings.Contains(st.Warning, "53") {
		t.Fatalf("stale ufw warning kept: %q", st.Warning)
	}
}

// A non-empty stored list still head-inserts, so a deny
// recorded earlier cannot win when ufw is enabled later.
func TestRound47UFWInactiveNonEmptyListHeadInserts(t *testing.T) {
	f := &fakeFirewall{
		tools: map[string]bool{"ufw": true, "iptables": true},
		outputs: map[string]string{
			"ufw status": "Status: inactive",
			"ufw show added": "Added user rules (see 'ufw status' for running firewall):\n" +
				"ufw deny 53/udp\nufw deny 53/tcp",
		},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"ufw insert 1 allow 53/udp",
		"ufw insert 1 allow 53/tcp",
		"ufw insert 1 allow 853/tcp",
		"ufw insert 1 allow 8443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing head insert %q:\n%s", want, joined)
		}
	}
}

// Round 47: firewalld not running blocks nothing; failing
// to record its permanent rules degrades to a warning when
// iptables really opened the ports (same rule as inactive
// ufw), instead of a permanent hard PlainOK=false.
func TestRound47FirewalldInactiveFailureIsWarning(t *testing.T) {
	f := &fakeFirewall{
		tools: map[string]bool{"firewall-cmd": true, "iptables": true},
		outputs: map[string]string{
			"firewall-cmd --state": "not running",
		},
		fail: map[string]bool{"firewall-cmd --permanent": true},
	}
	cfg := firewallTestConfig(t)
	if err := firewallTestEnsurer(f).ensure(context.Background(), cfg); err != nil {
		t.Fatalf("inactive firewalld failure must not hard-fail: %v", err)
	}
	st := cfg.loadFirewallStatus()
	if !st.OK || !st.PlainOK {
		t.Fatalf("status must be ok via iptables: %+v", st)
	}
	if st.Error != "" || !strings.Contains(st.Warning, "firewalld") {
		t.Fatalf("want warning-only firewalld problem: %+v", st)
	}
}
