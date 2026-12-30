package nodeagent

import "testing"

// Round 58: "-m tcp --dport 53" without -p selects TCP only.
func TestRound58IptablesModuleProtoSelector(t *testing.T) {
	tcpRule := []string{"-A", "INPUT", "-m", "tcp",
		"--dport", "53", "-j", "ACCEPT"}
	if !iptablesRuleMatch(tcpRule, fwRule{"tcp", 53}) {
		t.Error("-m tcp should match tcp/53")
	}
	if iptablesRuleMatch(tcpRule, fwRule{"udp", 53}) {
		t.Error("-m tcp must not match udp/53")
	}
	if iptablesAcceptUnrestrictedRule(tcpRule, fwRule{"udp", 53}) {
		t.Error("-m tcp accept must not open udp/53")
	}
	udpRule := []string{"-A", "INPUT", "-m", "udp",
		"--dport", "53", "-j", "ACCEPT"}
	if iptablesRuleMatch(udpRule, fwRule{"tcp", 53}) {
		t.Error("-m udp must not match tcp/53")
	}
	if !iptablesAcceptUnrestrictedRule(udpRule, fwRule{"udp", 53}) {
		t.Error("-m udp accept should open udp/53")
	}
}
