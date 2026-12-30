package nodeagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 57: negated dport selectors select everything
// EXCEPT the named port. A DROP with one ahead of our
// ACCEPT blocks the transport port; reading it as
// "not this port" reported the firewall open while DoH
// stayed refused from outside.
func TestRound57NegatedDportBlockers(t *testing.T) {
	if iptablesPortOpen("-P INPUT DROP\n-A INPUT -p tcp -m tcp ! --dport 22 -j DROP\n-A INPUT -p tcp --dport 8443 -j ACCEPT\n", 8443) {
		t.Fatal("iptables ! --dport 22 DROP read as open for 8443")
	}
	if !iptablesPortOpen("-P INPUT DROP\n-A INPUT -p tcp -m tcp ! --dport 8443 -j DROP\n-A INPUT -p tcp --dport 8443 -j ACCEPT\n", 8443) {
		t.Fatal("iptables ! --dport 8443 DROP read as blocker for 8443")
	}
	if iptablesPortOpen("-P INPUT DROP\n-A INPUT -p tcp -m multiport ! --dports 80,443 -j DROP\n-A INPUT -p tcp --dport 8443 -j ACCEPT\n", 8443) {
		t.Fatal("iptables multiport ! --dports 80,443 DROP read as open for 8443")
	}
	ch := nftChain{"inet", "filter", "input"}
	mk := func(rules string) string {
		return "table inet filter {\n\tchain input {\n" +
			"\t\ttype filter hook input priority 0; policy drop;\n" +
			rules + "\t}\n}\n"
	}
	if nftRulePresent(mk("\t\ttcp dport != 22 drop\n\t\ttcp dport 8443 accept\n"), ch, 8443) {
		t.Fatal("nft tcp dport != 22 drop read as present for 8443")
	}
	if nftRulePresent(mk("\t\ttcp dport != { 22, 80 } drop\n\t\ttcp dport 8443 accept\n"), ch, 8443) {
		t.Fatal("nft tcp dport != {22,80} drop read as present for 8443")
	}
	if !nftRulePresent(mk("\t\ttcp dport != 8443 drop\n\t\ttcp dport 8443 accept\n"), ch, 8443) {
		t.Fatal("nft tcp dport != 8443 drop read as blocker for 8443")
	}
}

// Round 57: a DataDir that cannot be created must surface
// in transportsErr, not vanish -- the desired state never
// landed and the helper was never asked to open 8443.
func TestRound57PersistDesiredMkdirErrorSurfaced(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file-in-the-way")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: &InstanceConfig{DataDir: filepath.Join(blocker, "data")}}
	a.persistTransportsDesired(true, true)
	if a.transportsErr == "" || !strings.Contains(a.transportsErr, "DoH/DoT") {
		t.Fatalf("transportsErr = %q, want surfaced mkdir error", a.transportsErr)
	}
	if a.transportsKnown {
		t.Fatal("state marked known after failed persist")
	}
}
