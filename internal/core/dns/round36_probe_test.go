package dns

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Round 36 live shape (1.0.90): DoH read ready in the panel
// while https://dns.my-dns.cc.cd:8443/dns-query refused from
// outside, DoT not ready, subscription hostname "—". The
// external leg to the node failed at transport level, the
// same-port control succeeded, and the verdict read
// inconclusive -- so ready rested on the node's internal
// probe, which hairpins/local-legs past the provider
// firewall. A healthy control proves panel egress on that
// port: the refusing node path is a definite network-class
// not-ready. Inconclusive remains only when the panel itself
// cannot verify (control also fails, split-horizon with no
// fallback, local egress block, custom port).
func TestRound36ExternalRefusedWithHealthyControlNotReady(t *testing.T) {
	stubProbeLegs(t, dialErr(), nil)
	p := ProbeTransportsExternal(context.Background(),
		"dns.node.example", 853, 8443)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("refused node + healthy control misclassified: %+v", p)
	}
	for _, want := range []string{
		"panel-to-node", "not ready for customers",
		"provider firewall", "Next steps:", "outside this host",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("diagnosis %q missing %q", p.Error, want)
		}
	}
	if strings.Contains(p.Error, "قابل راستی‌آزمایی نیست") {
		t.Fatalf("definite verdict still claims inconclusive: %q", p.Error)
	}

	// Control also failing: the panel cannot verify, so
	// inconclusive (ready on the node's internal probe with
	// a warning) remains the honest verdict.
	stubProbeLegs(t, dialErr(), dialErr())
	p = ProbeTransportsExternal(context.Background(),
		"dns.node.example", 853, 8443)
	if !p.DoTInconclusive || !p.DoHInconclusive {
		t.Fatalf("control failure not inconclusive: %+v", p)
	}
}

// Round 36: a DoT/DoH bind failure (port taken) must be
// recorded and reported, not only logged, and must clear
// once the listener really binds. Before this, the panel
// showed a generic not-running (or a ready sibling) with no
// reason for the refused port.
func TestRound36BindErrorRecordedAndCleared(t *testing.T) {
	seen := map[int]bool{}
	next := func() int {
		for {
			p := freePort(t)
			if !seen[p] {
				seen[p] = true
				return p
			}
		}
	}
	dnsPort, dotPort, dohPort := next(), next(), next()
	// Occupy the DoH port so its bind really fails.
	occupier, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(dohPort)))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(stubHandler{}, selfSignedTLS(t),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		"127.0.0.1", dnsPort, dotPort, dohPort)
	s.SetTransportHostname("localhost")
	if err := s.Start(); err != nil {
		_ = occupier.Close()
		t.Fatal(err)
	}
	defer s.Stop()
	if got := s.TransportBindError(); !strings.Contains(got, "DoH") ||
		!strings.Contains(got, strconv.Itoa(dohPort)) {
		t.Fatalf("bind error not recorded: %q", got)
	}
	// DoT bound fine: only the DoH failure is named.
	if strings.Contains(s.TransportBindError(), "DoT listener") {
		t.Fatalf("healthy DoT blamed: %q", s.TransportBindError())
	}

	// Free the port; the ensure self-heal binds DoH and the
	// recorded error clears.
	_ = occupier.Close()
	if err := s.EnsureTLSListeners(); err != nil {
		t.Fatal(err)
	}
	if got := s.TransportBindError(); got != "" {
		t.Fatalf("bind error not cleared after bind: %q", got)
	}
	raw, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(dohPort)),
		3*time.Second)
	if err != nil {
		t.Fatalf("DoH port refused after ensure: %v", err)
	}
	_ = raw.Close()
}
