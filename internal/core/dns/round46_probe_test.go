package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 46: the node answered 853/8443 from outside
// (check-host TCP connected) while the panel never read
// ready. Three wedges: the public-record rescue starved on
// hung candidates (sequential resolve/A/AAAA at 4s inside
// an 8s deadline, OpenDNS pinned at its plain-DNS
// resolvers), a pure leg/control deadline read definite,
// and a standard-port timeout beside a healthy
// control never entered the rescue at all.

func TestRound46OpenDNSPinAndBudgets(t *testing.T) {
	found := false
	for _, p := range publicRecordProviders {
		if p.host != "doh.opendns.com" {
			continue
		}
		found = true
		if len(p.ips) != 1 || p.ips[0] != "146.112.41.2" {
			t.Fatalf("OpenDNS pins = %v, want [146.112.41.2]", p.ips)
		}
	}
	if !found {
		t.Fatal("doh.opendns.com provider missing")
	}
	if publicRecordConnectTimeout > 2*time.Second {
		t.Fatalf("connect timeout %v, want ~1.5s", publicRecordConnectTimeout)
	}
	// Overall deadline fits resolve + every candidate attempt.
	if publicRecordOverallTimeout <
		publicRecordResolveTimeout+4*publicRecordAttemptTimeout {
		t.Fatalf("overall %v starves candidates (resolve %v + 4x attempt %v)",
			publicRecordOverallTimeout, publicRecordResolveTimeout,
			publicRecordAttemptTimeout)
	}
}

func TestRound46CandidatesIPv4FirstResolveOnce(t *testing.T) {
	var lookups atomic.Int64
	old := getPublicRecordLookup()
	setPublicRecordLookup(func(_ context.Context, _ string) ([]net.IP, error) {
		lookups.Add(1)
		// IPv6 first from the resolver, then IPv4s.
		return []net.IP{
			net.ParseIP("2606:4700:4700::1111"),
			net.ParseIP("45.33.20.9"),
			net.ParseIP("45.33.20.10"),
			net.ParseIP("10.0.0.1"), // private: never a candidate
		}, nil
	})
	t.Cleanup(func() { setPublicRecordLookup(old) })

	provider := publicRecordProvider{
		host: "doh.example", ips: []string{"45.33.20.11"}}
	got := publicRecordCandidates(context.Background(), provider)
	// Resolved cap 2 (IPv4 first, so both v4s), then the pin;
	// no IPv6, no private address.
	want := []string{"45.33.20.9", "45.33.20.10", "45.33.20.11"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("candidates = %v, want %v", got, want)
	}

	// One provider query (A+AAAA) resolves exactly once.
	// Resolved answers are private here, so the only dial is
	// the loopback pin (refused at once, no live network).
	setPublicRecordLookup(func(_ context.Context, _ string) ([]net.IP, error) {
		lookups.Add(1)
		return []net.IP{net.ParseIP("10.0.0.1")}, nil
	})
	lookups.Store(0)
	ans := queryPublicRecordProvider(context.Background(),
		publicRecordProvider{host: "doh.example",
			ips: []string{"127.0.0.1"}}, r34Host)
	if lookups.Load() != 1 {
		t.Fatalf("provider resolved %d times for A+AAAA, want 1",
			lookups.Load())
	}
	if ans.err == nil || !strings.Contains(ans.err.Error(), "127.0.0.1") {
		t.Fatalf("answer err = %v, want compact candidate failure", ans.err)
	}
	if len(ans.describe()) > 200 {
		t.Fatalf("describe not compact: %q", ans.describe())
	}
}

func TestRound46ZeroIDStrictQuestion(t *testing.T) {
	req, raw, err := publicRecordQueryMsg(r34Host, dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if req.Id != 0 || len(raw) < 2 || raw[0] != 0 || raw[1] != 0 {
		t.Fatalf("query ID not zero: id=%d raw[:2]=%v", req.Id, raw[:2])
	}
	good := new(dns.Msg)
	good.Response = true
	good.Id = 0
	good.Question = []dns.Question{
		{Name: strings.ToUpper(dns.Fqdn(r34Host)),
			Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	if err := validatePublicRecordAnswer(
		"doh.example", r34Host, dns.TypeA, good); err != nil {
		t.Fatalf("zero-ID exact answer rejected: %v", err)
	}
	for name, mutate := range map[string]func(*dns.Msg){
		"nonzero id":   func(m *dns.Msg) { m.Id = 4242 },
		"not response": func(m *dns.Msg) { m.Response = false },
		"wrong qname": func(m *dns.Msg) {
			m.Question[0].Name = "other.example."
		},
		"wrong qtype": func(m *dns.Msg) {
			m.Question[0].Qtype = dns.TypeAAAA
		},
		"wrong qclass": func(m *dns.Msg) {
			m.Question[0].Qclass = dns.ClassCHAOS
		},
		"no question": func(m *dns.Msg) { m.Question = nil },
		"two questions": func(m *dns.Msg) {
			m.Question = append(m.Question, m.Question[0])
		},
	} {
		m := good.Copy()
		mutate(m)
		if err := validatePublicRecordAnswer(
			"doh.example", r34Host, dns.TypeA, m); err == nil {
			t.Fatalf("%s answer accepted", name)
		}
	}
}

func TestRound46CompactErrorDetail(t *testing.T) {
	long := &url.Error{Op: "Get",
		URL: "https://cloudflare-dns.com/dns-query?dns=" +
			strings.Repeat("A", 300),
		Err: fmt.Errorf("dial tcp 1.1.1.1:443: i/o timeout")}
	got := compactPublicRecordErr(long)
	if strings.Contains(got, "https://") || len(got) > 130 ||
		!strings.Contains(got, "1.1.1.1:443") {
		t.Fatalf("compact err = %q", got)
	}
}

func TestRound46HealthyControlRescueVerified(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// Round 48: only the silent timeout is rescue-eligible;
	// a definite refused is covered by round48 tests.
	for name, nodeErr := range map[string]error{
		"timeout": stageErr(probeStageDial,
			fmt.Errorf("dial tcp %s:853: %w", r34NodeIP, syscall.ETIMEDOUT)),
	} {
		// Standard DoT 853 + DoH 443, healthy same-port
		// controls, node leg timing out.
		r34StubLegs(t, nodeErr, nil)
		stubPublicRecordBoth(t,
			publicRecordAnswer{ips: []string{r34NodeIP}})
		p := ProbeTransportsExternalWithFallback(context.Background(),
			r34Host, 853, 443, r34NodeIP)
		if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive ||
			!p.DoHInconclusive || p.DoTNetworkFailure ||
			p.DoHNetworkFailure {
			t.Fatalf("%s: rescued verdict wrong: %+v", name, p)
		}
		for _, want := range []string{
			"NOT a successful external dial",
			"NOT externally verified from this panel",
			"از این پنل قابل راستی‌آزمایی نیست",
			"fresh internal probe plus this verified public record",
			"Secondary DNS stays empty",
		} {
			if !strings.Contains(p.Error, want) {
				t.Fatalf("%s: error %q missing %q", name, p.Error, want)
			}
		}
	}
}

func TestRound46HealthyControlWrongOrUnknownRecordNotReady(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// Wrong record: definite, no hysteresis, no inconclusive.
	r34StubLegs(t, dialErr(), nil)
	stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{"45.33.20.9"}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 443, r34NodeIP)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("wrong record not definite: %+v", p)
	}
	// Unverifiable record: round-36 definite not-ready stands
	// (network-class for hysteresis), never inconclusive.
	r34StubLegs(t, dialErr(), nil) // record stub: providers fail
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 443, r34NodeIP)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("unverifiable record not definite not-ready: %+v", p)
	}
	if !strings.Contains(p.Error, "stays not ready") {
		t.Fatalf("not-ready diagnosis missing: %q", p.Error)
	}
}

func TestRound46PureDeadlineRescue(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	deadline := stageErr(probeStageDial, context.DeadlineExceeded)
	// Pure leg deadline + verified record: ok+inconclusive.
	r34StubLegs(t, deadline, nil)
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive {
		t.Fatalf("leg deadline rescue wrong: %+v", p)
	}
	// Pure control deadline + verified record: same.
	r34StubLegs(t, dialErr(), deadline)
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive {
		t.Fatalf("control deadline rescue wrong: %+v", p)
	}
	if !controlCannotVerify(deadline) {
		t.Fatal("pure control deadline must be cannot-verify")
	}
	// Cancellation is not a pure deadline: definite, and the
	// record is not even consulted.
	r34StubLegs(t, stageErr(probeStageDial, context.Canceled), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if p.DoTOK || p.DoTInconclusive || calls.Load() != 0 {
		t.Fatalf("cancelled leg rescued: %+v calls=%d", p, calls.Load())
	}
	if isPureDeadlineProbeError(errors.New("boom")) ||
		isPureDeadlineProbeError(context.Canceled) {
		t.Fatal("pure-deadline classification wrong")
	}
}
