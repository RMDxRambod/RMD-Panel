package dns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Round 42: split-horizon external verification. When the
// panel resolver answers private and the direct proven-IP leg
// with SNI succeeds, the public A/AAAA record is verified via
// the two fixed DoH providers on 443 (cloudflare-dns.com,
// dns.google). Unanimous subset (no extra AAAA) = ok;
// unanimous wrong record/NXDOMAIN/empty = definite not-ready;
// disagreement or any provider failure = inconclusive. No
// public-record address is ever dialled.

func stubPublicRecord(t *testing.T, answers map[string]publicRecordAnswer) *atomic.Int64 {
	t.Helper()
	calls := new(atomic.Int64)
	old := getPublicRecordQuery()
	setPublicRecordQuery(func(_ context.Context, provider publicRecordProvider, _ string) publicRecordAnswer {
		calls.Add(1)
		ans, ok := answers[provider.host]
		if !ok {
			return publicRecordAnswer{provider: provider.host,
				err: errors.New("no stub answer")}
		}
		ans.provider = provider.host
		return ans
	})
	t.Cleanup(func() { setPublicRecordQuery(old) })
	return calls
}

func stubPublicRecordFail(t *testing.T) {
	t.Helper()
	stubPublicRecord(t, map[string]publicRecordAnswer{
		"cloudflare-dns.com": {err: errors.New("dial 1.1.1.1:443: timeout")},
		"dns.google":         {err: errors.New("dial 8.8.8.8:443: timeout")},
	})
}

func stubPublicRecordBoth(t *testing.T, ans publicRecordAnswer) *atomic.Int64 {
	t.Helper()
	return stubPublicRecord(t, map[string]publicRecordAnswer{
		"cloudflare-dns.com": ans,
		"dns.google":         ans,
	})
}

func TestRound42SplitHorizonPublicRecordVerifiedOK(t *testing.T) {
	r34SplitLookup(t)
	calls := r34StubLegs(t, nil, nil)
	// r34StubLegs installs the both-fail stub; override with
	// the unanimous correct record (cleanup is LIFO).
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("verified split-horizon verdict wrong: %+v", p)
	}
	for _, want := range []string{
		"split-horizon", "via " + r34NodeIP,
		"at least two fixed DoH providers", "443",
		"subset of this gateway's proven", "no extra AAAA",
		"externally verified", "Secondary DNS stays empty",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("error %q missing %q", p.Error, want)
		}
	}
	// Only the node hostname legs ran; no control and no
	// public-record address was dialled as a node leg.
	if len(*calls) != 2 {
		t.Fatalf("legs = %v, want exactly the two node legs", *calls)
	}
	for _, c := range *calls {
		if c.host != r34Host {
			t.Fatalf("unexpected dialled host %q", c.host)
		}
	}
}

func TestRound42PublicRecordSubsetOfProvenSet(t *testing.T) {
	const secondIP = "45.33.20.9"
	r34SplitLookup(t)
	r34StubLegs(t, nil, nil)
	// Record carries both proven addresses of this gateway.
	stubPublicRecordBoth(t, publicRecordAnswer{
		ips: []string{secondIP, r34NodeIP}})
	p := ProbeTransportsExternalWithFallbackIPs(context.Background(),
		r34Host, 853, 0, r34NodeIP, []string{r34NodeIP, secondIP})
	if !p.DoTOK || p.DoTInconclusive {
		t.Fatalf("two-proven-address record not ok: %+v", p)
	}
	// Record carrying only one of the proven addresses is
	// still exactly a subset.
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{secondIP}})
	p = ProbeTransportsExternalWithFallbackIPs(context.Background(),
		r34Host, 853, 0, r34NodeIP, []string{r34NodeIP, secondIP})
	if !p.DoTOK || p.DoTInconclusive {
		t.Fatalf("subset record not ok: %+v", p)
	}
}

func TestRound42PublicRecordWrongUnanimousDefinite(t *testing.T) {
	cases := []struct {
		name string
		ans  publicRecordAnswer
		want []string
	}{
		{"wrong A", publicRecordAnswer{ips: []string{"45.33.20.9"}},
			[]string{"45.33.20.9", "not a proven IP", "not ready",
				"no public-record address was dialled", "Next step:"}},
		{"extra AAAA", publicRecordAnswer{
			ips: []string{r34NodeIP, "2606:4700:4700::1111"}},
			[]string{"extra/wrong AAAA", "2606:4700:4700::1111", "not ready"}},
		{"nxdomain", publicRecordAnswer{nxdomain: true},
			[]string{"NXDOMAIN", "at least two fixed DoH providers",
				"not ready", "create the public A record"}},
		{"empty", publicRecordAnswer{},
			[]string{"no A/AAAA address", "not ready",
				"create the public A record"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r34SplitLookup(t)
			calls := r34StubLegs(t, nil, nil)
			stubPublicRecordBoth(t, tc.ans)
			p := ProbeTransportsExternalWithFallback(context.Background(),
				r34Host, 853, 8443, r34NodeIP)
			if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
				p.DoTNetworkFailure || p.DoHNetworkFailure {
				t.Fatalf("unanimous wrong record not definite: %+v", p)
			}
			for _, want := range tc.want {
				if !strings.Contains(p.Error, want) {
					t.Fatalf("error %q missing %q", p.Error, want)
				}
			}
			if !strings.Contains(p.Error, "Secondary DNS stays empty") {
				t.Fatalf("secondary rule missing: %q", p.Error)
			}
			for _, c := range *calls {
				if c.host != r34Host {
					t.Fatalf("public-record address dialled: %v", *calls)
				}
			}
		})
	}
}

func TestRound42PublicRecordDisagreementOrFailureInconclusive(t *testing.T) {
	correct := publicRecordAnswer{ips: []string{r34NodeIP}}
	cases := []struct {
		name    string
		answers map[string]publicRecordAnswer
	}{
		{"disagree sets", map[string]publicRecordAnswer{
			"cloudflare-dns.com": correct,
			"dns.google":         {ips: []string{"45.33.20.9"}}}},
		{"disagree subset sizes", map[string]publicRecordAnswer{
			"cloudflare-dns.com": correct,
			"dns.google":         {ips: []string{r34NodeIP, "45.33.20.9"}}}},
		{"one fails other correct", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {err: errors.New("timeout")},
			"dns.google":         correct}},
		{"one fails other wrong", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {err: errors.New("timeout")},
			"dns.google":         {ips: []string{"45.33.20.9"}}}},
		{"one nxdomain other correct", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {nxdomain: true},
			"dns.google":         correct}},
		{"both fail", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {err: errors.New("timeout")},
			"dns.google":         {err: errors.New("refused")}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r34SplitLookup(t)
			r34StubLegs(t, nil, nil)
			stubPublicRecord(t, tc.answers)
			p := ProbeTransportsExternalWithFallback(context.Background(),
				r34Host, 853, 8443, r34NodeIP)
			if p.DoTOK || p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive {
				t.Fatalf("disagreement/failure not inconclusive: %+v", p)
			}
			if !strings.Contains(p.Error, "two-provider quorum") {
				t.Fatalf("diagnosis missing: %q", p.Error)
			}
		})
	}
}

func TestRound42PublicRecordNotConsultedWhenDirectLegFails(t *testing.T) {
	// AMENDED round 46: a failed direct leg beside a healthy
	// control DOES consult the record now, and a verified
	// record rescues to ok+inconclusive (never externally
	// verified). Wrong/unverifiable records stay definite;
	// see round46 tests.
	r34SplitLookup(t)
	r34StubLegs(t, dialErr(), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTOK || !p.DoTInconclusive || p.DoTNetworkFailure {
		t.Fatalf("failed direct leg rescue wrong: %+v", p)
	}
	if calls.Load() == 0 {
		t.Fatal("public record not consulted for failed direct leg")
	}
	if !strings.Contains(p.Error, "NOT a successful external dial") {
		t.Fatalf("rescue warning missing: %q", p.Error)
	}
}

func TestRound42PublicRecordProvidersFixed(t *testing.T) {
	if len(publicRecordProviders) != 5 ||
		publicRecordProviders[0].host != "cloudflare-dns.com" ||
		publicRecordProviders[1].host != "dns.google" ||
		publicRecordProviders[2].host != "dns.quad9.net" ||
		publicRecordProviders[3].host != "unfiltered.adguard-dns.com" ||
		publicRecordProviders[4].host != "doh.opendns.com" {
		t.Fatalf("providers = %+v", publicRecordProviders)
	}
	for _, provider := range publicRecordProviders {
		if len(provider.ips) == 0 {
			t.Fatalf("provider %s has no pinned address", provider.host)
		}
		for _, ip := range provider.ips {
			if parsed := net.ParseIP(ip); parsed == nil ||
				!isPublicProbeIP(parsed) {
				t.Fatalf("provider %s pinned ip %q not public", provider.host, ip)
			}
		}
	}
}

// Round 42 listener status: defer is structured and never
// silent, the real bind address is reported, and extra
// same-host binds serve best-effort beside the primary.
func TestRound42ListenerStatusDeferAndExtraBind(t *testing.T) {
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
	// No certificate yet: both wanted listeners defer with a
	// structured reason naming the hostname.
	s := NewServer(stubHandler{}, nil,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		"127.0.0.1", dnsPort, dotPort, dohPort)
	s.SetTransportHostname("dns.node.example")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	statuses := s.TransportListenerStatuses()
	if len(statuses) != 2 {
		t.Fatalf("statuses = %+v", statuses)
	}
	for _, st := range statuses {
		if st.State != "deferred" || st.Serving || st.BindAddress != "" ||
			st.CertHostname != "dns.node.example" || st.DeferReason == "" ||
			!strings.Contains(st.DeferReason, "dns.node.example") {
			t.Fatalf("deferred status wrong: %+v", st)
		}
	}
	s.Stop()

	// Valid (self-signed) pair + extra same-host address:
	// primary and extra both bind and answer.
	s2 := NewServer(stubHandler{}, selfSignedTLS(t),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		"127.0.0.1", dnsPort, dotPort, dohPort)
	s2.SetTransportHostname("localhost")
	s2.SetExtraTLSBindHosts("127.0.0.2")
	if err := s2.Start(); err != nil {
		t.Fatal(err)
	}
	defer s2.Stop()
	for _, st := range s2.TransportListenerStatuses() {
		if st.State != "serving" || !st.Serving || st.DeferReason != "" ||
			st.BindError != "" {
			t.Fatalf("serving status wrong: %+v", st)
		}
		joined := strings.Join(st.BindAddresses, ",")
		if !strings.Contains(joined, "127.0.0.1:"+strconv.Itoa(st.Port)) ||
			!strings.Contains(joined, "127.0.0.2:"+strconv.Itoa(st.Port)) {
			t.Fatalf("bind addresses = %v, want primary+extra", st.BindAddresses)
		}
		if st.BindAddress != "127.0.0.1:"+strconv.Itoa(st.Port) {
			t.Fatalf("actual bind address = %q", st.BindAddress)
		}
	}
	for _, addr := range []string{
		net.JoinHostPort("127.0.0.2", strconv.Itoa(dotPort)),
		net.JoinHostPort("127.0.0.2", strconv.Itoa(dohPort)),
	} {
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("extra bind %s refused: %v", addr, err)
		}
		_ = raw.Close()
	}
}

func TestRound42ExtraBindFailureBestEffort(t *testing.T) {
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
	// Another instance owns the extra DoH address.
	occupier, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.2", strconv.Itoa(dohPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer occupier.Close()
	s := NewServer(stubHandler{}, selfSignedTLS(t),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		"127.0.0.1", dnsPort, dotPort, dohPort)
	s.SetTransportHostname("localhost")
	s.SetExtraTLSBindHosts("127.0.0.2")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, st := range s.TransportListenerStatuses() {
		if st.State != "serving" || !st.Serving {
			t.Fatalf("primary hurt by extra bind failure: %+v", st)
		}
		if st.Transport == "DoH" &&
			(len(st.ExtraBindErrors) != 1 ||
				!strings.Contains(st.ExtraBindErrors[0], "127.0.0.2")) {
			t.Fatalf("extra bind error not reported: %+v", st)
		}
		if st.Transport == "DoT" && len(st.ExtraBindErrors) != 0 {
			t.Fatalf("healthy extra DoT blamed: %+v", st)
		}
	}
	// Disabling DoH closes its extra bind too (the occupier
	// still owns 127.0.0.2, the primary port frees).
	if err := s.SetDoHEnabled(false); err != nil {
		t.Fatal(err)
	}
	for _, st := range s.TransportListenerStatuses() {
		if st.Transport == "DoH" && (st.State != "disabled" ||
			len(st.BindAddresses) != 0) {
			t.Fatalf("disabled DoH status wrong: %+v", st)
		}
	}
}
