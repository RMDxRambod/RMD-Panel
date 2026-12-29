package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

// Plain-path reply contract: every locally generated answer
// (proxied A, AAAA/HTTPS sink, REFUSED) must carry RA=1 and,
// for an EDNS0 query, a mirrored OPT record — exactly like a
// direct upstream answer. miekg's SetReply/SetRcode set
// neither, so proxied gaming names used to answer RA=0 with
// no OPT while ordinary names answered RA=1 with OPT: the
// same server looked recursive for everything except the
// names it exists for, which stub resolvers and DNS-Changer
// forwarders may distrust or deprioritise.

type registeredAccess struct{ ip string }

func (a registeredAccess) IsIPAllowed(ip string) (*database.Client, bool) {
	if ip == a.ip {
		return &database.Client{
			ID: "u1", Name: "Rico", ProfilePlan: "gaming",
			Enabled: true,
		}, true
	}
	return nil, false
}
func (a registeredAccess) IsAllowAll() bool { return false }

func plainPathHandler(t *testing.T) *Handler {
	t.Helper()
	c := cache.NewCache(1000, 60, 3600)
	t.Cleanup(c.Close)
	m := matcher.NewMatcher()
	m.SetAllowedPlans([]string{"gaming"})
	// Dead upstream: direct names SERVFAIL fast, proxied
	// names never touch it.
	u := upstream.NewUpstreamPool(
		[]string{"127.0.0.1:9"}, 300*time.Millisecond, false, "")
	h := NewHandler(registeredAccess{ip: "203.0.113.7"}, c, m, u,
		nil, "198.51.100.10")
	h.SetRateLimit(0)
	return h
}

func ednsQuery(name string, qtype uint16) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	req.RecursionDesired = true
	req.SetEdns0(1232, false)
	return req
}

func TestPlainPathLocalRepliesCarryRAAndOPT(t *testing.T) {
	h := plainPathHandler(t)
	cases := []struct {
		name       string
		qtype      uint16
		from       string
		wantRcode  int
		wantAnswer string // A answer IP, "" = empty answer
	}{
		// Registered user, proxied gaming name (PSN).
		{"auth.np.ac.playstation.net", dns.TypeA,
			"203.0.113.7", dns.RcodeSuccess, "198.51.100.10"},
		// AAAA/HTTPS sinks for the same name: empty NOERROR.
		{"auth.np.ac.playstation.net", dns.TypeAAAA,
			"203.0.113.7", dns.RcodeSuccess, ""},
		{"auth.np.ac.playstation.net", dns.TypeHTTPS,
			"203.0.113.7", dns.RcodeSuccess, ""},
		// Unregistered source: REFUSED, still RA+OPT.
		{"auth.np.ac.playstation.net", dns.TypeA,
			"203.0.113.99", dns.RcodeRefused, ""},
		// Direct name, dead upstream: SERVFAIL, still RA+OPT.
		{"example.com", dns.TypeA,
			"203.0.113.7", dns.RcodeServerFailure, ""},
	}
	for _, tc := range cases {
		resp := h.ProcessQuery(
			ednsQuery(tc.name, tc.qtype), tc.from, "UDP")
		if resp == nil {
			t.Fatalf("%s %s from %s: nil response",
				tc.name, dns.Type(tc.qtype), tc.from)
		}
		if resp.Rcode != tc.wantRcode {
			t.Fatalf("%s %s from %s: rcode %s, want %s",
				tc.name, dns.Type(tc.qtype), tc.from,
				dns.RcodeToString[resp.Rcode],
				dns.RcodeToString[tc.wantRcode])
		}
		if !resp.RecursionAvailable {
			t.Fatalf("%s %s from %s: RA=0 on a recursive answer",
				tc.name, dns.Type(tc.qtype), tc.from)
		}
		if resp.IsEdns0() == nil {
			t.Fatalf("%s %s from %s: EDNS0 query answered without OPT",
				tc.name, dns.Type(tc.qtype), tc.from)
		}
		got := ""
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok {
				got = a.A.String()
			}
		}
		if got != tc.wantAnswer {
			t.Fatalf("%s %s: A answer %q, want %q",
				tc.name, dns.Type(tc.qtype), got, tc.wantAnswer)
		}
	}
}

func TestPlainPathRefusedCarriesProhibitedEDE(t *testing.T) {
	h := plainPathHandler(t)
	resp := h.ProcessQuery(
		ednsQuery("auth.np.ac.playstation.net", dns.TypeA),
		"203.0.113.99", "UDP")
	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("REFUSED without OPT")
	}
	found := false
	for _, o := range opt.Option {
		if ede, ok := o.(*dns.EDNS0_EDE); ok &&
			ede.InfoCode == dns.ExtendedErrorCodeProhibited {
			found = true
		}
	}
	if !found {
		t.Fatalf("REFUSED without Prohibited EDE: %+v", opt.Option)
	}
	// A non-EDNS query must not gain an OPT record.
	req := new(dns.Msg)
	req.SetQuestion("auth.np.ac.playstation.net.", dns.TypeA)
	req.RecursionDesired = true
	resp = h.ProcessQuery(req, "203.0.113.7", "UDP")
	if resp.IsEdns0() != nil {
		t.Fatal("OPT invented for a non-EDNS query")
	}
	if !resp.RecursionAvailable {
		t.Fatal("RA=0 on proxied answer to non-EDNS query")
	}
}
