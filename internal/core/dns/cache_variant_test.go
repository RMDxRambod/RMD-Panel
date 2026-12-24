package dns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
)

// The handler's half of the cache variant rules. Entries are seeded the way
// an upstream answer would be stored (AD set, OPT carrying an ECS echo and an
// NSID) and then asked for in each variant: every client must get its own
// variant's answer, rebuilt for its request, with nothing from the fetching
// exchange replayed. The upstream pool points at a documentation address, so
// an answer can only have come from the cache.

const variantName = "cache-variant.internal.test."

func seedVariant(t *testing.T, c *cache.Cache, v cache.Variant, ip string) {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(variantName, dns.TypeA)
	req.CheckingDisabled = v.CD
	req.SetEdns0(1232, v.DO)

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.AuthenticatedData = true
	rr, err := dns.NewRR(variantName + " 300 IN A " + ip)
	if err != nil {
		t.Fatal(err)
	}
	resp.Answer = append(resp.Answer, rr)
	resp.SetEdns0(4096, v.DO)
	resp.IsEdns0().Option = append(resp.IsEdns0().Option,
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.ParseIP("203.0.113.0")},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6162"},
	)
	c.PutRequest(req, resp)
}

func TestHandlerServesEachVariantFromCacheRebuilt(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	pool := upstream.NewUpstreamPool([]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	h := NewHandler(&dummyAccess{}, c, matcher.NewMatcher(), pool, nil, "198.51.100.1")

	seedVariant(t, c, cache.Variant{}, "198.51.100.1")
	seedVariant(t, c, cache.Variant{DO: true}, "198.51.100.2")
	seedVariant(t, c, cache.Variant{CD: true}, "198.51.100.3")

	ask := func(v cache.Variant, edns, ad bool) *dns.Msg {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(variantName, dns.TypeA)
		req.RecursionDesired = true
		req.CheckingDisabled = v.CD
		req.AuthenticatedData = ad
		if edns {
			req.SetEdns0(1232, v.DO)
		}
		resp := h.ProcessQuery(req, "192.0.2.10", "UDP")
		if resp == nil || len(resp.Answer) != 1 {
			t.Fatalf("variant %+v edns=%v: resp = %v, want one cached answer", v, edns, resp)
		}
		if opt := resp.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if o.Option() == dns.EDNS0SUBNET {
					t.Errorf("variant %+v: reply carries an ECS option from the fetching exchange", v)
				}
			}
		}
		return resp
	}
	ipOf := func(resp *dns.Msg) string { return resp.Answer[0].(*dns.A).A.String() }

	// Plain: AD withheld until asked for, from the same stored entry.
	if resp := ask(cache.Variant{}, true, false); ipOf(resp) != "198.51.100.1" || resp.AuthenticatedData {
		t.Errorf("plain reply = %s AD=%v, want 198.51.100.1 with AD withheld", ipOf(resp), resp.AuthenticatedData)
	}
	if resp := ask(cache.Variant{}, true, true); ipOf(resp) != "198.51.100.1" || !resp.AuthenticatedData {
		t.Errorf("plain+AD reply = %s AD=%v, want 198.51.100.1 with AD shown", ipOf(resp), resp.AuthenticatedData)
	}
	// Bare query: same plain entry, answered bare.
	if resp := ask(cache.Variant{}, false, false); ipOf(resp) != "198.51.100.1" || resp.IsEdns0() != nil || resp.AuthenticatedData {
		t.Errorf("bare reply = %s OPT=%v AD=%v, want 198.51.100.1 with no OPT and no AD",
			ipOf(resp), resp.IsEdns0() != nil, resp.AuthenticatedData)
	}
	// DO: its own entry, DO and AD in the reply.
	resp := ask(cache.Variant{DO: true}, true, false)
	if ipOf(resp) != "198.51.100.2" {
		t.Errorf("DO reply = %s, want 198.51.100.2 — served another variant's entry", ipOf(resp))
	}
	if opt := resp.IsEdns0(); opt == nil || !opt.Do() {
		t.Error("DO reply carries no OPT with DO set")
	}
	if !resp.AuthenticatedData {
		t.Error("DO client was not shown AD")
	}
	// CD: its own entry, CD mirrored, AD never shown.
	resp = ask(cache.Variant{CD: true}, true, true)
	if ipOf(resp) != "198.51.100.3" {
		t.Errorf("CD reply = %s, want 198.51.100.3 — served another variant's entry", ipOf(resp))
	}
	if !resp.CheckingDisabled || resp.AuthenticatedData {
		t.Errorf("CD reply CD=%v AD=%v, want CD mirrored and AD withheld", resp.CheckingDisabled, resp.AuthenticatedData)
	}
}

// A background refresh must re-ask in the expiring entry's variant, carrying
// nothing of the client that triggered it.
func TestBuildRefreshQueryPreservesVariant(t *testing.T) {
	q := dns.Question{Name: variantName, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	for _, v := range []cache.Variant{{}, {DO: true}, {CD: true}, {DO: true, CD: true}} {
		m := buildRefreshQuery(q, v)
		if got := cache.VariantOf(m); got != v {
			t.Errorf("refresh query variant = %+v, want %+v", got, v)
		}
		if opt := m.IsEdns0(); opt != nil && len(opt.Option) != 0 {
			t.Errorf("variant %+v: refresh query carries %d EDNS0 options, want none (no client ECS)", v, len(opt.Option))
		}
		if !m.RecursionDesired || len(m.Question) != 1 || m.Question[0] != q {
			t.Errorf("variant %+v: refresh query = %v, want the question with RD set", v, m.Question)
		}
	}
}

// The fresh upstream reply gets the same rebuilding as a cached one, except
// that unrelated options (an EDE explaining a refusal) survive — only the
// ECS echo is dropped.
func TestNormalizeUpstreamReply(t *testing.T) {
	upstreamReply := func(req *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.AuthenticatedData = true
		resp.SetEdns0(4096, true) // upstream's DO, whatever the client asked
		resp.IsEdns0().Option = append(resp.IsEdns0().Option,
			&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.ParseIP("203.0.113.0")},
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered, ExtraText: "filtered"},
		)
		return resp
	}
	request := func(edns, do, cd, ad bool) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(variantName, dns.TypeA)
		req.CheckingDisabled = cd
		req.AuthenticatedData = ad
		if edns {
			req.SetEdns0(1232, do)
		}
		return req
	}

	// EDNS client, DO=0: OPT kept with DO corrected, ECS dropped, EDE kept,
	// AD withheld.
	req := request(true, false, false, false)
	resp := upstreamReply(req)
	normalizeUpstreamReply(resp, req)
	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("OPT dropped from a reply to an EDNS0 query")
	}
	if opt.Do() {
		t.Error("upstream's DO=1 replayed to a DO=0 client")
	}
	if resp.AuthenticatedData {
		t.Error("AD shown to a client that asked for neither AD nor DO")
	}
	var sawEDE bool
	for _, o := range opt.Option {
		if o.Option() == dns.EDNS0SUBNET {
			t.Error("ECS echo left in the reply")
		}
		if o.Option() == dns.EDNS0EDE {
			sawEDE = true
		}
	}
	if !sawEDE {
		t.Error("EDE option dropped along with the ECS echo")
	}

	// Bare client: no OPT invented from the upstream's, no AD.
	req = request(false, false, false, false)
	resp = upstreamReply(req)
	normalizeUpstreamReply(resp, req)
	if resp.IsEdns0() != nil {
		t.Error("bare query answered with the upstream's OPT record")
	}
	if resp.AuthenticatedData {
		t.Error("AD shown on a bare reply")
	}

	// CD client: CD mirrored, AD withheld even though AD was asked for.
	req = request(true, true, true, true)
	resp = upstreamReply(req)
	normalizeUpstreamReply(resp, req)
	if !resp.CheckingDisabled || resp.AuthenticatedData {
		t.Errorf("CD reply CD=%v AD=%v, want CD mirrored and AD withheld", resp.CheckingDisabled, resp.AuthenticatedData)
	}

	// An extended rcode cannot reach a bare client: SERVFAIL, bare, rather
	// than NOERROR with the meaningful bits dropped.
	req = request(false, false, false, false)
	resp = upstreamReply(req)
	resp.IsEdns0().SetExtendedRcode(dns.RcodeBadVers)
	rr, err := dns.NewRR(variantName + " 300 IN A 198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Answer = append(resp.Answer, rr)
	normalizeUpstreamReply(resp, req)
	if resp.Rcode != dns.RcodeServerFailure || resp.IsEdns0() != nil || len(resp.Answer) != 0 {
		t.Errorf("extended-rcode reply to bare client = rcode %d OPT=%v answers=%d, want bare SERVFAIL",
			resp.Rcode, resp.IsEdns0() != nil, len(resp.Answer))
	}
}
