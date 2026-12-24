package cache

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The DO/CD variant is part of an answer's identity, and the OPT record and
// AD/CD bits are part of an exchange, not an answer. These tests pin both
// halves: variants never serve each other's entries, and what is stored
// carries nothing from the fetching exchange into the next client's reply.

// answerIP is answerFor with a chosen address, so a test can tell which
// variant's entry it was served.
func answerIP(name, ip string) (dns.Question, *dns.Msg) {
	fqdn := dns.Fqdn(name)
	q := dns.Question{Name: fqdn, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	m := new(dns.Msg)
	m.Question = []dns.Question{q}
	rr, err := dns.NewRR(fmt.Sprintf("%s 300 IN A %s", fqdn, ip))
	if err != nil {
		panic(err)
	}
	m.Answer = []dns.RR{rr}
	return q, m
}

func servedIP(msg *dns.Msg) string {
	if msg == nil || len(msg.Answer) == 0 {
		return ""
	}
	if a, ok := msg.Answer[0].(*dns.A); ok {
		return a.A.String()
	}
	return ""
}

// requestFor builds a query in a given variant. edns=false sends no OPT at
// all, which is DO=0 by definition and must land in the same entry as an
// explicit DO=0 OPT.
func requestFor(name string, v Variant, edns, ad bool) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), dns.TypeA)
	req.RecursionDesired = true
	req.CheckingDisabled = v.CD
	req.AuthenticatedData = ad
	if edns {
		req.SetEdns0(1232, v.DO)
	}
	return req
}

func TestVariantOf(t *testing.T) {
	if got := VariantOf(nil); got != (Variant{}) {
		t.Errorf("VariantOf(nil) = %+v, want the plain variant", got)
	}
	if got := VariantOf(requestFor("v.example", Variant{}, false, false)); got != (Variant{}) {
		t.Errorf("plain query variant = %+v, want plain", got)
	}
	if got := VariantOf(requestFor("v.example", Variant{DO: true, CD: true}, true, false)); got != (Variant{DO: true, CD: true}) {
		t.Errorf("DO+CD query variant = %+v, want {DO:true CD:true}", got)
	}
	// CD without OPT is still CD: the bit lives in the header, not the OPT.
	if got := VariantOf(requestFor("v.example", Variant{CD: true}, false, false)); got != (Variant{CD: true}) {
		t.Errorf("CD-only query variant = %+v, want {CD:true}", got)
	}
}

// One question, four variants, four different answers. Before the variant was
// in the key, whichever was fetched first — DNSSEC records and all, or an
// unvalidated CD answer — was served to every later client.
func TestVariantsAreSeparateEntries(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()

	variants := []struct {
		v  Variant
		ip string
	}{
		{Variant{}, "198.51.100.1"},
		{Variant{DO: true}, "198.51.100.2"},
		{Variant{CD: true}, "198.51.100.3"},
		{Variant{DO: true, CD: true}, "198.51.100.4"},
	}
	var q dns.Question
	for _, tc := range variants {
		var msg *dns.Msg
		q, msg = answerIP("variants.example", tc.ip)
		c.PutVariant(q, tc.v, msg)
	}
	if n := c.Count(); n != len(variants) {
		t.Fatalf("entry count = %d, want %d — variants overwrote each other", n, len(variants))
	}
	for _, tc := range variants {
		if got := servedIP(c.GetVariant(q, tc.v)); got != tc.ip {
			t.Errorf("variant %+v served %s, want %s", tc.v, got, tc.ip)
		}
		// The request path must agree with the variant path.
		resp, _ := c.LookupRequest(requestFor("variants.example", tc.v, true, false))
		if got := servedIP(resp); got != tc.ip {
			t.Errorf("request variant %+v served %s, want %s", tc.v, got, tc.ip)
		}
	}
	// A plain query with no OPT is the DO=0 entry, not a fifth one.
	resp, _ := c.LookupRequest(requestFor("variants.example", Variant{}, false, false))
	if got := servedIP(resp); got != "198.51.100.1" {
		t.Errorf("no-OPT query served %s, want the plain variant's 198.51.100.1", got)
	}
}

// What Put stores must carry nothing from the fetching exchange: no OPT
// record (so no ECS echo, no NSID, no upstream UDP size), no AD, no CD. The
// caller's message — the one being sent to the fetching client — is untouched.
func TestPutStripsExchangeStateFromStoredCopy(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()

	q, msg := answerIP("strip.example", "198.51.100.7")
	msg.AuthenticatedData = true
	msg.CheckingDisabled = true
	msg.SetEdns0(4096, true)
	opt := msg.IsEdns0()
	opt.Option = append(opt.Option,
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.ParseIP("203.0.113.0")},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6162"},
	)
	c.PutVariant(q, Variant{DO: true, CD: true}, msg)

	if msg.IsEdns0() == nil || !msg.AuthenticatedData {
		t.Error("Put rewrote the caller's message")
	}
	got := c.GetVariant(q, Variant{DO: true, CD: true})
	if got == nil {
		t.Fatal("stored answer reported as a miss")
	}
	if got.IsEdns0() != nil {
		t.Error("stored answer kept the upstream OPT record (ECS echo included)")
	}
	if got.AuthenticatedData || got.CheckingDisabled {
		t.Errorf("stored answer kept AD=%v CD=%v from the fetching exchange", got.AuthenticatedData, got.CheckingDisabled)
	}
}

// The reply to a cached answer is rebuilt from the request: OPT exactly when
// the request carried one, with the request's DO and no options; AD only for
// a client that asked (AD or DO) and did not disable checking; CD mirrored.
func TestLookupRequestRebuildsOPTAndAD(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()

	// An authenticated plain-variant answer whose fetching exchange carried
	// an ECS echo.
	q, msg := answerIP("rebuild.example", "198.51.100.7")
	msg.AuthenticatedData = true
	msg.SetEdns0(4096, false)
	msg.IsEdns0().Option = append(msg.IsEdns0().Option,
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.ParseIP("203.0.113.0")})
	c.Put(q, msg)

	cases := []struct {
		desc    string
		req     *dns.Msg
		wantOPT bool
		wantAD  bool
	}{
		{"no OPT, no AD: bare reply", requestFor("rebuild.example", Variant{}, false, false), false, false},
		{"OPT without AD or DO: OPT back, AD withheld", requestFor("rebuild.example", Variant{}, true, false), true, false},
		{"OPT with AD: AD shown", requestFor("rebuild.example", Variant{}, true, true), true, true},
		{"AD without OPT: AD shown, still no OPT", requestFor("rebuild.example", Variant{}, false, true), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			tc.req.Id = 0x1234
			resp, _ := c.LookupRequest(tc.req)
			if resp == nil {
				t.Fatal("cached answer reported as a miss")
			}
			if resp.Id != 0x1234 {
				t.Errorf("reply ID = %#x, want the request's 0x1234", resp.Id)
			}
			if resp.AuthenticatedData != tc.wantAD {
				t.Errorf("AD = %v, want %v", resp.AuthenticatedData, tc.wantAD)
			}
			if resp.CheckingDisabled {
				t.Error("CD set on a reply to a CD=0 request")
			}
			opt := resp.IsEdns0()
			if (opt != nil) != tc.wantOPT {
				t.Fatalf("OPT present = %v, want %v", opt != nil, tc.wantOPT)
			}
			if opt != nil {
				if opt.Do() {
					t.Error("rebuilt OPT has DO set for a DO=0 request")
				}
				if len(opt.Option) != 0 {
					t.Errorf("rebuilt OPT carries %d options (ECS echo?), want none", len(opt.Option))
				}
			}
		})
	}

	// DO entitles the client to AD even without the AD bit in the query, and
	// CD takes it away again even with both bits asking.
	_, doMsg := answerIP("rebuild.example", "198.51.100.8")
	doMsg.AuthenticatedData = true
	c.PutVariant(q, Variant{DO: true}, doMsg)
	resp, _ := c.LookupRequest(requestFor("rebuild.example", Variant{DO: true}, true, false))
	if resp == nil || !resp.AuthenticatedData {
		t.Error("DO=1 request was not shown the AD the upstream set")
	}
	if opt := resp.IsEdns0(); opt == nil || !opt.Do() {
		t.Error("DO=1 request got a reply without DO in its OPT record")
	}

	_, cdMsg := answerIP("rebuild.example", "198.51.100.9")
	cdMsg.AuthenticatedData = true // an upstream should not, with CD set; belt and braces
	c.PutVariant(q, Variant{CD: true}, cdMsg)
	resp, _ = c.LookupRequest(requestFor("rebuild.example", Variant{CD: true}, true, true))
	if resp == nil {
		t.Fatal("CD variant reported as a miss")
	}
	if resp.AuthenticatedData {
		t.Error("AD shown to a client that disabled checking")
	}
	if !resp.CheckingDisabled {
		t.Error("CD not mirrored back to the client that set it")
	}
}

// A negative answer's lifetime comes from its SOA (RFC 2308). Without one
// there is no vouched lifetime, so it is not cached at all rather than held
// for the configured floor on no authority.
func TestNegativeWithoutSOAIsNotCached(t *testing.T) {
	soa := func(name string, minttl uint32) dns.RR {
		rr, err := dns.NewRR(fmt.Sprintf("%s 300 IN SOA ns1.example. host.example. 1 7200 900 1209600 %d", name, minttl))
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	negative := func(name string, rcode int, withSOA bool) (dns.Question, *dns.Msg) {
		q := dns.Question{Name: dns.Fqdn(name), Qtype: dns.TypeA, Qclass: dns.ClassINET}
		m := new(dns.Msg)
		m.Question = []dns.Question{q}
		m.Rcode = rcode
		if withSOA {
			m.Ns = []dns.RR{soa(q.Name, 300)}
		}
		return q, m
	}

	cases := []struct {
		desc  string
		rcode int
		soa   bool
		want  bool
	}{
		{"NXDOMAIN with SOA is cached", dns.RcodeNameError, true, true},
		{"NXDOMAIN without SOA is not cached", dns.RcodeNameError, false, false},
		{"NODATA with SOA is cached", dns.RcodeSuccess, true, true},
		{"NODATA without SOA is not cached", dns.RcodeSuccess, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			c := NewCache(1024, 60, 3600)
			defer c.Close()
			q, msg := negative("negative.example", tc.rcode, tc.soa)
			c.Put(q, msg)
			if cached := c.Get(q) != nil; cached != tc.want {
				t.Errorf("cached = %v, want %v", cached, tc.want)
			}
		})
	}

	// A positive answer needs no SOA: a CNAME chain with no terminal record
	// in this reply is still an answer with its own TTL.
	c := NewCache(1024, 60, 3600)
	defer c.Close()
	q := dns.Question{Name: "alias.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	m := new(dns.Msg)
	m.Question = []dns.Question{q}
	cname, err := dns.NewRR("alias.example. 300 IN CNAME target.example.")
	if err != nil {
		t.Fatal(err)
	}
	m.Answer = []dns.RR{cname}
	c.Put(q, m)
	if c.Get(q) == nil {
		t.Error("a CNAME-only positive answer was treated as negative and dropped")
	}
}

// Prefetch must renew the variant that is expiring, in that variant: the
// refresher receives it, and the replacement lands in the same entry rather
// than overwriting (or being overwritten by) the plain one.
func TestPrefetchPreservesVariant(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()

	want := Variant{DO: true, CD: true}
	seen := make(chan Variant, 1)
	c.SetRefresher(func(q dns.Question, v Variant) (*dns.Msg, error) {
		select {
		case seen <- v:
		default:
		}
		_, msg := answerIP(q.Name, refreshedIP)
		return msg, nil
	})

	q, msg := answerIP("prefetch-variant.example", "198.51.100.7")
	c.PutVariant(q, want, msg)
	backdateVariant(t, c, q, want, 275*time.Second) // inside the prefetch window

	resp, stale := c.LookupRequest(requestFor("prefetch-variant.example", want, true, false))
	if resp == nil || stale {
		t.Fatal("live variant entry was not served fresh")
	}

	select {
	case got := <-seen:
		if got != want {
			t.Errorf("refresher was called for variant %+v, want %+v", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no refresh started for the expiring variant entry")
	}
	waitFor(t, "the refreshed answer to land in the same variant", func() bool {
		return servedIP(c.GetVariant(q, want)) == refreshedIP
	})
	if got := c.Get(q); got != nil {
		t.Error("the refresh leaked into the plain variant's entry")
	}
}

// A truncated answer must never enter the cache: a background refresh whose
// TCP retry failed would otherwise replace a healthy entry with TC=1 and
// serve it to every later client, TCP included.
func TestTruncatedAnswerIsNotCached(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()
	q, m := answerIP("tc.example", "198.51.100.9")
	m.Truncated = true
	c.PutVariant(q, Variant{}, m)
	if got, _ := c.LookupRequest(requestFor("tc.example", Variant{}, false, false)); got != nil {
		t.Errorf("truncated answer was cached and served: %v", got)
	}
}
