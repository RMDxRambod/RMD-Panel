package dns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Round 42: split-horizon public-record verification.
//
// When this panel's own resolver answers the node hostname with
// a private split-horizon address, the external leg dials only
// the gateway's proven public IP with SNI = hostname. That
// proves the listener, but until now it could never prove the
// PUBLIC A/AAAA record customers actually resolve, so the
// verdict stayed inconclusive forever on exactly the shared-
// host panels that need it most. The missing proof is fetched
// from two fixed, trusted public DoH resolvers on TCP 443
// (cloudflare-dns.com and dns.google, dialled at their pinned
// anycast addresses with full TLS verification of the provider
// hostname, so this panel's split-horizon resolver is not
// involved at all):
//
//   - both providers agree the public A/AAAA set is a non-empty
//     subset of this gateway's proven IPs (no extra or wrong
//     AAAA) AND the direct proven-IP leg succeeded: external ok;
//   - both providers agree the record is wrong (an address that
//     is not a proven IP of this gateway, an extra AAAA, an
//     empty record) or NXDOMAIN: definite not-ready with the
//     exact record named, no hysteresis;
//   - the providers disagree, or either lookup fails:
//     inconclusive, never ok and never a definite failure.
//
// No address from the public record is ever dialled here: the
// only dials are the two pinned provider addresses on 443 and
// (in the leg itself) the gateway's proven IP. A wrong record
// therefore cannot turn the panel probe into an SSRF oracle,
// and Secondary DNS delivery stays empty (single-address rule)
// whatever the record contains.

type publicRecordProvider struct {
	host string
	ips  []string // pinned anycast addresses, dialled on 443
}

// Round 44: fixed providers with a two-provider quorum. One
// provider path failing on a shared host (filtered egress,
// propagation) must not veto two agreeing providers forever;
// one provider alone still never mints a verdict.
// Round 45: five providers. The first three are dialled at
// the famous public-resolver addresses shared hosts commonly
// filter by IP (1.1.1.1 / 8.8.8.8 / 9.9.9.9), so every rescue
// lookup could fail while ordinary HTTPS egress worked.
// AdGuard (unfiltered) and OpenDNS add fixed providers whose
// endpoint addresses are not those three, and each provider
// is also tried at its own hostname's vetted public
// addresses (TLS still authenticates the fixed provider
// hostname, so a split/rebinding resolver cannot substitute
// another service).
var publicRecordProviders = []publicRecordProvider{
	{host: "cloudflare-dns.com", ips: []string{"1.1.1.1", "1.0.0.1"}},
	{host: "dns.google", ips: []string{"8.8.8.8", "8.8.4.4"}},
	{host: "dns.quad9.net", ips: []string{"9.9.9.9", "149.112.112.112"}},
	{host: "unfiltered.adguard-dns.com", ips: []string{"94.140.14.140", "94.140.14.141"}},
	{host: "doh.opendns.com", ips: []string{"208.67.222.222", "208.67.220.220"}},
}

type publicRecordState int

const (
	publicRecordInconclusive publicRecordState = iota
	publicRecordOK
	publicRecordWrong
)

type publicRecordVerdict struct {
	state publicRecordState
	msg   string
	// detail (round 43) is the record-only part of an OK
	// verdict, without the direct-leg claim msg carries: when
	// the panel could not dial the node port at all and the
	// verified record is what rescues the leg to
	// ok+inconclusive, the diagnosis must not claim the
	// direct proven-IP leg succeeded or that the transport
	// is externally verified.
	detail string
}

// publicRecordAnswer is one provider's view of the hostname.
type publicRecordAnswer struct {
	provider string
	ips      []string // canonical, sorted A+AAAA set (NOERROR)
	nxdomain bool
	err      error
}

func (a publicRecordAnswer) describe() string {
	switch {
	case a.err != nil:
		return fmt.Sprintf("%s lookup failed (%v)", a.provider, a.err)
	case a.nxdomain:
		return a.provider + " answered NXDOMAIN"
	case len(a.ips) == 0:
		return a.provider + " answered no A/AAAA record"
	default:
		return fmt.Sprintf("%s answered %s", a.provider, strings.Join(a.ips, ","))
	}
}

// publicRecordQueryFn is the per-provider lookup seam so round-42
// regression tests can drive agreement/disagreement/failure
// deterministically without a live network. Guarded by
// probeLegsMu like the other probe seams.
var publicRecordQueryFn = queryPublicRecordProvider

func getPublicRecordQuery() func(context.Context, publicRecordProvider, string) publicRecordAnswer {
	probeLegsMu.RLock()
	defer probeLegsMu.RUnlock()
	return publicRecordQueryFn
}

func setPublicRecordQuery(fn func(context.Context, publicRecordProvider, string) publicRecordAnswer) {
	probeLegsMu.Lock()
	publicRecordQueryFn = fn
	probeLegsMu.Unlock()
}

// canonicalProbeIP normalises one address for set comparison
// (IPv4-in-IPv6 unmapped), empty when unparseable.
func canonicalProbeIP(s string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// verifyPublicRecord checks the hostname's public A/AAAA record
// against this gateway's proven IPs via both fixed DoH
// providers. It never dials a record address.
func verifyPublicRecord(ctx context.Context, host string, provenIPs []string) publicRecordVerdict {
	proven := map[string]bool{}
	var provenList []string
	for _, cand := range provenIPs {
		ip := canonicalProbeIP(cand)
		if ip == "" || proven[ip] {
			continue
		}
		if parsed := net.ParseIP(ip); parsed == nil || !isPublicProbeIP(parsed) {
			continue
		}
		proven[ip] = true
		provenList = append(provenList, ip)
	}
	sort.Strings(provenList)
	if len(provenList) == 0 {
		return publicRecordVerdict{state: publicRecordInconclusive,
			msg: fmt.Sprintf("public A/AAAA record for %s could not be verified: no proven public IP of this gateway is known, external verification inconclusive / از این پنل قابل راستی‌آزمایی نیست", host)}
	}
	query := getPublicRecordQuery()
	answers := make([]publicRecordAnswer, len(publicRecordProviders))
	var wg sync.WaitGroup
	for i, provider := range publicRecordProviders {
		wg.Add(1)
		go func(i int, provider publicRecordProvider) {
			defer wg.Done()
			answers[i] = query(ctx, provider, host)
			// Canonicalise + sort whatever the seam returned so
			// set comparison never depends on answer order.
			seen := map[string]bool{}
			var ips []string
			for _, raw := range answers[i].ips {
				if ip := canonicalProbeIP(raw); ip != "" && !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
			}
			sort.Strings(ips)
			answers[i].ips = ips
		}(i, provider)
	}
	wg.Wait()
	var details []string
	for _, a := range answers {
		details = append(details, a.describe())
	}
	detail := strings.Join(details, " and ")
	provenText := strings.Join(provenList, ",")

	// Round 44 quorum: at least two providers agree on the
	// exact answer (NXDOMAIN, or the exact A+AAAA set).
	type quorumKey struct {
		nxdomain bool
		ips      string
	}
	groups := map[quorumKey][]publicRecordAnswer{}
	for _, a := range answers {
		if a.err != nil {
			continue
		}
		key := quorumKey{a.nxdomain, strings.Join(a.ips, ",")}
		groups[key] = append(groups[key], a)
	}
	// Round 45: a tied quorum (2 providers on the old
	// record, 2 on the new, during propagation) is
	// inconclusive, never a map-order-dependent definite
	// verdict.
	var quorum *publicRecordAnswer
	quorums := 0
	for _, members := range groups {
		if len(members) >= 2 {
			quorums++
			m := members[0]
			quorum = &m
		}
	}
	if quorums != 1 {
		quorum = nil
	}
	if quorum != nil && quorum.nxdomain {
		return publicRecordVerdict{state: publicRecordWrong,
			msg: fmt.Sprintf("public record for %s is NXDOMAIN at at least two fixed DoH providers (%s), so customers cannot resolve this hostname and this transport is not ready. Next step: create the public A record %s -> %s (and no AAAA record unless it is also a proven address of this same gateway), then wait for propagation. Secondary DNS stays empty", host, detail, host, provenText)}
	}
	if quorum == nil {
		return publicRecordVerdict{state: publicRecordInconclusive,
			msg: fmt.Sprintf("public A/AAAA record for %s could not be verified by a two-provider quorum (%s), so external verification stays inconclusive / از این پنل قابل راستی‌آزمایی نیست and no public-record address was dialled. Next step: check the public A/AAAA record for %s points only at this gateway (%s) and test from outside this host", host, detail, host, provenText)}
	}
	record := quorum.ips
	var unproven, extraAAAA []string
	for _, ip := range record {
		if !proven[ip] {
			unproven = append(unproven, ip)
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
				extraAAAA = append(extraAAAA, ip)
			}
		}
	}
	if len(record) > 0 && len(unproven) == 0 {
		recordOnly := fmt.Sprintf("public A/AAAA record for %s verified via at least two fixed DoH providers on 443 (%s), exactly a subset of this gateway's proven IP(s) %s with no extra AAAA", host, detail, provenText)
		return publicRecordVerdict{state: publicRecordOK, detail: recordOnly,
			msg: fmt.Sprintf("%s, and the direct proven-IP leg with SNI %s succeeded, so this transport is externally verified. Secondary DNS stays empty", recordOnly, host)}
	}
	extra := ""
	if len(extraAAAA) > 0 {
		extra = fmt.Sprintf(", including extra/wrong AAAA %s that is not a proven address of this gateway", strings.Join(extraAAAA, ","))
	}
	if len(record) == 0 {
		return publicRecordVerdict{state: publicRecordWrong,
			msg: fmt.Sprintf("public record for %s has no A/AAAA address at at least two fixed DoH providers (%s), so customers cannot resolve this hostname and this transport is not ready. Next step: create the public A record %s -> %s (and no AAAA record unless it is also a proven address of this same gateway). Secondary DNS stays empty", host, detail, host, provenText)}
	}
	return publicRecordVerdict{state: publicRecordWrong,
		msg: fmt.Sprintf("public A/AAAA record for %s points at %s (%s), which is not a proven IP of this gateway (proven: %s)%s, so customers resolving the public record do not reach this node and this transport is not ready, and no public-record address was dialled. Next step: fix the public record so %s resolves only to %s and remove any other A/AAAA record. Secondary DNS stays empty", host, strings.Join(unproven, ","), detail, provenText, extra, host, provenText)}
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// queryPublicRecordProvider asks one fixed provider for the
// hostname's A and AAAA records over DoH on 443. The provider
// hostname is TLS-verified; the dial goes to its pinned anycast
// address, never to an address from any DNS answer.
func queryPublicRecordProvider(ctx context.Context, provider publicRecordProvider, host string) publicRecordAnswer {
	ans := publicRecordAnswer{provider: provider.host}
	var ips []string
	nxdomain := 0
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		got, nx, err := queryPublicRecordType(ctx, provider, host, qtype)
		if err != nil {
			ans.err = err
			return ans
		}
		if nx {
			nxdomain++
			continue
		}
		ips = append(ips, got...)
	}
	switch nxdomain {
	case 2:
		ans.nxdomain = true
	case 1:
		// A name cannot exist for one family and NXDOMAIN for
		// the other; that provider view is inconsistent.
		ans.err = fmt.Errorf("inconsistent NXDOMAIN for one address family")
	default:
		ans.ips = ips
	}
	return ans
}

func queryPublicRecordType(ctx context.Context, provider publicRecordProvider, host string, qtype uint16) ([]string, bool, error) {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(host), qtype)
	req.RecursionDesired = true
	raw, err := req.Pack()
	if err != nil {
		return nil, false, err
	}
	var lastErr error
	for _, pinned := range publicRecordCandidates(ctx, provider) {
		ips, nx, err := queryPublicRecordAt(ctx, provider.host, pinned, req, raw)
		if err == nil {
			return ips, nx, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, false, lastErr
}

// publicRecordCandidates is the dial list for one fixed
// provider: its own hostname's vetted public addresses first
// (cloudflare-dns.com resolves to ordinary Cloudflare
// anycast, not only 1.1.1.1), then the pinned anycast
// addresses. Every candidate is public-vetted and TLS
// verifies the provider hostname, so the panel resolver can
// at worst make this provider lookup fail -- it cannot
// redirect the query to another service or an internal host.
func publicRecordCandidates(ctx context.Context, provider publicRecordProvider) []string {
	var candidates []string
	seen := map[string]bool{}
	add := func(ip string) {
		if ip != "" && !seen[ip] && len(candidates) < 4 {
			seen[ip] = true
			candidates = append(candidates, ip)
		}
	}
	if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, provider.host); err == nil {
		for _, addr := range addrs {
			// Cap resolved candidates so the pinned
			// addresses always keep their slots.
			if len(candidates) >= 2 {
				break
			}
			if addr.IP != nil && isPublicProbeIP(addr.IP) {
				add(canonicalProbeIP(addr.IP.String()))
			}
		}
	}
	for _, pinned := range provider.ips {
		add(pinned)
	}
	return candidates
}

func queryPublicRecordAt(ctx context.Context, providerHost, pinnedIP string, req *dns.Msg, raw []byte) ([]string, bool, error) {
	pinned := net.JoinHostPort(pinnedIP, "443")
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			rawConn, err := (&net.Dialer{Timeout: transportProbeTimeout}).DialContext(ctx, network, pinned)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName: providerHost,
				NextProtos: []string{"h2", "http/1.1"},
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: transportProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	url := "https://" + providerHost + "/dns-query?dns=" +
		base64.RawURLEncoding.EncodeToString(raw)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("DoH HTTP %d from %s", resp.StatusCode, providerHost)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, false, fmt.Errorf("invalid DoH answer from %s: %w", providerHost, err)
	}
	if msg.Id != req.Id || !msg.Response {
		return nil, false, fmt.Errorf("DoH answer from %s does not match the question", providerHost)
	}
	switch msg.Rcode {
	case dns.RcodeNameError:
		return nil, true, nil
	case dns.RcodeSuccess:
	default:
		return nil, false, fmt.Errorf("DoH answer from %s has rcode %s", providerHost, dns.RcodeToString[msg.Rcode])
	}
	var ips []string
	hasCNAME := false
	for _, rr := range msg.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			ips = append(ips, rec.A.String())
		case *dns.AAAA:
			ips = append(ips, rec.AAAA.String())
		case *dns.CNAME:
			hasCNAME = true
		}
	}
	if hasCNAME && len(ips) == 0 {
		// The recursive answer did not include the target's
		// addresses; the record cannot be subset-verified.
		return nil, false, fmt.Errorf("CNAME answer from %s without A/AAAA records", providerHost)
	}
	return ips, false, nil
}

// publicRecordVerifier memoises one verification per external
// probe run: DoT and DoH legs share the same public record, so
// the providers are asked once, and only when a fallback leg
// actually succeeded.
type publicRecordVerifier struct {
	once    sync.Once
	verdict publicRecordVerdict
}

func (v *publicRecordVerifier) verify(ctx context.Context, host string, provenIPs []string) publicRecordVerdict {
	v.once.Do(func() {
		vctx, cancel := context.WithTimeout(ctx, transportProbeLegTimeout.get()+2*time.Second)
		defer cancel()
		v.verdict = verifyPublicRecord(vctx, host, provenIPs)
	})
	return v.verdict
}
