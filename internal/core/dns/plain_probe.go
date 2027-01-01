package dns

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// PlainDNSProbe is the panel-side external verdict for the
// plain UDP/TCP 53 path. DoH/DoT readiness never proved this
// path (the main DNS Changer path): a provider firewall
// dropping UDP 53 left every encrypted verdict green while
// subscribers could not resolve at all.
type PlainDNSProbe struct {
	UDPOK           bool   `json:"udp_ok"`
	TCPOK           bool   `json:"tcp_ok"`
	UDPInconclusive bool   `json:"udp_inconclusive,omitempty"`
	TCPInconclusive bool   `json:"tcp_inconclusive,omitempty"`
	UDPRcode        string `json:"udp_rcode,omitempty"`
	TCPRcode        string `json:"tcp_rcode,omitempty"`
	CheckedAt       int64  `json:"checked_at"`
	Error           string `json:"error,omitempty"`
}

// Verified is the only honest "plain path works from
// outside" claim: both legs answered a real DNS query from
// the panel. A REFUSED answer counts — the panel's own IP is
// not a registered subscriber, so REFUSED proves the
// listener is alive and enforcing registration.
func (p PlainDNSProbe) Verified() bool { return p.UDPOK && p.TCPOK }

// Inconclusive: the panel could not verify (its own egress
// to 53 appears blocked — the control leg failed too), so
// no definite verdict about the node may be claimed.
func (p PlainDNSProbe) Inconclusive() bool {
	return !p.Verified() && (p.UDPInconclusive || p.TCPInconclusive)
}

var plainProbeTimeout = 3 * time.Second

// plainProbeControlAddr is the first known-healthy plain-DNS
// control endpoint (pinned anycast, same operator as the
// DoH control leg). It is a probe control only, never a
// delivered DNS address.
var plainProbeControlAddr = "1.1.1.1:53"

// plainProbeControlAddrs: round 47 multi-control. Round 45
// already proved shared hosts filter the famous resolver
// IPs, yet the plain probe still trusted a single control:
// filtering 1.1.1.1 alone made the plain path "unverified
// from outside" forever. The control leg is healthy when
// ANY control answers (probed in parallel, same timeout).
var plainProbeControlAddrs = []string{
	"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53",
}

// plainProbeControlHealthy reports whether any control
// endpoint answers a real query on proto.
func plainProbeControlHealthy(ctx context.Context, proto string) bool {
	var wg sync.WaitGroup
	results := make(chan bool, len(plainProbeControlAddrs))
	for _, addr := range plainProbeControlAddrs {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			_, err := plainProbeExchange(ctx, proto, addr)
			results <- err == nil
		}(addr)
	}
	wg.Wait()
	close(results)
	for ok := range results {
		if ok {
			return true
		}
	}
	return false
}

// plainProbeExchange is the test seam: one real DNS exchange.
var plainProbeExchange = func(ctx context.Context, proto, addr string) (string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true
	client := &dns.Client{Net: proto, Timeout: plainProbeTimeout}
	resp, _, err := client.ExchangeContext(ctx, msg, addr)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", fmt.Errorf("empty DNS response")
	}
	return dns.RcodeToString[resp.Rcode], nil
}

// ProbePlainDNSExternal probes UDP+TCP on the node's proven
// public IP. Only a public IP may be dialled (SSRF guard,
// same rule as the transport probe): the caller passes the
// gateway's proven address, never a typed guide value.
func ProbePlainDNSExternal(ctx context.Context, ip string, port int) (out PlainDNSProbe) {
	// CheckedAt stamps completion, not start (round 83, same
	// rule as the transport probe): retries + control legs can
	// take seconds, and a start stamp ate the freshness window.
	defer func() { out.CheckedAt = time.Now().Unix() }()
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || !IsPublicProbeIP(parsed) {
		out.UDPInconclusive = true
		out.TCPInconclusive = true
		out.Error = "plain DNS external probe inconclusive: no proven public node IP to dial (cannot be verified from this panel) / پروب خارجی DNS ساده قطعی نیست: IP عمومی اثبات‌شده‌ای از نود برای تست نیست (از این پنل قابل راستی‌آزمایی نیست)"
		return out
	}
	if port < 1 || port > 65535 {
		port = 53
	}
	addr := net.JoinHostPort(parsed.String(), strconv.Itoa(port))
	var errs []string
	for _, leg := range []struct {
		proto string
		ok    *bool
		inc   *bool
		rcode *string
	}{
		{"udp", &out.UDPOK, &out.UDPInconclusive, &out.UDPRcode},
		{"tcp", &out.TCPOK, &out.TCPInconclusive, &out.TCPRcode},
	} {
		rcode, err := plainProbeExchange(ctx, leg.proto, addr)
		// Round 66 (host parity): one lost UDP packet was a
		// definite failure against three control IPs; retry
		// the node UDP leg itself before the controls.
		for try := 0; err != nil && leg.proto == "udp" && try < 2; try++ {
			rcode, err = plainProbeExchange(ctx, leg.proto, addr)
		}
		if err == nil {
			*leg.ok = true
			*leg.rcode = rcode
			continue
		}
		// Distinguish "node/firewall drops 53" from "this
		// panel cannot egress to 53 at all": the same-proto
		// control leg decides. Control healthy + node leg
		// failed is a definite not-ready; control failed too
		// is inconclusive with a warning, never definite.
		if !plainProbeControlHealthy(ctx, leg.proto) {
			*leg.inc = true
			errs = append(errs, fmt.Sprintf(
				"plain DNS %s %s: %v (control %s probes to %s all failed, panel outbound %s 53 appears blocked, external plain-DNS verification inconclusive / از این پنل قابل راستی‌آزمایی نیست؛ هشدار: مسیر ساده از بیرون تأیید نشده است)",
				strings.ToUpper(leg.proto), addr, err,
				strings.ToUpper(leg.proto),
				strings.Join(plainProbeControlAddrs, ", "),
				strings.ToUpper(leg.proto)))
			continue
		}
		errs = append(errs, fmt.Sprintf(
			"plain DNS %s %s did not answer a real query: %v (control %s probe succeeded, so this panel can reach %s 53 and the node path is at fault: check the node UDP/TCP %d listener and node/provider firewall rules for %s %d / مسیر سادهٔ %s روی نود جواب نداد؛ listener و فایروال نود/ارائه‌دهنده برای %s %d را بررسی کنید)",
			strings.ToUpper(leg.proto), addr, err,
			strings.ToUpper(leg.proto), strings.ToUpper(leg.proto),
			port, strings.ToUpper(leg.proto), port,
			strings.ToUpper(leg.proto), strings.ToUpper(leg.proto), port))
	}
	out.Error = strings.Join(errs, "; ")
	return out
}
