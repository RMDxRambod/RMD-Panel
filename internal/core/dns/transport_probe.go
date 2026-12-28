package dns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// TransportProbe is a real end-to-end check of the encrypted
// listeners (round 23). A bound socket and a live serve goroutine
// do not prove a customer can connect: a provider firewall, a
// NAT rule, or a wrong public address refuses 853/8443 while the
// process happily reports "running". Ready therefore requires a
// fresh successful probe of the public hostname: TLS handshake
// with certificate verification plus a real DNS question/answer
// over DoT and DoH. A REFUSED answer still proves the transport
// (the probe source is not a registered subscriber); silence,
// refusal, or a bad certificate does not.
type TransportProbe struct {
	DoHOK bool
	DoTOK bool
	// Inconclusive (round 26): the panel's own egress to the
	// port is blocked (control probe to a known-healthy public
	// endpoint failed too), so external verification from this
	// panel is impossible; ready rests on the node's fresh
	// probe with an explicit warning, not a false not-ready.
	DoHInconclusive bool
	DoTInconclusive bool
	// Round 29 hysteresis: a conclusive NETWORK failure (TCP
	// dial/connect refused or timed out, with the control leg
	// proving panel egress works) is distinguished from a hard
	// failure (resolve/TLS/certificate/HTTP/DNS). Only the
	// network kind is held against a previously positive
	// verdict for up to two consecutive failures; a hard
	// failure drops ready immediately.
	DoHNetworkFailure bool
	DoTNetworkFailure bool
	// Consecutive conclusive network failures held by the
	// hysteresis (internal probe state; the panel mirrors the
	// same counters on the gateway record).
	DoHFailStreak int
	DoTFailStreak int
	// Hostname is the name this verdict actually probed
	// (round 29): a ready verdict for one name must never be
	// advertised for another (reseller hostname on the
	// internal node).
	Hostname  string
	CheckedAt int64
	Error     string
}

// probeFailStreakLimit is how many consecutive conclusive
// network failures a previously positive verdict survives
// (round 29): failures 1 and 2 keep the verdict, the 3rd
// drops it. A success or an inconclusive verdict resets the
// streak; a hard failure drops immediately regardless.
const probeFailStreakLimit = 2

// mergeProbeHysteresis folds one fresh probe run into the
// previous verdict (round 29, internal node probe). Only a
// wanted transport participates; an unwanted one is cleared.
func mergeProbeHysteresis(prev, next TransportProbe, dotWanted, dohWanted bool) TransportProbe {
	if prev.Hostname != "" && next.Hostname != "" && prev.Hostname != next.Hostname {
		// A verdict for another name holds nothing here.
		prev = TransportProbe{}
	}
	merge := func(prevOK, prevInconclusive bool, prevStreak int,
		ok, inconclusive, networkFailure *bool, streak *int) {
		switch {
		case *ok || *inconclusive:
			*streak = 0
		case *networkFailure && (prevOK || prevInconclusive):
			*streak = prevStreak + 1
			if *streak <= probeFailStreakLimit {
				// Hold the previous positive verdict through
				// a transient network failure.
				*ok, *inconclusive = prevOK, prevInconclusive
			} else {
				*ok, *inconclusive = false, false
			}
		default:
			// Hard failure (resolve/TLS/cert/HTTP/DNS), or a
			// network failure with no positive verdict to
			// hold: drops immediately, streak exhausted.
			*ok, *inconclusive, *streak = false, false, 0
		}
	}
	if dotWanted {
		merge(prev.DoTOK, prev.DoTInconclusive, prev.DoTFailStreak,
			&next.DoTOK, &next.DoTInconclusive, &next.DoTNetworkFailure, &next.DoTFailStreak)
	} else {
		next.DoTOK, next.DoTInconclusive, next.DoTNetworkFailure, next.DoTFailStreak = false, false, false, 0
	}
	if dohWanted {
		merge(prev.DoHOK, prev.DoHInconclusive, prev.DoHFailStreak,
			&next.DoHOK, &next.DoHInconclusive, &next.DoHNetworkFailure, &next.DoHFailStreak)
	} else {
		next.DoHOK, next.DoHInconclusive, next.DoHNetworkFailure, next.DoHFailStreak = false, false, false, 0
	}
	return next
}

// sensitiveProbePorts are ports a transport probe must never
// dial (round 29 SSRF guard): even a registered gateway port
// may not turn the panel/node probe into a scanner for admin
// services on the resolved address. Standard 443/853 and a
// registered custom port >= 1024 outside this set stay
// allowed (custom DoT/DoH ports are a real feature).
var sensitiveProbePorts = map[int]bool{
	22: true, 23: true, 25: true, 53: true, 110: true,
	135: true, 139: true, 143: true, 445: true, 993: true,
	995: true, 1433: true, 1521: true, 1723: true,
	2049: true, 3306: true, 3389: true, 5432: true,
	5900: true, 6379: true, 9200: true, 11211: true,
	27017: true,
}

func probePortAllowed(port int) bool {
	if port < 1 || port > 65535 || sensitiveProbePorts[port] {
		return false
	}
	// Privileged ports: only the standard transport ports.
	if port < 1024 && port != 443 && port != 853 {
		return false
	}
	return true
}

const (
	transportProbeInterval = 60 * time.Second
	transportProbeFresh    = 150 * time.Second
	transportProbeTimeout  = 4 * time.Second
)

// transportProbeLegTimeout is each leg's own budget (round 28):
// DoT, DoH and every control leg get a separate context, so one
// blackholed leg cannot starve the next into a false failure (or
// a false inconclusive). A var so tests can shrink it.
var transportProbeLegTimeout atomicDuration = atomicDuration{ns: int64(6 * time.Second)}

// atomicDuration guards the leg budget: kick goroutines read it
// while tests shrink it, and the race detector rightly flags a
// plain var.
type atomicDuration struct {
	mu sync.RWMutex
	ns int64
}

func (a *atomicDuration) get() time.Duration {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return time.Duration(a.ns)
}

func (a *atomicDuration) set(d time.Duration) {
	a.mu.Lock()
	a.ns = int64(d)
	a.mu.Unlock()
}

// Probe legs are vars so round-28 regression tests can drive the
// verdict logic deterministically without a live network. Access
// goes through probeLegsMu for the same race reason.
var (
	probeLegsMu sync.RWMutex
	probeDoTFn  = probeDoT
	probeDoHFn  = probeDoH
)

func getProbeDoT() func(context.Context, string, int) error {
	probeLegsMu.RLock()
	defer probeLegsMu.RUnlock()
	return probeDoTFn
}

func getProbeDoH() func(context.Context, string, int) error {
	probeLegsMu.RLock()
	defer probeLegsMu.RUnlock()
	return probeDoHFn
}

func setProbeLegs(dot, doh func(context.Context, string, int) error) {
	probeLegsMu.Lock()
	probeDoTFn, probeDoHFn = dot, doh
	probeLegsMu.Unlock()
}

// Local (NAT/no-hairpin) probe legs, round 31: dial the
// node's own listener address directly with SNI = hostname
// and a real DNS question. Vars for deterministic tests.
var (
	probeLocalDoTFn = probeLocalDoT
	probeLocalDoHFn = probeLocalDoH
)

func getProbeLocalLeg(doh bool) func(context.Context, string, net.IP, int, *x509.CertPool) error {
	probeLegsMu.RLock()
	defer probeLegsMu.RUnlock()
	if doh {
		return probeLocalDoHFn
	}
	return probeLocalDoTFn
}

func setProbeLocalLegs(dot, doh func(context.Context, string, net.IP, int, *x509.CertPool) error) {
	probeLegsMu.Lock()
	probeLocalDoTFn, probeLocalDoHFn = dot, doh
	probeLegsMu.Unlock()
}

func probeLocalDoT(ctx context.Context, host string, ip net.IP, port int, roots *x509.CertPool) error {
	req, raw, err := probeQuery()
	if err != nil {
		return stageErr(probeStageDNS, err)
	}
	return probeDoTAddr(ctx, host, ip, port, req, raw, roots)
}

func probeLocalDoH(ctx context.Context, host string, ip net.IP, port int, roots *x509.CertPool) error {
	req, raw, err := probeQuery()
	if err != nil {
		return stageErr(probeStageDNS, err)
	}
	return probeDoHAddr(ctx, host, ip, port, req, raw, roots)
}

// localProbeCandidates: where this server's own listeners
// actually are — the specific bind address first (a listener
// bound only there does not answer on loopback), then
// loopback for a wildcard bind.
func localProbeCandidates(bindHost string) []net.IP {
	var out []net.IP
	seen := map[string]bool{}
	add := func(ip net.IP) {
		if ip != nil && !seen[ip.String()] {
			seen[ip.String()] = true
			out = append(out, ip)
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(bindHost)); ip != nil &&
		!ip.IsUnspecified() {
		add(ip)
	}
	add(net.ParseIP("127.0.0.1"))
	add(net.ParseIP("::1"))
	return out
}

// probeLocalTransport proves the local listener itself: TLS
// with SNI = hostname (certificate verified) plus a real DNS
// question/answer, at the bind/loopback address.
func (s *Server) probeLocalTransport(ctx context.Context, host, bindHost string, port int, doh bool) (net.IP, error) {
	fn := getProbeLocalLeg(doh)
	var lastErr error
	for _, ip := range localProbeCandidates(bindHost) {
		if err := fn(ctx, host, ip, port, s.probeRootCAs); err == nil {
			return ip, nil
		} else {
			lastErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no local listener address to probe")
	}
	return nil, lastErr
}

// probeLookupIP is the resolver seam (round 31) so split-horizon
// regression tests can answer a private address deterministically.
var probeLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

func getProbeLookupIP() func(context.Context, string) ([]net.IP, error) {
	probeLegsMu.RLock()
	defer probeLegsMu.RUnlock()
	return probeLookupIP
}

func setProbeLookupIP(fn func(context.Context, string) ([]net.IP, error)) {
	probeLegsMu.Lock()
	probeLookupIP = fn
	probeLegsMu.Unlock()
}

// probeFallback carries the round-31 split-horizon fallback in
// the leg context: the gateway's own verified public IP (from
// its authenticated heartbeat record, never user input). When
// the panel resolver answers the node hostname with a
// non-public address (shared-host split-horizon, live:
// dns.my-dns.cc.cd -> 10.10.34.35 on the panel host while the
// public A record is the node's public IP), no resolved
// address is dialled; the leg dials only this vetted IP with
// SNI/Host still the hostname, and note records the
// substitution so it is never silent. Control legs strip it.
type probeFallback struct {
	ip   net.IP
	note *string
}

type probeFallbackKey struct{}

func withProbeFallback(ctx context.Context, fallbackIP string, note *string) context.Context {
	ip := net.ParseIP(strings.TrimSpace(fallbackIP))
	if ip == nil || !isPublicProbeIP(ip) {
		return ctx
	}
	return context.WithValue(ctx, probeFallbackKey{}, probeFallback{ip: ip, note: note})
}

func withoutProbeFallback(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeFallbackKey{}, probeFallback{})
}

func probeFallbackFrom(ctx context.Context) (probeFallback, bool) {
	fb, ok := ctx.Value(probeFallbackKey{}).(probeFallback)
	return fb, ok && fb.ip != nil
}

// probeStage classifies where a probe leg failed (round 28).
// Only a dial/connect failure may ever read "inconclusive" (the
// panel's egress may be blocked); once TCP connects, a TLS, HTTP
// or DNS failure is a conclusive verdict about the node itself,
// even if a control probe also fails.
type probeStage int

const (
	probeStageResolve probeStage = iota // hostname lookup / address vetting
	probeStageDial                      // TCP connect never completed
	probeStageTLS                       // handshake / certificate
	probeStageHTTP                      // DoH HTTP layer
	probeStageDNS                       // DNS question/answer over the transport
)

type probeError struct {
	stage probeStage
	err   error
}

func (e *probeError) Error() string { return e.err.Error() }
func (e *probeError) Unwrap() error { return e.err }

func stageErr(stage probeStage, err error) error {
	if err == nil {
		return nil
	}
	var pe *probeError
	if errors.As(err, &pe) {
		return err
	}
	return &probeError{stage: stage, err: err}
}

// isDialProbeError reports whether err is purely a TCP
// dial/connect failure — the only inconclusive-eligible kind.
func isDialProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) && pe.stage == probeStageDial
}

// isResolveProbeError: the panel/node resolver itself failed
// (round 33) -- that is the verifier failing, not the node.
func isResolveProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) && pe.stage == probeStageResolve
}

// aggregateProbeErr folds per-address failures: any conclusive
// (non-dial) failure wins over dial failures, because something
// answered on at least one address and answered wrong; only when
// every address failed to connect is the leg dial-only.
func aggregateProbeErr(lastDial, firstConclusive error) error {
	if firstConclusive != nil {
		return firstConclusive
	}
	return lastDial
}

func (s *Server) probeSnapshot() TransportProbe {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	return s.probe
}

// TransportProbeState returns the last probe result.
func (s *Server) TransportProbeState() TransportProbe {
	return s.probeSnapshot()
}

func (s *Server) probeFreshOK(doh bool) bool {
	p := s.probeSnapshot()
	if p.CheckedAt == 0 || time.Since(time.Unix(p.CheckedAt, 0)) > transportProbeFresh {
		return false
	}
	if doh {
		return p.DoHOK
	}
	return p.DoTOK
}

func probeQuery() (*dns.Msg, []byte, error) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.RecursionDesired = true
	raw, err := m.Pack()
	return m, raw, err
}

func validProbeAnswer(req *dns.Msg, raw []byte) error {
	resp := new(dns.Msg)
	if err := resp.Unpack(raw); err != nil {
		return fmt.Errorf("invalid DNS answer: %w", err)
	}
	if resp.Id != req.Id || !resp.Response {
		return fmt.Errorf("DNS answer does not match probe question")
	}
	return nil
}

func publicProbeIPs(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := getProbeLookupIP()(ctx, host)
	if err != nil || len(ips) == 0 {
		// Round 33: the verifier's resolver failing is not a
		// node failure. With a verified fallback, dial that
		// (SNI stays the hostname), like split-horizon.
		if fb, ok := probeFallbackFrom(ctx); ok {
			if fb.note != nil && *fb.note == "" {
				*fb.note = fmt.Sprintf("panel resolver failed for %s (%v); probed the node's verified public IP %s with SNI %s instead", host, err, fb.ip, host)
			}
			return []net.IP{fb.ip}, nil
		}
		if err != nil {
			return nil, stageErr(probeStageResolve, err)
		}
		return nil, stageErr(probeStageResolve, fmt.Errorf("no addresses for %s", host))
	}
	for _, ip := range ips {
		if !isPublicProbeIP(ip) {
			// Round 31 split-horizon: dial NONE of the
			// tainted answer, only the gateway's verified
			// public IP (vetted in withProbeFallback).
			if fb, ok := probeFallbackFrom(ctx); ok {
				if fb.note != nil && *fb.note == "" {
					*fb.note = fmt.Sprintf("panel resolver returned non-public %s for %s (split-horizon); probed the node's verified public IP %s with SNI %s instead", ip, host, fb.ip, host)
				}
				return []net.IP{fb.ip}, nil
			}
			return nil, stageErr(probeStageResolve, fmt.Errorf("refusing non-public probe address %s for %s", ip, host))
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	return ips, nil
}

// IsPublicProbeIP is the exported form for callers vetting a
// configured public address (round 28: a private/LAN DoH override
// must never be advertised to subscribers).
func IsPublicProbeIP(ip net.IP) bool { return isPublicProbeIP(ip) }

// isPublicProbeIP rejects every non-routable range (round 26:
// CGNAT, TEST-NET, benchmarking, reserved/broadcast and the
// IPv6 equivalents used to pass, turning the panel probe into
// an SSRF oracle into the panel provider's network).
func isPublicProbeIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0: // 0.0.0.0/8
			return false
		case v4[0] == 100 && v4[1]&0xc0 == 64: // 100.64.0.0/10 CGNAT
			return false
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24
			return false
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 2: // TEST-NET-1
			return false
		case v4[0] == 198 && v4[1]&0xfe == 18: // 198.18.0.0/15
			return false
		case v4[0] == 198 && v4[1] == 51 && v4[2] == 100: // TEST-NET-2
			return false
		case v4[0] == 203 && v4[1] == 0 && v4[2] == 113: // TEST-NET-3
			return false
		case v4[0] >= 240: // 240.0.0.0/4 reserved + broadcast
			return false
		}
		return true
	}
	// IPv6 special-purpose ranges (round 29 completed the
	// list): translation/tunnelling ranges that embed an IPv4
	// address (NAT64/Teredo/6to4 can embed a private one and
	// turn the probe into an SSRF oracle), ORCHID, deprecated
	// site-local fec0::/10, documentation, discard-only,
	// benchmarking and SRv6 SIDs.
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	for _, p := range nonPublicProbePrefixes {
		if p.Contains(addr.Unmap()) {
			return false
		}
	}
	return true
}

var nonPublicProbePrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"64:ff9b::/96", "64:ff9b:1::/48", // NAT64
		"100::/64",     // discard-only
		"2001::/32",    // Teredo
		"2001:2::/48",  // benchmarking
		"2001:10::/28", // ORCHID (deprecated)
		"2001:20::/28", // ORCHIDv2
		"2001:db8::/32",
		"2002::/16", // 6to4
		"5f00::/16", // SRv6 SIDs
		"fec0::/10", // site-local (deprecated)
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func probeDoT(ctx context.Context, host string, port int) error {
	req, raw, err := probeQuery()
	if err != nil {
		return stageErr(probeStageDNS, err)
	}
	ips, err := publicProbeIPs(ctx, host)
	if err != nil {
		return err
	}
	// Round 26: try every vetted address; a dead first A/AAAA
	// record must not fail a healthy hostname. Round 28: a
	// conclusive failure on any address outranks dial failures.
	var lastDial, firstConclusive error
	for _, ip := range ips {
		err := probeDoTAddr(ctx, host, ip, port, req, raw, nil)
		if err == nil {
			return nil
		}
		if isDialProbeError(err) {
			lastDial = err
		} else if firstConclusive == nil {
			firstConclusive = err
		}
	}
	return aggregateProbeErr(lastDial, firstConclusive)
}

func probeDoTAddr(ctx context.Context, host string, ip net.IP, port int, req *dns.Msg, raw []byte, roots *x509.CertPool) error {
	// Round 28: dial TCP and handshake separately so the failure
	// stage is known — only a connect failure may read
	// inconclusive; a TLS failure after a successful connect is
	// conclusive. DialContext honors ctx (round 27), so
	// blackholed addresses cannot blow past the caller's budget.
	rawConn, err := (&net.Dialer{Timeout: transportProbeTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return stageErr(probeStageDial, err)
	}
	deadline := time.Now().Add(transportProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = rawConn.SetDeadline(deadline)
	conn := tls.Client(rawConn, &tls.Config{ServerName: host, NextProtos: []string{alpnDoT}, MinVersion: tls.VersionTLS12, RootCAs: roots})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return stageErr(probeStageTLS, err)
	}
	defer conn.Close()
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(raw)))
	if _, err := conn.Write(append(lenBuf[:], raw...)); err != nil {
		return stageErr(probeStageDNS, err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return stageErr(probeStageDNS, err)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= 0 || n > 65535 {
		return stageErr(probeStageDNS, fmt.Errorf("invalid DoT answer length %d", n))
	}
	answer := make([]byte, n)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return stageErr(probeStageDNS, err)
	}
	if err := validProbeAnswer(req, answer); err != nil {
		return stageErr(probeStageDNS, err)
	}
	return nil
}

func probeDoH(ctx context.Context, host string, port int) error {
	req, raw, err := probeQuery()
	if err != nil {
		return stageErr(probeStageDNS, err)
	}
	ips, err := publicProbeIPs(ctx, host)
	if err != nil {
		return err
	}
	var lastDial, firstConclusive error
	for _, ip := range ips {
		err := probeDoHAddr(ctx, host, ip, port, req, raw, nil)
		if err == nil {
			return nil
		}
		if isDialProbeError(err) {
			lastDial = err
		} else if firstConclusive == nil {
			firstConclusive = err
		}
	}
	return aggregateProbeErr(lastDial, firstConclusive)
}

func probeDoHAddr(ctx context.Context, host string, ip net.IP, port int, req *dns.Msg, raw []byte, roots *x509.CertPool) error {
	pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	transport := &http.Transport{
		// Round 28: dial + handshake by hand so a connect
		// failure (inconclusive-eligible) is told apart from a
		// TLS failure (conclusive); client.Do alone wraps both
		// in the same url.Error.
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := (&net.Dialer{Timeout: transportProbeTimeout}).DialContext(ctx, network, pinned)
			if err != nil {
				return nil, stageErr(probeStageDial, err)
			}
			tlsConn := tls.Client(rawConn, &tls.Config{ServerName: host, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12, RootCAs: roots})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, stageErr(probeStageTLS, err)
			}
			return tlsConn, nil
		},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: transportProbeTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	url := "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/dns-query?dns=" +
		base64.RawURLEncoding.EncodeToString(raw)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return stageErr(probeStageHTTP, err)
	}
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(httpReq)
	if err != nil {
		var pe *probeError
		if errors.As(err, &pe) {
			return pe
		}
		return stageErr(probeStageHTTP, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return stageErr(probeStageHTTP, err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		// Operator DoH token gate: TLS + HTTP reached the real
		// DoH handler; transport is proven (round 25).
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return stageErr(probeStageHTTP, fmt.Errorf("DoH HTTP %d", resp.StatusCode))
	}
	if err := validProbeAnswer(req, body); err != nil {
		return stageErr(probeStageDNS, err)
	}
	return nil
}

// ProbeTransportsExternal is the panel-side external probe (round 25):
// the node probing its own public IP can hairpin locally and bypass
// a provider firewall, so ready also needs this check from outside.
// A port <= 0 means that transport is disabled on the node and is
// not probed at all (round 28: only the active transport).
func ProbeTransportsExternal(ctx context.Context, host string, dotPort, dohPort int) TransportProbe {
	return ProbeTransportsExternalWithFallback(ctx, host, dotPort, dohPort, "")
}

// ProbeTransportsExternalWithFallback is ProbeTransportsExternal
// plus the round-31 split-horizon fallback: fallbackIP is the
// gateway's verified public address from its authenticated
// heartbeat record. It is used ONLY when the panel resolver
// answers the node hostname with a non-public address, and
// never for control legs.
func ProbeTransportsExternalWithFallback(ctx context.Context, host string, dotPort, dohPort int, fallbackIP string) TransportProbe {
	probe := TransportProbe{Hostname: strings.ToLower(strings.TrimSpace(host))}
	var errs []string
	// Round 27/28: each leg gets its own bounded budget inside
	// the caller's ctx, so a blackholed node leg cannot starve
	// the control leg into a false inconclusive (expired ctx).
	leg := func(fn func(context.Context) error) error {
		lctx, cancel := context.WithTimeout(ctx, transportProbeLegTimeout.get())
		defer cancel()
		return fn(lctx)
	}
	if dotPort > 0 && !probePortAllowed(dotPort) {
		// Round 29 SSRF guard: never dial a sensitive port,
		// even one registered on the gateway. Hard failure:
		// ready drops, no hysteresis, no inconclusive.
		errs = append(errs, fmt.Sprintf("external DoT %s:%d: refusing to probe a sensitive/non-transport port", host, dotPort))
	} else if dotPort > 0 {
		note := ""
		if err := leg(func(c context.Context) error {
			fb := ""
			if dotPort == 853 {
				fb = fallbackIP
			}
			return getProbeDoT()(withProbeFallback(c, fb, &note), host, dotPort)
		}); err != nil {
			msg := fmt.Sprintf("external DoT %s:%d: %v", host, dotPort, err)
			if note != "" {
				msg += " (" + note + ")"
			}
			// Round 26 control probe: shared-host panels often
			// cannot dial outbound 853 at all. If a known-healthy
			// public DoT endpoint fails too, this panel cannot
			// verify DoT; inconclusive, not a node failure.
			// Round 28: only when BOTH failures are dial/connect
			// failures — a TLS/HTTP/DNS/resolve error from the
			// node is conclusive even if the control also fails,
			// and a control that connected but failed TLS proves
			// egress works. The control leg uses the SAME port
			// as the node (custom DoT port included): egress
			// being open on 853 says nothing about a custom port.
			if isDialProbeError(err) {
				if cerr := leg(func(c context.Context) error { return getProbeDoT()(withoutProbeFallback(c), "dns.google", dotPort) }); cerr != nil && (isDialProbeError(cerr) || isResolveProbeError(cerr)) && ctx.Err() == nil {
					probe.DoTInconclusive = true
					msg += fmt.Sprintf(" (control DoT probe on same port also failed to connect: %v; panel outbound TCP %d appears blocked, external DoT verification inconclusive)", cerr, dotPort)
				} else {
					// Round 29: conclusive network failure
					// (egress proven by the control leg) —
					// hysteresis-eligible, unlike TLS/DNS.
					probe.DoTNetworkFailure = true
				}
			}
			errs = append(errs, msg)
		} else {
			probe.DoTOK = true
			if note != "" {
				errs = append(errs, fmt.Sprintf("external DoT %s:%d: %s", host, dotPort, note))
			}
		}
	}
	if dohPort > 0 && !probePortAllowed(dohPort) {
		errs = append(errs, fmt.Sprintf("external DoH %s:%d: refusing to probe a sensitive/non-transport port", host, dohPort))
	} else if dohPort > 0 {
		note := ""
		if err := leg(func(c context.Context) error {
			fb := ""
			if dohPort == 8443 {
				fb = fallbackIP
			}
			return getProbeDoH()(withProbeFallback(c, fb, &note), host, dohPort)
		}); err != nil {
			msg := fmt.Sprintf("external DoH %s:%d: %v", host, dohPort, err)
			if note != "" {
				msg += " (" + note + ")"
			}
			// Round 27: same egress trap as DoT. Shared-host
			// panels commonly cannot dial outbound 8443 either;
			// live 1.0.76 DoH answered real queries from a phone
			// while the panel probe got connection refused and
			// ready never lit. A same-port control probe to a
			// known-healthy public DoH endpoint distinguishes
			// "node unreachable" from "panel egress blocked".
			// Round 28: dial/connect failures only (TLS/HTTP/DNS
			// from the node is conclusive), and a custom DoH port
			// has no same-port control endpoint, so a connect
			// failure there is explicitly inconclusive /
			// not externally verifiable instead of a silent
			// conclusive not-ready.
			if isDialProbeError(err) && ctx.Err() == nil {
				if dohPort == 8443 || dohPort == 443 {
					if cerr := leg(func(c context.Context) error {
						return getProbeDoH()(withoutProbeFallback(c), "cloudflare-dns.com", dohPort)
					}); cerr != nil && (isDialProbeError(cerr) || isResolveProbeError(cerr)) && ctx.Err() == nil {
						probe.DoHInconclusive = true
						msg += fmt.Sprintf(" (control DoH probe also failed to connect: %v; panel outbound TCP %d appears blocked, external DoH verification inconclusive)", cerr, dohPort)
					}
				} else {
					probe.DoHInconclusive = true
					msg += fmt.Sprintf(" (custom DoH port %d has no same-port control endpoint; external DoH verification inconclusive, not externally verifiable from this panel)", dohPort)
				}
				if !probe.DoHInconclusive {
					// Round 29: conclusive network failure.
					probe.DoHNetworkFailure = true
				}
			}
			errs = append(errs, msg)
		} else {
			probe.DoHOK = true
			if note != "" {
				errs = append(errs, fmt.Sprintf("external DoH %s:%d: %s", host, dohPort, note))
			}
		}
	}
	// Stamp completion, not start: with control probes the run
	// can take seconds, and a start stamp ate the freshness
	// window and flapped ready (round 27).
	probe.CheckedAt = time.Now().Unix()
	probe.Error = strings.Join(errs, "; ")
	return probe
}

// ProbeTransports runs one synchronous public-hostname probe and
// records it. Exported for tests and for an explicit re-check
// after a certificate/listener change.
// invalidateTransportProbe drops the stored result and bars
// any in-flight probe from writing one (round 26).
func (s *Server) invalidateTransportProbe() {
	s.probeGen.Add(1)
	s.probeMu.Lock()
	s.probe = TransportProbe{}
	s.probeMu.Unlock()
}

// invalidateOneTransportProbe clears only the toggled transport's
// verdict (round 26): turning DoH off must not un-ready a healthy
// DoT whose listener never changed. The generation bump still
// discards any in-flight probe result.
func (s *Server) invalidateOneTransportProbe(doh bool) {
	s.probeGen.Add(1)
	s.probeMu.Lock()
	if doh {
		s.probe.DoHOK = false
		s.probe.DoHInconclusive = false
		s.probe.DoHNetworkFailure = false
		s.probe.DoHFailStreak = 0
	} else {
		s.probe.DoTOK = false
		s.probe.DoTInconclusive = false
		s.probe.DoTNetworkFailure = false
		s.probe.DoTFailStreak = 0
	}
	s.probeMu.Unlock()
}

func (s *Server) ProbeTransports(ctx context.Context) TransportProbe {
	s.probeRunMu.Lock()
	defer s.probeRunMu.Unlock()
	gen := s.probeGen.Load()
	s.tlsMu.Lock()
	host := strings.ToLower(strings.TrimSpace(s.certHostname))
	dohWanted, dotWanted := s.dohWanted, s.dotWanted
	dohPort, dotPort := s.dohPort, s.dotPort
	running := s.running
	bindHost := s.bindHost
	s.tlsMu.Unlock()

	probe := TransportProbe{Hostname: host}
	var errs, notes []string
	if !running {
		probe.Error = "DNS server is not running"
	} else if host == "" {
		probe.Error = "no DoH/DoT hostname is configured"
	} else {
		// Round 28: each leg gets its own context and budget.
		// Sharing one ctx meant a blackholed DoT leg ate the
		// whole budget and DoH then failed on an expired ctx
		// without ever being tried.
		leg := func(fn func(context.Context) error) error {
			lctx, cancel := context.WithTimeout(ctx, transportProbeLegTimeout.get())
			defer cancel()
			return fn(lctx)
		}
		// runLeg is one transport's internal verdict.
		// Round 31 NAT/no-hairpin: when the PUBLIC dial fails
		// at the network stage but the local listener (bind /
		// loopback address, SNI = hostname, real DNS answer)
		// is healthy, the internal verdict is ok with an
		// explicit note — a node behind NAT whose router will
		// not hairpin its own public address otherwise never
		// read ready internally. Public reachability remains
		// the panel external probe's proof, never this one's.
		// Resolve/TLS/certificate/DNS failures stay hard: the
		// local leg is not consulted for them.
		runLeg := func(name string, doh bool, port int,
			fn func(context.Context, string, int) error) (ok, networkFailure bool) {
			// Own public bind address is the split-horizon
			// fallback (vetted public inside withProbeFallback;
			// 0.0.0.0/private = absent).
			note := ""
			err := leg(func(c context.Context) error {
				return fn(withProbeFallback(c, bindHost, &note), host, port)
			})
			if err == nil {
				if note != "" {
					notes = append(notes, fmt.Sprintf("%s %s:%d: %s", name, host, port, note))
				}
				return true, false
			}
			if isDialProbeError(err) {
				var localIP net.IP
				var localErr error
				_ = leg(func(c context.Context) error {
					localIP, localErr = s.probeLocalTransport(c, host, bindHost, port, doh)
					return nil
				})
				if localErr == nil {
					notes = append(notes, fmt.Sprintf(
						"%s %s:%d: public dial failed (%v); local listener at %s answered with SNI %s and a real DNS answer — internal verdict ok (NAT without hairpin possible); public reachability is proven by the panel external probe, not this internal check",
						name, host, port, err,
						net.JoinHostPort(localIP.String(), strconv.Itoa(port)), host))
					if note != "" {
						notes = append(notes, fmt.Sprintf("%s %s:%d: %s", name, host, port, note))
					}
					return true, false
				}
				msg := fmt.Sprintf("%s %s:%d: %v (local listener check also failed: %v)",
					name, host, port, err, localErr)
				if note != "" {
					msg += " (" + note + ")"
				}
				errs = append(errs, msg)
				// Round 29: dial/connect failure is the
				// hysteresis-eligible network kind.
				return false, true
			}
			msg := fmt.Sprintf("%s %s:%d: %v", name, host, port, err)
			if note != "" {
				msg += " (" + note + ")"
			}
			errs = append(errs, msg)
			return false, false
		}
		if dotWanted && dotPort > 0 && !probePortAllowed(dotPort) {
			errs = append(errs, fmt.Sprintf("DoT %s:%d: refusing to probe a sensitive/non-transport port", host, dotPort))
		} else if dotWanted && dotPort > 0 {
			probe.DoTOK, probe.DoTNetworkFailure =
				runLeg("DoT", false, dotPort, getProbeDoT())
		}
		if dohWanted && dohPort > 0 && !probePortAllowed(dohPort) {
			errs = append(errs, fmt.Sprintf("DoH %s:%d: refusing to probe a sensitive/non-transport port", host, dohPort))
		} else if dohWanted && dohPort > 0 {
			probe.DoHOK, probe.DoHNetworkFailure =
				runLeg("DoH", true, dohPort, getProbeDoH())
		}
		if len(errs) > 0 {
			probe.Error = strings.Join(append(errs, notes...), "; ") +
				" (listener may be bound locally but unreachable publicly: check firewall/provider rules for TCP 853/8443 and the hostname A record)"
		} else if len(notes) > 0 {
			probe.Error = strings.Join(notes, "; ")
		}
	}
	probe.CheckedAt = time.Now().Unix()
	// Round 26: only the generation that started this probe may
	// publish it; Stop/toggle/rebind during the probe means the
	// result describes a listener that no longer exists.
	if s.probeGen.Load() == gen {
		s.probeMu.Lock()
		// Round 29 hysteresis against the stored verdict:
		// a transient conclusive network failure does not
		// flap ready; the third consecutive one drops it,
		// and a hard failure drops it at once.
		probe = mergeProbeHysteresis(s.probe, probe, dotWanted, dohWanted)
		s.probe = probe
		s.probeMu.Unlock()
	}
	return probe
}

func (s *Server) startTransportProbeLoop() {
	s.probeMu.Lock()
	if s.probeCancel != nil {
		s.probeMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.probeCancel = cancel
	s.probeMu.Unlock()
	go func() {
		// First check quickly after bind, then once a minute.
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				// Round 28: parent budget covers both legs' separate budgets.
				probeCtx, probeCancel := context.WithTimeout(ctx, 4*transportProbeLegTimeout.get()+3*time.Second)
				s.ProbeTransports(probeCtx)
				probeCancel()
				timer.Reset(transportProbeInterval)
			}
		}
	}()
}

func (s *Server) stopTransportProbeLoop() {
	s.probeGen.Add(1)
	s.probeMu.Lock()
	cancel := s.probeCancel
	s.probeCancel = nil
	s.probe = TransportProbe{}
	s.probeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// KickTransportProbe re-checks soon after an external change
// (round 24: the root helper just opened the firewall).
func (s *Server) KickTransportProbe() { s.kickTransportProbe() }

// kickTransportProbe re-checks soon after a listener/certificate
// change instead of waiting for the minute tick.
func (s *Server) kickTransportProbe() {
	go func() {
		time.Sleep(500 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 4*transportProbeLegTimeout.get()+3*time.Second)
		defer cancel()
		s.ProbeTransports(ctx)
	}()
}
