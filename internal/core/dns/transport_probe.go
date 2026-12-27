package dns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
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
	CheckedAt       int64
	Error           string
}

const (
	transportProbeInterval = 60 * time.Second
	transportProbeFresh    = 150 * time.Second
	transportProbeTimeout  = 4 * time.Second
)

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
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	for _, ip := range ips {
		if !isPublicProbeIP(ip) {
			return nil, fmt.Errorf("refusing non-public probe address %s for %s", ip, host)
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	return ips, nil
}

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
	// IPv6: documentation, discard-only, deprecated site-local.
	if len(ip) == net.IPv6len {
		if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
			return false
		}
		if ip[0] == 0x01 && ip[1] == 0x00 && ip[2] == 0 && ip[3] == 0 {
			return false
		}
		if ip[0] == 0xfe && ip[1]&0xc0 == 0xc0 {
			return false
		}
	}
	return true
}

func probeDoT(ctx context.Context, host string, port int) error {
	req, raw, err := probeQuery()
	if err != nil {
		return err
	}
	ips, err := publicProbeIPs(ctx, host)
	if err != nil {
		return err
	}
	// Round 26: try every vetted address; a dead first A/AAAA
	// record must not fail a healthy hostname.
	var lastErr error
	for _, ip := range ips {
		if err := probeDoTAddr(ctx, host, ip, port, req, raw); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func probeDoTAddr(ctx context.Context, host string, ip net.IP, port int, req *dns.Msg, raw []byte) error {
	// Round 27: honor ctx — DialWithDialer ignored it, so 8
	// blackholed addresses blew past the caller's budget and
	// the freshness window.
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: transportProbeTimeout},
		Config:    &tls.Config{ServerName: host, NextProtos: []string{alpnDoT}, MinVersion: tls.VersionTLS12},
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return err
	}
	conn := rawConn
	defer conn.Close()
	deadline := time.Now().Add(transportProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(raw)))
	if _, err := conn.Write(append(lenBuf[:], raw...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= 0 || n > 65535 {
		return fmt.Errorf("invalid DoT answer length %d", n)
	}
	answer := make([]byte, n)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return err
	}
	return validProbeAnswer(req, answer)
}

func probeDoH(ctx context.Context, host string, port int) error {
	req, raw, err := probeQuery()
	if err != nil {
		return err
	}
	ips, err := publicProbeIPs(ctx, host)
	if err != nil {
		return err
	}
	var lastErr error
	for _, ip := range ips {
		if err := probeDoHAddr(ctx, host, ip, port, req, raw); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func probeDoHAddr(ctx context.Context, host string, ip net.IP, port int, req *dns.Msg, raw []byte) error {
	pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: transportProbeTimeout}).DialContext(ctx, network, pinned)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: transportProbeTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	url := "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/dns-query?dns=" +
		base64.RawURLEncoding.EncodeToString(raw)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		// Operator DoH token gate: TLS + HTTP reached the real
		// DoH handler; transport is proven (round 25).
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	return validProbeAnswer(req, body)
}

// ProbeTransportsExternal is the panel-side external probe (round 25):
// the node probing its own public IP can hairpin locally and bypass
// a provider firewall, so ready also needs this check from outside.
func ProbeTransportsExternal(ctx context.Context, host string, dotPort, dohPort int) TransportProbe {
	probe := TransportProbe{}
	var errs []string
	// Round 27: each leg gets its own bounded budget inside the
	// caller's ctx, so a blackholed node leg cannot starve the
	// control leg into a false inconclusive (expired ctx).
	leg := func(fn func(context.Context) error) error {
		lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		return fn(lctx)
	}
	if dotPort > 0 {
		if err := leg(func(c context.Context) error { return probeDoT(c, host, dotPort) }); err != nil {
			msg := fmt.Sprintf("external DoT %s:%d: %v", host, dotPort, err)
			// Round 26 control probe: shared-host panels often
			// cannot dial outbound 853 at all. If a known-healthy
			// public DoT endpoint fails too, this panel cannot
			// verify DoT; inconclusive, not a node failure.
			if cerr := leg(func(c context.Context) error { return probeDoT(c, "dns.google", 853) }); cerr != nil && ctx.Err() == nil {
				probe.DoTInconclusive = true
				msg += fmt.Sprintf(" (control DoT probe also failed: %v; panel outbound TCP 853 appears blocked, external DoT verification inconclusive)", cerr)
			}
			errs = append(errs, msg)
		} else {
			probe.DoTOK = true
		}
	}
	if dohPort > 0 {
		if err := leg(func(c context.Context) error { return probeDoH(c, host, dohPort) }); err != nil {
			msg := fmt.Sprintf("external DoH %s:%d: %v", host, dohPort, err)
			// Round 27: same egress trap as DoT. Shared-host
			// panels commonly cannot dial outbound 8443 either;
			// live 1.0.76 DoH answered real queries from a phone
			// while the panel probe got connection refused and
			// ready never lit. A same-port control probe to a
			// known-healthy public DoH endpoint distinguishes
			// "node unreachable" from "panel egress blocked".
			// Only ports that endpoint actually serves count:
			// a custom port failing there proves nothing.
			if dohPort == 8443 || dohPort == 443 {
				if cerr := leg(func(c context.Context) error { return probeDoH(c, "cloudflare-dns.com", dohPort) }); cerr != nil && ctx.Err() == nil {
					probe.DoHInconclusive = true
					msg += fmt.Sprintf(" (control DoH probe also failed: %v; panel outbound TCP %d appears blocked, external DoH verification inconclusive)", cerr, dohPort)
				}
			}
			errs = append(errs, msg)
		} else {
			probe.DoHOK = true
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
	} else {
		s.probe.DoTOK = false
		s.probe.DoTInconclusive = false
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
	s.tlsMu.Unlock()

	probe := TransportProbe{}
	var errs []string
	if !running {
		probe.Error = "DNS server is not running"
	} else if host == "" {
		probe.Error = "no DoH/DoT hostname is configured"
	} else {
		if dotWanted && dotPort > 0 {
			if err := probeDoT(ctx, host, dotPort); err != nil {
				errs = append(errs, fmt.Sprintf("DoT %s:%d: %v", host, dotPort, err))
			} else {
				probe.DoTOK = true
			}
		}
		if dohWanted && dohPort > 0 {
			if err := probeDoH(ctx, host, dohPort); err != nil {
				errs = append(errs, fmt.Sprintf("DoH %s:%d: %v", host, dohPort, err))
			} else {
				probe.DoHOK = true
			}
		}
		if len(errs) > 0 {
			probe.Error = strings.Join(errs, "; ") +
				" (listener may be bound locally but unreachable publicly: check firewall/provider rules for TCP 853/8443 and the hostname A record)"
		}
	}
	probe.CheckedAt = time.Now().Unix()
	// Round 26: only the generation that started this probe may
	// publish it; Stop/toggle/rebind during the probe means the
	// result describes a listener that no longer exists.
	if s.probeGen.Load() == gen {
		s.probeMu.Lock()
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
				probeCtx, probeCancel := context.WithTimeout(ctx, 12*time.Second)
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
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		s.ProbeTransports(ctx)
	}()
}
