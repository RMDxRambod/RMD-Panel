package nodeagent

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

// Round 29 update health gate: "systemd active + fresh status"
// proved the new binary started, not that it serves. A binary
// that binds nothing (or serves a broken DoT/DoH listener)
// was recorded applied and never rolled back. Before healthy,
// the applier now also requires, for a serving node whose
// status file carries the transport report:
//   - a local DNS answer on the configured DNS port (53), and
//   - for each ACTIVE transport with a valid certificate:
//     either the fresh internal probe verdict from the status
//     file, or a real local TLS handshake (SNI = transport
//     hostname) plus a DNS question/answer over DoT / an
//     HTTPS /dns-query round-trip for DoH.
//
// A switched-off transport and a transport without a valid
// certificate are exempt (nothing to prove; issuance may
// legitimately still be pending). A status file from an older
// binary (no transports field) is exempt too: the rollback
// health check runs against the OLD binary, and wedging it on
// a field it never wrote would block the rollback itself.

const updateHealthProbeTimeout = 3 * time.Second

// localHealthOK is the gate entry point; a.localHealthProbe
// is a test seam, nil means the real checks below.
func (a *stagedUpdateApplier) localHealthOK(ctx context.Context, st *Status) bool {
	if st == nil || st.State != "serving" || st.Transports == nil {
		return true
	}
	if a.localHealthProbe != nil {
		return a.localHealthProbe(ctx, st) == nil
	}
	return a.realLocalHealth(ctx, st) == nil
}

func (a *stagedUpdateApplier) realLocalHealth(ctx context.Context, st *Status) error {
	if err := a.localDNSQuery(ctx); err != nil {
		return fmt.Errorf("local DNS health query: %w", err)
	}
	rep := st.Transports
	now := a.now().Unix()
	// Manual-certificate nodes report no ACME hostname; the
	// configured domain is the name their certificate covers.
	host := strings.ToLower(strings.TrimSpace(rep.Hostname))
	if host == "" {
		host = strings.ToLower(strings.TrimSpace(a.cfg.Domain))
	}
	hasCert := rep.Available && rep.CertExpiry > now && host != ""
	if !hasCert || a.cfg.TransportsDisabled {
		return nil
	}
	dotPort, dohPort := StandardDoTPort, StandardDoHPort
	if a.cfg.TLS != nil {
		if a.cfg.TLS.DoTPort > 0 {
			dotPort = a.cfg.TLS.DoTPort
		}
		if a.cfg.TLS.DoHPort > 0 {
			dohPort = a.cfg.TLS.DoHPort
		}
	}
	// Fresh internal probe verdict from the status file
	// (same two-sided window as the panel: 420s, +300 skew).
	probeFresh := rep.ProbeCheckedAt > now-420 && rep.ProbeCheckedAt <= now+300
	// Gate order (round 31): the LOCAL handshake decides, the
	// public probe verdict never vetoes it. TransportsState
	// folds the fresh public probe into DoT/DoHRunning, so a
	// node whose public 853/8443 is refused by a provider
	// firewall (or whose own public dial cannot hairpin)
	// reported Running=false while its listener answered
	// perfectly on BindIP with a valid certificate — and the
	// old gate returned "not running" before ever trying the
	// local handshake, rolling back a healthy binary. Public
	// reachability is the panel external probe's verdict, not
	// the update health gate's. A fresh public probe success
	// still satisfies the gate without a handshake; otherwise
	// the local handshake must pass, Running flag or not.
	if rep.DoTEnabled && !(probeFresh && rep.DoTProbeOK) {
		if err := a.localDoTHandshake(ctx, host, dotPort); err != nil {
			return fmt.Errorf("local DoT handshake (running=%v, public probe ok=%v): %w",
				rep.DoTRunning, rep.DoTProbeOK, err)
		}
	}
	if rep.DoHEnabled && !(probeFresh && rep.DoHProbeOK) {
		if err := a.localDoHHandshake(ctx, host, dohPort); err != nil {
			return fmt.Errorf("local DoH handshake (running=%v, public probe ok=%v): %w",
				rep.DoHRunning, rep.DoHProbeOK, err)
		}
	}
	return nil
}

// localDialAddr is where the node's own listeners actually
// are: the configured bind IP when specific (a listener bound
// only to the public IP does not answer on 127.0.0.1), else
// loopback for a wildcard bind.
func (a *stagedUpdateApplier) localDialAddr(port int) string {
	host := strings.TrimSpace(a.cfg.BindIP)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func healthProbeQuery() (*dns.Msg, []byte, error) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.RecursionDesired = true
	raw, err := m.Pack()
	return m, raw, err
}

func validHealthAnswer(req *dns.Msg, raw []byte) error {
	resp := new(dns.Msg)
	if err := resp.Unpack(raw); err != nil {
		return fmt.Errorf("invalid DNS answer: %w", err)
	}
	if resp.Id != req.Id || !resp.Response {
		return fmt.Errorf("DNS answer does not match health question")
	}
	// Any rcode (including REFUSED for an unregistered
	// source) proves the listener answers.
	return nil
}

// localDNSQuery sends one real DNS question to the node's
// own DNS port and requires a matching answer. UDP first
// (the customer transport); TCP as fallback, because some
// hardened hosts filter UDP loopback and a false rollback
// for that alone would be worse than the marginal masking
// (the node binds both transports or neither). Both dead is
// unhealthy.
func (a *stagedUpdateApplier) localDNSQuery(ctx context.Context) error {
	port := a.cfg.DNSPort
	if port == 0 {
		port = StandardDNSPort
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid DNS port %d", port)
	}
	req, raw, err := healthProbeQuery()
	if err != nil {
		return err
	}
	addr := a.localDialAddr(port)
	udpErr := func() error {
		dialer := net.Dialer{Timeout: updateHealthProbeTimeout}
		conn, err := dialer.DialContext(ctx, "udp", addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		deadline := time.Now().Add(1500 * time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write(raw); err != nil {
			return err
		}
		buf := make([]byte, 65536)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		return validHealthAnswer(req, buf[:n])
	}()
	if udpErr == nil {
		return nil
	}
	tcpErr := func() error {
		dialer := net.Dialer{Timeout: updateHealthProbeTimeout}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		deadline := time.Now().Add(updateHealthProbeTimeout)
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
			return fmt.Errorf("invalid DNS answer length %d", n)
		}
		answer := make([]byte, n)
		if _, err := io.ReadFull(conn, answer); err != nil {
			return err
		}
		return validHealthAnswer(req, answer)
	}()
	if tcpErr == nil {
		return nil
	}
	return fmt.Errorf("udp: %v; tcp: %v", udpErr, tcpErr)
}

func (a *stagedUpdateApplier) localTLSConfig(host string, alpn []string) *tls.Config {
	return &tls.Config{
		ServerName: host, NextProtos: alpn,
		MinVersion: tls.VersionTLS12, RootCAs: a.healthRootCAs,
	}
}

// localDoTHandshake: TCP + verified TLS (SNI = transport
// hostname) + one DNS question/answer over the tunnel.
func (a *stagedUpdateApplier) localDoTHandshake(ctx context.Context, host string, port int) error {
	req, raw, err := healthProbeQuery()
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: updateHealthProbeTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", a.localDialAddr(port))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(updateHealthProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = rawConn.SetDeadline(deadline)
	conn := tls.Client(rawConn, a.localTLSConfig(host, []string{"dot"}))
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return err
	}
	defer conn.Close()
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
	return validHealthAnswer(req, answer)
}

// localDoHHandshake: verified HTTPS to the local listener
// (SNI = transport hostname) + one /dns-query round-trip.
// A 401 from the operator token gate still proves the real
// DoH handler answered over a valid certificate.
func (a *stagedUpdateApplier) localDoHHandshake(ctx context.Context, host string, port int) error {
	req, raw, err := healthProbeQuery()
	if err != nil {
		return err
	}
	pinned := a.localDialAddr(port)
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: updateHealthProbeTimeout}
			rawConn, err := dialer.DialContext(ctx, network, pinned)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, a.localTLSConfig(host, []string{"h2", "http/1.1"}))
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
	client := &http.Client{Transport: transport, Timeout: updateHealthProbeTimeout,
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
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	return validHealthAnswer(req, body)
}
