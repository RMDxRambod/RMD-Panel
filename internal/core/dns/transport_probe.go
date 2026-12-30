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
	"syscall"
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
	// Inconclusive (rounds 26/34, host-panel parity): this
	// panel cannot verify the transport from its vantage
	// point -- its egress to the port is blocked (same-port
	// control failed too) or its resolver answered
	// split-horizon with no verified fallback to dial.
	// Ready then rests on the node's fresh internal probe
	// with an explicit fa/en warning, never on a claimed
	// outside success. Round 36: a node leg that fails at
	// transport level while the same-port control fully
	// succeeds is NOT inconclusive any more -- live, that
	// shape read "DoH ready" in the panel while customers
	// got connection refused on 8443 (the node's internal
	// probe hairpins/local-legs past the provider firewall,
	// so it cannot rescue this verdict). The panel proved
	// its egress on that port; the node path refusing is a
	// definite not-ready (network-class, so hysteresis
	// still absorbs a transient). Round 43: ok and
	// inconclusive may BOTH be true -- the panel could not
	// dial the node port, but the public A/AAAA record was
	// verified via both fixed DoH providers on 443 as a
	// subset of this gateway's proven IPs, so ready rests
	// on the node's fresh internal probe plus that record,
	// explicitly NOT externally verified. ok=true with
	// inconclusive=false is the only externally verified
	// shape; inconclusive=true must always surface the
	// warning, whichever ok says.
	DoHInconclusive bool
	DoTInconclusive bool
	// Round 29 hysteresis: a NETWORK failure (transport
	// timeout/refused/reset/EOF/unreachable, a resolver
	// failure, a split-horizon answer, or the internal leg
	// deadline) is distinguished from a hard failure
	// (TLS/certificate, invalid/HTTP/DNS answer, a
	// reserved/documentation/transition address). Only the
	// network kind is held against a previously positive
	// verdict for up to two consecutive failures; a hard
	// failure drops ready immediately. An inconclusive
	// verdict carries the network flag too (it IS a transport
	// failure) and preserves the streak instead of resetting
	// it, so alternating failures cannot launder forever.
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
		case *ok:
			*streak = 0
		case *inconclusive:
			// Preserve the streak (host-panel parity): an
			// inconclusive round must not launder alternating
			// network failures forever.
			*streak = prevStreak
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
// bound only there does not answer on loopback), then the
// extra same-host TLS bind addresses (round 43: when the
// primary bind failed and only an extra address serves, the
// local leg never dialled it, so the internal probe failed
// forever on a listener customers could reach), then
// loopback for a wildcard bind.
func localProbeCandidates(bindHost string, extraHosts ...string) []net.IP {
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
	for _, extra := range extraHosts {
		if ip := net.ParseIP(strings.TrimSpace(extra)); ip != nil &&
			!ip.IsUnspecified() {
			add(ip)
		}
	}
	add(net.ParseIP("127.0.0.1"))
	add(net.ParseIP("::1"))
	return out
}

// probeLocalTransport proves the local listener itself: TLS
// with SNI = hostname (certificate verified) plus a real DNS
// question/answer, at the bind/extra/loopback address.
func (s *Server) probeLocalTransport(ctx context.Context, host, bindHost string, extraHosts []string, port int, doh bool) (net.IP, error) {
	fn := getProbeLocalLeg(doh)
	var lastErr error
	for _, ip := range localProbeCandidates(bindHost, extraHosts...) {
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
	// dialed records the exact addresses THIS leg dialled
	// (round 34 per-leg state): the admin error names the
	// real destination IP, and one leg's addresses/note can
	// never leak into the other transport's verdict.
	dialed *[]string
}

type probeFallbackKey struct{}

func withProbeFallback(ctx context.Context, fallbackIP string, note *string) context.Context {
	return withProbeLeg(ctx, fallbackIP, note, nil)
}

// withProbeLeg attaches one leg's fallback + note/dialed state.
// The state is attached even with no usable fallback, so a leg
// that dials the resolved public addresses still records where
// it actually went; probeFallbackFrom only reports a vetted
// public fallback IP.
func withProbeLeg(ctx context.Context, fallbackIP string, note *string, dialed *[]string) context.Context {
	ip := net.ParseIP(strings.TrimSpace(fallbackIP))
	if ip == nil || !isPublicProbeIP(ip) {
		ip = nil
	}
	return context.WithValue(ctx, probeFallbackKey{},
		probeFallback{ip: ip, note: note, dialed: dialed})
}

// recordProbeDialed notes one dialled address on this leg.
func recordProbeDialed(ctx context.Context, ip net.IP) {
	fb, ok := ctx.Value(probeFallbackKey{}).(probeFallback)
	if !ok || fb.dialed == nil || ip == nil {
		return
	}
	s := ip.String()
	for _, seen := range *fb.dialed {
		if seen == s {
			return
		}
	}
	*fb.dialed = append(*fb.dialed, s)
}

func withoutProbeFallback(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeFallbackKey{}, probeFallback{})
}

func probeFallbackFrom(ctx context.Context) (probeFallback, bool) {
	fb, ok := ctx.Value(probeFallbackKey{}).(probeFallback)
	return fb, ok && fb.ip != nil
}

// probeStage classifies where a probe leg failed (round 28).
// Only a transport failure (dial/connect, or reset/EOF/timeout/
// unreachable later in the leg) may ever read "inconclusive";
// a TLS/certificate, HTTP or DNS answer failure is a definite
// verdict about the node itself, even if a control probe also
// fails (round 34 host-panel parity).
type probeStage int

const (
	probeStageResolve probeStage = iota // hostname lookup itself failed (verifier's resolver)
	probeStageDial                      // TCP connect never completed
	probeStageTLS                       // handshake / certificate
	probeStageHTTP                      // DoH HTTP layer
	probeStageDNS                       // DNS question/answer over the transport
	// The lookup ANSWERED with a reserved/documentation/
	// transition address and no verified fallback could be
	// dialled: a definite refusal, never dialled.
	probeStageNonPublic
	// Round 34: the lookup answered with a private/loopback/
	// link-local/ULA address -- this panel's own split-horizon
	// resolver view -- and no verified fallback could be
	// dialled. External verdict: inconclusive (the panel
	// cannot verify from here), never dialled, and NOT proof
	// the public A record or the node firewall is broken.
	probeStageSplitHorizon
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
// dial/connect failure.
func isDialProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) && pe.stage == probeStageDial
}

// isResolveProbeError: the panel/node resolver itself failed
// (round 33) or answered non-public -- that is the verifier
// failing, not the node. For CONTROL legs any of these proves
// the panel cannot verify through its resolver.
func isResolveProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) &&
		(pe.stage == probeStageResolve ||
			pe.stage == probeStageNonPublic ||
			pe.stage == probeStageSplitHorizon)
}

// isResolverFailureProbeError is the narrower kind: the lookup
// itself failed (gaierror / no addresses), never a tainted
// answer. With no fallback it stays a definite, not-ready
// verdict (network-class for hysteresis only).
func isResolverFailureProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) && pe.stage == probeStageResolve
}

// isSplitHorizonProbeError: private split-horizon answer, no
// verified fallback dialled (round 34).
func isSplitHorizonProbeError(err error) bool {
	var pe *probeError
	return errors.As(err, &pe) && pe.stage == probeStageSplitHorizon
}

// isInternalDeadlineProbeError: OUR leg/caller deadline expired.
// It says nothing about the node or panel egress. Round 46:
// a PURE deadline (isPureDeadlineProbeError -- every
// candidate hung, nothing answered) is inconclusive and
// rescue-eligible in the external verdict; a cancellation
// stays definite. Network-class for hysteresis either way.
// A socket-level timeout against the peer is a transport
// failure instead (see isTransportProbeError).
func isInternalDeadlineProbeError(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled)
}

// isPureDeadlineProbeError (round 46): the leg/control
// failure is ONLY our deadline expiring -- a hung candidate
// that never answered, with no definite answer folded in
// (aggregateProbeErr ranks a deadline below every real
// answer, so a pure-deadline leg means every candidate
// hung). Live, that read definite not-ready forever on a
// node check-host could connect to: the panel's own budget
// expiring proves nothing about the node, so it is
// inconclusive and public-record-rescue eligible, exactly
// like a control failure. A caller cancellation is NOT a
// pure deadline and stays definite.
func isPureDeadlineProbeError(err error) bool {
	return err != nil &&
		errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, context.Canceled)
}

// isLocalEgressBlockProbeError: the panel host itself refused
// the outbound connect (EPERM/EACCES at DIAL stage) -- the
// panel cannot verify, inconclusive without needing a control
// leg. Round 43 (host-panel parity): only the dial stage
// counts. The Python panel read errno=1 off an SSLError as
// EPERM and turned a definite TLS failure inconclusive; Go's
// typed errors cannot collide that way (tls.AlertError(1) is
// not syscall.Errno(1) for errors.Is), but a TLS/HTTP/DNS-stage
// error that merely wraps an EPERM/EACCES somewhere inside --
// an interceptor, a wrapped handshake read -- must stay the
// definite answer it is, never an egress excuse. A genuine
// egress block refuses the connect itself, before any TLS.
func isLocalEgressBlockProbeError(err error) bool {
	var pe *probeError
	if !errors.As(err, &pe) || pe.stage != probeStageDial {
		return false
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return false
	}
	return errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EACCES)
}

// underlyingTransportFailure reports whether the wrapped cause
// is a transport-level failure: timeout/refused/reset/aborted/
// EOF/unreachable/broken pipe. Certificate verification, TLS
// alerts/record errors and invalid answers are NOT transport:
// something answered, and answered wrong.
func underlyingTransportFailure(err error) bool {
	if err == nil || isInternalDeadlineProbeError(err) {
		return false
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return false
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return false
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return false
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return false
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	for _, errno := range []syscall.Errno{
		syscall.ETIMEDOUT, syscall.ECONNREFUSED,
		syscall.ECONNRESET, syscall.ECONNABORTED,
		syscall.EHOSTUNREACH, syscall.ENETUNREACH,
		syscall.EPIPE, syscall.EADDRNOTAVAIL,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// isTransportProbeError: the node leg failed at transport level
// (timeout/refused/reset/EOF/unreachable), at dial time or
// later (handshake/read). The only inconclusive-eligible node
// failure besides split-horizon / local egress block.
func isTransportProbeError(err error) bool {
	if err == nil || isInternalDeadlineProbeError(err) {
		return false
	}
	var pe *probeError
	if !errors.As(err, &pe) {
		return underlyingTransportFailure(err)
	}
	switch pe.stage {
	case probeStageDial:
		return true
	case probeStageTLS, probeStageHTTP, probeStageDNS:
		return underlyingTransportFailure(err)
	}
	return false
}

// isConnectionRefusedProbeError (round 48): the dial itself
// was actively refused (ECONNREFUSED / RST) at dial stage.
// Something on the path answered and said no -- the node
// listener is down or a node/provider firewall REJECTs the
// port -- which is a definite answer about customer
// reachability, unlike a timeout (silent filtering, possibly
// only panel-to-node). A definite refused is therefore never
// rescued to ready by a verified public record on its own:
// the record proves where the hostname points, not that the
// port accepts. The one exception (round 52 host panel,
// round 53 Go parity) is a refused leg this panel provably
// cannot verify -- the same-port control failed too, so the
// panel's own egress may be RSTing the whole port and the
// refusal proves nothing about the node; that leg enters the
// public-record rescue exactly like a timeout, and ready
// then rests on the node's fresh internal probe plus the
// verified record, never on the record alone. A refused leg
// beside a healthy control, and DoH 8443 (no control exists),
// stay definite. Live shape: DoH 8443 connection refused from
// outside while the verified record + internal probe read
// ready. The string form is accepted beside the errno so
// wrapped/stringified dial errors classify the same; only
// the dial stage counts (a TLS-stage text mentioning refusal
// is the definite TLS answer it already is).
func isConnectionRefusedProbeError(err error) bool {
	var pe *probeError
	if !errors.As(err, &pe) || pe.stage != probeStageDial {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		strings.Contains(strings.ToLower(err.Error()),
			"connection refused")
}

// isNetworkProbeFailure: network-class for hysteresis --
// transport, resolver failure, split-horizon and the internal
// deadline. Definite TLS/cert/invalid/HTTP/reserved answers
// are not network failures.
func isNetworkProbeFailure(err error) bool {
	return isTransportProbeError(err) ||
		isResolverFailureProbeError(err) ||
		isSplitHorizonProbeError(err) ||
		isInternalDeadlineProbeError(err)
}

// probeErrRank orders per-address failures (host-panel parity):
// a definite answer wins over everything (something answered
// wrong on at least one address), a local egress block wins
// over other transport failures, and our own deadline loses to
// all (it proves nothing about any address). Round 48: a
// definite connection refused outranks a timeout/egress
// failure on another address, so one refused address cannot
// be laundered into a rescue-eligible timeout by aggregation.
func probeErrRank(err error) int {
	switch {
	case err == nil:
		return -1
	case isInternalDeadlineProbeError(err):
		return 0
	case isConnectionRefusedProbeError(err):
		return 2
	case isLocalEgressBlockProbeError(err):
		return 2
	case isNetworkProbeFailure(err):
		return 1
	default:
		return 3
	}
}

// aggregateProbeErr folds per-address failures by rank; only
// when every address failed at transport level is the leg a
// transport failure.
func aggregateProbeErr(a, b error) error {
	if probeErrRank(b) > probeErrRank(a) {
		return b
	}
	// Round 48 tie-break: refused and local-egress share a
	// rank, but a refused address must not be laundered
	// into an inconclusive egress verdict by address order.
	if probeErrRank(b) == probeErrRank(a) &&
		isConnectionRefusedProbeError(b) &&
		!isConnectionRefusedProbeError(a) {
		return b
	}
	return a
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
				*fb.note = fmt.Sprintf("panel resolver failed for %s (%v), probed the node's verified public IP %s with SNI %s instead", host, err, fb.ip, host)
			}
			recordProbeDialed(ctx, fb.ip)
			return []net.IP{fb.ip}, nil
		}
		if err != nil {
			return nil, stageErr(probeStageResolve, fmt.Errorf(
				"resolver failed for %s: %w (this is the probing host's resolver, not the node, next step: fix this host's DNS resolver or make sure the node's verified public IP is reported so the probe can dial it directly)", host, err))
		}
		return nil, stageErr(probeStageResolve, fmt.Errorf(
			"no addresses for %s (next step: check the hostname A record and this host's DNS resolver)", host))
	}
	for _, ip := range ips {
		if !isPublicProbeIP(ip) {
			// Round 31 split-horizon: dial NONE of the
			// tainted answer, only the gateway's verified
			// public IP (vetted in withProbeFallback).
			if fb, ok := probeFallbackFrom(ctx); ok {
				if fb.note != nil && *fb.note == "" {
					*fb.note = fmt.Sprintf("panel resolver split-horizon: non-public %s for %s, probed the node's verified public IP %s with SNI %s instead", ip, host, fb.ip, host)
				}
				recordProbeDialed(ctx, fb.ip)
				return []net.IP{fb.ip}, nil
			}
			if isSplitHorizonIP(ip) {
				// Round 34: no verified fallback to dial and
				// this panel's own resolver answered its
				// internal view -- the panel cannot verify
				// from here. Inconclusive, never dialled,
				// NOT proof the public A record or the node
				// firewall is broken.
				return nil, stageErr(probeStageSplitHorizon, fmt.Errorf(
					"refusing non-public probe address %s, this host's own resolver answered split-horizon for %s and no verified public node IP is known to probe instead, so external verification from this panel is inconclusive (از این پنل قابل راستی‌آزمایی نیست) and the public A record and node firewall are NOT proven broken. Next step: check the hostname's public A record points at the node, test the port from outside this host, and make sure the node reports its public IP", ip, host))
			}
			// Reserved/documentation/transition answer: not a
			// split-horizon view, a definite refusal.
			return nil, stageErr(probeStageNonPublic, fmt.Errorf(
				"refusing non-public probe address %s for %s: reserved/documentation/transition address, never dialled", ip, host))
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	return ips, nil
}

// splitHorizonPrefixes are the addresses a shared host's
// split-horizon resolver plausibly answers with (its own
// internal view): RFC1918, loopback, link-local and ULA.
// Reserved/documentation/transition/CGNAT answers are NOT
// split-horizon and stay definite refusals.
var splitHorizonPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"127.0.0.0/8", "169.254.0.0/16", "::1/128",
		"fe80::/10", "fc00::/7",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isSplitHorizonIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range splitHorizonPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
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
	// Round 50: EVERY vetted A/AAAA must answer. Returning on
	// the first success hid a dead/refused second record:
	// customers resolving that address got connection refused
	// while the panel read ready. Failures fold by rank.
	var best error
	for _, ip := range ips {
		recordProbeDialed(ctx, ip)
		if err := probeDoTAddr(ctx, host, ip, port, req, raw, nil); err != nil {
			best = aggregateProbeErr(best, err)
		}
	}
	return best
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
	// Round 50: every vetted A/AAAA must answer (see probeDoT).
	var best error
	for _, ip := range ips {
		recordProbeDialed(ctx, ip)
		if err := probeDoHAddr(ctx, host, ip, port, req, raw, nil); err != nil {
			best = aggregateProbeErr(best, err)
		}
	}
	return best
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

// externalLegVerdict is one transport leg's external verdict.
type externalLegVerdict struct {
	ok           bool
	inconclusive bool
	network      bool
	msg          string
}

// controlCannotVerify reports whether a control-leg failure
// proves this panel cannot verify: transport failure, resolver
// failure/tainted answer, a local egress block, or (round 46)
// a pure deadline -- the control candidate hung and never
// answered, so panel egress on that port is unproven either
// way and the leg is inconclusive/rescue-eligible. A control
// that connected and answered with a definite TLS/HTTP error,
// or was cancelled, proves nothing inconclusive.
func controlCannotVerify(cerr error) bool {
	if cerr == nil || errors.Is(cerr, context.Canceled) {
		return false
	}
	return isPureDeadlineProbeError(cerr) ||
		isTransportProbeError(cerr) || isResolveProbeError(cerr) ||
		isLocalEgressBlockProbeError(cerr)
}

// runExternalLeg records one node leg's verdict (round 34
// host-panel parity). control runs the same-port control probe
// (nil on a custom port, where no control endpoint exists).
//
// Inconclusive -- ready then rests on the node's fresh internal
// probe with an explicit warning, never a claimed outside
// success -- for: a private split-horizon answer with no
// verified fallback, a local egress block, a custom-port
// transport failure, and a control transport/resolve failure.
// Definite answers stay definite: TLS/certificate,
// invalid/HTTP/DNS answers, a caller cancellation, a
// gaierror with no fallback, a
// reserved/documentation/transition refusal, and a control
// that answered with a definite error. Round 46 amends two
// shapes that wedged a healthy node (check-host connected
// on 853/8443, panel never ready): a PURE leg/control
// deadline (hung candidate, nothing answered) is
// inconclusive and rescue-eligible, and a standard-port
// node timeout beside a fully healthy same-port control
// (round 36 definite) now enters the public-record rescue
// -- verified record: ok+inconclusive with the explicit
// warning; wrong record: definite; unverifiable record:
// the round-36 definite not-ready stands. Round 48: a
// definite connection refused beside a healthy control --
// or on DoH 8443, where no control exists -- is never
// rescued by the record and never advertised ready on the
// node's internal probe alone. Round 52/53: a refused leg
// whose same-port control ALSO failed is inconclusive (this
// panel cannot verify: its egress may RST the whole port)
// and enters the rescue like a timeout (host-panel parity;
// the Go leg missed the round-52 change).
func runExternalLeg(leg func(func(context.Context) error) error,
	label, host string, port int, standard, fallbackAllowed bool, fallbackIP string,
	fn func(context.Context, string, int) error,
	control func() error,
	verifyPublic func() publicRecordVerdict) externalLegVerdict {
	// Per-leg note/dialed state: a DoT split-horizon note can
	// never leak into the DoH leg or vice versa.
	note := ""
	var dialed []string
	fb := ""
	if fallbackAllowed {
		// The split-horizon fallback is dialled only on the
		// standard transport ports (DoT 853, DoH 8443/443): a
		// custom port plus a self-reported address would
		// otherwise be a port-scan oracle against that
		// address. Round 41: fallback permission is separate
		// from same-port-control existence -- 8443 has no
		// valid control endpoint (round 40) but is still a
		// standard DoH port, and conflating the two silently
		// disabled the split-horizon fallback for every
		// 8443 node (host-panel parity).
		fb = fallbackIP
	}
	err := leg(func(c context.Context) error {
		return fn(withProbeLeg(c, fb, &note, &dialed), host, port)
	})
	via := ""
	if len(dialed) > 0 {
		via = " via " + strings.Join(dialed, ",")
	}
	// No "; " inside a leg: the combined stored error is split
	// on it per transport, and each leg is capped separately.
	finish := func(v externalLegVerdict) externalLegVerdict {
		v.msg = strings.ReplaceAll(v.msg, "; ", ", ")
		return v
	}
	if err == nil {
		if note == "" {
			// Resolved through this panel's resolver and the
			// leg succeeded: externally verified as before.
			return finish(externalLegVerdict{ok: true})
		}
		// Round 40: fallback-IP success alone never verified
		// the public hostname record. Round 42: the record is
		// now verified against this gateway's proven IPs via
		// the two fixed public DoH resolvers on 443 (see
		// public_record_probe.go). Only a unanimous subset
		// record plus this successful direct proven-IP leg
		// reads ok; a unanimous wrong record/NXDOMAIN is a
		// definite not-ready; disagreement/failure stays
		// inconclusive. No public-record address is dialled.
		if verifyPublic == nil {
			return finish(externalLegVerdict{inconclusive: true,
				msg: fmt.Sprintf("external %s %s:%d%s: %s",
					label, host, port, via, note)})
		}
		verdict := verifyPublic()
		v := externalLegVerdict{
			msg: fmt.Sprintf("external %s %s:%d%s: %s, %s",
				label, host, port, via, note, verdict.msg),
		}
		switch verdict.state {
		case publicRecordOK:
			v.ok = true
		case publicRecordWrong:
			// Hard failure: ready drops at once, no
			// hysteresis, never inconclusive.
			v.ok, v.inconclusive, v.network = false, false, false
		default:
			v.inconclusive = true
		}
		return finish(v)
	}
	v := externalLegVerdict{
		msg:     fmt.Sprintf("external %s %s:%d%s: %v", label, host, port, via, err),
		network: isNetworkProbeFailure(err),
	}
	// Round 46: a definite leg that may still be rescued by
	// a verified public record (healthy control + node
	// timeout). Only a verified record lifts it, to
	// ok+inconclusive; anything else keeps it definite.
	// Round 48: a definite connection refused is NEVER
	// rescued (see isConnectionRefusedProbeError) -- the
	// record cannot prove a refusing port accepts.
	rescueDefinite := false
	refused := isConnectionRefusedProbeError(err)
	if note != "" && !strings.Contains(v.msg, note) {
		v.msg += " (" + note + ")"
	}
	switch {
	case isSplitHorizonProbeError(err):
		v.inconclusive = true
	case isResolverFailureProbeError(err):
		// The panel's own resolver failed -- the verifier
		// failing, not the node. Network class for
		// hysteresis, never inconclusive, and no control
		// leg: it would resolve through the same resolver.
	case isLocalEgressBlockProbeError(err):
		v.inconclusive = true
		v.network = true
		v.msg += fmt.Sprintf(" (local egress block on this panel host, external %s verification inconclusive / از این پنل قابل راستی‌آزمایی نیست)", label)
	case isPureDeadlineProbeError(err):
		// Round 46: pure deadline from a hung candidate --
		// nothing answered, so this panel cannot verify
		// from here. Inconclusive and rescue-eligible
		// below; no control leg (it would hang the same
		// way and prove no more).
		v.inconclusive = true
		v.network = true
		v.msg += fmt.Sprintf(" (probe deadline expired with no answer from any candidate, external %s verification inconclusive / از این پنل قابل راستی‌آزمایی نیست)", label)
	case isInternalDeadlineProbeError(err):
		// Caller cancellation: definite, never inconclusive.
		v.network = true
	case !isTransportProbeError(err):
		// Definite answer (TLS/cert, invalid/HTTP/DNS,
		// reserved-address refusal): not-ready stands.
		v.network = false
	case !standard && refused:
		// Round 48: no same-port control exists (DoH 8443 /
		// custom port), but an active refusal is still a
		// definite answer: the listener is down or a
		// firewall REJECTs the port. Not inconclusive, and
		// the public-record rescue below must not lift it
		// to ready.
		v.msg += fmt.Sprintf(" (connection refused on TCP %d is a definite not-ready from this panel: the node listener is down, a node/provider firewall refuses TCP %d, or this panel host's own egress rejects TCP %d (no same-port control exists for 8443), and a verified public record does not rescue a refusing port. Next steps: test TCP %d from outside this host, check the node listener and node/provider firewall rules for TCP %d)", port, port, port, port, port)
	case !standard:
		// No same-port control exists for a custom port, so
		// a transport failure is explicitly inconclusive --
		// no egress claim.
		v.inconclusive = true
		v.msg += fmt.Sprintf(" (custom port %d cannot be verified from this panel / از این پنل قابل راستی‌آزمایی نیست, external %s verification inconclusive, not externally verifiable from this panel. Next step: test TCP %d from outside this host)", port, label, port)
	default:
		cerr := control()
		switch {
		case cerr == nil:
			// Round 36: the same-port control is fully
			// healthy, only the leg to this node did not
			// answer. This used to read inconclusive
			// (panel-to-node path), and ready then rested
			// on the node's internal probe -- which
			// hairpins/local-legs past the provider
			// firewall, so a port refused to every
			// customer still read "ready" in the panel
			// (live 1.0.90: DoH ready, 8443 refused from
			// outside). The panel just proved its egress
			// on this exact port; a refusing node path is
			// a definite, network-class not-ready. The
			// diagnosis still names the panel-to-node
			// possibility and the exact next steps, and
			// hysteresis absorbs a transient. Round 46:
			// this definite verdict now enters the
			// public-record rescue below (rescueDefinite):
			// a verified record lifts it to
			// ok+inconclusive with the explicit warning
			// (panel-to-node filtering beside a healthy
			// node/record must not wedge ready forever),
			// a wrong record stays definite, and an
			// unverifiable record leaves this definite
			// not-ready exactly as round 36 left it.
			// Round 48: only a timeout/silent failure is
			// rescue-eligible; a definite connection
			// refused beside a healthy control is the
			// node/provider refusing customers, and no
			// verified record rescues it to ready.
			rescueDefinite = !refused
			v.msg += fmt.Sprintf(" (control %s probe on TCP %d succeeded but the panel-to-node path to %s:%d did not answer, so this transport is not ready for customers: the node listener is down, or a node/provider firewall refuses TCP %d, or this panel's egress to this node is filtered. Next steps: test TCP %d from outside this host, check the node listener and node/provider firewall rules for TCP %d, and check firewall rules for this panel host's egress IP)", label, port, host, port, port, port, port)
		case controlCannotVerify(cerr):
			v.inconclusive = true
			v.msg += fmt.Sprintf(" (control %s probe also failed: %v, panel outbound TCP %d appears blocked, external %s verification inconclusive / از این پنل قابل راستی‌آزمایی نیست, so the public A/AAAA record is checked over DoH/443 before a final verdict)", label, cerr, port, label)
		default:
			// Control answered with a definite error (or was
			// cancelled): panel egress TCP is proven and
			// the node leg failure stands as definite. A
			// pure control deadline is inconclusive above
			// (round 46), never here.
			v.msg += fmt.Sprintf(" (control %s probe on TCP %d answered with a definite error: %v)", label, port, cerr)
		}
	}
	// Round 43: an inconclusive leg is this PANEL's inability
	// to dial the node port (its egress is blocked, the
	// same-port control failed too, a custom port has no
	// control, or its resolver answered split-horizon with no
	// fallback) -- live, the Turkey node answered 853/8443
	// from outside with a valid certificate and a correct
	// REFUSED while the shared-host panel could not dial it,
	// so ready stayed off forever on a healthy node. The
	// public record is still checkable from here: DoH on 443
	// to the two fixed providers bypasses the blocked port
	// and this panel's resolver. When both providers prove
	// the record is exactly a subset of this gateway's proven
	// IPs, the verdict is ok=true WITH inconclusive=true:
	// ready then rests on the node's fresh internal probe
	// plus the verified public record, with the explicit
	// warning below -- never a claimed successful external
	// dial. A unanimously wrong record is definite
	// not-ready (customers resolving it do not reach this
	// node, whatever the panel can dial); a record that
	// cannot be verified unanimously leaves the leg plain
	// inconclusive (ok=false), exactly as before. Round 46:
	// a healthy control plus a timing-out node (round 36
	// definite) and a pure leg/control deadline DO reach
	// this rescue; only a verified record lifts them (to
	// ok+inconclusive), a wrong record is definite, and an
	// unverifiable record leaves the healthy-control leg
	// definite not-ready. Round 48: a definite connection
	// refused beside a healthy control (rescueDefinite stays
	// false) or on a no-control port (8443/custom, definite
	// above, never inconclusive) never reaches this rescue.
	// Round 52/53 parity: a refused leg that IS inconclusive
	// -- the same-port control failed too, so this panel
	// cannot verify and its own egress may RST the whole
	// port -- reaches it exactly like a timeout; ready then
	// rests on the node's fresh internal probe plus the
	// verified record, with the explicit warning. A
	// TLS/cert/HTTP/DNS answer, a resolver failure and a
	// cancellation stay definite and the record is not
	// consulted.
	if (v.inconclusive || rescueDefinite) && verifyPublic != nil {
		verdict := verifyPublic()
		switch verdict.state {
		case publicRecordOK:
			v.ok = true
			v.network = false
			// inconclusive stays/becomes true on purpose
			// (round 46 rescueDefinite included): ok here
			// must never read as externally verified.
			v.inconclusive = true
			v.msg += fmt.Sprintf(" (%s, but this panel could not dial TCP %d to the node itself, so this is NOT a successful external dial and this transport is NOT externally verified from this panel / از این پنل قابل راستی‌آزمایی نیست: readiness rests on the node's fresh internal probe plus this verified public record, with this explicit warning. Secondary DNS stays empty)",
				verdict.detail, port)
		case publicRecordWrong:
			// Hard failure: ready drops at once, no
			// hysteresis, never inconclusive.
			v.ok, v.inconclusive, v.network = false, false, false
			v.msg += " (" + verdict.msg + ")"
		default:
			v.msg += " (" + verdict.msg + ")"
			if rescueDefinite {
				// Round 46: record unverifiable beside a
				// healthy control -- not-ready stands
				// definite (round 36), never inconclusive
				// ready on the internal probe alone.
				v.ok, v.inconclusive = false, false
				v.msg += " (public record unverifiable, so this transport stays not ready)"
			}
		}
	}
	return finish(v)
}

// ProbeTransportsExternalWithFallback is ProbeTransportsExternal
// plus the round-31 split-horizon fallback: fallbackIP is the
// gateway's verified public address from its proven record
// (server_ip / last reported / secondary / heartbeat report,
// never a typed guide value). It is used ONLY when the panel
// resolver answers the node hostname with a non-public address
// (or fails), on the standard ports, and never for control legs.
func ProbeTransportsExternalWithFallback(ctx context.Context, host string, dotPort, dohPort int, fallbackIP string) TransportProbe {
	return ProbeTransportsExternalWithFallbackIPs(ctx, host, dotPort, dohPort,
		fallbackIP, []string{fallbackIP})
}

// ProbeTransportsExternalWithFallbackIPs is
// ProbeTransportsExternalWithFallback with the gateway's full
// proven-IP set (round 42): fallbackIP is the one proven
// address the split-horizon leg dials directly, and provenIPs
// is every proven public address of this same gateway the
// public A/AAAA record may legitimately contain. When the
// direct leg succeeds, the public record is verified against
// provenIPs via cloudflare-dns.com and dns.google DoH on 443
// before the leg may read ok (public_record_probe.go).
func ProbeTransportsExternalWithFallbackIPs(ctx context.Context, host string, dotPort, dohPort int, fallbackIP string, provenIPs []string) TransportProbe {
	verifier := &publicRecordVerifier{}
	verifyPublic := func() publicRecordVerdict {
		return verifier.verify(ctx, strings.ToLower(strings.TrimSpace(host)), provenIPs)
	}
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
		// Round 34: the control endpoint is only known-healthy
		// on 853; dialling dns.google on a CUSTOM port proved
		// nothing (nothing listens there) yet read "panel
		// outbound appears blocked" and masked a dead node
		// listener as inconclusive with a false diagnosis.
		var control func() error
		if dotPort == 853 {
			control = func() error {
				return leg(func(c context.Context) error {
					return getProbeDoT()(withoutProbeFallback(c), "dns.google", 853)
				})
			}
		}
		v := runExternalLeg(leg, "DoT", host, dotPort,
			dotPort == 853, dotPort == 853, fallbackIP, getProbeDoT(), control, verifyPublic)
		probe.DoTOK, probe.DoTInconclusive, probe.DoTNetworkFailure =
			v.ok, v.inconclusive, v.network
		if v.msg != "" {
			errs = append(errs, v.msg)
		}
	}
	if dohPort > 0 && !probePortAllowed(dohPort) {
		errs = append(errs, fmt.Sprintf("external DoH %s:%d: refusing to probe a sensitive/non-transport port", host, dohPort))
	} else if dohPort > 0 {
		// 443 is a standard DoH port with a same-port control
		// endpoint, exactly like 8443.
		// Round 40: cloudflare-dns.com only serves DoH on
		// 443; an 8443 control proved nothing.
		standard := dohPort == 443
		var control func() error
		if standard {
			control = func() error {
				return leg(func(c context.Context) error {
					return getProbeDoH()(withoutProbeFallback(c), "cloudflare-dns.com", 443)
				})
			}
		}
		v := runExternalLeg(leg, "DoH", host, dohPort,
			standard, dohPort == 8443 || dohPort == 443,
			fallbackIP, getProbeDoH(), control, verifyPublic)
		probe.DoHOK, probe.DoHInconclusive, probe.DoHNetworkFailure =
			v.ok, v.inconclusive, v.network
		if v.msg != "" {
			errs = append(errs, v.msg)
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
	extraHosts := append([]string(nil), s.extraTLSHostsLocked()...)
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
		// TLS/certificate/DNS failures stay hard: the local
		// leg is not consulted for them. Round 34: resolver
		// failures and split-horizon answers join the dial
		// class (this host's resolver proves nothing about
		// the listener).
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
			// Round 34: a transport failure (dial/reset/EOF/
			// timeout), a resolver failure or a split-horizon
			// answer on THIS host (bind 0.0.0.0, so no public
			// fallback to dial) proves nothing about the local
			// listener. Consult the local leg before failing
			// the internal verdict forever.
			//
			// Round 35: the same holds for a TLS/certificate or
			// invalid-answer failure on the PUBLIC path. What
			// answered there may be a provider interceptor or
			// another service on the public address, not this
			// listener; the local leg dials the listener itself
			// with the same SNI and certificate verification,
			// so a genuinely expired/non-covering pair or a
			// broken handler fails locally too and stays a
			// definite verdict below. Only a local success
			// turns the public failure into a path note.
			var localIP net.IP
			var localErr error
			_ = leg(func(c context.Context) error {
				localIP, localErr = s.probeLocalTransport(c, host, bindHost, extraHosts, port, doh)
				return nil
			})
			if localErr == nil {
				notes = append(notes, fmt.Sprintf(
					"%s %s:%d: public check failed (%v); local listener at %s answered with SNI %s and a real DNS answer — internal verdict ok (NAT without hairpin, this host's resolver/split DNS, or a public-path interceptor/firewall, possible); public reachability is proven by the panel external probe, not this internal check",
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
			// Round 29/34: transport, resolver and
			// deadline failures are the hysteresis-eligible
			// network kind; a split-horizon answer with
			// a dead local listener is definite (the
			// internal verdict has no inconclusive: the
			// listener itself just failed locally).
			return false, isTransportProbeError(err) ||
				isResolverFailureProbeError(err) ||
				isInternalDeadlineProbeError(err)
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
				" (next steps, in order: if the error above names this host's resolver/split DNS, fix that first; otherwise check firewall/provider rules for TCP 853/8443 and the hostname A record)"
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
