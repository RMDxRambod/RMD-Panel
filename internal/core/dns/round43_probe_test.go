package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Round 43: the panel cannot dial the node port (its egress
// is blocked / the same-port control failed too / a custom
// port has no control / split-horizon with no fallback), but
// the public A/AAAA record is verified via both fixed DoH
// providers on 443 as a subset of the gateway's proven IPs.
// The verdict is then ok=true WITH inconclusive=true: ready
// rests on the node's fresh internal probe plus the verified
// record, explicitly NOT a successful external dial. A
// unanimously wrong record is definite not-ready; an
// unverifiable record leaves the leg plain inconclusive.
// Definite legs (TLS/cert answers) never consult the record
// and never rescue. Healthy control + timing-out node was
// definite here; round 46 rescues it on a verified record
// only (see the amended test below). Round 48: a definite
// refused is never rescued (round48 tests).

func TestRound43ControlFailedRecordVerifiedOKInconclusive(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// Node leg and same-port control both fail at dial: the
	// panel's egress on 853 appears blocked. DoH 8443 is a
	// custom-control port, inconclusive on its own.
	r34StubLegs(t, dialErr(), dialErr())
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive ||
		p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("record-rescued verdict wrong: %+v", p)
	}
	for _, want := range []string{
		"public A/AAAA record for " + r34Host + " verified via at least two fixed DoH providers on 443",
		"subset of this gateway's proven",
		"NOT a successful external dial",
		"NOT externally verified from this panel",
		"از این پنل قابل راستی‌آزمایی نیست",
		"fresh internal probe plus this verified public record",
		"explicit warning",
		"Secondary DNS stays empty",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("error %q missing %q", p.Error, want)
		}
	}
	// Never claim the direct leg succeeded or external
	// verification passed: the panel never reached the node.
	for _, banned := range []string{
		"direct proven-IP leg",
		"so this transport is externally verified",
	} {
		if strings.Contains(p.Error, banned) {
			t.Fatalf("error %q falsely claims %q", p.Error, banned)
		}
	}
}

func TestRound43EgressBlockAndSplitHorizonRecordVerified(t *testing.T) {
	// Local egress block at dial stage.
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	egress := stageErr(probeStageDial,
		fmt.Errorf("dial tcp %s:853: connect: %w", r34NodeIP, syscall.EPERM))
	r34StubLegs(t, egress, nil)
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTOK || !p.DoTInconclusive || p.DoTNetworkFailure {
		t.Fatalf("egress-block rescued verdict wrong: %+v", p)
	}
	if !strings.Contains(p.Error, "local egress block") ||
		!strings.Contains(p.Error, "NOT a successful external dial") {
		t.Fatalf("egress diagnosis missing: %q", p.Error)
	}

	// Split-horizon answer, no fallback dialled (fallback IP
	// is the proven record address but the leg ports are
	// custom, so no fallback dial is allowed): the verified
	// record still rescues to ok+inconclusive.
	r34SplitLookup(t)
	r34StubLegs(t, dialErr(), dialErr())
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{r34NodeIP}})
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 8853, 9443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive {
		t.Fatalf("custom-port rescued verdict wrong: %+v", p)
	}
	if !strings.Contains(p.Error, "NOT externally verified from this panel") {
		t.Fatalf("custom-port warning missing: %q", p.Error)
	}
}

func TestRound43InconclusiveWrongRecordDefinite(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	r34StubLegs(t, dialErr(), dialErr())
	stubPublicRecordBoth(t, publicRecordAnswer{ips: []string{"45.33.20.9"}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("wrong record beside inconclusive leg not definite: %+v", p)
	}
	for _, want := range []string{
		"45.33.20.9", "not a proven IP", "not ready",
		"no public-record address was dialled", "Next step:",
		"Secondary DNS stays empty",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("error %q missing %q", p.Error, want)
		}
	}
}

func TestRound43InconclusiveUnverifiableRecordStaysPlainInconclusive(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// r34StubLegs installs the both-providers-fail record stub.
	r34StubLegs(t, dialErr(), dialErr())
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if p.DoTOK || p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("unverifiable record must stay plain inconclusive: %+v", p)
	}
	if !strings.Contains(p.Error, "two-provider quorum") {
		t.Fatalf("record diagnosis missing: %q", p.Error)
	}
}

func TestRound43DefiniteLegNeverRescuedByRecord(t *testing.T) {
	// Healthy same-port control + timing-out node: round 36
	// definite, AMENDED round 46 -- the leg now enters the
	// public-record rescue, and a verified record lifts it
	// to ok+inconclusive with the explicit warning (never
	// externally verified). Unverifiable/wrong records keep
	// it definite; see round46 tests.
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	r34StubLegs(t, dialErr(), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTOK || !p.DoTInconclusive || p.DoTNetworkFailure {
		t.Fatalf("verified-record rescue wrong: %+v", p)
	}
	if calls.Load() == 0 {
		t.Fatal("public record not consulted for rescue leg")
	}
	for _, want := range []string{
		"not ready for customers",
		"NOT a successful external dial",
		"NOT externally verified from this panel",
		"Secondary DNS stays empty",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("rescue diagnosis %q missing %q", p.Error, want)
		}
	}
}

// Round 43, Go equivalent of the host panel's SSLError
// errno=1 read as EPERM: a TLS-stage error wrapping
// EPERM/EACCES is a definite answer, never a local egress
// block. Only a dial-stage refusal is inconclusive-eligible.
func TestRound43TLSErrorWrappingEPERMStaysDefinite(t *testing.T) {
	for _, err := range []error{
		stageErr(probeStageTLS, fmt.Errorf("handshake: %w", syscall.EPERM)),
		stageErr(probeStageTLS, fmt.Errorf("handshake: %w", syscall.EACCES)),
		stageErr(probeStageHTTP, fmt.Errorf("read: %w", syscall.EPERM)),
		stageErr(probeStageDNS, fmt.Errorf("read: %w", syscall.EPERM)),
		fmt.Errorf("bare: %w", syscall.EPERM),
	} {
		if isLocalEgressBlockProbeError(err) {
			t.Fatalf("%v misread as local egress block", err)
		}
		if controlCannotVerify(err) && !isTransportProbeError(err) {
			t.Fatalf("%v misread as control-cannot-verify", err)
		}
	}
	if !isLocalEgressBlockProbeError(
		stageErr(probeStageDial, fmt.Errorf("connect: %w", syscall.EPERM))) {
		t.Fatal("dial-stage EPERM no longer an egress block")
	}
	// End to end: node leg TLS failure wrapping EPERM stays
	// definite, no control, no record rescue.
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	r34StubLegs(t,
		stageErr(probeStageTLS, fmt.Errorf("handshake: %w", syscall.EPERM)), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
		p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("TLS EPERM verdict wrong: %+v", p)
	}
	if calls.Load() != 0 {
		t.Fatalf("public record consulted for definite TLS leg")
	}
	if errors.Is(syscall.EPERM, syscall.EACCES) {
		t.Fatal("errno sanity")
	}
}

// Round 43: primary bind taken, extra same-host listener
// serving. Serving/running verdicts and the structured
// status must read serving (with the primary bind error
// still named), Ensure/setTransport re-asserts must not
// close the healthy extra, and the internal probe's local
// leg must dial the extra address.
func TestRound43ExtraOnlyServingIsServing(t *testing.T) {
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
	// Another instance owns the primary DoT/DoH addresses.
	var occupiers []net.Listener
	for _, port := range []int{dotPort, dohPort} {
		ln, err := net.Listen("tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		occupiers = append(occupiers, ln)
		defer ln.Close()
	}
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
			t.Fatalf("extra-only listener not serving: %+v", st)
		}
		if st.BindError == "" ||
			!strings.Contains(st.BindError, "127.0.0.1") {
			t.Fatalf("primary bind error masked: %+v", st)
		}
		joined := strings.Join(st.BindAddresses, ",")
		if !strings.Contains(joined, "127.0.0.2:"+strconv.Itoa(st.Port)) {
			t.Fatalf("extra bind address missing: %v", st.BindAddresses)
		}
	}
	// Internal probe local leg dials the extra address: with
	// a fresh ok probe recorded, TransportsState reads
	// running on the extra listeners alone.
	markProbeOK(s)
	if doh, dot, avail := s.TransportsState(); !doh || !dot || !avail {
		t.Fatalf("extra-only TransportsState = %v/%v/%v", doh, dot, avail)
	}
	// Ensure tick + heartbeat re-asserts keep the extra
	// listeners up (no close/reopen flap) and keep serving.
	if err := s.EnsureTLSListeners(); err == nil {
		t.Fatal("ensure hid the primary bind failure")
	}
	if err := s.SetDoTEnabled(true); err != nil {
		t.Fatalf("re-assert DoT: %v", err)
	}
	if err := s.SetDoHEnabled(true); err != nil {
		t.Fatalf("re-assert DoH: %v", err)
	}
	for _, addr := range []string{
		net.JoinHostPort("127.0.0.2", strconv.Itoa(dotPort)),
		net.JoinHostPort("127.0.0.2", strconv.Itoa(dohPort)),
	} {
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("extra bind %s closed by ensure/re-assert: %v", addr, err)
		}
		_ = raw.Close()
	}
	for _, st := range s.TransportListenerStatuses() {
		if st.State != "serving" || !st.Serving {
			t.Fatalf("extra-only listener lost serving: %+v", st)
		}
	}
	// Local probe candidates include the extra address.
	cands := localProbeCandidates("127.0.0.1", "127.0.0.2")
	found := false
	for _, ip := range cands {
		if ip.String() == "127.0.0.2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("local candidates %v missing extra address", cands)
	}
}
