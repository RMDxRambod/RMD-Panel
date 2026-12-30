package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
)

// Round 48: a definite connection refused (ECONNREFUSED at
// dial stage) beside a healthy control -- or on DoH 8443,
// where no control exists -- is never rescued to ready by a
// verified public record. The record proves where the
// hostname points, not that a refusing port accepts; live,
// DoH 8443 refused from outside while record+internal probe
// read ready. Timeouts (silent filtering, possibly
// panel-to-node only) keep the round-46 rescue, and round
// 52/53 adds the refused leg whose control also failed
// (panel cannot verify) to that rescue, host-panel parity.

func refusedErr() error {
	return stageErr(probeStageDial,
		fmt.Errorf("dial tcp %s:8443: connect: %w",
			r34NodeIP, syscall.ECONNREFUSED))
}

func TestRound48RefusedDoH8443NotRescuedByRecord(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// DoH 8443 has no same-port control; verified record.
	r34StubLegs(t, refusedErr(), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 0, 8443, r34NodeIP)
	if p.DoHOK || p.DoHInconclusive || !p.DoHNetworkFailure {
		t.Fatalf("refused 8443 must be definite not-ready: %+v", p)
	}
	if calls.Load() != 0 {
		t.Fatalf("public record consulted for refused leg: %d calls",
			calls.Load())
	}
	if !strings.Contains(p.Error, "does not rescue a refusing port") {
		t.Fatalf("diagnosis missing: %q", p.Error)
	}
}

func TestRound48RefusedHealthyControlNotRescued(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// Standard ports, healthy controls, node refused,
	// verified record: still definite not-ready.
	r34StubLegs(t, refusedErr(), nil)
	calls := stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 443, r34NodeIP)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive ||
		p.DoHInconclusive || !p.DoTNetworkFailure ||
		!p.DoHNetworkFailure {
		t.Fatalf("refused beside healthy control rescued: %+v", p)
	}
	if calls.Load() != 0 {
		t.Fatalf("public record consulted for refused legs: %d",
			calls.Load())
	}
}

func TestRound48RefusedControlFailedInconclusiveNotReady(t *testing.T) {
	// Round 52 host panel / round 53 Go parity: the control
	// also failing proves this panel cannot verify (its
	// egress may RST the whole port), so the refused leg
	// enters the public-record rescue like a timeout: a
	// verified record lifts it to ok+inconclusive, ready
	// resting on the node's fresh internal probe plus the
	// record, never on a claimed outside dial. A refused
	// leg beside a HEALTHY control (above) and DoH 8443
	// (no control, above) stay definite.
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	controlErr := stageErr(probeStageDial,
		fmt.Errorf("dial tcp: %w", syscall.ETIMEDOUT))
	r34StubLegs(t, refusedErr(), controlErr)
	stubPublicRecordBoth(t,
		publicRecordAnswer{ips: []string{r34NodeIP}})
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTOK || !p.DoTInconclusive {
		t.Fatalf("refused+failed control must rescue to ok+inconclusive: %+v", p)
	}
	if !strings.Contains(p.Error, "public A/AAAA record") {
		t.Fatalf("diagnosis missing: %q", p.Error)
	}
}

func TestRound48TimeoutStillRescuedAndRefusedOutranks(t *testing.T) {
	timeout := stageErr(probeStageDial,
		fmt.Errorf("dial tcp %s:853: %w", r34NodeIP, syscall.ETIMEDOUT))
	// Aggregation: refused on one address beats timeout on
	// another, in either order.
	if got := aggregateProbeErr(timeout, refusedErr()); !isConnectionRefusedProbeError(got) {
		t.Fatalf("aggregate(timeout, refused) = %v", got)
	}
	if got := aggregateProbeErr(refusedErr(), timeout); !isConnectionRefusedProbeError(got) {
		t.Fatalf("aggregate(refused, timeout) = %v", got)
	}
	// Classification is dial-stage only.
	if isConnectionRefusedProbeError(stageErr(probeStageTLS,
		fmt.Errorf("read: %w", syscall.ECONNREFUSED))) {
		t.Fatal("TLS-stage refused must not classify as dial refused")
	}
	if !isConnectionRefusedProbeError(stageErr(probeStageDial,
		fmt.Errorf("connect: connection refused"))) {
		t.Fatal("stringified dial refused must classify")
	}
	if isConnectionRefusedProbeError(dialErr()) {
		t.Fatal("generic dial timeout must not classify as refused")
	}
}
