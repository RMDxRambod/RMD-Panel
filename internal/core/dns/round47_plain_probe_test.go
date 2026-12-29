package dns

import (
	"context"
	"fmt"
	"testing"
)

// Round 47: the plain probe trusted a single control
// (1.1.1.1). Shared hosts filter famous resolver IPs, so
// filtering that one address made the plain path
// "unverified from outside" forever. Any answering control
// now proves panel egress.
func TestRound47PlainProbeMultiControl(t *testing.T) {
	old := plainProbeExchange
	defer func() { plainProbeExchange = old }()

	// Node dead, first control filtered, second healthy:
	// definite node failure, not inconclusive.
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		if addr == "8.8.8.8:53" {
			return "NOERROR", nil
		}
		return "", fmt.Errorf("i/o timeout")
	}
	probe := ProbePlainDNSExternal(context.Background(), "45.33.20.9", 53)
	if probe.Verified() || probe.Inconclusive() {
		t.Fatalf("second healthy control must make it definite: %+v", probe)
	}

	// All controls dead: inconclusive, never definite.
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		return "", fmt.Errorf("i/o timeout")
	}
	probe = ProbePlainDNSExternal(context.Background(), "45.33.20.9", 53)
	if probe.Verified() || !probe.Inconclusive() {
		t.Fatalf("all controls dead must be inconclusive: %+v", probe)
	}
}
