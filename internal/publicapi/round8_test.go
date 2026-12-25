package publicapi

import "testing"

// Round 8: wallet scope only for the exact third segment "wallet".
func TestRound8WalletScopeExactSegment(t *testing.T) {
	if got := RequiredScope("POST", "/api/v1/resellers/abc/wallet"); got != "wallet:write" {
		t.Fatalf("exact wallet scope = %q", got)
	}
	for _, path := range []string{
		"/api/v1/resellers/wallet",
		"/api/v1/resellers/abc/walletx",
		"/api/v1/resellers/abc/wallet/extra",
		"/api/v1/resellers/wallet-abc",
	} {
		if got := RequiredScope("POST", path); got == "wallet:write" {
			t.Fatalf("%s escalated to wallet:write", path)
		}
	}
}
