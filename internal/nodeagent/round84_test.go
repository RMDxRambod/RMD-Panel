package nodeagent

import (
	"slices"
	"strings"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// Round 84: a source address claimed by several tenants must
// produce an operator warning naming the address and tenants —
// across panels it never passed through one snapshot's
// normalize warnings, and route() serves the first tenant.
func TestRound84SharedIPWarnings(t *testing.T) {
	if got := sharedIPWarnings(map[string][]string{
		"203.0.113.7": {"alpha/t1"},
		"203.0.113.8": {"beta/t2"},
	}); len(got) != 0 {
		t.Fatalf("no overlap: warnings = %v, want none", got)
	}
	got := sharedIPWarnings(map[string][]string{
		"203.0.113.9": {"beta/t2", "alpha/t1"},
		"203.0.113.7": {"alpha/t1"},
	})
	if len(got) != 1 {
		t.Fatalf("warnings = %v, want exactly one", got)
	}
	for _, want := range []string{
		"203.0.113.9", "alpha/t1", "beta/t2",
		"first tenant in table order",
	} {
		if !strings.Contains(got[0], want) {
			t.Errorf("warning %q does not contain %q", got[0], want)
		}
	}
	// Deterministic: same input, same signature (the dedup key).
	again := sharedIPWarnings(map[string][]string{
		"203.0.113.9": {"alpha/t1", "beta/t2"},
	})
	if len(again) != 1 || again[0] != got[0] {
		t.Errorf("warning not deterministic: %q vs %q", again, got)
	}
}

// Within one snapshot the cross-tenant warning must say plainly
// that the first tenant serves overlapping names (not just that
// "domain routing disambiguates").
func TestRound84NormalizeSharedIPWarningIsPlain(t *testing.T) {
	rc := &RemoteConfig{Tenants: []RemoteTenant{
		{TenantID: "t1", Clients: []RemoteClient{
			{ID: "a", AllowedIPs: []string{"203.0.113.7"}},
		}},
		{TenantID: "t2", Clients: []RemoteClient{
			{ID: "b", AllowedIPs: []string{"203.0.113.7"}},
		}},
	}}
	out, err := rc.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range out.warnings {
		if strings.Contains(w, "203.0.113.7") &&
			strings.Contains(w, "first tenant in table order") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want a plain shared-IP warning", out.warnings)
	}
}

// The explicit PlayStation-bulk opt-in rides custom_policies
// through node-side normalisation untouched — including when
// download_enabled is explicitly false (that switch never
// governed the PS trees) — while enable_downloads is removed.
func TestRound84PSBulkOptInSurvivesNormalize(t *testing.T) {
	off := false
	rc := &RemoteConfig{Tenants: []RemoteTenant{{
		TenantID: "t1",
		Clients: []RemoteClient{{
			ID:              "a",
			DownloadEnabled: &off,
			CustomPolicies: []string{
				"enable_playstation", "enable_downloads",
				matcher.PolicyPSBulkDownloads,
			},
		}},
	}}}
	out, err := rc.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	got := out.tenants[0].Clients[0].CustomPolicies
	if !slices.Contains(got, matcher.PolicyPSBulkDownloads) {
		t.Errorf("policies = %v, want %q preserved", got, matcher.PolicyPSBulkDownloads)
	}
	if slices.Contains(got, "enable_downloads") {
		t.Errorf("policies = %v, want enable_downloads removed when closed", got)
	}
}
