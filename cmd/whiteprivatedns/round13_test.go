package main

import "testing"

// Round 13 bug 2/12: one config-derived install layout for
// ACME, status unit and cert paths -- panel, legacy, dev.
func TestRound13InstallLayout(t *testing.T) {
	cases := []struct{ cfg, acme, unit string }{
		{"/opt/rmd-panel/config.json",
			"/opt/rmd-panel/certs/acme", "rmd-panel"},
		{"/opt/whiteprivatedns/config.json",
			"/opt/whiteprivatedns/certs/acme", "whiteprivatedns"},
		{"/srv/dev/config.json",
			"/srv/dev/certs/acme", "whiteprivatedns"},
	}
	for _, tc := range cases {
		if got := acmeDirForConfig(tc.cfg); got != tc.acme {
			t.Errorf("acmeDirForConfig(%s)=%s want %s",
				tc.cfg, got, tc.acme)
		}
		if got := serviceUnitForConfig(tc.cfg); got != tc.unit {
			t.Errorf("serviceUnitForConfig(%s)=%s want %s",
				tc.cfg, got, tc.unit)
		}
		if got := defaultConfigPath(tc.cfg); got != tc.cfg {
			t.Errorf("defaultConfigPath(%s)=%s", tc.cfg, got)
		}
	}
	if got := resolveDataPath("/opt/rmd-panel/config.json",
		"certs/cert.pem"); got != "/opt/rmd-panel/certs/cert.pem" {
		t.Errorf("resolveDataPath=%s", got)
	}
}
