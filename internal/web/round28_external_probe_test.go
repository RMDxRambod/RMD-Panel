package web

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 28: the external probe touches only the active
// transport — a disabled one resolves to port 0 (skipped), even
// with a custom port configured.
func TestRound28ExternalProbePortsOnlyActive(t *testing.T) {
	off := false
	cases := []struct {
		name    string
		gw      *database.Gateway
		wantDoT int
		wantDoH int
	}{
		{"both default", &database.Gateway{}, 853, 8443},
		{"dot off", &database.Gateway{DoTEnabled: &off}, 0, 8443},
		{"doh off", &database.Gateway{DoHEnabled: &off}, 853, 0},
		{"both off", &database.Gateway{DoTEnabled: &off, DoHEnabled: &off}, 0, 0},
		{"custom ports", &database.Gateway{DoTPort: 8853, DoHPort: 9443}, 8853, 9443},
		{"custom but off", &database.Gateway{DoTPort: 8853, DoHPort: 9443, DoTEnabled: &off, DoHEnabled: &off}, 0, 0},
		{"invalid ports default", &database.Gateway{DoTPort: 70000, DoHPort: -1}, 853, 8443},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dot, doh := externalProbePorts(tc.gw)
			if dot != tc.wantDoT || doh != tc.wantDoH {
				t.Fatalf("ports = %d/%d, want %d/%d", dot, doh, tc.wantDoT, tc.wantDoH)
			}
		})
	}
}

// Round 28: a private/LAN DoH override must never be advertised
// to subscribers; a public hostname or public IP still passes.
func TestRound28ValidDoHOverrideRejectsPrivateLAN(t *testing.T) {
	rejected := []string{
		"https://192.168.1.10/dns-query",
		"https://192.168.1.10:8443/dns-query",
		"https://10.0.0.5/dns-query",
		"https://172.16.0.1/dns-query",
		"https://127.0.0.1/dns-query",
		"https://169.254.1.1/dns-query",
		"https://100.64.0.1/dns-query",
		"https://0.0.0.0/dns-query",
		"https://[::1]/dns-query",
		"https://[fd00::1]/dns-query",
		"https://[fe80::1]/dns-query",
		"https://[::ffff:192.168.1.1]/dns-query",
		"https://localhost/dns-query",
		"https://dns.local/dns-query",
		"https://router.lan/dns-query",
		"https://host.home/dns-query",
		"https://2130706433/dns-query",
		"https://0x7f000001/dns-query",
		"https://0177.0.0.1/dns-query",
		"https://127.1/dns-query",
		"https://192.168.1.1./dns-query",
		"https://cloudflare-dns.com/dns-query",
	}
	for _, raw := range rejected {
		if got := validDoHOverride(raw); got != "" {
			t.Fatalf("validDoHOverride(%q) = %q, want rejected", raw, got)
		}
	}
	accepted := []string{
		"https://dns.example.ir:8443/dns-query",
		"https://doh.my-dns.cc.cd/dns-query",
		"https://203.0.114.10/dns-query",
		"https://[2606:2800:220:1:248:1893:25c8:1946]/dns-query",
	}
	for _, raw := range accepted {
		if got := validDoHOverride(raw); got != raw {
			t.Fatalf("validDoHOverride(%q) = %q, want accepted", raw, got)
		}
	}
}
