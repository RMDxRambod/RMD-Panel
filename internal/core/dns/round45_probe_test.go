package dns

import (
	"context"
	"errors"
	"testing"
)

// Round 45: the famous public-resolver addresses
// (1.1.1.1 / 8.8.8.8 / 9.9.9.9) are commonly filtered by IP
// on shared hosts, so the rescue also asks AdGuard
// (unfiltered) and OpenDNS. Two agreeing fixed providers
// still decide; one alone never mints a verdict.
func TestRound45FamousResolverIPsBlockedStillReady(t *testing.T) {
	correct := publicRecordAnswer{ips: []string{r34NodeIP}}
	r34StubLegs(t, dialErr(), dialErr())
	stubPublicRecord(t, map[string]publicRecordAnswer{
		"cloudflare-dns.com":         {err: errors.New("refused")},
		"dns.google":                 {err: errors.New("refused")},
		"dns.quad9.net":              {err: errors.New("refused")},
		"unfiltered.adguard-dns.com": correct,
		"doh.opendns.com":            correct,
	})
	p := ProbeTransportsExternalWithFallback(
		context.Background(), r34Host, 853, 8443, r34NodeIP)
	if !p.DoTOK || !p.DoHOK || !p.DoTInconclusive ||
		!p.DoHInconclusive {
		t.Fatalf("rescue verdict wrong: %+v", p)
	}
}

func TestRound45TiedQuorumInconclusive(t *testing.T) {
	correct := publicRecordAnswer{ips: []string{r34NodeIP}}
	wrong := publicRecordAnswer{ips: []string{"45.33.20.9"}}
	r34StubLegs(t, dialErr(), dialErr())
	stubPublicRecord(t, map[string]publicRecordAnswer{
		"cloudflare-dns.com":         correct,
		"dns.google":                 correct,
		"dns.quad9.net":              wrong,
		"unfiltered.adguard-dns.com": wrong,
	})
	p := ProbeTransportsExternalWithFallback(
		context.Background(), r34Host, 853, 8443, r34NodeIP)
	if p.DoTOK || p.DoHOK || !p.DoTInconclusive ||
		!p.DoHInconclusive {
		t.Fatalf("tied quorum verdict wrong: %+v", p)
	}
}
