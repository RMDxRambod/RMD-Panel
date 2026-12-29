package dns

import (
	"context"
	"errors"
	"testing"
)

// Round 44: public-record 2-of-3 provider quorum (Go parity
// with the host panel). One provider failing or disagreeing
// must not veto two agreeing fixed providers; one provider
// alone never mints a verdict.
func TestRound44PublicRecordQuorum(t *testing.T) {
	correct := publicRecordAnswer{ips: []string{r34NodeIP}}
	wrong := publicRecordAnswer{ips: []string{"45.33.20.9"}}
	cases := []struct {
		name    string
		answers map[string]publicRecordAnswer
		ok      bool
		inc     bool
	}{
		{"one down two agree", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {err: errors.New("timeout")},
			"dns.google":         correct,
			"dns.quad9.net":      correct}, true, true},
		{"one wrong two correct", map[string]publicRecordAnswer{
			"cloudflare-dns.com": wrong,
			"dns.google":         correct,
			"dns.quad9.net":      correct}, true, true},
		{"two wrong one correct", map[string]publicRecordAnswer{
			"cloudflare-dns.com": wrong,
			"dns.google":         wrong,
			"dns.quad9.net":      correct}, false, false},
		{"one correct alone", map[string]publicRecordAnswer{
			"cloudflare-dns.com": {err: errors.New("timeout")},
			"dns.google":         {err: errors.New("refused")},
			"dns.quad9.net":      correct}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r34StubLegs(t, dialErr(), dialErr())
			stubPublicRecord(t, tc.answers)
			p := ProbeTransportsExternalWithFallback(
				context.Background(), r34Host, 853, 8443, r34NodeIP)
			if p.DoTOK != tc.ok || p.DoHOK != tc.ok ||
				p.DoTInconclusive != tc.inc ||
				p.DoHInconclusive != tc.inc {
				t.Fatalf("quorum verdict wrong: %+v", p)
			}
		})
	}
}
