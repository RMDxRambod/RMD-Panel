package web

import "testing"

func TestWebhookURLRound22(t *testing.T) {
	for _, raw := range []string{
		"https://example.com:8443/hook",
		"https://8.8.8.8/hook",
		"http://localhost./hook",
		"http://LOCALHOST/hook",
		"http://localhost:8080/hook",
		"https://example.com:65535/hook",
	} {
		if err := webhookURLAllowed(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://127.0.0.1/hook",
		"https://192.168.1.1/hook",
		"http://example.com/hook",
		// Invalid ports are refused at create/update, not
		// stored to fail every delivery (round 22).
		"https://example.com:99999/hook",
		"https://example.com:65536/hook",
		"https://example.com:0/hook",
		"https://8.8.8.8:0/hook",
		"http://localhost:99999/hook",
		"http://127.0.0.1:0/hook",
		"https://example.com:/hook",
	} {
		if err := webhookURLAllowed(raw); err == nil {
			t.Errorf("%s must be refused", raw)
		}
	}
	if !webhookLoopbackURL("http://LOCALHOST./hook") {
		t.Error("LOCALHOST. must be loopback")
	}
}

func TestCSVSafeRound22(t *testing.T) {
	for _, v := range []string{
		" =2+2", "  @SUM(A1)", "=2+2",
		// Round 22: '|' and '%' formula/DDE triggers, and
		// \v / \f at the cell start (alone or before a trigger).
		"|calc", "%calc", " |calc", " %calc",
		"\vcalc", "\fcalc", "\v=2+2", "\f=2+2",
		" \v=2+2", "\v", "\f",
	} {
		if got := csvSafe(v); got[0] != '\'' {
			t.Errorf("csvSafe(%q) = %q", v, got)
		}
	}
	if got := csvSafe("ali"); got != "ali" {
		t.Errorf("csvSafe(ali) = %q", got)
	}
	if got := csvSafe("a|b%c"); got != "a|b%c" {
		t.Errorf("csvSafe(a|b%%c) = %q, mid-cell triggers stay", got)
	}
}
