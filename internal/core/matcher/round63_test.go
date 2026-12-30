package matcher

import "testing"

// Round 63: Custom Direct on a realtime/bulk name keeps the
// forced-direct/downloads label so AAAA/HTTPS stay sunk.
func TestRound63CustomDirectKeepsSinkLabel(t *testing.T) {
	m := NewMatcher()
	m.SetCustomRules(nil, nil, []string{"stun.playstation.net", "dl.playstation.net", "bank.example"}, nil)
	if rule := mustMatch(t, m, "x.stun.playstation.net", ActionDirect); !IsForcedDirectRule(rule) {
		t.Errorf("stun rule = %q, want forced-direct", rule)
	}
	if rule := mustMatch(t, m, "dl.playstation.net", ActionDirect); rule != RuleDownloads {
		t.Errorf("bulk rule = %q, want %q", rule, RuleDownloads)
	}
	if rule := mustMatch(t, m, "bank.example", ActionDirect); rule != RuleCustomDirect {
		t.Errorf("plain rule = %q, want %q", rule, RuleCustomDirect)
	}
}
