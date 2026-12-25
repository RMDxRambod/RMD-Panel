package web

import (
	"net/http"
	"time"

	"net/http/httptest"
	"strings"
	"testing"
	"whiteprivatedns/internal/database"
)

func TestRound6ThemeCSSDerivesAllVarsAndFamilies(t *testing.T) {
	vars := []string{"--bg", "--panel", "--panel-solid", "--panel-strong", "--sunken", "--sunken-hover",
		"--sunken-soft", "--line", "--line-soft", "--ink", "--ink-dim", "--ink-faint", "--ink-body",
		"--cyan", "--cyan-deep", "--green", "--red", "--amber", "--on-accent", "--card-shadow",
		"--toast-shadow", "--wash-top", "--wash-from", "--wash-to", "--btn-face", "--chip-face",
		"--radius", "--radius-sm", "--radius-xs"}
	families := map[string]string{}
	for _, th := range builtinThemes {
		css := themeCSSFor(th.Style)
		for _, v := range vars {
			if !strings.Contains(css, v+":") {
				t.Errorf("%s missing %s", th.ID, v)
			}
		}
		families[th.Style.Family] = css
	}
	// Family CSS must actually differ beyond colours.
	for fam, marker := range map[string]string{
		"glass": "backdrop-filter", "terminal": "--font-mono", "bigcard": "max-width:640px",
		"sidebar": "max-width:1020px", "tabs": "border-top:3px", "gaming": "box-shadow:0 0 22px",
		"clock": ".count-num{font-size:30px}", "minimal": "box-shadow:none",
	} {
		if !strings.Contains(families[fam], marker) {
			t.Errorf("family %s missing %q", fam, marker)
		}
	}
	if got := onAccentFor("#22d3ee"); got != "#041016" {
		t.Errorf("onAccent turquoise = %s", got)
	}
	if got := onAccentFor("#111111"); got != "#ffffff" {
		t.Errorf("onAccent dark = %s", got)
	}
}

func TestRound6NeonWritesCyan(t *testing.T) {
	css := string(portalNeonCSS("#a855f7"))
	for _, want := range []string{"--cyan:#a855f7", "--cyan-deep:color-mix", "--on-accent:"} {
		if !strings.Contains(css, want) {
			t.Errorf("neon css missing %q: %s", want, css)
		}
	}
}

func TestRound6IPPageNeutralAndLang(t *testing.T) {
	ws := &WebServer{}
	for lang, want := range map[string]string{"fa": `lang="fa" dir="rtl"`, "en": `lang="en" dir="ltr"`} {
		rec := httptest.NewRecorder()
		ws.handleIPPage(rec, httptest.NewRequest(http.MethodGet, "/ip/x?lang="+lang, nil))
		body := rec.Body.String()
		if !strings.Contains(body, want) {
			t.Errorf("%s: missing %s", lang, want)
		}
		if strings.Contains(body, "RMD PANEL") || strings.Contains(body, "rmd-panel-mark") {
			t.Errorf("%s: master brand leaked", lang)
		}
	}
}

func TestRound6MiniAppPagePins(t *testing.T) {
	for _, want := range []string{
		`role="status"`, `role="tablist"`, `role="radio"`, "aria-checked", "renewBanner",
		"confirmRenew", "validateTopup", "topup_min", "data-copy-card", "tg.openLink(S.trust.link)",
		"applyLang", "serversStatus", "sb.enabled", "noPay", "selectPlan", "guideSteps",
		"clearDrafts", "focusIdentity",
	} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("miniapp missing %q", want)
		}
	}
	// Plan click must not silently drop renewal.
	if strings.Contains(miniAppHTML, "selectedPlan = el.dataset.plan; renewClient") {
		t.Error("plan click clears renewal")
	}
}

func TestRound6PortalPillsFromRealState(t *testing.T) {
	now := time.Now()
	on := &database.Client{Enabled: true, AllowedIPs: []string{"203.0.113.9"}}
	if !portalClientActive(on, false, now) || portalClientActive(on, true, now) {
		t.Error("active pill ignores quota")
	}
	off := &database.Client{Enabled: false}
	if portalClientActive(off, false, now) {
		t.Error("disabled client reads active")
	}
	expired := &database.Client{Enabled: true, ExpiresAt: now.Add(-time.Hour)}
	if portalClientActive(expired, false, now) {
		t.Error("expired client reads active")
	}
	if !portalIPBound(on.AllowedIPs, "203.0.113.9") || portalIPBound(on.AllowedIPs, "198.51.100.2") {
		t.Error("bound pill ignores current IP")
	}
}
