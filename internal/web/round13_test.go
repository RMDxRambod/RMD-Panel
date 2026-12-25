package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 13 item 2: the brand neon must not override the light
// portal's darkened --cyan (default turquoise is 1.81:1 there).
func TestRound13PortalNeonScopedAwayFromLight(t *testing.T) {
	css := string(portalNeonCSS("#22d3ee"))
	if !strings.Contains(css, ":root:not([data-theme='light']){") {
		t.Errorf("neon CSS not scoped away from light theme: %s", css)
	}
	if strings.Contains(css, "<style>:root{") {
		t.Errorf("neon CSS still overrides every theme: %s", css)
	}
}

// Round 13 item 4: the primary-button gradient's far end moves
// away from the button text colour, in the neon CSS and in every
// built-in theme (purple/pink previously failed both text colours
// somewhere along the gradient).
func TestRound13GradientDeepDirection(t *testing.T) {
	// Purple/pink: near-black text, so deep lightens toward white.
	for _, neon := range []string{"#a855f7", "#ec4899"} {
		css := string(portalNeonCSS(neon))
		if !strings.Contains(css, "--cyan-deep:color-mix(in srgb,"+neon+" 78%,white)") {
			t.Errorf("neon %s deep end not lightened: %s", neon, css)
		}
		if !strings.Contains(css, "--on-accent:#041016") {
			t.Errorf("neon %s on-accent not near-black: %s", neon, css)
		}
	}
	// Dark neon: white text, deep darkens toward black.
	css := string(portalNeonCSS("#111111"))
	if !strings.Contains(css, "--cyan-deep:color-mix(in srgb,#111111 68%,black)") ||
		!strings.Contains(css, "--on-accent:#ffffff") {
		t.Errorf("dark neon gradient direction wrong: %s", css)
	}
	for _, th := range builtinThemes {
		css := themeCSSFor(th.Style)
		want := "--cyan-deep:color-mix(in srgb," + th.Style.Accent + " 68%,black)"
		if onAccentFor(th.Style.Accent) == "#041016" {
			want = "--cyan-deep:color-mix(in srgb," + th.Style.Accent + " 78%,white)"
		}
		if !strings.Contains(css, want) {
			t.Errorf("theme %s missing %q in %s", th.ID, want, css)
		}
		// Item 10: faint text is a 92% muted mix, not the
		// under-4.5:1 78% mix.
		if !strings.Contains(css, "--ink-faint:color-mix(in srgb,"+th.Style.Muted+" 92%,") {
			t.Errorf("theme %s ink-faint not the 92%% mix: %s", th.ID, css)
		}
	}
}

// Round 13 item 11: a Persian reseller brand on the landing page
// is declared fa/rtl with no letter-spacing disconnecting it.
func TestRound13LandingPersianBrand(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r13-fa", Username: "r13fa", Enabled: true,
		BrandName: "فروشگاه گیمینگ", SubDomain: "fa.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "fa.reseller.ir"
	w := httptest.NewRecorder()
	ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`<html lang="fa" dir="rtl">`,
		"<h1>فروشگاه گیمینگ</h1>",
		"letter-spacing: normal;",
		"text-indent: 0;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Persian landing missing %q", want)
		}
	}
	if strings.Contains(body, "letter-spacing: .35em;") || strings.Contains(body, "RMD") {
		t.Errorf("Persian landing kept tracking or master brand")
	}
}
