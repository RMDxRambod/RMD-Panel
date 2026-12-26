package web

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// Round 19 item 27: every built-in subscription theme emits
// --cyan-text clamped to >=4.5:1 on its own --bg (the host panel's
// readable_accent_color), instead of inheriting the brand neon's
// text colour under a different theme.
func round19Contrast(a, b string) float64 {
	lum := func(hex string) float64 {
		lin := func(v int) float64 {
			c := float64(v) / 255
			if c <= 0.03928 {
				return c / 12.92
			}
			return math.Pow((c+0.055)/1.055, 2.4)
		}
		parse := func(i int) int {
			n := 0
			fmt.Sscanf(hex[i:i+2], "%02x", &n)
			return n
		}
		return 0.2126*lin(parse(1)) + 0.7152*lin(parse(3)) + 0.0722*lin(parse(5))
	}
	hi, lo := lum(a), lum(b)
	if lo > hi {
		hi, lo = lo, hi
	}
	return (hi + 0.05) / (lo + 0.05)
}

func TestRound19ThemeCyanTextReadable(t *testing.T) {
	for _, th := range builtinThemes {
		css := themeCSSFor(th.Style)
		want := "--cyan-text:" + readableAccentTextOn(th.Style.Accent, th.Style.BG)
		if !strings.Contains(css, want) {
			t.Errorf("theme %s missing %q", th.ID, want)
		}
		got := readableAccentTextOn(th.Style.Accent, th.Style.BG)
		if c := round19Contrast(got, th.Style.BG); c < 4.5 {
			t.Errorf("theme %s cyan-text %s on bg %s = %.2f:1, want >=4.5",
				th.ID, got, th.Style.BG, c)
		}
	}
	// Light bg darkens, dark bg lightens; raw values that already
	// pass stay untouched.
	if got := readableAccentTextOn("#2563eb", "#e8eef7"); got == "#2563eb" {
		t.Errorf("light-theme accent not darkened: %s", got)
	}
	if got := readableAccentTextOn("#111111", "#0d1426"); got == "#111111" {
		t.Errorf("dark-theme accent not lightened: %s", got)
	}
	if got := readableAccentTextOn("#38bdf8", "#070b14"); got != "#38bdf8" {
		t.Errorf("already-readable accent changed: %s", got)
	}
	// The dark-panel helper keeps its old behaviour.
	if got := readableAccentText("#22d3ee"); got != "#22d3ee" {
		t.Errorf("readableAccentText turquoise = %s", got)
	}
}

// Round 19 item 27 (imported themes): CSS that sets --cyan without
// --cyan-text gets the derived readable variant appended; a theme
// that defines --cyan-text itself is left alone.
func TestRound19ImportedThemeCyanTextDerived(t *testing.T) {
	css := string(wrapThemeCSS(":root{--bg:#f7f7f4;--cyan:#22d3ee}"))
	want := "--cyan-text:" + readableAccentTextOn("#22d3ee", "#f7f7f4")
	if !strings.Contains(css, want) {
		t.Errorf("imported theme missing derived %q in %s", want, css)
	}
	own := ":root{--bg:#f7f7f4;--cyan:#22d3ee;--cyan-text:#0e7490}"
	if got := string(wrapThemeCSS(own)); strings.Count(got, "--cyan-text") != 1 {
		t.Errorf("theme's own --cyan-text overridden: %s", got)
	}
	if got := string(wrapThemeCSS(".card{color:red}")); strings.Contains(got, "--cyan-text") {
		t.Errorf("cyan-text invented without --cyan: %s", got)
	}
	if got := wrapThemeCSS("  "); got != "" {
		t.Errorf("empty theme CSS wrapped: %q", got)
	}
}
