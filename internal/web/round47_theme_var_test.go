package web

import (
	"strings"
	"testing"
)

func TestRound47ThemeVarImageSet(t *testing.T) {
	out := SanitizeThemeCSS(`:root{--x:"https://evil.example/x.png"} body{background:image-set(var(--x) 1x)}`)
	if strings.Contains(out, "image-set(var") {
		t.Fatalf("var image-set survived: %s", out)
	}
}
