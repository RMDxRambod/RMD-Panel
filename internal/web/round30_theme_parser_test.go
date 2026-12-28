package web

import (
	"strings"
	"testing"
)

// Round 30: parser-based theme sanitising. The old regex
// sanitiser missed external loads the CSS/URL parsers accept
// (C0/tab inside the scheme, backslash protocol-relative,
// string candidates in image functions, relative
// behavior/-moz-binding), and the HTML import extracted
// "<style>" text from comments, script strings, textareas and
// foreign content that a browser would never apply.
func TestRound30SanitizeThemeCSSParserBypasses(t *testing.T) {
	hostile := []string{
		"a{background:url(\"\x01https://evil.example/x.png\")}",
		"a{background:url(\"\x0bhttps://evil.example/x.png\")}",
		"a{background:url(\"ht\ttps://evil.example/x.png\")}",
		`a{background:url("\\\\evil.example/x.png")}`,
		`a{background:url("/\\evil.example/x.png")}`,
		`a{background:image-set(url(/ok.png) 1x,"https://evil.example/x.png" 2x)}`,
		`a{background:-webkit-image-set("https://evil.example/x.png" 1x)}`,
		`a{background:image("https://evil.example/x.png")}`,
		`a{background:cross-fade("https://evil.example/x.png",red)}`,
		`a{behavior:url(/x.htc);color:red}`,
		`a{-moz-binding:url(/x.xml#x);color:red}`,
		`a{width:expression(alert(1));color:red}`,
		`a{width:expression (alert(1));color:red}`,
		`@import "https://evil.example/x.css";a{color:red}`,
		"@\\69mport url(https://evil.example/x.css);a{color:red}",
		`a{background:url(javascript:alert(1))}`,
		`a{background:url(file:///etc/passwd)}`,
	}
	for _, in := range hostile {
		out := SanitizeThemeCSS(in)
		for _, bad := range []string{"evil.example", "alert(1)",
			"behavior", "-moz-binding", "javascript:", "file:"} {
			if strings.Contains(out, bad) {
				t.Errorf("SanitizeThemeCSS(%q) = %q, still contains %q", in, out, bad)
			}
		}
	}
	// Layout around a removed construct survives.
	if out := SanitizeThemeCSS(`a{behavior:url(/x.htc);color:red}`); !strings.Contains(out, "color:red") {
		t.Errorf("layout lost: %q", out)
	}
	if out := SanitizeThemeCSS(`@import "https://evil.example/x.css";a{color:red}`); !strings.Contains(out, "a{color:red}") {
		t.Errorf("layout lost: %q", out)
	}
	// CSS text is not code: @import inside a content string
	// and a selector class named like a dropped property stay.
	for _, in := range []string{
		`a{content:"@import url(https://evil.example)";color:red}`,
		`.behavior{color:red}`,
		`:root{--bg:#000}.card{background:url(/img.png);padding:1rem}`,
		`a{background:url(data:image/png;base64,AAAA)}`,
		`@media(max-width:600px){a{color:#fff}}`,
	} {
		if out := SanitizeThemeCSS(in); out != in {
			t.Errorf("healthy CSS changed: %q -> %q", in, out)
		}
	}
	// No '<' outside strings/comments: the CSS can never break
	// out of the <style> element it lands in.
	// Round 37: </style> inside a CSS string/comment token
	// is raw text to the HTML parser and must not survive.
	for _, in := range []string{
		`a{content:"</style><script>alert(1)</script>"}`,
		"/* </style><script>alert(1)</script> */a{color:red}",
	} {
		if out := SanitizeThemeCSS(in); strings.Contains(out, "<") {
			t.Errorf("string/comment breakout survived: %q -> %q", in, out)
		}
	}
	out := SanitizeThemeCSS(`</style><script>alert(1)</script>a{color:red}`)
	if strings.Contains(out, "<") {
		t.Errorf("breakout survived: %q", out)
	}
	if !strings.Contains(out, "a{color:red}") {
		t.Errorf("layout lost: %q", out)
	}
	// Idempotent: the render path re-sanitises stored CSS.
	once := SanitizeThemeCSS(`@import "x.css";a{background:url(https://evil.example/x.png)}`)
	if twice := SanitizeThemeCSS(once); twice != once {
		t.Errorf("not idempotent: %q -> %q", once, twice)
	}
}

func TestRound30ExtractImportedCSSParser(t *testing.T) {
	// Only genuine <style> elements contribute: style text in
	// a comment, a script string, a textarea or foreign
	// content is never applied by a browser and must not
	// become portal CSS.
	_, css, err := extractImportedCSS("", `<html><head>`+
		`<!-- <style>.evil{color:red}</style> -->`+
		`<script>var s="<style>.evil2{color:red}</style>";</script>`+
		`<style>.good{color:blue}</style></head>`+
		`<body><textarea><style>.evil3{color:red}</style></textarea>`+
		`<svg><style>.evil4{color:red}</style></svg>`+
		`<img src=x onerror=alert(1)></body></html>`)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !strings.Contains(css, ".good{color:blue}") {
		t.Errorf("real style lost: %q", css)
	}
	for _, bad := range []string{"evil", "alert(1)", "onerror"} {
		if strings.Contains(css, bad) {
			t.Errorf("inert/foreign style extracted: %q contains %q", css, bad)
		}
	}

	// External references inside a real style element are
	// stripped by the CSS tokenizer.
	_, css, err = extractImportedCSS("",
		`<style>a{background:url(https://evil.example/x.png);color:red}</style>`)
	if err != nil || strings.Contains(css, "evil.example") ||
		!strings.Contains(css, "color:red") {
		t.Errorf("css = %q err = %v", css, err)
	}

	// The host panel's RMD-THEME-1 export shape ("html", not
	// "css") imports, with its name.
	name, css, err := extractImportedCSS("",
		`{"format":"RMD-THEME-1","name":"Host theme","html":"<style>a{color:red}</style><script>alert(1)</script>"}`)
	if err != nil || name != "Host theme" ||
		!strings.Contains(css, "a{color:red}") ||
		strings.Contains(css, "alert(1)") {
		t.Errorf("name=%q css=%q err=%v", name, css, err)
	}

	// Raw CSS still imports verbatim; an HTML file with no
	// style element is an error, not stored markup-as-CSS.
	if _, css, err = extractImportedCSS("", `:root{--bg:#000}`); err != nil ||
		css != `:root{--bg:#000}` {
		t.Errorf("raw css = %q err = %v", css, err)
	}
	if _, _, err = extractImportedCSS("", `<p>hi</p>`); err == nil {
		t.Error("HTML without <style> accepted")
	}

	// Name is capped like the host panel's (80 chars).
	name, _, err = extractImportedCSS(strings.Repeat("n", 200),
		`a{color:red}`)
	if err != nil || len([]rune(name)) != 80 {
		t.Errorf("name len = %d err = %v", len([]rune(name)), err)
	}
}
