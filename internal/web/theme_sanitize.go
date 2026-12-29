package web

import (
	"strings"
	"unicode/utf8"
)

// Round 30: parser-based theme CSS sanitising.
//
// The old SanitizeThemeCSS was a stack of regexes over
// escape-normalised text. Regexes cannot see what the CSS and
// URL parsers see, and the gaps were real external loads on
// every subscriber's page:
//
//   - url("\x01https://evil/…") and url("ht\ttps://evil/…"):
//     the URL parser strips leading C0 controls and removes
//     tab/LF/CR anywhere, so both fetch https; neither matched
//     a regex anchored on the literal scheme.
//   - url("\\evil/…") and url("/\evil/…"): for special schemes
//     the URL parser treats backslash as slash, so both are
//     protocol-relative; the regex only knew "//".
//   - image-set(url(/ok) 1x, "https://evil" 2x): the string
//     candidate after a healthy first candidate survived.
//   - image("https://evil/…") / cross-fade("https://evil/…"):
//     string-form image functions were not matched at all.
//   - behavior:url(/x.htc) / -moz-binding:url(/x.xml#x) with a
//     relative target survived (the host panel stripped both).
//
// The CSS side now runs on the small tokenizer below — strings,
// comments, escapes, url() and function tokens are single
// tokens, so "@import" inside a content string is text and
// u\72l(...) is still a url — mirroring the host panel's
// _clean_theme_css token for token, so both panels accept and
// reject the same theme CSS. Healthy CSS round-trips verbatim
// unless a construct is actually removed.

type cssToken struct {
	kind  string // ws, comment, cdo, cdc, string, ident, atkeyword, function, url, hash, number, delim
	raw   string
	value string // decoded name for ident/atkeyword/function, decoded contents for string, decoded target for url
}

const cssWS = " \t\r\n\f"

func isCSSWS(c byte) bool { return strings.IndexByte(cssWS, c) >= 0 }

func isCSSIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isCSSIdentChar(c byte) bool {
	return isCSSIdentStart(c) || c >= '0' && c <= '9' || c == '-'
}

// cssEscapeLen is the length of the CSS escape at css[i] == '\\',
// or 0 when it is not an escape (backslash-newline, trailing
// backslash).
func cssEscapeLen(css string, i int) int {
	if i+1 >= len(css) {
		return 0
	}
	nxt := css[i+1]
	if nxt == '\r' || nxt == '\n' || nxt == '\f' {
		return 0
	}
	isHex := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
	}
	if isHex(nxt) {
		j := i + 1
		for j < len(css) && j < i+7 && isHex(css[j]) {
			j++
		}
		if j < len(css) && isCSSWS(css[j]) {
			j++
			if css[j-1] == '\r' && j < len(css) && css[j] == '\n' {
				j++
			}
		}
		return j - i
	}
	_, size := utf8.DecodeRuneInString(css[i+1:])
	return 1 + size
}

// cssIdentEnd is the end index of the CSS identifier starting at
// i, or i when none starts there.
func cssIdentEnd(css string, i int) int {
	j := i
	if j < len(css) && css[j] == '-' {
		j++
	}
	// A lone '-' is a delim, not an ident; '--' starts a custom
	// property name.
	switch {
	case j < len(css) && css[j] == '-':
		j++
	case j < len(css) && isCSSIdentStart(css[j]):
		j++
	case j < len(css) && css[j] == '\\' && cssEscapeLen(css, j) > 0:
		j += cssEscapeLen(css, j)
	default:
		return i
	}
	for j < len(css) {
		c := css[j]
		if isCSSIdentChar(c) {
			j++
		} else if c == '\\' && cssEscapeLen(css, j) > 0 {
			j += cssEscapeLen(css, j)
		} else {
			break
		}
	}
	return j
}

// cssStringEnd is the end index (past the quote) of the string
// at css[i]; a newline ends a bad string before itself.
func cssStringEnd(css string, i int) int {
	quote := css[i]
	j := i + 1
	for j < len(css) {
		c := css[j]
		if c == quote {
			return j + 1
		}
		if c == '\r' || c == '\n' || c == '\f' {
			return j
		}
		if c == '\\' && j+1 < len(css) {
			j += 2
			continue
		}
		j++
	}
	return j
}

// decodeCSSEscapes decodes every CSS escape in s (identifier,
// string contents, unquoted url target).
func decodeCSSEscapes(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			if r, n := decodeCSSEscape(s[i:]); n > 0 {
				if r != 0 {
					b.WriteRune(r)
				}
				i += n
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// decodeCSSEscape decodes one escape at the start of s (s[0] is
// the backslash): hex escapes of 1-6 digits with one optional
// trailing whitespace, backslash-newline (line continuation,
// yields 0), or backslash-char (the char itself). Returns bytes
// consumed, 0 when s is not a valid escape.
func decodeCSSEscape(s string) (rune, int) {
	if len(s) < 2 || s[0] != '\\' {
		return 0, 0
	}
	c := s[1]
	if c == '\n' || c == '\r' || c == '\f' {
		n := 2
		if c == '\r' && len(s) > 2 && s[2] == '\n' {
			n = 3
		}
		return 0, n
	}
	isHex := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
	}
	if isHex(c) {
		n := 1
		val := 0
		for n < len(s) && n <= 6 && isHex(s[n]) {
			val *= 16
			switch d := s[n]; {
			case d >= '0' && d <= '9':
				val += int(d - '0')
			case d >= 'a' && d <= 'f':
				val += int(d-'a') + 10
			default:
				val += int(d-'A') + 10
			}
			n++
		}
		if n < len(s) && isCSSWS(s[n]) {
			n++
			if s[n-1] == '\r' && n < len(s) && s[n] == '\n' {
				n++
			}
		}
		if val == 0 || val > 0x10FFFF {
			return '\uFFFD', n
		}
		return rune(val), n
	}
	r, size := utf8.DecodeRuneInString(s[1:])
	return r, 1 + size
}

// cssTokens tokenises CSS; concatenating the raw slices
// reproduces the input exactly.
func cssTokens(css string) []cssToken {
	var tokens []cssToken
	i, n := 0, len(css)
	for i < n {
		c := css[i]
		switch {
		case isCSSWS(c):
			j := i
			for j < n && isCSSWS(css[j]) {
				j++
			}
			tokens = append(tokens, cssToken{"ws", css[i:j], ""})
			i = j
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			j := n
			if end >= 0 {
				j = i + 2 + end + 2
			}
			tokens = append(tokens, cssToken{"comment", css[i:j], ""})
			i = j
		case strings.HasPrefix(css[i:], "<!--"):
			tokens = append(tokens, cssToken{"cdo", "<!--", ""})
			i += 4
		case strings.HasPrefix(css[i:], "-->"):
			tokens = append(tokens, cssToken{"cdc", "-->", ""})
			i += 3
		case c == '"' || c == '\'':
			j := cssStringEnd(css, i)
			raw := css[i:j]
			inner := raw[1:]
			if len(raw) >= 2 && raw[len(raw)-1] == c {
				inner = raw[1 : len(raw)-1]
			}
			tokens = append(tokens, cssToken{"string", raw, decodeCSSEscapes(inner)})
			i = j
		case c == '@' && cssIdentEnd(css, i+1) > i+1:
			j := cssIdentEnd(css, i+1)
			tokens = append(tokens, cssToken{"atkeyword", css[i:j], decodeCSSEscapes(css[i+1 : j])})
			i = j
		case c == '#' && cssIdentEnd(css, i+1) > i+1:
			j := cssIdentEnd(css, i+1)
			tokens = append(tokens, cssToken{"hash", css[i:j], ""})
			i = j
		case c >= '0' && c <= '9' ||
			c == '.' && i+1 < n && css[i+1] >= '0' && css[i+1] <= '9' ||
			(c == '+' || c == '-') && i+1 < n &&
				(css[i+1] >= '0' && css[i+1] <= '9' ||
					css[i+1] == '.' && i+2 < n && css[i+2] >= '0' && css[i+2] <= '9'):
			j := i
			for j < n && (isCSSIdentChar(css[j]) || css[j] == '.' || css[j] == '%') {
				j++
			}
			tokens = append(tokens, cssToken{"number", css[i:j], ""})
			i = j
		case cssIdentEnd(css, i) > i:
			j := cssIdentEnd(css, i)
			name := decodeCSSEscapes(css[i:j])
			if j < n && css[j] == '(' {
				if strings.EqualFold(name, "url") {
					// One url token, quoted or not, exactly
					// as the CSS tokenizer produces it.
					k := j + 1
					for k < n && (isCSSWS(css[k]) || strings.HasPrefix(css[k:], "/*")) {
						if strings.HasPrefix(css[k:], "/*") {
							end := strings.Index(css[k+2:], "*/")
							if end < 0 {
								k = n
							} else {
								k += 2 + end + 2
							}
						} else {
							k++
						}
					}
					var value string
					if k < n && (css[k] == '"' || css[k] == '\'') {
						send := cssStringEnd(css, k)
						rawStr := css[k:send]
						inner := rawStr[1:]
						if len(rawStr) >= 2 && rawStr[len(rawStr)-1] == css[k] {
							inner = rawStr[1 : len(rawStr)-1]
						}
						value = decodeCSSEscapes(inner)
						k = send
						for k < n && css[k] != ')' {
							k++
						}
						if k < n {
							k++
						}
					} else {
						start := k
						for k < n && css[k] != ')' {
							if css[k] == '\\' && k+1 < n {
								k += 2
							} else {
								k++
							}
						}
						value = decodeCSSEscapes(strings.Trim(css[start:k], cssWS))
						if k < n {
							k++
						}
					}
					tokens = append(tokens, cssToken{"url", css[i:k], value})
					i = k
				} else {
					tokens = append(tokens, cssToken{"function", css[i : j+1], name})
					i = j + 1
				}
			} else {
				tokens = append(tokens, cssToken{"ident", css[i:j], name})
				i = j
			}
		default:
			tokens = append(tokens, cssToken{"delim", css[i : i+1], ""})
			i++
		}
	}
	return tokens
}

// cssSkipBalanced returns the index past the ')' matching a
// function token just before i (depth starts at 1). An
// unterminated function consumes the rest, as in a browser.
func cssSkipBalanced(tokens []cssToken, i int) int {
	depth := 1
	for i < len(tokens) && depth > 0 {
		raw := tokens[i].raw
		if tokens[i].kind == "function" || raw == "(" || raw == "[" || raw == "{" {
			depth++
		} else if raw == ")" || raw == "]" || raw == "}" {
			depth--
		}
		i++
	}
	return i
}

// themeURLKind is "dangerous", "external" or "" for a CSS url
// target, mirroring the host panel's _theme_url_kind: detection
// runs on the value with every space/control removed (the URL
// parser strips leading C0/space and removes tab/LF/CR
// anywhere, so "\x01https://…" and "ht\ttps://…" both fetch),
// backslash counts as slash for the protocol-relative check,
// and schemes are an allowlist — http/https are external, a
// safe data: payload survives, everything else (javascript:,
// file:, blob:, …) is dangerous.
func themeURLKind(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] > 0x20 && value[i] != 0x7f {
			b.WriteByte(value[i])
		}
	}
	compact := b.String()
	low := strings.ToLower(compact)
	if idx := strings.IndexByte(low, ':'); idx > 0 {
		scheme := low[:idx]
		valid := scheme[0] >= 'a' && scheme[0] <= 'z'
		for k := 1; k < len(scheme) && valid; k++ {
			c := scheme[k]
			valid = c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
				c == '+' || c == '-' || c == '.'
		}
		if valid {
			switch scheme {
			case "http", "https":
				return "external"
			case "data":
				for _, bad := range []string{
					"data:text/html", "data:application/xhtml+xml",
					"data:text/xml", "data:application/xml",
				} {
					if strings.HasPrefix(low, bad) {
						return "dangerous"
					}
				}
				return ""
			default:
				return "dangerous"
			}
		}
	}
	if strings.HasPrefix(strings.ReplaceAll(compact, "\\", "/"), "//") {
		return "external"
	}
	return ""
}

// SanitizeThemeCSS removes the constructs that turn a CSS
// textbox into a vector for the subscriber page: @import
// at-rules, external/dangerous url() and image-function
// candidates, expression(), and behavior/-moz-binding
// declarations. A stray '<' outside a string/comment is
// emitted as the CSS escape "\3c " so cleaned CSS can never
// break out of the <style> element it lands in (the old
// regex escaped only <style/<script prefixes). Everything
// else — layout rules, relative/data:/fragment URLs, custom
// properties — is kept verbatim.
func SanitizeThemeCSS(css string) string {
	tokens := cssTokens(css)
	var out strings.Builder
	out.Grow(len(css))
	prevSig := ""
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		low := strings.ToLower(tok.value)
		switch {
		case tok.kind == "atkeyword" && low == "import":
			// Drop the whole at-rule: prelude up to ';', a
			// balanced {} block, or the enclosing '}' (kept).
			i++
			depth := 0
			for i < len(tokens) {
				r2 := tokens[i].raw
				if depth == 0 && r2 == ";" {
					i++
					break
				}
				if depth == 0 && r2 == "}" {
					break
				}
				if tokens[i].kind == "function" || r2 == "(" || r2 == "[" || r2 == "{" {
					depth++
				} else if r2 == ")" || r2 == "]" || r2 == "}" {
					depth--
					i++
					if depth == 0 && r2 == "}" {
						break
					}
					continue
				}
				i++
			}
		case tok.kind == "function" && low == "expression":
			i = cssSkipBalanced(tokens, i+1)
		case tok.kind == "ident" && low == "expression":
			// "expression (…)" with a space is not a CSS
			// function token, but legacy IE accepted it and
			// the old regex removed it; keep removing it.
			j := i + 1
			for j < len(tokens) &&
				(tokens[j].kind == "ws" || tokens[j].kind == "comment") {
				j++
			}
			if j < len(tokens) && tokens[j].raw == "(" {
				i = cssSkipBalanced(tokens, j+1)
			} else {
				out.WriteString(tok.raw)
				prevSig = tok.raw
				i++
			}
		case tok.kind == "function" && (low == "image-set" ||
			low == "-webkit-image-set" || low == "image" ||
			low == "cross-fade" || low == "-webkit-cross-fade"):
			end := cssSkipBalanced(tokens, i+1)
			hostile := false
			for _, inner := range tokens[i+1 : end] {
				// Round 47: var() inside an image function can
				// substitute a custom property holding an
				// external URL string the tokenizer never sees
				// here (--x:"https://evil/x.png" +
				// image-set(var(--x) 1x)).
				if inner.kind == "function" &&
					strings.ToLower(inner.value) == "var" {
					hostile = true
					break
				}
				if (inner.kind == "string" || inner.kind == "url") &&
					themeURLKind(inner.value) != "" {
					hostile = true
					break
				}
			}
			if hostile {
				out.WriteString("none")
				prevSig = "none"
			} else {
				for _, inner := range tokens[i:end] {
					out.WriteString(inner.raw)
				}
				prevSig = ")"
			}
			i = end
		case tok.kind == "url":
			if themeURLKind(tok.value) != "" {
				out.WriteString("none")
				prevSig = "none"
			} else {
				out.WriteString(tok.raw)
				prevSig = tok.raw
			}
			i++
		case tok.kind == "ident" && (low == "behavior" ||
			low == "-moz-binding" || low == "-o-link" ||
			low == "-o-link-source") &&
			(prevSig == "{" || prevSig == ";"):
			// A declaration (previous token opens a block or
			// ends a declaration); a selector with the same
			// name has a different predecessor.
			j := i + 1
			for j < len(tokens) &&
				(tokens[j].kind == "ws" || tokens[j].kind == "comment") {
				j++
			}
			if j >= len(tokens) || tokens[j].raw != ":" {
				out.WriteString(tok.raw)
				prevSig = tok.raw
				i++
				continue
			}
			i = j + 1
			depth := 0
			for i < len(tokens) {
				r2 := tokens[i].raw
				if depth == 0 && r2 == ";" {
					i++
					break
				}
				if depth == 0 && r2 == "}" {
					break
				}
				if tokens[i].kind == "function" || r2 == "(" || r2 == "[" || r2 == "{" {
					depth++
				} else if r2 == ")" || r2 == "]" || r2 == "}" {
					depth--
				}
				i++
			}
			prevSig = ";"
		case tok.kind == "delim" && tok.raw == "<":
			out.WriteString("\\3c ")
			prevSig = tok.raw
			i++
		default:
			out.WriteString(tok.raw)
			if tok.kind != "ws" && tok.kind != "comment" {
				prevSig = tok.raw
			}
			i++
		}
	}
	// Round 37: <style> is raw text in HTML, so a "</style>"
	// inside a CSS string/comment token breaks out even
	// though the CSS parser never sees a delim '<'. Escape
	// every remaining '<' in the final output.
	return strings.ReplaceAll(out.String(), "<", "\\3c ")
}

// themeCSSHasExternalReference reports whether the CSS pulls
// content from outside the panel — an @import rule or a url()
// / image-function candidate that names an absolute or
// protocol-relative target. Such a value is stripped by
// SanitizeThemeCSS, and a settings handler may use this to
// tell the operator *why* their CSS came back different
// rather than silently changing it.
func themeCSSHasExternalReference(css string) bool {
	tokens := cssTokens(css)
	for i, tok := range tokens {
		low := strings.ToLower(tok.value)
		if tok.kind == "atkeyword" && low == "import" {
			return true
		}
		if tok.kind == "url" && themeURLKind(tok.value) == "external" {
			return true
		}
		if tok.kind == "function" && (low == "image-set" ||
			low == "-webkit-image-set" || low == "image" ||
			low == "cross-fade" || low == "-webkit-cross-fade") {
			end := cssSkipBalanced(tokens, i+1)
			for _, inner := range tokens[i+1 : end] {
				if (inner.kind == "string" || inner.kind == "url") &&
					themeURLKind(inner.value) == "external" {
					return true
				}
			}
		}
	}
	return false
}
