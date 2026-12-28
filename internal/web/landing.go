package web

import (
	"html"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The public root page (v2.1, Phase 2).
//
// The bare panel domain used to serve the admin SPA shell, so anyone opening
// "/" learned the product, saw the sign-in form, and could fingerprint the
// build from its bundle URLs. The root now serves this page instead: a small,
// self-contained Matrix-inspired landing with no external assets, no
// operational data, and no links of any kind — in particular nothing that
// names the hidden admin namespace, which Phase 3 moves below the generated
// admin path.
//
// Deliberate constraints, all pinned by landing_test.go:
//   - one constant, no template: there is nothing to interpolate, and a
//     template would be a place for a caller to interpolate the wrong thing;
//   - no external <link>, <img>, <script src> or fetch: the page must render
//     with zero further requests, so it can never leak the visit through a
//     subrequest nor break when the operator serves the panel from a host
//     with no static assets routed at root. The one <link> is the favicon as
//     an inline data: URI (the square RMD mark), which requests nothing;
//   - no credential-adjacent words anywhere in the body ("login",
//     "dashboard", "admin", "/api/", bundle names): the exit gate asserts
//     their absence case-insensitively, so even an HTML comment must not carry
//     them;
//   - accessibility basics: a real <title>, a single <h1>, body copy at
//     ~15:1 and secondary copy at ~7:1 against black (both past WCAG AA), a
//     prefers-reduced-motion CSS branch that hides the canvas and shows a
//     static glyph block instead, the same check in JS before the loop
//     starts, and a <noscript> paragraph so the page still says its name with
//     scripting off.
//
// The global middleware already wraps this response with no-store, noindex,
// the shared security headers and CSP. The inline <style> and <script> below
// are covered by the 'unsafe-inline' allowances the dashboard still needs
// (see contentSecurityPolicy in server.go); they introduce no new source.
const landingPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex, nofollow">
<title>RMD PANEL</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 128 128'%3E%3Crect x='4' y='4' width='120' height='120' rx='28' fill='%23050810' stroke='%2322d3ee' stroke-opacity='.55' stroke-width='2'/%3E%3Cpath d='M64 18 L98 32 V60 C98 84 84 100 64 110 C44 100 30 84 30 60 V32 Z' fill='%230a1020' stroke='%2322d3ee' stroke-width='4.5' stroke-linejoin='round'/%3E%3Cpath d='M49 88 V42 H68 L79 53.5 L68 65 H49 M64 65 L81 88' fill='none' stroke='%2322d3ee' stroke-width='8.5' stroke-linecap='square'/%3E%3C/svg%3E">
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  background: #000;
  color: #00ff41;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  display: flex;
  min-height: 100vh;
  min-height: 100dvh;
  /* A long brand on a narrow/short screen must scroll, never clip:
     only the horizontal axis is locked (canvas is fixed anyway). */
  overflow-x: hidden;
}
#matrix {
  position: fixed;
  inset: 0;
  width: 100%;
  height: 100%;
  display: block;
}
.brand {
  position: relative;
  text-align: center;
  /* margin:auto centres when it fits and lets the page scroll
     when it does not (align-items:center clips the top). */
  margin: auto;
  max-width: 100%;
  padding: 1.5rem;
}
.brand h1 {
  margin: 0;
  font-size: clamp(2rem, 8vw, 4rem);
  font-weight: 700;
  letter-spacing: .35em;
  text-indent: .35em;
  overflow-wrap: anywhere;
  text-shadow: 0 0 18px rgba(0, 255, 65, .55);
}
.brand p.sub {
  margin: 1rem 0 0;
  font-size: 1rem;
  letter-spacing: .15em;
  color: #00b324;
}
.brand p.static-fallback {
  display: none;
  margin: 1.5rem auto 0;
  max-width: 34rem;
  font-size: .85rem;
  line-height: 1.7;
  letter-spacing: .2em;
  color: #00b324;
  word-break: break-all;
}
@media (prefers-reduced-motion: reduce) {
  #matrix { display: none; }
  .brand p.static-fallback { display: block; }
}
</style>
</head>
<body data-landing="matrix">
<canvas id="matrix" aria-hidden="true"></canvas>
<main class="brand">
<h1>RMD PANEL</h1>
<p class="sub">quiet node</p>
<p class="static-fallback" aria-hidden="true">01001000 01111001 01110000 01100101 01110010 01000100 01001110 01010011</p>
</main>
<noscript><p style="position:relative;text-align:center;color:#00ff41">RMD PANEL</p></noscript>
<script>
(function () {
  try {
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  } catch (e) { return; }
  var canvas = document.getElementById('matrix');
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext('2d');
  if (!ctx) return;
  var glyphs = '01';
  var fontSize = 16;
  var drops = [];
  var width = 0, height = 0;
  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var cols = Math.max(1, Math.floor(width / fontSize));
    drops = [];
    for (var i = 0; i < cols; i++) drops[i] = Math.floor(Math.random() * -40);
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, width, height);
  }
  resize();
  window.addEventListener('resize', resize);
  var last = 0;
  var hidden = false;
  document.addEventListener('visibilitychange', function () { hidden = document.hidden; });
  function frame(now) {
    requestAnimationFrame(frame);
    if (hidden) return;
    if (now - last < 80) return;
    last = now;
    ctx.fillStyle = 'rgba(0, 0, 0, 0.08)';
    ctx.fillRect(0, 0, width, height);
    ctx.font = fontSize + 'px monospace';
    for (var i = 0; i < drops.length; i++) {
      var ch = glyphs.charAt(Math.floor(Math.random() * glyphs.length));
      ctx.fillStyle = Math.random() < 0.025 ? '#ccffd9' : '#00ff41';
      ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
      if (drops[i] * fontSize > height && Math.random() > 0.976) drops[i] = 0;
      drops[i]++;
    }
  }
  requestAnimationFrame(frame);
})();
</script>
</body>
</html>
`

// Reseller-domain root (round 11): a reseller's dedicated
// subscription domain points at this same listener, so its bare
// root used to serve the master-branded page and leak the upstream
// brand to the reseller's buyers. When the request Host matches a
// reseller's SubDomain, the page carries that reseller's brand
// (or the host itself when no brand is set) and no master mark —
// including the favicon, whose R glyph is replaced by a plain dot.
//
// The host->brand map is cached briefly: ListResellers decodes
// every reseller record, and the public root must not pay that per
// hit (a Host-spoofing flood would otherwise force it). A newly
// configured domain turns neutral within the TTL.
const landingResellerCacheTTL = 15 * time.Second

type landingBrand struct {
	name string
	logo string
}

var landingResellerCache struct {
	mu     sync.Mutex
	ws     *WebServer
	at     time.Time
	brands map[string]landingBrand
}

// landingHostKey normalises a Host header / stored SubDomain for
// comparison: lower-case, no port, no trailing dot, no brackets.
func landingHostKey(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return h
}

func (ws *WebServer) landingResellerBrands() map[string]landingBrand {
	landingResellerCache.mu.Lock()
	defer landingResellerCache.mu.Unlock()
	if landingResellerCache.ws == ws &&
		time.Since(landingResellerCache.at) < landingResellerCacheTTL {
		return landingResellerCache.brands
	}
	brands := map[string]landingBrand{}
	if ws.db != nil {
		if resellers, err := ws.db.ListResellers(); err == nil {
			// Same read-path rules as resellerSubDomain, plus the
			// enabled flag: a legacy row must not brand the root
			// when its domain is invalid, is a master domain, is
			// claimed by another reseller too (ambiguous — last
			// row used to win silently), or belongs to a disabled
			// reseller. Duplicate claims are counted across every
			// record, mirroring validateResellerSubDomain.
			master := ws.masterDomains()
			claims := map[string]int{}
			for _, r := range resellers {
				if host, err := normalizeResellerSubDomain(r.SubDomain); err == nil && host != "" {
					claims[host]++
				}
			}
			for i := range resellers {
				r := &resellers[i]
				if !r.Enabled || !subDomainUsable(r) {
					continue
				}
				host, err := normalizeResellerSubDomain(r.SubDomain)
				if err != nil || host == "" || isMasterDomainHost(master, host) || claims[host] != 1 {
					continue
				}
				logo := ""
				if r.SubLogoData != "" {
					if validated, err := validateImageDataURL(
						r.SubLogoData, maxResellerLogoBytes); err == nil {
						logo = validated
					}
				}
				brands[host] = landingBrand{
					name: strings.TrimSpace(r.BrandName), logo: logo}
			}
		}
	}
	landingResellerCache.ws = ws
	landingResellerCache.at = time.Now()
	landingResellerCache.brands = brands
	return brands
}

// landingPageForHost returns the master page, or the neutral
// reseller variant when host is a reseller's dedicated domain.
func (ws *WebServer) landingPageForHost(host string) string {
	key := landingHostKey(host)
	if key == "" {
		return landingPageHTML
	}
	entry, isReseller := ws.landingResellerBrands()[key]
	if !isReseller {
		return landingPageHTML
	}
	brand := entry.name
	if brand == "" {
		brand = key
	}
	if runes := []rune(brand); len(runes) > 80 {
		brand = string(runes[:80])
	}
	esc := html.EscapeString(brand)
	page := landingPageHTML
	// A Persian/Arabic-script brand under lang="en" with .35em
	// letter-spacing renders disconnected and LTR: declare the
	// language/direction and drop the tracking for that script.
	for _, r := range brand {
		if r >= 0x0600 && r <= 0x06ff || r >= 0x0750 && r <= 0x077f || r >= 0xfb50 && r <= 0xfdff || r >= 0xfe70 && r <= 0xfeff {
			page = strings.NewReplacer(
				`<html lang="en">`, `<html lang="fa" dir="rtl">`,
				"letter-spacing: .35em;", "letter-spacing: normal;",
				"text-indent: .35em;", "text-indent: 0;",
				// The reduced-motion fallback carries the brand
				// itself for a reseller: its tracking and
				// break-all would disconnect Persian letters.
				"letter-spacing: .2em;", "letter-spacing: normal;",
				"word-break: break-all;", "word-break: normal; overflow-wrap: anywhere;",
			).Replace(page)
			break
		}
	}
	page = strings.NewReplacer(
		"<title>RMD PANEL</title>", "<title>"+esc+"</title>",
		"<h1>RMD PANEL</h1>", "<h1>"+esc+"</h1>",
		">RMD PANEL</p>", ">"+esc+"</p>",
		// Neutral reseller page: the master slogan and the
		// binary master mark in the reduced-motion fallback
		// must not leak to a reseller's buyers either.
		`<p class="sub">quiet node</p>`, "",
		`<p class="static-fallback" aria-hidden="true">01001000 01111001 01110000 01100101 01110010 01000100 01001110 01010011</p>`,
		`<p class="static-fallback" aria-hidden="true">`+esc+`</p>`,
	).Replace(page)
	// Drop the master-mark favicon: the reseller's own logo when
	// set, else a plain neutral dot.
	if start := strings.Index(page, `<link rel="icon"`); start >= 0 {
		if end := strings.Index(page[start:], ">"); end >= 0 {
			icon := `<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 128 128'%3E%3Crect x='4' y='4' width='120' height='120' rx='28' fill='%23050810'/%3E%3Ccircle cx='64' cy='64' r='18' fill='%2300ff41'/%3E%3C/svg%3E">`
			if entry.logo != "" {
				icon = `<link rel="icon" href="` + entry.logo + `">`
			}
			page = page[:start] + icon + page[start+end+1:]
		}
	}
	return page
}

// serveLandingPage answers GET/HEAD on the public root with the Matrix
// landing page. Every other verb is refused with an explicit Allow, in the
// same shape as the SPA and asset handlers, so the method-guard walk in
// method_guard_test.go and the Allow-header proof in method_allow_test.go
// keep covering this route.
func (ws *WebServer) serveLandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page := ws.landingPageForHost(r.Host)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, page)
}
