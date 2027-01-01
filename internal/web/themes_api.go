package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// Subscription themes (1.0.35): the host panel's 12 built-in themes
// plus imported ones, for the React /themes page. Activating a theme
// writes sanitised CSS variables into subscription.theme_css, which
// the portal already renders — the page is a real control, not a
// gallery mock.

type themeStyle struct {
	BG     string `json:"bg"`
	FG     string `json:"fg"`
	Card   string `json:"card"`
	Muted  string `json:"muted"`
	Accent string `json:"accent"`
	Radius string `json:"radius"`
	Family string `json:"family"`
}

type builtinTheme struct {
	ID      string     `json:"id"`
	NameFA  string     `json:"name_fa"`
	NameEN  string     `json:"name_en"`
	Style   themeStyle `json:"style"`
	Builtin bool       `json:"builtin"`
}

var builtinThemes = []builtinTheme{
	{"liquid-glass-dark", "Liquid Glass تیره", "Liquid Glass dark", themeStyle{"#070b14", "#eef4ff", "rgba(255,255,255,.07)", "#9db2cc", "#38bdf8", "26px", "glass"}, true},
	{"liquid-glass-light", "Liquid Glass روشن", "Liquid Glass light", themeStyle{"#e8eef7", "#14213a", "rgba(255,255,255,.55)", "#4f617c", "#2563eb", "26px", "glass"}, true},
	{"dashboard-tabs", "داشبورد تب‌دار", "Tabbed dashboard", themeStyle{"#0a0e13", "#e9f1ef", "#11161d", "#8d9d97", "#2dd4bf", "18px", "tabs"}, true},
	{"gaming-neon", "گیمینگ نئونی", "Gaming neon", themeStyle{"#0b0618", "#f3eaff", "#170d2e", "#a58fd0", "#a855f7", "14px", "gaming"}, true},
	{"minimal-white", "مینیمال سفید", "Minimal white", themeStyle{"#f7f7f4", "#181818", "#ffffff", "#5f5f5f", "#111111", "14px", "minimal"}, true},
	{"terminal", "ترمینال", "Terminal", themeStyle{"#020604", "#b6ffce", "#04120a", "#4f9a6a", "#22c55e", "6px", "terminal"}, true},
	{"live-clock", "ساعت و تقویم زنده", "Live clock & calendar", themeStyle{"#0a0a12", "#f2f2fa", "#14141f", "#9a9ab5", "#f59e0b", "22px", "clock"}, true},
	{"big-status", "کارت بزرگ وضعیت", "Big status card", themeStyle{"#0c0f0a", "#f4f7e8", "#161b10", "#a3ad8d", "#84cc16", "30px", "bigcard"}, true},
	{"sidebar-pro", "سایدبار حرفه‌ای", "Professional sidebar", themeStyle{"#0d1117", "#e6edf3", "#161b22", "#8b949e", "#58a6ff", "16px", "sidebar"}, true},
	{"ocean-wave", "موج اقیانوسی", "Ocean wave", themeStyle{"#04121f", "#e3f2fb", "rgba(8,32,51,.82)", "#7fa8c2", "#22d3ee", "24px", "glass"}, true},
	{"royal-gold", "مشکی طلایی سلطنتی", "Royal black gold", themeStyle{"#0a0805", "#f5ecd7", "#171208", "#a5936f", "#d4af37", "20px", "bigcard"}, true},
	{"rose-neon", "صورتی نئونی", "Rose neon", themeStyle{"#140510", "#fdeef7", "#220a1e", "#c48ab2", "#ec4899", "26px", "gaming"}, true},
}

type importedTheme struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CSS       string `json:"css"`
	CreatedAt int64  `json:"created_at"`
	// OwnerResellerID is "" for an admin theme; a reseller's own
	// import carries their id and is never visible, activatable,
	// exportable or renderable for another reseller (round 34).
	OwnerResellerID string `json:"owner_reseller_id,omitempty"`
}

type themesState struct {
	ActiveID string          `json:"active_id,omitempty"`
	Imported []importedTheme `json:"imported,omitempty"`
}

const themesSettingKey = "sub_themes"

// Round 60: load-modify-save of the whole themes record raced.
var themesMu sync.Mutex

func (ws *WebServer) loadThemes() themesState {
	st, _ := ws.loadThemesErr()
	return st
}

// loadThemesErr surfaces a corrupt record (round 24): swallowing
// it read as "no themes" and the first save wiped the imported
// themes forever with no error anywhere.
func (ws *WebServer) loadThemesErr() (themesState, error) {
	var st themesState
	if ws.db == nil {
		return st, nil
	}
	if err := ws.db.GetSetting(themesSettingKey, &st); err != nil {
		return themesState{}, fmt.Errorf("stored themes record is unreadable: %w", err)
	}
	return st, nil
}

// saveThemes persists the themes record. A nil DB or a failed
// write is an error, never a fake success.
func (ws *WebServer) saveThemes(st themesState) error {
	if ws.db == nil {
		return fmt.Errorf("database unavailable")
	}
	return ws.db.SetSetting(themesSettingKey, st)
}

// themeCSSFor renders a built-in style into EVERY variable
// portal.css consumes, derived from the five base colours, so a
// light theme never inherits dark-theme leftovers (sunken, lines,
// shadows, washes, status colours) that made it unreadable.
// --on-accent follows the accent luminance. The family adds real
// layout CSS (glass blur, terminal mono, big-card scale, sidebar
// width, tab pills, gaming glow, clock emphasis, minimal flat),
// not just a colour swap under a layout name.
func themeCSSFor(st themeStyle) string {
	light := onAccentFor(st.BG) == "#041016"
	green, red, amber := "#34d399", "#fb7185", "#fbbf24"
	shadow, toastShadow := "0 10px 34px rgba(0,0,0,.45)", "0 12px 30px rgba(0,0,0,.5)"
	if light {
		green, red, amber = "#047857", "#be123c", "#a16207"
		shadow, toastShadow = "0 8px 26px rgba(15,23,42,.12)", "0 12px 30px rgba(15,23,42,.22)"
	}
	mix := func(c, with string, pct int) string {
		return fmt.Sprintf("color-mix(in srgb,%s %d%%,%s)", c, pct, with)
	}
	// --cyan-deep is the far end of the primary-button gradient:
	// move it away from the button text colour (lighten for
	// near-black text, darken for white), or purple/pink accents
	// leave neither text colour readable across the gradient.
	cyanDeep := mix(st.Accent, "black", 68)
	if onAccentFor(st.Accent) == "#041016" {
		cyanDeep = mix(st.Accent, "white", 78)
	}
	vars := []string{
		"--bg:" + st.BG,
		"--panel:" + st.Card,
		"--panel-solid:" + mix(st.Card, st.BG, 82),
		"--panel-strong:" + mix(st.Card, st.FG, 88),
		"--sunken:" + mix(st.BG, st.FG, 92),
		"--sunken-hover:" + mix(st.BG, st.FG, 86),
		"--sunken-soft:" + mix(st.BG, "transparent", 72),
		"--line:" + mix(st.Accent, "transparent", 34),
		"--line-soft:" + mix(st.Muted, "transparent", 30),
		"--ink:" + st.FG,
		"--ink-dim:" + st.Muted,
		"--ink-faint:" + mix(st.Muted, st.BG, 92),
		"--ink-body:" + mix(st.FG, st.BG, 86),
		"--cyan:" + st.Accent,
		// Accent AS TEXT, clamped to 4.5:1 on this theme’s own bg
		// (host readable_accent_color); without it the portal kept
		// the brand neon’s --cyan-text under a different theme.
		"--cyan-text:" + readableAccentTextOn(st.Accent, st.BG),
		"--cyan-deep:" + cyanDeep,
		"--green:" + green,
		"--red:" + red,
		"--amber:" + amber,
		"--on-accent:" + onAccentFor(st.Accent),
		"--card-shadow:" + shadow,
		"--toast-shadow:" + toastShadow,
		"--wash-top:" + mix(st.Accent, "transparent", 20),
		"--wash-from:" + mix(st.BG, "transparent", 55),
		"--wash-to:" + mix(st.BG, st.Accent, 92),
		"--btn-face:" + mix(st.FG, "transparent", 8),
		"--chip-face:" + mix(st.FG, "transparent", 12),
		"--radius:" + st.Radius,
		"--radius-sm:calc(" + st.Radius + " * .66)",
		"--radius-xs:calc(" + st.Radius + " * .44)",
	}
	css := ":root{" + strings.Join(vars, ";") + "}\n.card,.panel{border-radius:" + st.Radius + "}\n"
	switch st.Family {
	case "glass":
		css += ".card{-webkit-backdrop-filter:blur(20px) saturate(1.5);backdrop-filter:blur(20px) saturate(1.5);border-color:var(--line)}\n.topbar{position:sticky;top:.75rem;z-index:5}\n"
	case "tabs":
		css += ".hd-title{background:var(--chip-face);border:1px solid var(--line);border-radius:999px;padding:.2rem .7rem}\n.guide-summary{border-radius:var(--radius-sm)}\n.card{border-top:3px solid var(--cyan)}\n"
	case "gaming":
		css += ".card{border-color:var(--line);box-shadow:0 0 22px " + mix(st.Accent, "transparent", 28) + "}\n.title{text-transform:uppercase}\n.chip{border-color:var(--cyan)}\n.btn-primary{box-shadow:0 0 16px " + mix(st.Accent, "transparent", 45) + "}\n"
	case "minimal":
		css += ".card{box-shadow:none;border-color:var(--line-soft)}\n.portal{background-image:none}\n.btn,.copy-card{box-shadow:none}\n"
	case "terminal":
		css += ".portal,.title,.hd-title,.value-lg{font-family:var(--font-mono)}\n.card{border-style:dashed;box-shadow:none}\n.portal{background-image:repeating-linear-gradient(0deg,transparent 0 3px," + mix(st.Accent, "transparent", 5) + " 3px 4px)}\n"
	case "clock":
		css += ".count-num{font-size:30px}\n.count-cell{padding:1rem .25rem;border-color:var(--line)}\n.count-inf{font-size:20px;padding:1.4rem}\n"
	case "bigcard":
		css += ".wrap{max-width:640px}\n.card{padding:1.6rem;gap:1.1rem}\n.title{font-size:24px}\n.value-lg{font-size:26px}\n"
	case "sidebar":
		css += "@media(min-width:720px){.wrap{max-width:1020px}.topbar{position:sticky;top:0;z-index:5}.grid2{grid-template-columns:1fr 1.4fr}}\n.hd{border-bottom:2px solid var(--line)}\n"
	}
	return css
}

func (ws *WebServer) applyThemeCSS(css string) error {
	if ws.subSettings == nil {
		return fmt.Errorf("subscription settings are not initialised")
	}
	snap := ws.subSettings.Snapshot()
	snap.ThemeCSS = SanitizeThemeCSS(css)
	return ws.subSettings.Apply(snap, func(s *database.SubscriptionSettings) error {
		return ws.db.SetSetting("subscription", s)
	})
}

// maxImportedThemes bounds the imported-theme list (host-panel
// parity: MAX_THEMES_PER_OWNER). Each theme is already capped
// at maxThemeCSSBytes; without a count cap the list — stored
// as one settings record and returned whole on every themes
// read — grew without bound.
const maxImportedThemes = 50

// extractImportedCSS accepts raw CSS, an RMD-THEME-1 JSON
// export (this panel's "css" shape or the host panel's "html"
// shape), or an HTML file.
//
// Round 30: the HTML side is parsed with a real HTML parser
// (golang.org/x/net/html), not regexes. Only genuine <style>
// elements contribute CSS — a "<style>" inside a comment, a
// script string, a textarea/title, or foreign (svg/math) or
// template content is text the browser would never apply, and
// the old styleBlockRe happily extracted and applied it.
// Scripts, embeds, forms and handlers never survive because
// nothing but style-element text is read, and that text still
// goes through the token-based SanitizeThemeCSS.
func extractImportedCSS(name, content string) (string, string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return "", "", fmt.Errorf("empty theme")
	}
	if strings.HasPrefix(content, "{") {
		var exp struct {
			Format string `json:"format"`
			Name   string `json:"name"`
			CSS    string `json:"css"`
			HTML   string `json:"html"`
		}
		if err := json.Unmarshal([]byte(content), &exp); err == nil &&
			(exp.CSS != "" || exp.HTML != "") {
			if exp.Name != "" {
				name = exp.Name
			}
			content = exp.CSS
			if content == "" {
				content = exp.HTML
			}
			content = strings.TrimSpace(content)
		}
	}
	if looksLikeThemeHTML(content) {
		parts, err := themeStyleElements(content)
		if err != nil {
			return "", "", err
		}
		if len(parts) == 0 {
			return "", "", fmt.Errorf("no <style> found in the HTML theme")
		}
		content = strings.Join(parts, "\n")
	}
	content = SanitizeThemeCSS(content)
	if strings.TrimSpace(content) == "" {
		return "", "", fmt.Errorf("theme CSS is empty after sanitization")
	}
	if len(content) > maxThemeCSSBytes {
		return "", "", fmt.Errorf("theme CSS exceeds %d KiB", maxThemeCSSBytes/1024)
	}
	name = strings.TrimSpace(name)
	if runes := []rune(name); len(runes) > 80 {
		name = string(runes[:80])
	}
	if name == "" {
		name = "Imported theme"
	}
	return name, content, nil
}

// looksLikeThemeHTML reports whether the import is an HTML
// document/fragment rather than raw CSS. Raw CSS may start
// with a CDO comment opener ("<!--"), which is not markup.
func looksLikeThemeHTML(content string) bool {
	if !strings.HasPrefix(content, "<") ||
		strings.HasPrefix(content, "<!--") {
		// CSS with an embedded style tag later in the text is
		// still an HTML file someone pasted whole.
		lower := strings.ToLower(content)
		return strings.Contains(lower, "<style") ||
			strings.Contains(lower, "<html")
	}
	return true
}

// themeStyleElements returns the text of every real <style>
// element in document order. Style elements inside template,
// svg or math subtrees are skipped: their content is inert or
// foreign in a browser and must not become portal CSS.
func themeStyleElements(content string) ([]string, error) {
	doc, err := html.Parse(strings.NewReader(content))
	if err != nil {
		return nil, fmt.Errorf("theme HTML could not be parsed: %w", err)
	}
	var parts []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "template", "svg", "math":
				return
			case "style":
				var text strings.Builder
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.TextNode {
						text.WriteString(c.Data)
					}
				}
				parts = append(parts, text.String())
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return parts, nil
}

// themeExists reports whether id is a built-in or ADMIN-imported
// theme (a reseller-owned theme does not exist for the master
// surface or for any other reseller).
func (ws *WebServer) themeExists(id string) bool {
	return ws.themeCSSByID(id) != ""
}

// themeCSSByID resolves a built-in or admin-imported theme id to
// its portal CSS ("" = unknown or reseller-owned).
func (ws *WebServer) themeCSSByID(id string) string {
	for _, t := range builtinThemes {
		if t.ID == id {
			return themeCSSFor(t.Style)
		}
	}
	for _, t := range ws.loadThemes().Imported {
		if t.ID == id && t.OwnerResellerID == "" {
			return t.CSS
		}
	}
	return ""
}

// themeCSSForReseller resolves id in one reseller's scope:
// built-in, admin-imported, or that reseller's own import. Another
// reseller's theme resolves to "" — never rendered, never leaked.
func (ws *WebServer) themeCSSForReseller(reseller *database.Reseller, id string) string {
	if css := ws.themeCSSByID(id); css != "" {
		return css
	}
	if reseller == nil {
		return ""
	}
	for _, t := range ws.loadThemes().Imported {
		if t.ID == id && t.OwnerResellerID == reseller.ID {
			return t.CSS
		}
	}
	return ""
}

// themeValidForReseller: a theme the admin may assign/allow for
// this reseller, or the reseller may see (host
// theme_id_valid_for_reseller).
func (ws *WebServer) themeValidForReseller(reseller *database.Reseller, id string) bool {
	if id == "" {
		return true
	}
	return ws.themeCSSForReseller(reseller, id) != ""
}

// themeAllowedForReseller adds the admin allowlist (empty = no
// restriction) on top of validity.
func (ws *WebServer) themeAllowedForReseller(reseller *database.Reseller, id string) bool {
	if !ws.themeValidForReseller(reseller, id) {
		return false
	}
	// Round 75: a reseller's OWN imported theme is always
	// allowed for them. The allowlist is the admin's control
	// over shared (built-in/admin) themes; applying it to own
	// imports meant a reseller with a non-empty allowlist
	// imported a theme, saw it in their list, and activating
	// it 404'd as "theme not found" -- the theme existed, it
	// was just never on a list they cannot edit.
	if reseller != nil {
		for _, t := range ws.loadThemes().Imported {
			if t.ID == id && t.OwnerResellerID == reseller.ID {
				return true
			}
		}
	}
	if reseller == nil || len(reseller.AllowedThemeIDs) == 0 {
		return true
	}
	for _, a := range reseller.AllowedThemeIDs {
		if a == id {
			return true
		}
	}
	return false
}

// normalizeAllowedThemeIDs validates an admin allowlist payload:
// every id must be valid for this reseller (another reseller's
// theme can never be allowlisted), duplicates collapse, empty
// means no restriction.
func (ws *WebServer) normalizeAllowedThemeIDs(reseller *database.Reseller, in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, id := range in {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if !ws.themeValidForReseller(reseller, id) {
			return nil, fmt.Errorf("تم مجاز نامعتبر است: %s", id)
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) > 200 {
		return nil, fmt.Errorf("allowed_theme_ids is too long")
	}
	return out, nil
}

// resellerThemeCSS is the CSS a reseller's users' subscription page
// wears: the assigned theme when set, else the reseller's own
// background colour, else "" (panel-wide theme applies).
func (ws *WebServer) resellerThemeCSS(reseller *database.Reseller) string {
	if reseller == nil {
		return ""
	}
	// Ownership first: another reseller's theme never renders
	// here even if its id was stored on this record. An
	// admin-assigned theme renders outside the allowlist; a
	// reseller-chosen one must stay inside it (host
	// active_theme_id).
	if reseller.SubThemeID != "" &&
		(reseller.SubThemeAssigned ||
			ws.themeAllowedForReseller(reseller, reseller.SubThemeID)) {
		if css := ws.themeCSSForReseller(reseller, reseller.SubThemeID); css != "" {
			return SanitizeThemeCSS(css)
		}
	}
	if bg := normalizeNeon(reseller.SubBgColor); bg != "" {
		// Ink follows the background luminance (round 24): a
		// light background kept the dark theme's light text.
		ink, dim := "#eef4ff", "#9db2cc"
		if onAccentFor(bg) == "#041016" {
			ink, dim = "#14213a", "#4f617c"
		}
		return ":root{--bg:" + bg + ";--ink:" + ink + ";--ink-dim:" + dim +
			";--sunken:color-mix(in srgb," + bg + " 92%,white);--sunken-hover:color-mix(in srgb," + bg + " 86%,white);--wash-to:" + bg + "}"
	}
	// Round 24: the saved light/dark mode actually applies.
	if reseller.SubThemeMode == "light" {
		for _, t := range builtinThemes {
			if t.ID == "liquid-glass-light" {
				return themeCSSFor(t.Style)
			}
		}
	}
	return ""
}

func (ws *WebServer) handleThemes(w http.ResponseWriter, r *http.Request) {
	themesMu.Lock()
	defer themesMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		st, err := ws.loadThemesErr()
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		assignments := []map[string]any{}
		if ws.db != nil {
			if list, err := ws.db.ListResellers(); err == nil {
				for _, r := range list {
					assignments = append(assignments, map[string]any{
						"reseller_id": r.ID, "username": r.Username,
						"name": r.Name, "theme_id": r.SubThemeID, "locked": r.SubLocked,
						"allowed_theme_ids": r.AllowedThemeIDs,
					})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"builtin": builtinThemes, "imported": st.Imported, "active_id": st.ActiveID,
			"resellers": assignments,
		})
	case http.MethodPost:
		var req struct {
			Action          string    `json:"action"` // activate|import|delete|export|assign
			ID              string    `json:"id"`
			Name            string    `json:"name"`
			Content         string    `json:"content"`
			ResellerID      string    `json:"reseller_id"`
			AllowedThemeIDs *[]string `json:"allowed_theme_ids"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxThemesBody)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		st, err := ws.loadThemesErr()
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		switch req.Action {
		case "activate":
			// id "" resets to the panel default theme (round 24:
			// an activated built-in had no way back).
			if req.ID == "" {
				prevCSS := ws.themeCSSByID(st.ActiveID)
				if err := ws.applyThemeCSS(""); err != nil {
					httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
					return
				}
				st.ActiveID = ""
				if err := ws.saveThemes(st); err != nil {
					_ = ws.applyThemeCSS(prevCSS)
					httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
					return
				}
				break
			}
			css := ""
			for _, t := range builtinThemes {
				if t.ID == req.ID {
					css = themeCSSFor(t.Style)
				}
			}
			for _, t := range st.Imported {
				if t.ID == req.ID && t.OwnerResellerID == "" {
					css = t.CSS
				}
			}
			if css == "" {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			prevCSS := ws.themeCSSByID(st.ActiveID)
			if err := ws.applyThemeCSS(css); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			st.ActiveID = req.ID
			if err := ws.saveThemes(st); err != nil {
				// Roll the portal CSS back: active_id was not
				// persisted, so the old theme must stay in force.
				_ = ws.applyThemeCSS(prevCSS)
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		case "import":
			adminThemes := 0
			for _, t := range st.Imported {
				if t.OwnerResellerID == "" {
					adminThemes++
				}
			}
			if adminThemes >= maxImportedThemes {
				httpx.WriteJSONError(w, http.StatusBadRequest,
					fmt.Sprintf("theme limit reached (%d); delete an old theme first", maxImportedThemes))
				return
			}
			name, css, err := extractImportedCSS(req.Name, req.Content)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			t := importedTheme{
				ID:   fmt.Sprintf("imp-%d", time.Now().UnixNano()),
				Name: name, CSS: css, CreatedAt: time.Now().Unix(),
			}
			st.Imported = append(st.Imported, t)
			if err := ws.saveThemes(st); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "theme": t})
			return
		case "delete":
			// Only imported themes can be deleted; an unknown or
			// built-in id is a 404, not a silent no-op success.
			found := false
			out := make([]importedTheme, 0, len(st.Imported))
			for _, t := range st.Imported {
				if t.ID == req.ID {
					found = true
					continue
				}
				out = append(out, t)
			}
			wasActive := st.ActiveID == req.ID
			var assigned []database.Reseller
			if ws.db != nil {
				list, err := ws.db.ListResellers()
				if err != nil {
					httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
					return
				}
				for _, r := range list {
					if r.SubThemeID == req.ID {
						assigned = append(assigned, r)
						continue
					}
					for _, id := range r.AllowedThemeIDs {
						if id == req.ID {
							assigned = append(assigned, r)
							break
						}
					}
				}
			}
			// Round 63: a partial failure after the record
			// was saved left CSS/assignments behind and the
			// retry 404'd. Delete is idempotent cleanup:
			// unknown id with nothing referencing it is 404,
			// otherwise finish the cleanup.
			if !found && !wasActive && len(assigned) == 0 {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			st.Imported = out
			if wasActive {
				st.ActiveID = ""
			}
			if err := ws.saveThemes(st); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if wasActive {
				// The portal must not keep wearing a deleted
				// theme's CSS.
				if err := ws.applyThemeCSS(""); err != nil {
					httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			// Clear reseller assignments pointing at the deleted
			// theme so no subscription page references a ghost id.
			var first error
			for _, r := range assigned {
				// Fresh-row mutate (round 14): never resurrect a
				// tenant deleted since the assignment list was read.
				err := ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
					if fresh.SubThemeID == req.ID {
						fresh.SubThemeID = ""
						fresh.SubThemeAssigned = false
					}
					fresh.AllowedThemeIDs = removeString(fresh.AllowedThemeIDs, req.ID)
					fresh.UpdatedAt = time.Now().Unix()
					return nil
				})
				if err != nil && err != database.ErrResellerNotFound && first == nil {
					first = err
				}
			}
			if first != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, first.Error())
				return
			}
		case "export":
			for _, t := range st.Imported {
				if t.ID == req.ID && t.OwnerResellerID == "" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"format": "RMD-THEME-1", "name": t.Name, "css": t.CSS,
					})
					return
				}
			}
			for _, t := range builtinThemes {
				if t.ID == req.ID {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"format": "RMD-THEME-1", "name": t.NameEN, "css": themeCSSFor(t.Style),
					})
					return
				}
			}
			httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
			return
		case "assign":
			// Assign (or clear, id="") a theme to one reseller; it
			// applies on that reseller's users' subscription page.
			if ws.db == nil || req.ResellerID == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "reseller_id is required")
				return
			}
			reseller, err := ws.db.GetReseller(req.ResellerID)
			if err != nil || reseller == nil {
				httpx.WriteJSONError(w, http.StatusNotFound, "reseller not found")
				return
			}
			if req.ID != "" && !ws.themeValidForReseller(reseller, req.ID) {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			var allowed []string
			if req.AllowedThemeIDs != nil {
				allowed, err = ws.normalizeAllowedThemeIDs(reseller, *req.AllowedThemeIDs)
				if err != nil {
					httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			reseller.SubThemeID = req.ID
			reseller.SubThemeAssigned = req.ID != ""
			reseller.UpdatedAt = time.Now().Unix()
			if err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
				fresh.SubThemeID = req.ID
				fresh.SubThemeAssigned = req.ID != ""
				if req.AllowedThemeIDs != nil {
					fresh.AllowedThemeIDs = allowed
				}
				fresh.UpdatedAt = reseller.UpdatedAt
				return nil
			}); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "reseller_id": reseller.ID, "theme_id": reseller.SubThemeID,
				"allowed_theme_ids": allowed,
			})
			return
		default:
			httpx.WriteJSONError(w, http.StatusBadRequest, "unknown action")
			return
		}
		st = ws.loadThemes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "builtin": builtinThemes, "imported": st.Imported, "active_id": st.ActiveID,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// --- reseller themes (round 34, host parity) ---------------------
//
// GET lists exactly what this reseller may activate: allowlisted
// built-ins, allowlisted admin imports (CSS included — it is the
// preview the gallery renders, and an admin theme is shared by
// design), and the reseller's own imports. Another reseller's
// theme is absent from the list and 404s on every action.
// POST actions: import|activate|delete|export. SubLocked blocks
// import/activate/delete (export of an own/allowed theme stays).

func (ws *WebServer) resellerThemesView(reseller *database.Reseller) (map[string]any, error) {
	st, err := ws.loadThemesErr()
	if err != nil {
		return nil, err
	}
	builtin := []builtinTheme{}
	for _, t := range builtinThemes {
		if ws.themeAllowedForReseller(reseller, t.ID) {
			builtin = append(builtin, t)
		}
	}
	imported := []importedTheme{}
	for _, t := range st.Imported {
		if t.OwnerResellerID == reseller.ID ||
			(t.OwnerResellerID == "" &&
				ws.themeAllowedForReseller(reseller, t.ID)) {
			imported = append(imported, t)
		}
	}
	return map[string]any{
		"builtin": builtin, "imported": imported,
		"active_id": reseller.SubThemeID, "locked": reseller.SubLocked,
		"allowed_theme_ids": reseller.AllowedThemeIDs,
	}, nil
}

func (ws *WebServer) handleResellerThemes(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	themesMu.Lock()
	defer themesMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		view, err := ws.resellerThemesView(reseller)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(view)
	case http.MethodPost:
		var req struct {
			Action  string `json:"action"` // import|activate|delete|export
			ID      string `json:"id"`
			Name    string `json:"name"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxThemesBody)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if reseller.SubLocked && req.Action != "export" {
			httpx.WriteJSONError(w, http.StatusForbidden,
				"تم و دامنهٔ این پنل توسط مدیر قفل شده است")
			return
		}
		st, err := ws.loadThemesErr()
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		switch req.Action {
		case "import":
			own := 0
			for _, t := range st.Imported {
				if t.OwnerResellerID == reseller.ID {
					own++
				}
			}
			if own >= maxImportedThemes {
				httpx.WriteJSONError(w, http.StatusBadRequest,
					fmt.Sprintf("theme limit reached (%d); delete an old theme first", maxImportedThemes))
				return
			}
			name, css, err := extractImportedCSS(req.Name, req.Content)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			t := importedTheme{
				ID:   fmt.Sprintf("imp-%d", time.Now().UnixNano()),
				Name: name, CSS: css, CreatedAt: time.Now().Unix(),
				OwnerResellerID: reseller.ID,
			}
			st.Imported = append(st.Imported, t)
			if err := ws.saveThemes(st); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "theme": t})
			return
		case "activate":
			// id "" reverts to the panel default / own background.
			// Round 84: the reseller's OWN imported theme is
			// always activatable — the allowlist governs
			// shared (built-in/admin) themes, and an own theme
			// missing from it had no activate path at all.
			ownTheme := false
			for _, t := range st.Imported {
				if t.ID == req.ID && t.OwnerResellerID == reseller.ID {
					ownTheme = true
				}
			}
			if req.ID != "" && !ownTheme && !ws.themeAllowedForReseller(reseller, req.ID) {
				// Round 75: say which it is. A shared
				// (built-in/admin) theme outside the
				// allowlist is a precise 403; an unknown
				// id -- including another reseller's
				// theme, whose existence must not leak --
				// stays the same 404.
				if ws.themeExists(req.ID) {
					httpx.WriteJSONError(w, http.StatusForbidden,
						"این تم برای پنل شما مجاز نشده است؛ از مدیر بخواهید آن را به تم‌های مجاز اضافه کند")
					return
				}
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			if err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
				fresh.SubThemeID = req.ID
				fresh.SubThemeAssigned = false
				fresh.UpdatedAt = time.Now().Unix()
				return nil
			}); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		case "delete":
			// Only an own import can be deleted here; a built-in,
			// an admin theme and another reseller's theme are all
			// the same 404. Round 80: delete is idempotent -- if
			// the theme row is already gone but this reseller
			// still references the id (an earlier delete saved
			// the themes but failed the reference cleanup), the
			// retry cleans the reference and succeeds instead of
			// 404ing forever. No theme and no reference stays
			// the neutral 404.
			found := false
			out := make([]importedTheme, 0, len(st.Imported))
			for _, t := range st.Imported {
				if t.ID == req.ID && t.OwnerResellerID == reseller.ID {
					found = true
					continue
				}
				out = append(out, t)
			}
			referenced := req.ID != "" &&
				(reseller.SubThemeID == req.ID ||
					slices.Contains(reseller.AllowedThemeIDs, req.ID))
			if !found && !referenced {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			if found {
				st.Imported = out
				if err := ws.saveThemes(st); err != nil {
					httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			if err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
				if fresh.SubThemeID == req.ID {
					fresh.SubThemeID = ""
					fresh.SubThemeAssigned = false
				}
				fresh.AllowedThemeIDs = removeString(fresh.AllowedThemeIDs, req.ID)
				fresh.UpdatedAt = time.Now().Unix()
				return nil
			}); err != nil {
				// Never report a delete whose reference
				// cleanup failed; the retry above finishes it.
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		case "export":
			for _, t := range st.Imported {
				if t.ID == req.ID && (t.OwnerResellerID == reseller.ID ||
					(t.OwnerResellerID == "" &&
						ws.themeAllowedForReseller(reseller, t.ID))) {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"format": "RMD-THEME-1", "name": t.Name, "css": t.CSS,
					})
					return
				}
			}
			for _, t := range builtinThemes {
				if t.ID == req.ID && ws.themeAllowedForReseller(reseller, t.ID) {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"format": "RMD-THEME-1", "name": t.NameEN, "css": themeCSSFor(t.Style),
					})
					return
				}
			}
			httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
			return
		default:
			httpx.WriteJSONError(w, http.StatusBadRequest, "unknown action")
			return
		}
		fresh, err := ws.db.GetReseller(reseller.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "reseller reload failed")
			return
		}
		view, err := ws.resellerThemesView(fresh)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		view["ok"] = true
		_ = json.NewEncoder(w).Encode(view)
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func removeString(in []string, drop string) []string {
	out := in[:0]
	for _, v := range in {
		if v != drop {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
