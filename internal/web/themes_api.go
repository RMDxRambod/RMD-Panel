package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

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
	{"liquid-glass-light", "Liquid Glass روشن", "Liquid Glass light", themeStyle{"#e8eef7", "#14213a", "rgba(255,255,255,.55)", "#5d6f8c", "#2563eb", "26px", "glass"}, true},
	{"dashboard-tabs", "داشبورد تب‌دار", "Tabbed dashboard", themeStyle{"#0a0e13", "#e9f1ef", "#11161d", "#8d9d97", "#2dd4bf", "18px", "tabs"}, true},
	{"gaming-neon", "گیمینگ نئونی", "Gaming neon", themeStyle{"#0b0618", "#f3eaff", "#170d2e", "#a58fd0", "#a855f7", "14px", "gaming"}, true},
	{"minimal-white", "مینیمال سفید", "Minimal white", themeStyle{"#f7f7f4", "#181818", "#ffffff", "#707070", "#111111", "14px", "minimal"}, true},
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
}

type themesState struct {
	ActiveID string          `json:"active_id,omitempty"`
	Imported []importedTheme `json:"imported,omitempty"`
}

const themesSettingKey = "sub_themes"

func (ws *WebServer) loadThemes() themesState {
	var st themesState
	if ws.db != nil {
		_ = ws.db.GetSetting(themesSettingKey, &st)
	}
	return st
}

// saveThemes persists the themes record. A nil DB or a failed
// write is an error, never a fake success.
func (ws *WebServer) saveThemes(st themesState) error {
	if ws.db == nil {
		return fmt.Errorf("database unavailable")
	}
	return ws.db.SetSetting(themesSettingKey, st)
}

// themeCSSFor renders a built-in style into the portal's CSS
// variables (web/css/portal.css).
func themeCSSFor(st themeStyle) string {
	return fmt.Sprintf(`:root{--bg:%s;--panel:%s;--panel-solid:%s;--panel-strong:%s;--sunken:%s;--ink:%s;--ink-dim:%s;--cyan:%s;--line:%s}
.card,.panel{border-radius:%s}`,
		st.BG, st.Card, st.Card, st.Card, st.BG, st.FG, st.Muted, st.Accent, st.Muted, st.Radius)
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

var (
	styleBlockRe = regexp.MustCompile(`(?is)<style[^>]*>(.*?)</style>`)
	dangerTagRe  = regexp.MustCompile(`(?is)<(script|iframe|object|embed|form|link|meta|base)[^>]*>.*?</(script|iframe|object|embed|form|link|meta|base)>|<(script|iframe|object|embed|form|link|meta|base)[^>]*/?>`)
	eventAttrRe  = regexp.MustCompile(`(?i)\son\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
)

// extractImportedCSS accepts raw CSS, an RMD-THEME-1 JSON export, or
// an HTML file (only its <style> blocks survive; scripts, embeds,
// forms, handlers and external resources are stripped).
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
		}
		if err := json.Unmarshal([]byte(content), &exp); err == nil && exp.CSS != "" {
			if exp.Name != "" {
				name = exp.Name
			}
			content = exp.CSS
		}
	}
	if strings.Contains(strings.ToLower(content), "<style") || strings.Contains(strings.ToLower(content), "<html") {
		var parts []string
		for _, m := range styleBlockRe.FindAllStringSubmatch(content, -1) {
			parts = append(parts, m[1])
		}
		if len(parts) == 0 {
			return "", "", fmt.Errorf("no <style> found in the HTML theme")
		}
		content = strings.Join(parts, "\n")
	}
	content = dangerTagRe.ReplaceAllString(content, "")
	content = eventAttrRe.ReplaceAllString(content, "")
	content = SanitizeThemeCSS(content)
	if len(content) > maxThemeCSSBytes {
		return "", "", fmt.Errorf("theme CSS exceeds %d KiB", maxThemeCSSBytes/1024)
	}
	if strings.TrimSpace(name) == "" {
		name = "Imported theme"
	}
	return name, content, nil
}

// themeExists reports whether id is a built-in or imported theme.
func (ws *WebServer) themeExists(id string) bool {
	return ws.themeCSSByID(id) != ""
}

// themeCSSByID resolves a theme id to its portal CSS ("" = unknown).
func (ws *WebServer) themeCSSByID(id string) string {
	for _, t := range builtinThemes {
		if t.ID == id {
			return themeCSSFor(t.Style)
		}
	}
	for _, t := range ws.loadThemes().Imported {
		if t.ID == id {
			return t.CSS
		}
	}
	return ""
}

// resellerThemeCSS is the CSS a reseller's users' subscription page
// wears: the assigned theme when set, else the reseller's own
// background colour, else "" (panel-wide theme applies).
func (ws *WebServer) resellerThemeCSS(reseller *database.Reseller) string {
	if reseller == nil {
		return ""
	}
	if css := ws.themeCSSByID(reseller.SubThemeID); css != "" {
		return SanitizeThemeCSS(css)
	}
	if bg := normalizeNeon(reseller.SubBgColor); bg != "" {
		return ":root{--bg:" + bg + ";--sunken:" + bg + "}"
	}
	return ""
}

func (ws *WebServer) handleThemes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		st := ws.loadThemes()
		assignments := []map[string]any{}
		if ws.db != nil {
			if list, err := ws.db.ListResellers(); err == nil {
				for _, r := range list {
					assignments = append(assignments, map[string]any{
						"reseller_id": r.ID, "username": r.Username,
						"name": r.Name, "theme_id": r.SubThemeID, "locked": r.SubLocked,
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
			Action     string `json:"action"` // activate|import|delete|export|assign
			ID         string `json:"id"`
			Name       string `json:"name"`
			Content    string `json:"content"`
			ResellerID string `json:"reseller_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxThemesBody)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		st := ws.loadThemes()
		switch req.Action {
		case "activate":
			css := ""
			for _, t := range builtinThemes {
				if t.ID == req.ID {
					css = themeCSSFor(t.Style)
				}
			}
			for _, t := range st.Imported {
				if t.ID == req.ID {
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
			if !found {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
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
					}
				}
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
				r.SubThemeID = ""
				r.UpdatedAt = time.Now().Unix()
				if err := ws.db.SaveReseller(r); err != nil && first == nil {
					first = err
				}
			}
			if first != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, first.Error())
				return
			}
		case "export":
			for _, t := range st.Imported {
				if t.ID == req.ID {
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
			if req.ID != "" && !ws.themeExists(req.ID) {
				httpx.WriteJSONError(w, http.StatusNotFound, "theme not found")
				return
			}
			reseller, err := ws.db.GetReseller(req.ResellerID)
			if err != nil || reseller == nil {
				httpx.WriteJSONError(w, http.StatusNotFound, "reseller not found")
				return
			}
			reseller.SubThemeID = req.ID
			reseller.UpdatedAt = time.Now().Unix()
			if err := ws.db.SaveReseller(*reseller); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "reseller_id": reseller.ID, "theme_id": reseller.SubThemeID,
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
