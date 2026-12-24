package web

import (
	"encoding/json"
	"net/http"
	"strings"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/httpx"
)

// Panel branding the customer controls: neon accent, slogan under the
// RMD PANEL brand, and the panel language. Stored in the encrypted
// settings bucket; applied immediately by every surface (login, React
// dashboard, classic dashboard, subscriber portal).
//
// Neon precedence: the operator's saved choice first, then the product
// turquoise. Language defaults to Persian everywhere (the same default
// the host panel ships); a saved English choice stays English.

const (
	panelBrandSettingKey = "panel_brand"
	defaultNeonColor     = "#22d3ee" // turquoise
	panelBrandName       = "RMD PANEL"
)

type panelBrandSettings struct {
	// NeonColor is the customer's own choice; "" means "use the default".
	NeonColor string `json:"neon_color,omitempty"`
	Slogan    string `json:"slogan,omitempty"`
	// Language is "fa" (default) or "en" once the operator saves it.
	Language string `json:"language,omitempty"`
}

type panelBrandView struct {
	Brand string `json:"brand"`
	// NeonColor is the effective colour to paint with right now.
	NeonColor string `json:"neon_color"`
	// CustomerNeonColor is the saved choice ("" = following the default).
	CustomerNeonColor string `json:"customer_neon_color,omitempty"`
	// DefaultNeonColor is where the colour comes from when the operator
	// has not chosen: the product turquoise.
	DefaultNeonColor string `json:"default_neon_color"`
	Slogan           string `json:"slogan,omitempty"`
	Language         string `json:"language"`
	LogoURL          string `json:"logo_url"`
	// MarkURL is the square mark: favicon and square logo slots.
	MarkURL string `json:"mark_url"`
}

func (ws *WebServer) loadPanelBrand() panelBrandSettings {
	var b panelBrandSettings
	if ws.db != nil {
		_ = ws.db.GetSetting(panelBrandSettingKey, &b)
	}
	b.NeonColor = normalizeNeon(b.NeonColor)
	b.Slogan = strings.TrimSpace(b.Slogan)
	if b.Language != "en" {
		// Unset (or anything unrecognised) is the Persian default; only a
		// saved "en" is English, so existing English panels keep theirs.
		b.Language = "fa"
	}
	return b
}

// normalizeNeon canonicalises a hex colour ("#RGB" or "#RRGGBB") or
// returns "" for anything else.
func normalizeNeon(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if !strings.HasPrefix(v, "#") {
		return ""
	}
	hex := v[1:]
	for _, r := range hex {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	switch len(hex) {
	case 3:
		return "#" + string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
	case 6:
		return "#" + hex
	}
	return ""
}

func (ws *WebServer) panelBrandView() panelBrandView {
	b := ws.loadPanelBrand()
	def := defaultNeonColor
	effective := b.NeonColor
	if effective == "" {
		effective = def
	}
	return panelBrandView{
		Brand:             panelBrandName,
		NeonColor:         effective,
		CustomerNeonColor: b.NeonColor,
		DefaultNeonColor:  def,
		Slogan:            b.Slogan,
		Language:          b.Language,
		LogoURL:           "/brand/rmd-panel.svg",
		MarkURL:           "/brand/rmd-panel-mark.svg",
	}
}

// allowedPlans is every subscriber profile the panel sells: gaming
// only (matcher.AllPlans). Legacy social/combined data migrates to it.
func (ws *WebServer) allowedPlans() ([]string, bool) {
	return append([]string(nil), matcher.AllPlans...), true
}

// handlePanelBrandPublic serves the branding the login page and portal
// need before/without a session: brand, effective neon, slogan, language.
// Nothing secret is in it.
func (ws *WebServer) handlePanelBrandPublic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ws.panelBrandView())
}

// handlePanelBrand is the authenticated settings endpoint: GET reads,
// POST saves neon/slogan/language (admin role).
func (ws *WebServer) handlePanelBrand(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = json.NewEncoder(w).Encode(ws.panelBrandView())
	case http.MethodPost:
		var req struct {
			NeonColor *string `json:"neon_color"`
			Slogan    *string `json:"slogan"`
			Language  *string `json:"language"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		b := ws.loadPanelBrand()
		if req.NeonColor != nil {
			raw := strings.TrimSpace(*req.NeonColor)
			if raw == "" {
				b.NeonColor = "" // back to the product default
			} else if neon := normalizeNeon(raw); neon != "" {
				b.NeonColor = neon
			} else {
				httpx.WriteJSONError(w, http.StatusBadRequest, "neon_color must be a hex colour like #22d3ee")
				return
			}
		}
		if req.Slogan != nil {
			slogan := strings.TrimSpace(*req.Slogan)
			if len([]rune(slogan)) > 120 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "slogan must be at most 120 characters")
				return
			}
			b.Slogan = slogan
		}
		if req.Language != nil {
			switch strings.ToLower(strings.TrimSpace(*req.Language)) {
			case "en", "fa":
				b.Language = strings.ToLower(strings.TrimSpace(*req.Language))
			default:
				httpx.WriteJSONError(w, http.StatusBadRequest, "language must be en or fa")
				return
			}
		}
		if err := ws.db.SetSetting(panelBrandSettingKey, b); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save panel branding")
			return
		}
		_ = json.NewEncoder(w).Encode(ws.panelBrandView())
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}
