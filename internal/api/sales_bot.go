package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/service"
)

// Sales-bot contract for external integrations (the shop itself runs
// inside this binary — see internal/web sales-bot webhook — and needs no
// API key; the legacy customer-sales-bot/telegram_bot.py syncs from here
// with the panel API key in X-API-Key):
//
//	GET  /api/v2/sales-bot/config  texts, payment, rules, plans,
//	                               allowed_plans/allowed_profiles
//	GET  /api/v1/sales-bot/plans   catalogue + updated_at
//	PUT  /api/v1/sales-bot/plans   bot-side price edits, synced back
//	POST /api/v1/sales-bot/clients create a subscriber from a plan_id
//	POST /api/v2/backup            {passphrase} -> encrypted archive
//
// No response here ever contains the bot token or any other secret.

// allowedPlans is every subscriber profile the panel sells: gaming only.
func allowedPlans() []string {
	return []string{"gaming"}
}

func salesPlanWire(p service.SalesPlan) map[string]any {
	if p.ProfilePlan != "gaming" {
		// Legacy social/combined catalogue entries display as gaming.
		p.ProfilePlan = "gaming"
	}
	labelFA := p.LabelFA
	if labelFA == "" {
		labelFA = p.Name
	}
	labelEN := p.LabelEN
	if labelEN == "" {
		labelEN = p.Name
	}
	return map[string]any{
		"id": p.ID, "name": p.Name,
		"label_fa": labelFA, "label_en": labelEN,
		"profile": p.ProfilePlan, "profile_plan": p.ProfilePlan,
		"price": p.Price, "currency": p.Currency,
		"duration_days": p.Days, "days": p.Days,
		"duration_months": p.Months, "months": p.Months,
		"quota_gb": p.TrafficGB, "traffic_gb": p.TrafficGB,
		"quota_reset_cycle": p.TrafficReset,
		"enabled":           p.Enabled,
	}
}

func (a *API) subscriptionBaseURL(r *http.Request) string {
	if a.subscriptionBaseFn != nil {
		if base := strings.TrimRight(a.subscriptionBaseFn(), "/"); base != "" {
			return base
		}
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	if r.Host == "" {
		return ""
	}
	return scheme + "://" + r.Host
}

func (a *API) handleV2SalesBotConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or HEAD only")
		return
	}
	cfg := service.LoadSalesBotConfig(a.db)
	if scopedReadOnly(r, "admin") {
		// A read-scope key gets the bot's texts/plans, not the
		// payout card or the operator's Telegram ids.
		cfg.CardNumber, cfg.CardHolder = "", ""
		cfg.AlertTelegramID, cfg.RenewalTelegramID, cfg.OrderTelegramID = "", "", ""
	}
	plans := make([]map[string]any, 0, len(cfg.Plans))
	for _, p := range cfg.Plans {
		plans = append(plans, salesPlanWire(p))
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"enabled": cfg.Enabled, "brand_name": cfg.BrandName,
		"welcome_fa": cfg.WelcomeFA, "welcome_en": cfg.WelcomeEN,
		"rules_fa": cfg.RulesFA, "rules_en": cfg.RulesEN,
		"support_fa": cfg.SupportFA, "support_en": cfg.SupportEN,
		"card_number": cfg.CardNumber, "card_holder": cfg.CardHolder,
		"trial_enabled": cfg.TrialEnabled, "trial_days": cfg.TrialDays,
		"trial_quota_gb": cfg.TrialQuotaGB, "trial_profile": cfg.TrialProfile,
		"alert_telegram_id":     cfg.AlertTelegramID,
		"renewal_telegram_id":   cfg.RenewalTelegramID,
		"order_telegram_id":     cfg.OrderTelegramID,
		"renewal_message_fa":    cfg.RenewalMessageFA,
		"renewal_message_en":    cfg.RenewalMessageEN,
		"broadcast_fa":          cfg.BroadcastFA,
		"broadcast_en":          cfg.BroadcastEN,
		"reply_fa":              cfg.ReplyFA,
		"reply_en":              cfg.ReplyEN,
		"renewal_contact":       cfg.RenewalContact,
		"allowed_plans":         allowedPlans(),
		"allowed_profiles":      allowedPlans(),
		"expiry_reminder_days":  []int{7, 3, 1},
		"subscription_base_url": a.subscriptionBaseURL(r),
		"plans":                 plans,
		"plans_updated_at":      cfg.PlansUpdatedAt,
	})
}

// handleV2Backup returns the encrypted panel archive for the dedicated
// backup bot. POST {passphrase}; the archive itself is ciphertext.
func (a *API) handleV2Backup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	archive, err := service.BuildBackupArchive(a.db, req.Passphrase)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"format":        service.BackupFormat,
		"filename":      "rmd-panel-backup.enc",
		"backup_base64": base64.StdEncoding.EncodeToString(archive),
	})
}

// --- v1 catalogue sync + plan-based creation -------------------------------

func (a *API) handleV1SalesBotPlans(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		catalog := service.LoadSalesPlans(a.db)
		plans := make([]map[string]any, 0, len(catalog.Plans))
		for _, p := range catalog.Plans {
			plans = append(plans, salesPlanWire(p))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plans": plans, "updated_at": catalog.UpdatedAt,
			"allowed_plans": allowedPlans(),
		})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Plans []service.SalesPlan `json:"plans"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		plans, err := service.ValidateSalesPlans(req.Plans, allowedPlans())
		if err != nil {
			writeClientErr(w, err)
			return
		}
		catalog, err := service.SaveSalesPlans(a.db, plans)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save sales plans")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plans": catalog.Plans, "updated_at": catalog.UpdatedAt,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, PUT, POST")
	}
}

func (a *API) handleV1SalesBotStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	cfg := service.LoadSalesBotConfig(a.db)
	if scopedReadOnly(r, "admin") {
		// A read-scope key gets the bot's texts/plans, not the
		// payout card or the operator's Telegram ids.
		cfg.CardNumber, cfg.CardHolder = "", ""
		cfg.AlertTelegramID, cfg.RenewalTelegramID, cfg.OrderTelegramID = "", "", ""
	}
	plans := make([]map[string]any, 0, len(cfg.Plans))
	for _, p := range cfg.Plans {
		if p.Enabled {
			plans = append(plans, salesPlanWire(p))
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"available":            cfg.Enabled,
		"enabled":              cfg.Enabled,
		"allowed_plans":        allowedPlans(),
		"expiry_reminder_days": []int{7, 3, 1},
		"renewal_contact":      cfg.RenewalContact,
		"plans":                plans,
		"plans_updated_at":     cfg.PlansUpdatedAt,
	})
}

func (a *API) handleV1SalesBotClients(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	// Round 31: same Idempotency-Key contract as POST
	// /api/v1|v2/clients — a retried sale must replay the first
	// subscriber, never mint (and hand out) a second one.
	a.idempotentClientCreate(w, r, func(w http.ResponseWriter) {
		a.handleV1SalesBotClientsCreate(w, r)
	})
}

func (a *API) handleV1SalesBotClientsCreate(w http.ResponseWriter, r *http.Request) {
	// A disabled sales bot sells nothing through this endpoint
	// either: cfg.Enabled is the operator's off switch.
	if !service.LoadSalesBotConfig(a.db).Enabled {
		httpx.WriteJSONError(w, http.StatusForbidden, "sales bot is disabled")
		return
	}
	var req struct {
		PlanID string `json:"plan_id"`
		Name   string `json:"name"`
		IP     string `json:"ip"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	plan, ok := service.LoadSalesPlans(a.db).FindSalesPlan(strings.TrimSpace(req.PlanID))
	if !ok || plan.Price <= 0 {
		httpx.WriteJSONError(w, http.StatusNotFound, "sales plan not found or disabled")
		return
	}
	client, err := a.clients.ProvisionClient(service.CreateClientRequest{
		// Months must ride along: a monthly plan (Days=0,
		// Months=1) provisioned with Days alone was lifetime.
		Name: req.Name, Days: plan.Days, Months: plan.Months, IP: req.IP,
		TrafficLimitGB: plan.TrafficGB, TrafficResetCycle: plan.TrafficReset,
		Note: req.Note, ProfilePlan: plan.ProfilePlan,
	})
	if err != nil {
		writeClientErr(w, err)
		return
	}
	if err := a.bumpNode(client.NodeID); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "client created but node sync failed")
		return
	}
	w.WriteHeader(http.StatusCreated)
	// Delivery fields (subscription_url + ip_password) ride along,
	// exactly like the v1/v2 client creates: an integration selling
	// through this endpoint must hand the buyer the secret next to
	// the link, or the portal dead-ends them at the secret prompt.
	_ = json.NewEncoder(w).Encode(a.wireClient(r, a.clients.ViewClient(client)))
}
