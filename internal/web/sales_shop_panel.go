package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Bot scopes + panel sales.
//
// Master scope (""): the existing sales bot. It may sell DNS, panels
// or both (payg sell_mode).
// Reseller scope (<resellerID>): the reseller's own sales bot — own
// token, own state (sales_bot_state:<resellerID>), own webhook
// (/telegram/sales-bot/webhook/<resellerID>), own plans/card/brand
// and own gateway configs. It sells DNS only, never panels, and its
// provisioned clients belong to that reseller.
//
// The bot runtime reads/writes the master setting keys, so a scoped
// pass swaps the scoped bot+state into those keys under salesBotMu,
// runs the exact same runtime, then persists the scoped records and
// restores the master snapshot. A crash mid-swap is recovered from
// the backup setting on the next scoped pass or server start.

const salesScopeSwapBackupKey = "sales_scope_swap_backup"

func (ws *WebServer) salesScopePathSuffix() string {
	if ws.salesScope == "" {
		return ""
	}
	return "/" + ws.salesScope
}

func salesBotStateKey(scope string) string {
	if scope == "" {
		return salesBotStateSettingKey
	}
	return salesBotStateSettingKey + ":" + scope
}

func (ws *WebServer) loadSalesBotStateForScope(scope string) *salesBotState {
	st, _ := ws.loadSalesBotStateForScopeErr(scope)
	return st
}

func (ws *WebServer) loadSalesBotStateForScopeErr(scope string) (*salesBotState, error) {
	st := &salesBotState{}
	if ws.db != nil {
		if err := ws.readSalesBotState(salesBotStateKey(scope), st); err != nil {
			st.loadErr = err
			st.Users = map[string]*salesBotUser{}
			st.Orders = map[string]*salesBotOrder{}
			st.Subscriptions = map[string]*salesBotSubscription{}
			st.Requests = map[string]*salesBotRequest{}
			st.Reminders = map[string]int64{}
			st.TrialClaims = map[string]*salesBotTrialClaim{}
			st.BlockedUsers = map[string]bool{}
			st.LinkAttempts = map[string][]int64{}
			st.Coupons = map[string]*salesCoupon{}
			st.Tickets = map[string]*salesTicket{}
			st.Shop.ensure()
			return st, err
		}
	}
	if st.Users == nil {
		st.Users = map[string]*salesBotUser{}
	}
	if st.Orders == nil {
		st.Orders = map[string]*salesBotOrder{}
	}
	if st.Subscriptions == nil {
		st.Subscriptions = map[string]*salesBotSubscription{}
	}
	if st.Requests == nil {
		st.Requests = map[string]*salesBotRequest{}
	}
	if st.Reminders == nil {
		st.Reminders = map[string]int64{}
	}
	if st.TrialClaims == nil {
		st.TrialClaims = map[string]*salesBotTrialClaim{}
	}
	if st.BlockedUsers == nil {
		st.BlockedUsers = map[string]bool{}
	}
	if st.LinkAttempts == nil {
		st.LinkAttempts = map[string][]int64{}
	}
	if st.Coupons == nil {
		st.Coupons = map[string]*salesCoupon{}
	}
	if st.Tickets == nil {
		st.Tickets = map[string]*salesTicket{}
	}
	st.Shop.ensure()
	return st, nil
}

func (ws *WebServer) saveSalesBotStateForScope(scope string, st *salesBotState) error {
	if st != nil && st.loadErr != nil {
		return st.loadErr
	}
	if ws.db == nil {
		return fmt.Errorf("database unavailable")
	}
	pruneSalesBotState(st, time.Now().Unix())
	key := salesBotStateKey(scope)
	if !salesBotStateDirty(st, key) {
		return nil // round 11: unchanged — skip the blob rewrite
	}
	if err := ws.db.SetSetting(key, st); err != nil {
		return err
	}
	markSalesBotStateSaved(st, key)
	return nil
}

// resellerBotSettings builds the bot record a reseller scope runs
// with: their token/brand/card/plans, master plans (filtered to the
// allowed set) when they have not customised their own.
func (ws *WebServer) resellerBotSettings(r *database.Reseller) salesBotSettings {
	master := ws.loadMasterSalesBot()
	brand := r.BrandName
	if brand == "" {
		brand = r.Name
	}
	if brand == "" {
		brand = r.Username
	}
	bot := salesBotSettings{
		Enabled:          r.BotEnabled && r.Enabled,
		Token:            r.BotToken,
		BotUsername:      r.BotUsername,
		WebhookSecret:    r.BotWebhookSecret,
		WebhookURL:       r.BotWebhookURL,
		WebhookConnected: r.BotWebhookConnected,
		AdminID:          r.BotAdminTelegramID,
		BrandName:        brand,
		WelcomeFA:        r.BotWelcome,
		RulesFA:          r.BotRules,
		SupportFA:        r.BotSupport,
		CardNumber:       r.BotCardNumber,
		CardHolder:       r.BotCardHolder,
		TrialEnabled:     r.BotTrialDays > 0,
		TrialDays:        r.BotTrialDays,
	}
	if r.BotAdminTelegramID != "" {
		bot.AlertTelegramID = r.BotAdminTelegramID
		bot.OrderTelegramID = r.BotAdminTelegramID
	}
	if r.BotPlansJSON != "" {
		_ = json.Unmarshal([]byte(r.BotPlansJSON), &bot.Plans)
	}
	if len(bot.Plans) == 0 {
		bot.Plans = inheritedResellerPlans(r, master.Plans)
	}
	return bot
}

// inheritedResellerPlans is the master plan set a reseller bot sells
// when it has no plans of its own. AllowedPlans names profile plans
// (e.g. "gaming"), not plan IDs. Round 78: nil AllowedPlans is
// legacy/unrestricted (inherit everything); an explicit [] means
// no plan may be sold, so nothing is inherited — the old len==0
// check let a cleared reseller keep selling the master's plans.
func inheritedResellerPlans(r *database.Reseller, masterPlans []service.SalesPlan) []service.SalesPlan {
	allowed := r.AllowedPlans
	if allowed != nil {
		allowed = matcher.NormalizePlans(allowed)
	}
	var out []service.SalesPlan
	for _, plan := range masterPlans {
		if allowed == nil || containsStr(allowed, plan.ProfilePlan) {
			out = append(out, plan)
		}
	}
	return out
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// persistResellerBotSettings writes bot-record changes made during a
// scoped pass (admin screens inside the bot) back to the reseller.
func (ws *WebServer) persistResellerBotSettings(r *database.Reseller, bot salesBotSettings) error {
	oldToken := r.BotToken
	r.BotEnabled = bot.Enabled
	if bot.Token != "" {
		r.BotToken = bot.Token
	}
	r.BotUsername = bot.BotUsername
	r.BotWebhookSecret = bot.WebhookSecret
	r.BotWebhookURL = bot.WebhookURL
	r.BotWebhookConnected = bot.WebhookConnected
	if bot.AdminID != "" {
		r.BotAdminTelegramID = bot.AdminID
	}
	if bot.BrandName != "" {
		r.BrandName = bot.BrandName
	}
	r.BotSupport = bot.SupportFA
	r.BotWelcome = bot.WelcomeFA
	r.BotRules = bot.RulesFA
	r.BotCardNumber, r.BotCardHolder = bot.CardNumber, bot.CardHolder
	if bot.TrialEnabled {
		r.BotTrialDays = bot.TrialDays
	} else {
		r.BotTrialDays = 0
	}
	// Inherited master plans are not persisted: a later master price
	// change must reach this bot. Only a plan set that differs from
	// the inherited one is the reseller's own and is stored.
	if len(bot.Plans) > 0 {
		inherited := inheritedResellerPlans(r, ws.loadMasterSalesBot().Plans)
		if reflect.DeepEqual(bot.Plans, inherited) {
			r.BotPlansJSON = ""
		} else if raw, err := json.Marshal(bot.Plans); err == nil {
			r.BotPlansJSON = string(raw)
		} else {
			return err
		}
	}
	// Token rotation inside the bot: the old bot must stop receiving
	// updates and the old webhook secret must die with it.
	if oldToken != "" && r.BotToken != oldToken {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = ws.telegramCall(ctx, oldToken, "deleteWebhook",
			map[string]any{"drop_pending_updates": false}, nil)
		cancel()
		r.BotWebhookSecret = sbRandomHex(16)
		r.BotWebhookConnected = false
		r.BotWebhookURL = ""
	}
	r.UpdatedAt = time.Now().Unix()
	// Round 14: write only the bot-owned fields onto the FRESHEST
	// row. Saving the pass snapshot whole overwrote a concurrent
	// admin edit (caps/enabled/password) and, before the
	// conditional save, resurrected a deleted tenant.
	snapshot := *r
	var saved *database.Reseller
	err := ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
		fresh.BotEnabled = snapshot.BotEnabled
		fresh.BotToken = snapshot.BotToken
		fresh.BotUsername = snapshot.BotUsername
		fresh.BotWebhookSecret = snapshot.BotWebhookSecret
		fresh.BotWebhookURL = snapshot.BotWebhookURL
		fresh.BotWebhookConnected = snapshot.BotWebhookConnected
		fresh.BotAdminTelegramID = snapshot.BotAdminTelegramID
		fresh.BrandName = snapshot.BrandName
		fresh.BotSupport = snapshot.BotSupport
		fresh.BotWelcome = snapshot.BotWelcome
		fresh.BotRules = snapshot.BotRules
		fresh.BotCardNumber, fresh.BotCardHolder = snapshot.BotCardNumber, snapshot.BotCardHolder
		fresh.BotTrialDays = snapshot.BotTrialDays
		fresh.BotPlansJSON = snapshot.BotPlansJSON
		fresh.UpdatedAt = snapshot.UpdatedAt
		cp := *fresh
		saved = &cp
		return nil
	})
	if err == nil && saved != nil {
		*r = *saved
	}
	return err
}

type salesScopeSwap struct {
	MasterBot   string `json:"master_bot"`
	MasterState string `json:"master_state"`
	Scope       string `json:"scope"`
}

// recoverSalesScopeSwap repairs a crash left by the OLD swap-based
// scope pass (pre-round-4): the master keys may still hold a
// reseller's bot/state. Scoped mutations found there are first
// persisted to the scope's own keys — the old recovery restored
// the master snapshot over them and silently lost the reseller's
// money/orders — then the master snapshot is restored. The backup
// is cleared only after a successful restore.
func (ws *WebServer) recoverSalesScopeSwap() error {
	if ws.db == nil {
		return fmt.Errorf("database unavailable")
	}
	rawMsg, ok, err := ws.db.GetSettingRaw(salesScopeSwapBackupKey)
	if err != nil {
		return err
	}
	raw := string(rawMsg)
	if !ok || raw == "" || raw == `""` {
		return nil
	}
	var swap salesScopeSwap
	if err := json.Unmarshal([]byte(raw), &swap); err != nil {
		return fmt.Errorf("corrupt sales scope swap backup: %w", err)
	}
	for _, part := range []string{swap.MasterBot, swap.MasterState} {
		if part != "" && !json.Valid([]byte(part)) {
			return fmt.Errorf("corrupt sales scope swap backup: invalid master snapshot")
		}
	}
	if swap.Scope != "" {
		// Whatever differs from the master snapshot in the master
		// keys is scoped data from the crashed pass: keep it.
		if cur, ok, err := ws.db.GetSettingRaw(salesBotStateSettingKey); err == nil && ok &&
			len(cur) > 0 && string(cur) != swap.MasterState {
			if err := ws.db.SetSettingRaw(salesBotStateKey(swap.Scope), cur); err != nil {
				return err
			}
		}
		if cur, ok, err := ws.db.GetSettingRaw(salesBotSettingKey); err == nil && ok &&
			len(cur) > 0 && string(cur) != swap.MasterBot {
			if r, err := ws.db.GetReseller(swap.Scope); err == nil && r != nil {
				var bot salesBotSettings
				if err := json.Unmarshal(cur, &bot); err == nil {
					if err := ws.persistResellerBotSettings(r, bot); err != nil {
						return err
					}
				}
			}
		}
	}
	if swap.MasterBot != "" {
		if err := ws.db.SetSettingRaw(salesBotSettingKey, json.RawMessage(swap.MasterBot)); err != nil {
			return err
		}
	}
	if swap.MasterState != "" {
		if err := ws.db.SetSettingRaw(salesBotStateSettingKey, json.RawMessage(swap.MasterState)); err != nil {
			return err
		}
	}
	return ws.db.SetSettingRaw(salesScopeSwapBackupKey, json.RawMessage(`""`))
}

// withResellerBotScope runs fn as the reseller's bot scope DIRECTLY:
// state loads/saves hit sales_bot_state:<id>, bot settings come from
// (and persist to) the reseller record. No swap into the master
// keys, so a crash mid-pass loses nothing that was saved and can
// never contaminate the master bot. Caller holds salesBotMu.
func (ws *WebServer) withResellerBotScope(r *database.Reseller, fn func()) (err error) {
	if ws.db == nil {
		return fmt.Errorf("database unavailable")
	}
	// Round 14: a deleted tenant's scope never runs again. The
	// stale snapshot used to re-seed gateway configs into the
	// cleared state blob, resurrecting the scope (secrets and
	// all) after the cascade.
	if fresh, err := ws.db.GetReseller(r.ID); err != nil || fresh == nil {
		return fmt.Errorf("reseller unavailable")
	} else {
		*r = *fresh
	}
	if err := ws.recoverSalesScopeSwap(); err != nil {
		return err
	}
	// Seed gateway configs / referral percent from the reseller
	// record into the scoped state when it has none yet.
	state, err := ws.loadSalesBotStateForScopeErr(r.ID)
	if err != nil {
		return err
	}
	seeded := false
	if len(state.Shop.Gateways) == 0 && r.BotGatewaysJSON != "" {
		if err := json.Unmarshal([]byte(r.BotGatewaysJSON), &state.Shop.Gateways); err != nil {
			return err
		}
		seeded = true
	}
	if state.Shop.ReferralPercent == 0 && r.BotReferralPercent > 0 {
		state.Shop.ReferralPercent = r.BotReferralPercent
		seeded = true
	}
	// Round 19: legacy portal values for pause/FAQ/banner lived
	// only on the reseller row and never reached the bot. Seed
	// them into the scoped shop once (shop wins afterwards; the
	// portal save writes the shop directly now).
	state.Shop.ensure()
	if r.BotPauseDNS && !state.Shop.PauseDNS {
		state.Shop.PauseDNS = true
		seeded = true
	}
	if state.Shop.Texts["faq"] == "" && r.BotFAQ != "" {
		if state.Shop.Texts == nil {
			state.Shop.Texts = map[string]string{}
		}
		state.Shop.Texts["faq"] = r.BotFAQ
		seeded = true
	}
	if state.Shop.Texts["banner"] == "" && r.BotBanner != "" {
		if state.Shop.Texts == nil {
			state.Shop.Texts = map[string]string{}
		}
		state.Shop.Texts["banner"] = r.BotBanner
		seeded = true
	}
	if seeded {
		if err := ws.saveSalesBotStateForScope(r.ID, state); err != nil {
			return err
		}
	}
	prevScope := ws.salesScope
	ws.salesScope = r.ID
	defer func() {
		ws.salesScope = prevScope
		if rec := recover(); rec != nil {
			ws.syncResellerShopConfig(r)
			panic(rec)
		}
		ws.syncResellerShopConfig(r)
		ws.sweepResellerBotClients(r)
	}()
	fn()
	return nil
}

// syncResellerShopConfig mirrors gateway configs + referral percent
// from the scoped state back onto the reseller record (the panel's
// view of them), after a scoped pass.
func (ws *WebServer) syncResellerShopConfig(r *database.Reseller) {
	st := ws.loadSalesBotStateForScope(r.ID)
	st.Shop.ensure()
	gatewaysJSON := ""
	if len(st.Shop.Gateways) > 0 {
		if gw, err := json.Marshal(st.Shop.Gateways); err == nil {
			gatewaysJSON = string(gw)
		}
	}
	// Round 19: mirror pause/FAQ/banner too, and mirror a zero
	// referral percent as well — the old early return (no
	// gateways + percent 0) left the row claiming the old values
	// after the bot-side settings were cleared. Skip the write
	// entirely when the row already matches the shop.
	fresh, err := ws.db.GetReseller(r.ID)
	if err != nil || fresh == nil {
		return
	}
	// Round 84: an empty gateway set mirrors too. The old
	// gatewaysJSON=="" exemption left the row's old gateways
	// in place, and the next scope pass re-seeded them —
	// deleting every gateway resurrected them all.
	if fresh.BotGatewaysJSON == gatewaysJSON &&
		fresh.BotReferralPercent == st.Shop.ReferralPercent &&
		fresh.BotPauseDNS == st.Shop.PauseDNS &&
		fresh.BotFAQ == st.Shop.Texts["faq"] &&
		fresh.BotBanner == st.Shop.Texts["banner"] {
		*r = *fresh
		return
	}
	// Fresh-row mutate (round 14): a deleted tenant stays deleted
	// and concurrent admin fields are not overwritten.
	var saved *database.Reseller
	_ = ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
		fresh.BotGatewaysJSON = gatewaysJSON
		fresh.BotReferralPercent = st.Shop.ReferralPercent
		fresh.BotPauseDNS = st.Shop.PauseDNS
		fresh.BotFAQ = st.Shop.Texts["faq"]
		fresh.BotBanner = st.Shop.Texts["banner"]
		fresh.UpdatedAt = time.Now().Unix()
		cp := *fresh
		saved = &cp
		return nil
	})
	if saved != nil {
		*r = *saved
	}
}

// sweepResellerBotClients assigns ownership for clients the scoped
// bot provisioned (orders + trials) that do not have an owner yet.
func (ws *WebServer) sweepResellerBotClients(r *database.Reseller) {
	if ws.clients == nil {
		return
	}
	// Round 14: never assign ownership to a deleted tenant from a
	// stale scoped pass.
	if fresh, err := ws.db.GetReseller(r.ID); err != nil || fresh == nil {
		return
	} else {
		r = fresh
	}
	state := ws.loadSalesBotStateForScope(r.ID)
	markers := map[string]bool{}
	for id, o := range state.Orders {
		if o.PanelClientID != "" {
			markers[o.PanelClientID] = true
		}
		_ = id
	}
	// Round 14: trial claims only sweep clients carrying THIS
	// scope's trial marker. A claim pointing at a master trial
	// (legacy unscoped marker) must never transfer its ownership
	// to the reseller.
	trialMarkers := map[string]bool{}
	for _, claim := range state.TrialClaims {
		if claim.PanelClientID != "" {
			trialMarkers[claim.PanelClientID] = true
			markers[claim.PanelClientID] = true
		}
	}
	if len(markers) == 0 {
		return
	}
	changed := false
	for clientID := range markers {
		// Round 20: fresh mutation + baseline atomic against
		// billing (adoptResellerBotClient under paygMu) — the
		// old stale whole-record save plus post-save baseline
		// both raced concurrent edits and the billing sweep.
		if ws.adoptResellerBotClient(r, clientID, trialMarkers[clientID], time.Now().Unix()) {
			changed = true
		}
	}
	if changed {
		ws.clients.Reload()
		ws.bumpAllGatewayConfigs(time.Now().Unix())
	}
}

// handleResellerSalesBotWebhook serves one reseller bot scope: the
// Telegram webhook, its mini app and its online-payment callback,
// all under /telegram/sales-bot/webhook/<resellerID>.
func (ws *WebServer) handleResellerSalesBotWebhook(w http.ResponseWriter, r *http.Request) {
	if !salesPublicRateGate(w, r) {
		return
	}
	resellerID := strings.Trim(strings.TrimPrefix(r.URL.Path, salesBotWebhookPath+"/"), "/")
	reseller, err := ws.db.GetReseller(resellerID)
	if err != nil || reseller == nil {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	// Round 14: the payment callback stays open for a disabled
	// reseller / disabled bot / cleared token so an already-paid
	// order can still settle or refund — money already moved, and
	// 404ing the callback stranded it at the gateway. Everything
	// else (updates, mini app) stays closed while disabled.
	if q.Get("pay") == "callback" {
		ws.handleGatewayCallbackScoped(w, r, reseller)
		return
	}
	if !reseller.Enabled || reseller.BotToken == "" || !reseller.BotEnabled {
		http.NotFound(w, r)
		return
	}
	switch {
	case q.Get("app") == "miniapp" && r.Method == http.MethodGet:
		ws.serveMiniAppPage(w, r)
		return
	case q.Get("app") == "api" && r.Method == http.MethodPost:
		// Deferred-send pass: sends flush after unlock (round 9).
		ws.runSalesPass(r.Context(), func() {
			ws.withResellerBotScope(reseller, func() {
				ws.handleMiniAppAPI(w, r)
			})
		})
		return
	case q.Get("pay") == "callback":
		// Gateway verification outside the lock (round 9).
		ws.handleGatewayCallbackScoped(w, r, reseller)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	secret := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if reseller.BotWebhookSecret == "" ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(reseller.BotWebhookSecret)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var update salesBotUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&update); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Persist before ack/process: the old ack-first flow lost the
	// update entirely on a crash during processing.
	inboxID, err := ws.appendSalesInbox(reseller.ID, update)
	if err != nil {
		http.Error(w, "inbox unavailable", http.StatusInternalServerError)
		return
	}
	ws.runSalesPass(r.Context(), func() {
		ws.withResellerBotScope(reseller, func() {
			ws.processSalesBotUpdate(r.Context(), ws.loadSalesBot(), update)
		})
	})
	ws.removeSalesInbox(inboxID)
	w.WriteHeader(http.StatusOK)
}

// saveResellerBotWebhookFields persists only the webhook fields
// reconcileResellerBot owns, onto the freshest row (round 14):
// the Telegram calls between load and save must not let a stale
// snapshot overwrite a concurrent edit, nor resurrect a delete.
func (ws *WebServer) saveResellerBotWebhookFields(r *database.Reseller) {
	var saved *database.Reseller
	err := ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
		fresh.BotWebhookSecret = r.BotWebhookSecret
		fresh.BotWebhookConnected = r.BotWebhookConnected
		fresh.BotWebhookURL = r.BotWebhookURL
		fresh.BotWebhookError = r.BotWebhookError
		if r.BotUsername != "" {
			fresh.BotUsername = r.BotUsername
		}
		fresh.UpdatedAt = time.Now().Unix()
		cp := *fresh
		saved = &cp
		return nil
	})
	if err == nil && saved != nil {
		*r = *saved
	}
}

// reconcileResellerBot (re)connects a reseller bot webhook after a
// token change, or disconnects it when cleared/disabled.
func (ws *WebServer) reconcileResellerBot(ctx context.Context, r *database.Reseller) {
	if r.BotToken == "" || !r.BotEnabled || !r.Enabled {
		// Disconnect for real: delete the webhook with the stored
		// token and rotate the secret so a leaked old secret (or a
		// webhook Telegram kept) can never authenticate again.
		if r.BotToken != "" {
			_ = ws.telegramCall(ctx, r.BotToken, "deleteWebhook",
				map[string]any{"drop_pending_updates": false}, nil)
		}
		r.BotWebhookSecret = sbRandomHex(16)
		r.BotWebhookConnected = false
		r.BotWebhookURL = ""
		r.UpdatedAt = time.Now().Unix()
		ws.saveResellerBotWebhookFields(r)
		return
	}
	origin := ws.salesPublicOrigin()
	if origin == "" {
		r.BotWebhookConnected = false
		r.BotWebhookError = "https_required"
		ws.saveResellerBotWebhookFields(r)
		return
	}
	webhookURL := origin + salesBotWebhookPath + "/" + r.ID
	var me struct {
		Username string `json:"username"`
	}
	if err := ws.telegramCall(ctx, r.BotToken, "getMe", nil, &me); err != nil {
		r.BotWebhookConnected = false
		r.BotWebhookError = "getMe failed"
		ws.saveResellerBotWebhookFields(r)
		return
	}
	if me.Username != "" {
		r.BotUsername = me.Username
	}
	// Fresh secret on every (re)connect: a token rotation therefore
	// always kills the previous secret. It is stored only after
	// Telegram accepts it, so a failed setWebhook keeps the old
	// working pair instead of stranding the bot.
	secret := sbRandomHex(16)
	payload := map[string]any{
		"url": webhookURL, "secret_token": secret,
		"allowed_updates": []string{"message", "callback_query"},
	}
	if err := ws.telegramCall(ctx, r.BotToken, "setWebhook", payload, nil); err != nil {
		r.BotWebhookConnected = false
		r.BotWebhookError = "setWebhook failed"
		ws.saveResellerBotWebhookFields(r)
		return
	}
	r.BotWebhookSecret = secret
	r.BotWebhookURL = webhookURL
	r.BotWebhookConnected = true
	r.BotWebhookError = ""
	r.UpdatedAt = time.Now().Unix()
	ws.saveResellerBotWebhookFields(r)
}

// --- panel sales (master bot only) -------------------------------------------

func (ws *WebServer) panelSellEnabled() bool {
	if ws.salesScope != "" {
		return false // a reseller bot never sells panels
	}
	mode := ws.loadPaygSettings().SellMode
	return mode == "both" || mode == "panel"
}

func (ws *WebServer) dnsSellEnabled() bool {
	if ws.salesScope != "" {
		return true
	}
	mode := ws.loadPaygSettings().SellMode
	return mode == "both" || mode == "dns"
}

func (ws *WebServer) resellerByTelegramID(tgID int64) *database.Reseller {
	resellers, _ := ws.db.ListResellers()
	for i := range resellers {
		if tgID != 0 && resellers[i].TelegramUserID == strconv.FormatInt(tgID, 10) {
			return &resellers[i]
		}
	}
	return nil
}

// panelTrialDays is the one resolution of the panel-trial
// duration (round 10): the shop setting with a floor of 1 day.
// Provisioning, the bot button label and the mini-app state
// (trial_days) all read the duration through here / this rule,
// so the label can never promise a different length than the
// trial actually granted.
func (rt *salesBotRuntime) panelTrialDays() int {
	// Round 84: explicit 0 disables the panel trial; only a
	// never-configured (nil) value keeps the legacy 1-day
	// default. A negative stored value reads as disabled,
	// never as a free default trial.
	if rt.shop().PanelTrialDays == nil {
		return 1
	}
	days := *rt.shop().PanelTrialDays
	if days <= 0 {
		return 0
	}
	// A stored config past the cap must not wrap the trial
	// expiry (round 13); clamp at the one resolution point so
	// the label and the granted trial stay identical.
	if days > service.MaxValidityDays {
		days = service.MaxValidityDays
	}
	return days
}

// panelTrialEnabled: the trial is offered only with a
// positive configured duration (0 = disabled, round 84).
func (rt *salesBotRuntime) panelTrialEnabled() bool {
	return rt.panelTrialDays() > 0
}

// panelTrialCap is the one resolution of the panel-trial user
// cap (shop setting, floor of 5 — the 1 day / 5 users trial).
func (rt *salesBotRuntime) panelTrialCap() int {
	maxUsers := rt.shop().PanelTrialCap
	if maxUsers < 1 {
		maxUsers = 5
	}
	if maxUsers > maxPanelMaxUsers {
		maxUsers = maxPanelMaxUsers
	}
	return maxUsers
}

// panelOfferLabel is the buyer-facing caps line, identical in the
// bot, the delivery card and (mirrored) the mini app:
// «مدت: X روز · سقف کاربر: Y کاربر/نامحدود». A zero duration is
// the balance-driven PAYG panel (no fixed end); a zero cap is
// unlimited users.
func panelOfferLabel(lang string, durationDays, maxUsers int) string {
	return panelOfferLabelMonths(lang, 0, durationDays, maxUsers)
}

// panelOfferLabelMonths is panelOfferLabel with calendar
// months (round 84): «۱ ماه + ۵ روز», never a flat day count
// for a monthly term.
func panelOfferLabelMonths(lang string, durationMonths, durationDays, maxUsers int) string {
	duration := shopText(lang, "بدون محدودیت زمان (تا وقتی موجودی هست)",
		"no fixed duration (while balance remains)")
	if durationMonths > 0 || durationDays > 0 {
		var parts []string
		if durationMonths > 0 {
			parts = append(parts, fmt.Sprintf(shopText(lang, "%d ماه", "%d month(s)"), durationMonths))
		}
		if durationDays > 0 {
			parts = append(parts, fmt.Sprintf(shopText(lang, "%d روز", "%d day(s)"), durationDays))
		}
		duration = strings.Join(parts, " + ")
	}
	capText := shopText(lang, "نامحدود", "unlimited")
	if maxUsers > 0 {
		capText = fmt.Sprintf(shopText(lang, "%d کاربر", "%d user(s)"), maxUsers)
	}
	return fmt.Sprintf(shopText(lang, "مدت: %s · سقف کاربر: %s",
		"Duration: %s · User cap: %s"), duration, capText)
}

// panelCurrentOfferLabel is panelOfferLabel for a panel the buyer
// already holds. Zero remaining days there is NOT the PAYG
// no-fixed-end shape when the fixed term already lapsed: an
// expired manual/trial/legacy panel says so and asks for renewal
// instead of promising «تا وقتی موجودی هست» (round 16). Only a
// PAYG panel (balance-driven) or a term-less legacy panel keeps
// the no-fixed-duration wording.
func panelCurrentOfferLabel(lang, mode string, remainDays, capUsers int, expired bool) string {
	if expired && remainDays <= 0 && mode != database.BillingPayg {
		capText := shopText(lang, "نامحدود", "unlimited")
		if capUsers > 0 {
			capText = fmt.Sprintf(shopText(lang, "%d کاربر", "%d user(s)"), capUsers)
		}
		return fmt.Sprintf(shopText(lang,
			"مدت: منقضی شده (نیاز به تمدید) · سقف کاربر: %s",
			"Duration: expired (renewal needed) · User cap: %s"), capText)
	}
	return panelOfferLabel(lang, remainDays, capUsers)
}

// panelTermState resolves a held panel's remaining whole days and
// whether its fixed term already lapsed: trial end for trial,
// the offer end otherwise, the legacy expiry as fallback.
func panelTermState(reseller *database.Reseller, wallet *database.ResellerWallet, now int64) (remainDays int, expired bool) {
	mode := database.BillingLegacy
	var end int64
	if wallet != nil {
		mode = wallet.BillingMode
		if mode == database.BillingTrial {
			end = wallet.TrialEndsAt
		}
	}
	if end == 0 {
		end = reseller.PanelOfferExpiresAt
	}
	if end == 0 && mode == database.BillingLegacy {
		end = reseller.ExpiresAt
	}
	if end > now {
		return int((end - now + 86399) / 86400), false
	}
	return 0, end > 0
}

// panelModeLabel is the buyer-facing model name: «دستی» in
// Persian, "Manual" in English; the other model is always
// "Pay as you go".
func panelModeLabel(lang, mode string) string {
	switch mode {
	case database.BillingManual:
		return shopText(lang, "دستی", "Manual")
	case database.BillingTrial:
		return shopText(lang, "تست", "Trial")
	case database.BillingLegacy:
		return shopText(lang, "قدیمی", "Legacy")
	default:
		return "Pay as you go"
	}
}

// panelTrafficLabel renders a traffic cap in GB (0 = unlimited).
func panelTrafficLabel(lang string, capGB float64) string {
	if capGB <= 0 {
		return shopText(lang, "نامحدود", "unlimited")
	}
	return fmt.Sprintf(shopText(lang, "%s گیگ", "%s GB"),
		strconv.FormatFloat(capGB, 'f', -1, 64))
}

// panelProductLabel is the full buyer-facing product line, shown
// before purchase in the bot and (mirrored) the mini app: model,
// duration, user cap, and for manual also the traffic cap and
// fixed price; for PAYG the minimum starting balance.
func panelProductLabel(lang string, p panelProduct, settings paygSettings) string {
	name := strings.TrimSpace(p.Name)
	prefix := panelModeLabel(lang, p.BillingMode)
	if name != "" {
		prefix = name + " (" + prefix + ")"
	}
	line := prefix + " · " + panelOfferLabelMonths(lang, p.DurationMonths, p.DurationDays, p.MaxUsers)
	if p.BillingMode == database.BillingManual {
		line += shopText(lang, " · سقف حجم: ", " · Traffic cap: ") +
			panelTrafficLabel(lang, p.TrafficCapGB)
		line += shopText(lang, " · قیمت: ", " · Price: ") + sbFormatPrice(panelProductEffectivePrice(p), lang)
		if p.PricePerUserMonth > 0 {
			line += fmt.Sprintf(shopText(lang, " (%s به‌ازای هر کاربر در ماه)",
				" (%s per user per month)"), sbFormatPrice(p.PricePerUserMonth, lang))
		}
	} else {
		line += shopText(lang, " · حداقل موجودی شروع: ", " · Minimum starting balance: ") +
			sbFormatPrice(settings.PanelMinBalance, lang)
	}
	return line
}

// orderPanelMode resolves a panel order's model; legacy
// snapshot orders (no mode recorded) are PAYG.
func orderPanelMode(order *salesBotOrder) string {
	if order != nil && order.PanelBillingMode == database.BillingManual {
		return database.BillingManual
	}
	return database.BillingPayg
}

// refreshPanelServing pushes a panel term/cap/balance change to
// every gateway and the local DNS index at once (round 19),
// exactly like the admin reseller edit. The bot renewal paths
// relied on the suspension flip to bump; a renewal that flipped
// nothing (term extended while unsuspended, balance topped up
// while the flag was already clear) left external nodes serving
// the stale config for up to the 24h heartbeat cycle.
func (ws *WebServer) refreshPanelServing(now int64) error {
	if err := ws.bumpAllGatewayConfigsErr(now); err != nil {
		return err
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
}

// applyPanelOffer lands a purchased panel product's caps on
// the reseller — the same panel is renewed, never a new one:
// MaxUsers becomes the product cap (enforced in both models)
// and the duration extends PanelOfferExpiresAt from max(now,
// current future end) — a renewal before expiry continues from
// the current end, an expired panel restarts from now, and a
// zero-duration PAYG offer clears the fixed end. Users above a
// lowered cap are kept; new creates block until under the cap
// (checkResellerClientCaps).
//
// Manual («دستی») renewal volume: the accumulator resets and
// unconsumed volume carries over — the effective traffic cap
// becomes remaining + the new product's cap (an exhausted or
// unlimited old cap contributes no remaining), so renewing
// early loses neither time nor volume, and renewing after
// exhaustion grants exactly the new product's volume.
//
// Idempotent per order: a settle retry with the same order id
// extends neither duration nor volume twice (PanelOfferOrderID
// on the reseller, ManualOrderID on the wallet). Legacy orders
// without a snapshot leave caps untouched. Caller holds
// salesBotMu; the cap lock serialises against client creates
// and admin edits (lock order cap -> paygMu).
func (ws *WebServer) applyPanelOffer(resellerID string, order *salesBotOrder, now int64) (*database.Reseller, error) {
	if order == nil || !order.PanelOfferSnapshot {
		return ws.db.GetReseller(resellerID)
	}
	unlock := lockResellerCaps(resellerID)
	defer unlock()
	mode := orderPanelMode(order)
	before, err := ws.db.GetReseller(resellerID)
	if err != nil || before == nil {
		return nil, fmt.Errorf("panel not found")
	}
	alreadyApplied := before.PanelOfferOrderID == order.ID
	// Round 16: re-check Enabled INSIDE the cap lock, on the
	// fresh row. The provision snapshot check raced a disable
	// landing before this lock: a manual renewal then extended
	// a just-disabled panel and flipped it unsuspended. An
	// already-applied offer may still complete its wallet step
	// (no new term/volume is granted by the retry).
	if !before.Enabled && !alreadyApplied {
		return nil, fmt.Errorf("panel is disabled")
	}
	applyCaps := func(fresh *database.Reseller, effectiveTrafficCap int64) {
		fresh.MaxUsers = order.PanelMaxUsers
		fresh.UserCapEnforced = true
		if order.PanelDurationDays > 0 || order.PanelDurationMonths > 0 {
			base := now
			if fresh.PanelOfferExpiresAt > base {
				base = fresh.PanelOfferExpiresAt
			}
			fresh.PanelOfferExpiresAt = panelTermEnd(base, order.PanelDurationMonths, order.PanelDurationDays)
		} else {
			fresh.PanelOfferExpiresAt = 0
		}
		if mode == database.BillingManual {
			fresh.TrafficCapBytes = effectiveTrafficCap
			fresh.ExpiresAt = 0
		}
		fresh.PanelOfferOrderID = order.ID
		fresh.UpdatedAt = now
	}
	var saved *database.Reseller
	if mode == database.BillingManual && !alreadyApplied {
		// Round 19: the manual-term start is ONE transaction —
		// wallet fold/carry/reset/baseline and the reseller
		// caps/expiry land together or not at all. The old flow
		// saved the wallet first (beginManualTerm) and the caps
		// second, so a failure between them left a fresh,
		// unsuspended term under the old expired caps. Totals are
		// read under paygMu before the transaction (a bolt View
		// inside the write tx would deadlock); the cap lock held
		// by the caller keeps the client set stable meanwhile.
		paygMu.Lock()
		totals, terr := ws.manualTrafficTotals(resellerID)
		if terr != nil {
			paygMu.Unlock()
			return nil, terr
		}
		err = ws.db.MutateResellerAndWallet(resellerID, func(fresh *database.Reseller, wallet *database.ResellerWallet) error {
			if fresh.PanelOfferOrderID == order.ID {
				cp := *fresh
				saved = &cp
				return nil // already applied by an earlier settle attempt
			}
			if !fresh.Enabled {
				return fmt.Errorf("panel is disabled")
			}
			var carry int64
			if wallet.BillingMode == database.BillingManual &&
				wallet.ManualOrderID == order.ID && order.ID != "" {
				// Legacy partial state: the wallet reset landed
				// under the old two-save flow; reuse its carry
				// instead of resetting the accumulator twice.
				carry = wallet.ManualCarryBytes
			} else {
				carry = applyManualTermWallet(wallet, totals, fresh.TrafficCapBytes, order.ID, now, 0)
			}
			newCap := trafficGBToBytes(order.PanelTrafficCapGB)
			effectiveTrafficCap := newCap
			if newCap > 0 && carry > 0 {
				effectiveTrafficCap = saturatingAddInt64(carry, newCap)
			}
			applyCaps(fresh, effectiveTrafficCap)
			cp := *fresh
			saved = &cp
			return nil
		})
		paygMu.Unlock()
		if err != nil {
			return nil, err
		}
	} else {
		if _, err := ws.billResellerWallet(resellerID, now); err != nil {
			return nil, err
		}
		err = ws.db.MutateReseller(resellerID, func(fresh *database.Reseller) error {
			if fresh.PanelOfferOrderID == order.ID {
				cp := *fresh
				saved = &cp
				return nil // already applied by an earlier settle attempt
			}
			applyCaps(fresh, fresh.TrafficCapBytes)
			cp := *fresh
			saved = &cp
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if mode == database.BillingManual {
		if alreadyApplied {
			// The cap save landed on an earlier attempt but the
			// wallet step may not have: beginManualTerm is
			// idempotent per order, so completing it here never
			// resets the accumulator twice.
			if _, err := ws.beginManualTerm(resellerID, order.ID, before.TrafficCapBytes, now, 0); err != nil {
				return nil, err
			}
		}
		// Flip suspension under the renewed term/cap at once.
		if _, err := ws.billResellerWallet(resellerID, now); err != nil {
			return nil, err
		}
		if fresh, err := ws.db.GetReseller(resellerID); err == nil && fresh != nil {
			saved = fresh
		}
	}
	// Round 19: bump + reload like the admin edit, whether or
	// not the suspension flag flipped (see refreshPanelServing).
	// A bump failure fails the settle; the retry is idempotent
	// per order and re-bumps.
	if err := ws.refreshPanelServing(now); err != nil {
		return nil, err
	}
	return saved, nil
}

// panelTrialLabel is the buyer-facing trial button label with
// the real configured duration (was hardcoded to 1 day).
func (rt *salesBotRuntime) panelTrialLabel(lang string) string {
	days := rt.panelTrialDays()
	if lang == "fa" {
		return fmt.Sprintf("🧪 تست پنل (%d روز)", days)
	}
	if days == 1 {
		return "🧪 Panel trial (1 day)"
	}
	return fmt.Sprintf("🧪 Panel trial (%d days)", days)
}

// creditEnabledPanelWallet credits a panel wallet only if the
// panel is STILL enabled at credit time, serialised against the
// disable path (round 15 TOCTOU): updateReseller flips Enabled
// under the tenant's cap lock, so the Enabled re-check, the
// credit and the trial conversion all run under that same lock
// (lock order salesBotMu -> cap -> paygMu, as everywhere). The
// old settle checked Enabled on a snapshot, then credited
// unlocked — a disable landing between the two still received
// the buyer's money into a dead panel. On refusal nothing is
// credited and the caller leaves the order pending for the admin
// (re-enable + approve, or reject = refund), exactly like the
// round-14 disabled-callback path. The webhook event emits after
// the cap lock is released.
func (ws *WebServer) creditEnabledPanelWallet(resellerID string, amount int64, kind, orderID string, now int64, detail string, convertTrial bool) (*database.Reseller, error) {
	return ws.creditEnabledPanelWalletOpts(resellerID, amount, kind, orderID, now, detail, convertTrial, false)
}

// creditEnabledPanelWalletOpts additionally converts a manual
// panel to PAYG inside the same cap-lock section as the credit
// (round 16): the old flow converted first and credited second,
// so a credit failure left a free conversion (traffic cap
// lifted, wallet model) behind a still-pending, refundable
// order. Now a failed credit rolls the conversion back — mode,
// traffic cap and suspension return to the manual state —
// before the error surfaces.
func (ws *WebServer) creditEnabledPanelWalletOpts(resellerID string, amount int64, kind, orderID string, now int64, detail string, convertTrial, convertManual bool) (*database.Reseller, error) {
	unlock := lockResellerCaps(resellerID)
	fresh, err := ws.db.GetReseller(resellerID)
	if err != nil || fresh == nil {
		unlock()
		return nil, fmt.Errorf("panel not found")
	}
	if !fresh.Enabled {
		unlock()
		return nil, fmt.Errorf("panel is disabled")
	}
	convertedManual := false
	oldTrafficCap := fresh.TrafficCapBytes
	if convertManual {
		if wallet, werr := ws.db.GetResellerWallet(resellerID); werr == nil &&
			wallet != nil && wallet.BillingMode == database.BillingManual {
			if err := ws.convertManualPanelToPaygLocked(resellerID, now); err != nil {
				unlock()
				return nil, err
			}
			convertedManual = true
		}
	}
	_, _, event, err := ws.creditResellerWalletPending(fresh.ID, amount, kind, orderID, now, detail)
	if err != nil && convertedManual {
		// Roll the conversion back: the buyer did not pay for a
		// model change that never completed.
		if rerr := ws.rollbackManualConversion(resellerID, oldTrafficCap, now); rerr != nil {
			err = fmt.Errorf("%v (manual conversion rollback also failed: %v)", err, rerr)
		}
	}
	if err == nil && convertTrial {
		err = ws.convertTrialPanelToPayg(fresh, now)
	}
	unlock()
	if event != nil {
		ws.emitPublicEvent(event.event, event.data)
	}
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

// rollbackManualConversion undoes convertManualPanelToPaygLocked
// after a failed credit. Caller holds the cap lock. The manual
// accumulator/seen map were never touched by the conversion, so
// restoring mode + cap + a suspension re-sync is exact.
func (ws *WebServer) rollbackManualConversion(resellerID string, oldTrafficCap, now int64) error {
	if err := ws.setWalletBillingMode(resellerID, database.BillingManual, now, 0,
		func(w *database.ResellerWallet) {
			w.TrialEndsAt = 0
			w.Suspended = false
		}); err != nil {
		return err
	}
	if err := ws.db.MutateReseller(resellerID, func(r *database.Reseller) error {
		r.TrafficCapBytes = oldTrafficCap
		r.UpdatedAt = now
		return nil
	}); err != nil {
		return err
	}
	_, err := ws.billResellerWallet(resellerID, now)
	return err
}

// convertManualPanelToPayg converts a manual panel buying a
// PAYG product: the traffic cap lifts and the wallet model
// takes over (the purchase amount then credits the wallet).
// Refuses a disabled panel before mutating anything.
func (ws *WebServer) convertManualPanelToPayg(reseller *database.Reseller, now int64) error {
	wallet, err := ws.db.GetResellerWallet(reseller.ID)
	if err != nil || wallet == nil || wallet.BillingMode != database.BillingManual {
		return nil
	}
	unlock := lockResellerCaps(reseller.ID)
	defer unlock()
	return ws.convertManualPanelToPaygLocked(reseller.ID, now)
}

// convertManualPanelToPaygLocked is convertManualPanelToPayg
// with the cap lock already held.
func (ws *WebServer) convertManualPanelToPaygLocked(resellerID string, now int64) error {
	fresh, err := ws.db.GetReseller(resellerID)
	if err != nil || fresh == nil {
		return fmt.Errorf("panel not found")
	}
	if !fresh.Enabled {
		return fmt.Errorf("panel is disabled")
	}
	if err := ws.setWalletBillingMode(resellerID, database.BillingPayg, now, 0,
		func(w *database.ResellerWallet) {
			w.TrialEndsAt = 0
			w.Suspended = w.BalanceMicro <= 0
		}); err != nil {
		return err
	}
	return ws.db.MutateReseller(resellerID, func(r *database.Reseller) error {
		r.TrafficCapBytes = 0
		r.UpdatedAt = now
		return nil
	})
}

// resolvePanelOrderTarget finds the panel a panel order must
// settle into (round 16). The order snapshots the buyer's panel
// id at creation (PlanID); settle used to ignore it and look the
// panel up by Telegram id alone, so deleting the panel mid-order
// silently created a FRESH panel on approval, and moving the
// Telegram id to another panel renewed THAT panel with the
// buyer's money. Now: a snapshotted panel must still exist and
// still carry the buyer's Telegram id, or settle refuses (the
// order stays pending for the admin: restore/reassign + approve,
// or reject = refund). With no snapshot (no panel at creation),
// a panel that appeared meanwhile is adopted only when it was
// created after the order (the buyer's own trial, or an admin
// panel made for them) — a pre-existing panel whose Telegram id
// was pointed at the buyer mid-order is a different panel and
// is refused. A nil result with nil error means: create fresh.
func (ws *WebServer) resolvePanelOrderTarget(order *salesBotOrder) (*database.Reseller, error) {
	if order.WebResellerID != "" {
		// Web-panel charge (round 34): the session reseller is
		// the target; no Telegram identity is involved.
		target, err := ws.db.GetReseller(order.WebResellerID)
		if err != nil || target == nil {
			return nil, fmt.Errorf("panel not found: the panel this order was placed for no longer exists")
		}
		if order.PlanID != "" && order.PlanID != target.ID {
			return nil, fmt.Errorf("panel moved: order target mismatch")
		}
		return target, nil
	}
	if order.PlanID != "" {
		target, err := ws.db.GetReseller(order.PlanID)
		if err != nil || target == nil {
			return nil, fmt.Errorf("panel not found: the panel this order was placed for no longer exists")
		}
		if target.TelegramUserID != strconv.FormatInt(order.TelegramUserID, 10) {
			return nil, fmt.Errorf("panel moved: the panel this order was placed for no longer belongs to the buyer")
		}
		return target, nil
	}
	existing := ws.resellerByTelegramID(order.TelegramUserID)
	if existing == nil {
		return nil, nil
	}
	if order.CreatedAt > 0 && existing.CreatedAt < order.CreatedAt {
		return nil, fmt.Errorf("panel moved: a different panel was assigned to the buyer after this order was placed")
	}
	return existing, nil
}

// panelCreditAmount is the balance a panel purchase credits:
// exactly what was paid (round 80, host parity). A discount or
// campaign lowers the price, never mints the difference as
// wallet balance.
func panelCreditAmount(order *salesBotOrder) int64 {
	return order.Price
}

// provisionPanel creates (or returns) the buyer's panel, in
// whichever model the purchased product names. A repeat
// purchase renews/converts the SAME panel, never a second one.
func (rt *salesBotRuntime) provisionPanel(order *salesBotOrder, trial bool) (*database.Reseller, string, error) {
	ws := rt.ws
	if ws.salesScope != "" {
		return nil, "", fmt.Errorf("panel sale is master-only")
	}
	existing, err := ws.resolvePanelOrderTarget(order)
	if err != nil {
		return nil, "", err
	}
	if existing != nil {
		// Pin the target on the order so every retry resolves
		// the exact same panel.
		order.PlanID = existing.ID
		// Never approve money into a disabled panel (round 13),
		// re-checked under the cap lock at credit/apply time so
		// a disable mid-payment cannot slip through (rounds
		// 15/16).
		if order.Kind == "panel" {
			if !existing.Enabled {
				return nil, "", fmt.Errorf("panel is disabled")
			}
			if orderPanelMode(order) == database.BillingManual {
				// Manual renewal/conversion: no wallet credit —
				// the fixed price bought term + caps, applied
				// to this same panel. Round 16: the offer lands
				// BEFORE trial caps lift, so a failed apply
				// cannot leave a free cap-lift behind a pending,
				// refundable order.
				applied, err := ws.applyPanelOffer(existing.ID, order, rt.now)
				if err != nil {
					return nil, "", err
				}
				if applied != nil {
					existing = applied
				}
				if err := ws.liftTrialCaps(existing, rt.now); err != nil {
					return nil, "", err
				}
				if _, err := ws.billResellerWallet(existing.ID, rt.now); err != nil {
					return nil, "", err
				}
			} else {
				// Round 16: money first, model conversion with
				// it (rolled back on credit failure), offer
				// caps next, trial conversion last — no step
				// grants a free conversion/cap-lift when a
				// later step fails and the order is refunded.
				if order.Price > 0 {
					fresh, err := ws.creditEnabledPanelWalletOpts(existing.ID, panelCreditAmount(order),
						"panel_purchase", order.ID, rt.now, "شارژ پنل", false, true)
					if err != nil {
						return nil, "", err
					}
					existing = fresh
				}
				if applied, err := ws.applyPanelOffer(existing.ID, order, rt.now); err != nil {
					return nil, "", err
				} else if applied != nil {
					existing = applied
				}
				if err := ws.convertManualPanelToPayg(existing, rt.now); err != nil {
					return nil, "", err
				}
				if err := ws.convertTrialPanelToPayg(existing, rt.now); err != nil {
					return nil, "", err
				}
			}
		}
		// No password is known for an existing panel; delivery text
		// tells the buyer how to reset it instead of pretending.
		return existing, "", nil
	}
	settings := ws.loadPaygSettings()
	if settings.PanelSalesCap > 0 {
		resellers, _ := ws.db.ListResellers()
		if len(resellers) >= settings.PanelSalesCap {
			return nil, "", fmt.Errorf("panel sales cap reached")
		}
	}
	username := "rs-" + sbRandomHex(4)
	password := sbRandomHex(12) // round 69: 96-bit, host parity
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().Unix()
	reseller := &database.Reseller{
		ID: sbRandomHex(8), Username: username, PasswordHash: hash,
		Name: username, Enabled: true,
		NodeMode:       database.NormalizeNodeMode(settings.PanelDefaultNodeMode),
		TelegramUserID: strconv.FormatInt(order.TelegramUserID, 10),
		CreatedAt:      now, UpdatedAt: now,
	}
	if reseller.NodeMode == database.NodeModeMaster {
		nodes, _ := ws.db.ListLogicalNodes("")
		for _, n := range nodes {
			if n.Enabled {
				if gw, err := ws.db.GetGateway(n.GatewayID); err == nil && gw.OwnerResellerID == "" && gw.ApprovalStatus == database.GatewayApproved && gw.Enabled {
					reseller.AllowedNodeIDs = append(reseller.AllowedNodeIDs, n.ID)
				}
			}
		}
	}
	wallet := &database.ResellerWallet{ResellerID: reseller.ID, CreatedAt: now, UpdatedAt: now}
	if trial {
		days := rt.panelTrialDays()
		wallet.BillingMode = database.BillingTrial
		wallet.TrialEndsAt = now + int64(days)*24*3600
		// Trial caps ride the first save: a second save whose error
		// was swallowed used to leave an uncapped trial panel.
		reseller.MaxUsers = rt.panelTrialCap()
		reseller.ExpiresAt = wallet.TrialEndsAt
	} else if orderPanelMode(order) == database.BillingManual {
		wallet.BillingMode = database.BillingManual
		wallet.LastBilledAt = now
		wallet.ManualOrderID = order.ID
		// The manual product's fixed term + caps ride the first
		// save: duration end, user cap and traffic cap.
		reseller.MaxUsers = order.PanelMaxUsers
		reseller.UserCapEnforced = true
		reseller.TrafficCapBytes = trafficGBToBytes(order.PanelTrafficCapGB)
		reseller.PanelOfferOrderID = order.ID
		if order.PanelDurationDays > 0 || order.PanelDurationMonths > 0 {
			reseller.PanelOfferExpiresAt = panelTermEnd(now, order.PanelDurationMonths, order.PanelDurationDays)
		}
	} else {
		wallet.BillingMode = database.BillingPayg
		wallet.LastBilledAt = now
		// The purchased product's caps ride the first save too:
		// duration end + user cap (enforced for PAYG).
		if order.PanelOfferSnapshot {
			reseller.MaxUsers = order.PanelMaxUsers
			reseller.UserCapEnforced = true
			reseller.PanelOfferOrderID = order.ID
			if order.PanelDurationDays > 0 || order.PanelDurationMonths > 0 {
				reseller.PanelOfferExpiresAt = panelTermEnd(now, order.PanelDurationMonths, order.PanelDurationDays)
			}
		}
	}
	// Round 16: Telegram id uniqueness check + save are one
	// section — an admin panel created for this buyer between
	// the target resolution and here must not become a second
	// panel carrying the same id.
	telegramUserIDMu.Lock()
	if err := ws.checkTelegramUserIDFree(reseller.TelegramUserID, reseller.ID); err != nil {
		telegramUserIDMu.Unlock()
		return nil, "", err
	}
	if err := ws.db.SaveReseller(*reseller); err != nil {
		telegramUserIDMu.Unlock()
		return nil, "", err
	}
	telegramUserIDMu.Unlock()
	// Pin the created panel on the order (round 16): a retry
	// resolves this exact panel, never a Telegram-id lookalike.
	order.PlanID = reseller.ID
	if err := ws.db.SaveResellerWalletIfResellerExists(*wallet); err != nil {
		// The reseller row (and its password hash) already exists.
		// Reset the password to a fresh known value and hand that
		// back with the error path's retry: the next provision
		// attempt finds the existing panel, so without this the
		// buyer would own a panel whose password nobody knows.
		if hash2, herr := crypto.HashPassword(password); herr == nil {
			reseller.PasswordHash = hash2
			_ = ws.db.UpdateResellerIfExists(*reseller)
		}
		return nil, "", err
	}
	if order.Kind == "panel" && panelCreditAmount(order) > 0 &&
		orderPanelMode(order) != database.BillingManual {
		if _, err := ws.creditEnabledPanelWallet(reseller.ID, panelCreditAmount(order), "panel_purchase", order.ID, rt.now, "موجودی اولیه پنل", false); err != nil {
			// Panel exists but is unfunded; keep the password
			// recoverable by resetting it to the value this
			// attempt generated, and surface the error so the
			// order stays pending for an admin retry. Delivery
			// for an existing panel explains password reset.
			if hash2, herr := crypto.HashPassword(password); herr == nil {
				reseller.PasswordHash = hash2
				_ = ws.db.UpdateResellerIfExists(*reseller)
			}
			return nil, "", err
		}
	}
	ws.emitPublicEvent("reseller.created", map[string]any{
		"id": reseller.ID, "username": reseller.Username, "name": reseller.Name,
	})
	return reseller, password, nil
}

func (rt *salesBotRuntime) panelDeliveryText(lang string, reseller *database.Reseller, password string) string {
	ws := rt.ws
	settings := ws.loadPaygSettings()
	wallet, _ := ws.db.GetResellerWallet(reseller.ID)
	balance := int64(0)
	if wallet != nil {
		balance = wallet.BalanceMicro / paygMicro
	}
	lines := []string{
		shopText(lang, "🖥 <b>پنل شما آماده است</b>", "🖥 <b>Your panel is ready</b>"), "",
	}
	if origin := ws.salesPublicOrigin(); origin != "" || ws.resellerLoginDomain() != "" {
		// Never hand out the master admin path: resellers sign in
		// on the neutral reseller surface, on the configured
		// login domain when one is set (round 34).
		lines = append(lines, shopText(lang, "آدرس ورود:", "Login address:"),
			"<code>"+sbEsc(ws.resellerLoginURL(origin))+"</code>")
	}
	lines = append(lines,
		fmt.Sprintf("%s: <code>%s</code>", shopText(lang, "نام کاربری", "Username"), sbEsc(reseller.Username)))
	if password != "" {
		lines = append(lines,
			fmt.Sprintf("%s: <code>%s</code>", shopText(lang, "رمز عبور", "Password"), sbEsc(password)),
			shopText(lang, "رمز را همین حالا ذخیره کنید؛ دوباره نشان داده نمی‌شود.",
				"Save the password now; it will not be shown again."))
	} else {
		lines = append(lines, shopText(lang,
			"اگر رمز پنل را ندارید، از پشتیبانی همین ربات درخواست ریست رمز کنید.",
			"If you do not have the panel password, ask this bot's support to reset it."))
	}
	// The caps the buyer now holds, on the delivery card itself.
	capUsers := 0
	if reseller.UserCapEnforced || (wallet != nil && wallet.BillingMode != database.BillingPayg) {
		capUsers = reseller.MaxUsers
	}
	mode := database.BillingLegacy
	if wallet != nil {
		mode = wallet.BillingMode
	}
	remainDays, termExpired := panelTermState(reseller, wallet, rt.now)
	lines = append(lines, "",
		shopText(lang, "نوع پنل: ", "Panel type: ")+"<b>"+panelModeLabel(lang, mode)+"</b>")
	capsLine := shopText(lang, "سقف‌های پنل شما: ", "Your panel caps: ") +
		panelCurrentOfferLabel(lang, mode, remainDays, capUsers, termExpired)
	if mode == database.BillingManual {
		capGB := float64(reseller.TrafficCapBytes) / (1024 * 1024 * 1024)
		usedGB := float64(0)
		if wallet != nil {
			usedGB = float64(wallet.ManualTrafficUsedBytes) / (1024 * 1024 * 1024)
		}
		capsLine += shopText(lang, " · سقف حجم: ", " · Traffic cap: ") +
			panelTrafficLabel(lang, capGB) +
			fmt.Sprintf(shopText(lang, " (مصرف‌شده: %s گیگ)", " (used: %s GB)"),
				strconv.FormatFloat(usedGB, 'f', -1, 64))
		lines = append(lines, capsLine,
			shopText(lang,
				"بعد از تمام‌شدن مدت یا حجم، پنل و کاربرانش موقت غیرفعال می‌شوند و با تمدید از همین ربات برمی‌گردند؛ داده‌ای پاک نمی‌شود.",
				"When the term or traffic runs out, the panel and its users pause and return on renewal from this bot; no data is deleted."))
	} else if mode != database.BillingPayg {
		// Trial/legacy owner: fixed-term caps only — never the
		// PAYG balance/hourly card (round 16).
		lines = append(lines, capsLine,
			shopText(lang,
				"بعد از تمام‌شدن مدت، پنل موقت غیرفعال می‌شود و با خرید محصول از همین ربات برمی‌گردد؛ داده‌ای پاک نمی‌شود.",
				"When the term runs out, the panel pauses and returns on buying a product from this bot; no data is deleted."))
	} else {
		lines = append(lines,
			fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "موجودی پنل", "Panel balance"), sbFormatPrice(balance, lang)),
			capsLine,
			fmt.Sprintf(shopText(lang,
				"هزینه پنل ساعتی از موجودی کم می‌شود: هزینه ثابت %d تومان + هر کاربر فعال %d تومان. حداقل شارژ %s است.",
				"Panel cost is deducted hourly from the balance: fixed %d Toman + %d Toman per active user. Minimum charge is %s."),
				settings.FixedHourly, settings.UserHourly, sbFormatPrice(settings.MinCharge, lang)),
			shopText(lang, "برای شارژ پنل از همین ربات «شارژ پنل» را بزنید.",
				"Use “Charge panel” in this bot to top it up."))
	}
	return strings.Join(lines, "\n")
}

// convertTrialPanelToPayg converts a trial panel to PAYG after a
// paid panel order settles (round 13 product rule, documented
// here as the one place it is decided):
//
//   - A DISABLED panel is never silently re-enabled by money:
//     createPanelOrder refuses the order before any money moves
//     (panel_disabled), and settle refuses again if the panel was
//     disabled while payment was in flight — the order stays
//     pending for the admin (re-enable + approve, or reject =
//     refund), it is never approved into a dead panel.
//   - A TRIAL panel that pays converts to PAYG immediately: the
//     trial caps (user cap, trial expiry) lift — a panel purchase
//     then applies the offer's own duration/user cap — billing starts
//     at conversion (the trial period is never back-billed), and
//     the paid balance is what keeps it serving. Keeping the
//     trial after payment left a paid panel capped and expiring
//     like a free one.
//   - Admin goodwill credits (panel API / public API wallet
//     charge) do NOT convert: only a buyer-paid panel order does.
//
// Idempotent: a retry after a partial settle finds PAYG already
// and does nothing; the credit itself is order-idempotent.
// liftTrialCaps removes the trial's own caps (trial expiry,
// trial user cap) from the reseller row before a purchased
// product's caps land, whichever model was bought. An
// admin-enforced cap is the admin's and survives. No-op when
// the panel is not on trial.
func (ws *WebServer) liftTrialCaps(reseller *database.Reseller, now int64) error {
	wallet, err := ws.db.GetResellerWallet(reseller.ID)
	if err != nil {
		if errors.Is(err, database.ErrWalletNotFound) {
			return nil
		}
		return err
	}
	if wallet.BillingMode != database.BillingTrial {
		return nil
	}
	trialEnds := wallet.TrialEndsAt
	if err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
		if trialEnds > 0 && fresh.ExpiresAt == trialEnds {
			fresh.ExpiresAt = 0
		}
		if !fresh.UserCapEnforced {
			fresh.MaxUsers = 0
		}
		fresh.UpdatedAt = now
		return nil
	}); err != nil {
		return err
	}
	if trialEnds > 0 && reseller.ExpiresAt == trialEnds {
		reseller.ExpiresAt = 0
	}
	if !reseller.UserCapEnforced {
		reseller.MaxUsers = 0
	}
	reseller.UpdatedAt = now
	return nil
}

func (ws *WebServer) convertTrialPanelToPayg(reseller *database.Reseller, now int64) error {
	wallet, err := ws.db.GetResellerWallet(reseller.ID)
	if err != nil {
		if errors.Is(err, database.ErrWalletNotFound) {
			return nil // no wallet row: nothing trial-shaped to convert
		}
		return err
	}
	if wallet.BillingMode != database.BillingTrial {
		return nil
	}
	// The trial caps on the reseller row were the trial's, not an
	// admin cap (see liftTrialCaps): a product purchase then
	// lands its own cap via applyPanelOffer, a plain wallet
	// charge leaves the converted PAYG panel uncapped until a
	// renewal purchase.
	if err := ws.liftTrialCaps(reseller, now); err != nil {
		return err
	}
	return ws.setWalletBillingMode(reseller.ID, database.BillingPayg, now, 0,
		func(w *database.ResellerWallet) {
			w.TrialEndsAt = 0
			w.Suspended = w.BalanceMicro <= 0
		})
}

// panelOrderPartiallySettled reports whether part of a panel
// order's settle already landed on the target panel (round 16):
// offer caps applied, a manual term begun, or the wallet credit
// recorded. Rejecting such an order would refund the buyer AND
// leave the extension/credit in place, so rejection is refused
// and the admin approves again to finish idempotently — the
// same rule as a provisioning DNS order.
func (ws *WebServer) panelOrderPartiallySettled(order *salesBotOrder) bool {
	if order == nil || !isPanelOrderKind(order.Kind) || order.Price <= 0 {
		return false
	}
	targetID := order.PlanID
	if targetID == "" {
		targetID = order.PanelClientID
	}
	var target *database.Reseller
	if targetID != "" {
		target, _ = ws.db.GetReseller(targetID)
	}
	if target == nil {
		target = ws.resellerByTelegramID(order.TelegramUserID)
	}
	if target == nil {
		return false
	}
	if target.PanelOfferOrderID == order.ID {
		return true
	}
	if wallet, err := ws.db.GetResellerWallet(target.ID); err == nil &&
		wallet != nil && wallet.ManualOrderID == order.ID {
		return true
	}
	for _, kind := range []string{"panel_purchase", "panel_wallet"} {
		if seen, err := ws.walletTxSeen(target.ID, order.ID, kind); err == nil && seen {
			return true
		}
	}
	return false
}

// settlePanelOrder finishes panel / panel_wallet / panel_trial.
func (rt *salesBotRuntime) settlePanelOrder(order *salesBotOrder) error {
	ws := rt.ws
	if ws.salesScope != "" {
		return fmt.Errorf("panel sale is master-only")
	}
	lang := rt.langOf(order.TelegramUserID)
	switch order.Kind {
	case "panel_wallet":
		// Round 16: the snapshotted panel is authoritative — a
		// deleted/moved panel refuses instead of crediting
		// whichever panel now carries the Telegram id.
		reseller, err := ws.resolvePanelOrderTarget(order)
		if err != nil {
			return err
		}
		if reseller == nil {
			return fmt.Errorf("panel not found")
		}
		order.PlanID = reseller.ID
		// Disabled while payment was in flight: never approve
		// money into a dead panel (round 13), with the Enabled
		// check serialised against the disable itself under the
		// cap lock (round 15). The order stays pending for the
		// admin; rejection refunds the buyer.
		fresh, err := ws.creditEnabledPanelWallet(reseller.ID, order.Price,
			"panel_wallet", order.ID, rt.now, "شارژ پنل", true)
		if err != nil {
			return err
		}
		reseller = fresh
		// Round 19: a top-up that flipped no suspension flag
		// still changes service-active on external nodes; bump
		// + reload like the admin edit before approving. The
		// credit is order-idempotent, so a bump failure simply
		// retries the settle.
		if err := ws.refreshPanelServing(rt.now); err != nil {
			return err
		}
		order.Status = "approved"
		order.PanelClientID = reseller.ID
		order.UpdatedAt = rt.now
		rt.saveState()
		rt.markEffect("delivery_panel")
		if order.TelegramUserID != 0 {
			_ = rt.sendHTML(order.TelegramUserID, rt.panelDeliveryText(lang, reseller, ""),
				inlineKeyboard(sbMainRow(lang)))
		}
		return nil
	case "panel", "panel_trial":
		reseller, password, err := rt.provisionPanel(order, order.Kind == "panel_trial")
		if err != nil {
			return err
		}
		if order.Kind == "panel" && orderPanelMode(order) != database.BillingManual {
			// A paid PAYG order on an existing trial panel
			// converts it to PAYG (round 13; see
			// convertTrialPanelToPayg). A fresh panel is already
			// PAYG and this is a no-op. A manual order already
			// landed its model in provisionPanel.
			if err := ws.convertTrialPanelToPayg(reseller, rt.now); err != nil {
				return err
			}
		}
		// Round 19: conversions after applyPanelOffer (trial /
		// manual -> PAYG, cap lifts) change what nodes serve;
		// one final bump + reload covers the whole settle.
		if err := ws.refreshPanelServing(rt.now); err != nil {
			return err
		}
		order.Status = "approved"
		order.PanelClientID = reseller.ID
		order.UpdatedAt = rt.now
		rt.saveState()
		rt.markEffect("delivery_panel")
		_ = rt.sendHTML(order.TelegramUserID, rt.panelDeliveryText(lang, reseller, password),
			inlineKeyboard(sbMainRow(lang)))
		return nil
	}
	return fmt.Errorf("unknown panel order kind")
}

func isPanelOrderKind(kind string) bool {
	return kind == "panel" || kind == "panel_wallet" || kind == "panel_trial"
}

// createPanelOrder mirrors createTopupOrder for panel kinds.
// Buying a panel (kind "panel") may split wallet+online/card like a
// plan order; charging the panel wallet (kind "panel_wallet") may
// not, for the same reason a wallet top-up may not: the charge
// cannot be paid partly from the balance it is charging.
func (rt *salesBotRuntime) createPanelOrder(u *salesBotUser, kind string, amount int64,
	payMethod, gatewayID, receiptText string) (*salesBotOrder, string, string, error) {
	return rt.createPanelOrderProduct(u, kind, "", amount, payMethod, gatewayID, receiptText)
}

// createPanelOrderProduct is createPanelOrder with the buyer's
// explicit product choice (kind "panel"): the product's model
// and caps snapshot onto the order. An empty product id is
// accepted only when a single product is on sale.
func (rt *salesBotRuntime) createPanelOrderProduct(u *salesBotUser, kind, productID string, amount int64,
	payMethod, gatewayID, receiptText string, receiptFile ...string) (*salesBotOrder, string, string, error) {
	return rt.createPanelOrderProductCoupon(u, kind, productID, amount, payMethod, gatewayID, receiptText, "", receiptFile...)
}

// quotePanelDiscount is quotePlanDiscount for a panel purchase
// with the PAYG floor (round 84): a PAYG panel's credited
// balance is exactly what was paid (panelCreditAmount), so a
// coupon/campaign/first-buy discount must never bring the due
// below the minimum starting balance — that delivered a panel
// born suspended (or at zero). The discount is capped at
// list-minimum; at the minimum itself no discount applies and
// no coupon/first-buy slot is consumed. Manual products keep
// the plain quote (a 100% discount may deliver them free).
func (rt *salesBotRuntime) quotePanelDiscount(userID int64, product panelProduct, listPrice, couponDiscount int64) planQuote {
	q := rt.quotePlanDiscount(userID, listPrice, couponDiscount)
	if product.BillingMode != database.BillingPayg {
		return q
	}
	floor := rt.ws.loadPaygSettings().PanelMinBalance
	if floor > listPrice {
		floor = listPrice
	}
	if floor <= 0 || q.Due >= floor {
		return q
	}
	q.Discount = listPrice - floor
	q.Due = floor
	if q.CouponApplied {
		q.CouponDiscount = q.Discount
		q.ExtraDiscount = 0
	} else {
		q.ExtraDiscount = q.Discount
		q.CouponDiscount = 0
	}
	if q.Discount <= 0 {
		q.CouponApplied = false
		q.FirstBuyReserved = false
	}
	return q
}

// quotePanel validates the coupon (if any) and quotes a panel
// purchase through quotePanelDiscount — the one quote display
// and charge share.
func (rt *salesBotRuntime) quotePanel(userID int64, product panelProduct, listPrice int64, couponCode string) (planQuote, string) {
	var couponDiscount int64
	if couponCode != "" {
		d, reason := rt.couponDiscountFor(couponCode, listPrice, userID)
		if reason != "" {
			return planQuote{}, reason
		}
		couponDiscount = d
	}
	return rt.quotePanelDiscount(userID, product, listPrice, couponDiscount), ""
}

// panelQuoteForID resolves the product for display quotes; an
// unresolvable id falls back to the plain quote (creation
// refuses it anyway).
func (rt *salesBotRuntime) panelQuoteForID(userID int64, productID string, listPrice int64) planQuote {
	if product, ok := rt.ws.panelProductByID(productID); ok {
		return rt.quotePanelDiscount(userID, product, listPrice, 0)
	}
	return rt.quotePlanDiscount(userID, listPrice, 0)
}

// createPanelOrderProductCoupon additionally applies the single
// largest discount (coupon/campaign/first-buy) to a panel purchase
// (kind "panel"), exactly like a DNS plan order and the host panel.
// panel_wallet / panel_trial never discount.
func (rt *salesBotRuntime) createPanelOrderProductCoupon(u *salesBotUser, kind, productID string, amount int64,
	payMethod, gatewayID, receiptText, couponCode string, receiptFile ...string) (*salesBotOrder, string, string, error) {
	ws := rt.ws
	if err := rt.checkJoinGateOrder(u.ID); err != nil {
		return nil, "", "", err
	}
	if !ws.panelSellEnabled() {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	// Round 81: enforce pause_panel at creation (stale buttons /
	// mini-app), keeping the display rule's exemptions: bot
	// admins, and an existing panel owner charging/renewing.
	// Round 82: a manual owner's renewal IS a panel-product
	// purchase (kind "panel" on their existing panel), which
	// showPanel offers them during a pause — exempt that too,
	// or the UI promises a renewal creation then refuses. A
	// brand-new sale (no panel yet) and trials stay paused.
	if rt.salesPaused(true) && !rt.isAdmin(u.ID) &&
		!((kind == "panel_wallet" || kind == "panel") &&
			ws.resellerByTelegramID(u.ID) != nil) {
		return nil, "", "", &checkoutError{"paused"}
	}
	if payMethod == "free" && !(kind == "panel_trial" && amount == 0) {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	// Round 13 product rule: a disabled panel cannot be bought
	// or charged — refuse BEFORE any money moves, with a clear
	// message, instead of taking the money and approving an
	// order into a panel that stays disabled. (A trial panel
	// that pays converts to PAYG at settle; see
	// convertTrialPanelToPayg.)
	if kind == "panel" || kind == "panel_wallet" {
		if existing := ws.resellerByTelegramID(u.ID); existing != nil && !existing.Enabled {
			return nil, "", "", &checkoutError{"panel_disabled"}
		}
	}
	settings := ws.loadPaygSettings()
	var product panelProduct
	switch kind {
	case "panel":
		p, ok := ws.panelProductByID(productID)
		if !ok {
			return nil, "", "", &checkoutError{"plan_unavailable"}
		}
		product = p
		if product.BillingMode == database.BillingManual {
			// Fixed price: the amount is the product's, never a
			// buyer-chosen top-up.
			if amount == 0 {
				amount = panelProductEffectivePrice(product)
			} else if amount != panelProductEffectivePrice(product) {
				return nil, "", "", &checkoutError{"price_changed"}
			}
		} else if amount < settings.PanelMinBalance {
			amount = settings.PanelMinBalance
		}
	case "panel_wallet":
		existing := ws.resellerByTelegramID(u.ID)
		if existing == nil {
			return nil, "", "", &checkoutError{"plan_unavailable"}
		}
		if wallet, _ := ws.db.GetResellerWallet(existing.ID); wallet != nil &&
			wallet.BillingMode == database.BillingManual {
			// A manual panel has no wallet to charge; renewal
			// is a manual product purchase.
			return nil, "", "", &checkoutError{"panel_manual"}
		}
		if amount < settings.MinCharge {
			return nil, "", "", &checkoutError{"amount_invalid"}
		}
	case "panel_trial":
		if !rt.panelTrialEnabled() {
			return nil, "", "", &checkoutError{"trial_disabled"}
		}
		if ws.resellerByTelegramID(u.ID) != nil {
			return nil, "", "", &checkoutError{"duplicate_order"}
		}
		amount = 0
		payMethod = "free"
	default:
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if amount > shopPanelOrderMax {
		return nil, "", "", &checkoutError{"amount_invalid"}
	}
	// Discount (panel purchase only): amount stays the list
	// price / credited balance; due is what the buyer pays.
	listAmount := amount
	var quote planQuote
	if kind == "panel" && amount > 0 {
		var reason string
		quote, reason = rt.quotePanel(u.ID, product, amount, couponCode)
		if reason != "" {
			return nil, "", "", &checkoutError{"coupon:" + reason}
		}
		amount = quote.Due
		if amount == 0 {
			payMethod = "free"
		}
	}
	if payMethod == "free" && !(kind == "panel_trial" && amount == 0) &&
		!(kind == "panel" && amount == 0 && quote.Discount > 0) {
		// "free" is internal-only for the zero-amount trial.
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if isSplitPayMethod(payMethod) {
		if kind != "panel" {
			return nil, "", "", &checkoutError{"amount_invalid"}
		}
		if !rt.walletEnabled() {
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		if splitWalletShare(u.WalletBalance, amount) >= amount {
			payMethod = "wallet"
		}
	}
	if err := rt.checkPendingLimit(u.ID); err != nil {
		return nil, "", "", err
	}
	// Duplicate guard: one pending panel order per buyer+kind.
	for _, o := range rt.state.Orders {
		if o.TelegramUserID == u.ID && o.Kind == kind &&
			(o.Status == "pending" || o.Status == "awaiting_payment") {
			return nil, "", "", &checkoutError{"duplicate_order"}
		}
	}
	// Round 17: reserve panel-sales capacity at ORDER time, not
	// only at provision. The cap counts existing panels plus
	// in-flight new-panel orders (pending/awaiting/provisioning)
	// from buyers who do not own a panel yet, so two buyers cannot
	// both pay for the last seat and one be refused after payment.
	// Renewing/charging an existing panel never consumes a seat.
	if (kind == "panel" || kind == "panel_trial") &&
		ws.resellerByTelegramID(u.ID) == nil {
		if cap := settings.PanelSalesCap; cap > 0 {
			resellers, _ := ws.db.ListResellers()
			seats := len(resellers)
			reserved := map[int64]bool{}
			for _, o := range rt.state.Orders {
				if o == nil || o.TelegramUserID == u.ID || reserved[o.TelegramUserID] {
					continue
				}
				if (o.Kind == "panel" || o.Kind == "panel_trial") &&
					(o.Status == "pending" || o.Status == "awaiting_payment" ||
						o.Status == "provisioning") && o.PlanID == "" &&
					ws.resellerByTelegramID(o.TelegramUserID) == nil {
					reserved[o.TelegramUserID] = true
					seats++
				}
			}
			if seats >= cap {
				return nil, "", "", &checkoutError{"panel_cap_reached"}
			}
		}
	}
	// Round 17: a card-to-card panel order needs a receipt exactly
	// like a plan/top-up order. Without this an empty receipt was
	// created pending and card review mode "none" auto-approved it
	// with no payment evidence at all. A receipt photo/document
	// counts; the stored text is trimmed and capped at 500 runes.
	receiptFileID := ""
	if len(receiptFile) > 0 {
		receiptFileID = receiptFile[0]
	}
	if (payMethod == "card" || payMethod == "wallet_card") &&
		strings.TrimSpace(receiptText) == "" && receiptFileID == "" {
		return nil, "", "", &checkoutError{"receipt_required"}
	}
	appliedCode := ""
	if quote.CouponApplied {
		appliedCode = couponCode
	}
	order := &salesBotOrder{
		ID: sbRandomHex(8), TelegramUserID: u.ID, Username: u.Username, Kind: kind,
		Price: amount, ListPrice: listAmount, PayMethod: payMethod,
		DiscountCode: appliedCode, DiscountAmount: quote.Discount,
		FirstBuyReserved: quote.FirstBuyReserved,
		ReceiptText:      sbTruncateRunes(strings.TrimSpace(receiptText), 500),
		CreatedAt:        rt.now, UpdatedAt: rt.now,
	}
	// Receipt photo/document rides the order from creation, before
	// save + admin notify (see createTopupOrder).
	if len(receiptFile) > 0 {
		order.ReceiptFileID = receiptFile[0]
	}
	if len(receiptFile) > 1 {
		order.ReceiptKind = receiptFile[1]
	}
	if kind == "panel" {
		// Snapshot the product the buyer saw (model + caps);
		// approval later applies exactly these, whatever the
		// admin edits meanwhile.
		order.PanelOfferSnapshot = true
		order.PanelProductID = product.ID
		order.PanelBillingMode = product.BillingMode
		order.PanelDurationDays = product.DurationDays
		order.PanelDurationMonths = product.DurationMonths
		order.PanelPricePerUserMonth = product.PricePerUserMonth
		order.PanelMaxUsers = product.MaxUsers
		order.PanelTrafficCapGB = product.TrafficCapGB
	}
	if existing := ws.resellerByTelegramID(u.ID); existing != nil {
		order.PlanID = existing.ID
	}
	rt.countCouponUse(order)
	switch payMethod {
	case "wallet":
		if !rt.walletEnabled() || u.WalletBalance < amount {
			rt.releaseCouponUse(order)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		order.Status = "pending"
		order.Paid, order.PaidAt = true, rt.now
		rt.state.Orders[order.ID] = order
		if _, ok := rt.walletMove(u.ID, -amount, "panel_purchase", order.ID); !ok {
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		order.WalletUsed = amount
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", "", err
		}
		return order, "", "", nil
	case "free":
		order.Status = "pending"
		order.Paid = true
		rt.state.Orders[order.ID] = order
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", "", err
		}
		return order, "", "", nil
	case "online", "wallet_online":
		order.Status = "awaiting_payment"
		rt.state.Orders[order.ID] = order
		if payMethod == "wallet_online" && !rt.debitWalletShare(u, order, amount) {
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		rt.saveState()
		payURL, note, err := rt.startOnlinePayment(order, gatewayID)
		if err != nil {
			rt.discardOrderAfterFailedStart(order)
			rt.saveState()
			return nil, "", "", err
		}
		rt.saveState()
		return order, payURL, note, nil
	case "card", "wallet_card":
		if !sbValidCard(rt.cfg.CardNumber) {
			rt.releaseCouponUse(order)
			return nil, "", "", &checkoutError{"card_unavailable"}
		}
		order.Status = "pending"
		rt.state.Orders[order.ID] = order
		if payMethod == "wallet_card" && !rt.debitWalletShare(u, order, amount) {
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		if err := rt.saveState(); err != nil {
			rt.discardOrderAfterFailedStart(order)
			rt.noteError("panel receipt save failed: %v", err)
			return nil, "", "", &checkoutError{"receipt_save_failed"}
		}
		note := ""
		if !rt.notifyAdminOrder(order) {
			note = receiptNotifyWarning("fa")
		}
		return order, "", note, nil
	}
	rt.releaseCouponUse(order)
	return nil, "", "", &checkoutError{"plan_unavailable"}
}

// --- panel screens / callbacks (master bot) -----------------------------------

func (rt *salesBotRuntime) showPanel(chatID int64, lang string, u *salesBotUser) {
	if rt.nextEffectSection == "" {
		rt.markEffect("buy_panel")
	}
	u.clearSession()
	if rt.salesPaused(true) && !rt.isAdmin(u.ID) && rt.ws.resellerByTelegramID(u.ID) == nil {
		rt.showPaused(chatID, lang)
		return
	}
	if !rt.joinGateOK(chatID, lang, u.ID, "menu:panel") {
		return
	}
	ws := rt.ws
	settings := ws.loadPaygSettings()
	rt.sendBanner(chatID, "panel")
	lines := []string{rt.introLine("panel_intro") + shopText(lang, "🖥 <b>پنل فروش DNS</b>", "🖥 <b>DNS sales panel</b>"), ""}
	rows := [][]map[string]any{}
	products := ws.enabledPanelProducts()
	productLines := []string{}
	productRows := [][]map[string]any{}
	for _, product := range products {
		productLines = append(productLines, "• "+sbEsc(panelProductLabel(lang, product, settings)))
		label := panelModeLabel(lang, product.BillingMode)
		if strings.TrimSpace(product.Name) != "" {
			label = product.Name + " (" + label + ")"
		}
		if product.BillingMode == database.BillingManual {
			label += " · " + panelOfferLabelMonths(lang, product.DurationMonths, product.DurationDays, product.MaxUsers) +
				" · " + sbFormatPrice(panelProductEffectivePrice(product), lang)
		}
		productRows = append(productRows, []map[string]any{
			kbButton("🖥 "+label, "panel:buy:"+product.ID)})
	}
	if existing := ws.resellerByTelegramID(u.ID); existing != nil {
		// Sync first so manual usage/suspension shown is fresh.
		_, _ = ws.billResellerWallet(existing.ID, rt.now)
		wallet, _ := ws.db.GetResellerWallet(existing.ID)
		balance := int64(0)
		mode := database.BillingLegacy
		if wallet != nil {
			balance = wallet.BalanceMicro / paygMicro
			mode = wallet.BillingMode
		}
		capUsers := 0
		if existing.UserCapEnforced || mode != database.BillingPayg {
			capUsers = existing.MaxUsers
		}
		remainDays, termExpired := panelTermState(existing, wallet, rt.now)
		capsLine := shopText(lang, "سقف‌های فعلی پنل شما: ", "Your current panel caps: ") +
			panelCurrentOfferLabel(lang, mode, remainDays, capUsers, termExpired)
		if mode == database.BillingManual {
			capGB := float64(existing.TrafficCapBytes) / (1024 * 1024 * 1024)
			usedGB := float64(0)
			if wallet != nil {
				usedGB = float64(wallet.ManualTrafficUsedBytes) / (1024 * 1024 * 1024)
			}
			capsLine += shopText(lang, " · سقف حجم: ", " · Traffic cap: ") +
				panelTrafficLabel(lang, capGB) +
				fmt.Sprintf(shopText(lang, " (مصرف‌شده: %s گیگ)", " (used: %s GB)"),
					strconv.FormatFloat(usedGB, 'f', -1, 64))
		}
		lines = append(lines,
			fmt.Sprintf("%s: <code>%s</code>", shopText(lang, "نام کاربری پنل", "Panel username"), sbEsc(existing.Username)),
			fmt.Sprintf("%s: %s", shopText(lang, "نوع پنل", "Panel type"), panelModeLabel(lang, mode)),
			capsLine)
		if mode == database.BillingManual {
			lines = append(lines, shopText(lang,
				"بعد از تمام‌شدن مدت یا حجم، پنل موقت غیرفعال می‌شود و با تمدید برمی‌گردد؛ داده‌ای پاک نمی‌شود.",
				"When the term or traffic runs out, the panel pauses and returns on renewal; no data is deleted."))
		} else if mode == database.BillingPayg {
			lines = append(lines,
				fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "موجودی پنل", "Panel balance"), sbFormatPrice(balance, lang)),
				shopText(lang, "هزینه پنل ساعتی از موجودی کم می‌شود؛ موجودی صفر شود پنل موقت تعلیق می‌شود و بعد از شارژ خودکار برمی‌گردد.",
					"Panel cost is deducted hourly; at zero balance the panel pauses and returns automatically after charging."))
			rows = append(rows, []map[string]any{
				kbButton(shopText(lang, "➕ شارژ پنل", "➕ Charge panel"), "panel:charge"),
			})
		}
		if len(products) > 0 {
			lines = append(lines, "", shopText(lang, "<b>تمدید پنل با محصول:</b>", "<b>Renew with a product:</b>"))
			lines = append(lines, productLines...)
			rows = append(rows, productRows...)
		}
	} else {
		lines = append(lines,
			shopText(lang, "با پنل خودتان می‌توانید کاربر بسازید و با ربات فروش خودتان بفروشید.",
				"With your own panel you can create users and sell with your own bot."))
		if len(products) > 0 {
			lines = append(lines, "", shopText(lang, "<b>محصول‌های پنل:</b>", "<b>Panel products:</b>"))
			lines = append(lines, productLines...)
			// PAYG hourly prices, shown when a PAYG product is on sale.
			for _, product := range products {
				if product.BillingMode == database.BillingPayg {
					lines = append(lines, fmt.Sprintf(shopText(lang,
						"هزینه Pay as you go: ثابت %d تومان/ساعت + هر کاربر فعال %d تومان/ساعت، از موجودی پنل کم می‌شود.",
						"Pay as you go cost: fixed %d Toman/hour + %d Toman/hour per active user, deducted from the panel balance."),
						settings.FixedHourly, settings.UserHourly))
					break
				}
			}
			rows = append(rows, productRows...)
		} else {
			lines = append(lines, shopText(lang,
				"فعلاً محصول پنلی برای فروش فعال نیست.",
				"No panel product is on sale right now."))
		}
		if rt.panelTrialEnabled() {
			lines = append(lines,
				shopText(lang, "تست رایگان: ", "Free trial: ")+
					panelOfferLabel(lang, rt.panelTrialDays(), rt.panelTrialCap()))
			rows = append(rows, []map[string]any{
				kbButton(rt.panelTrialLabel(lang), "panel:trial"),
			})
		}
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showPanelPayChoice(chatID int64, lang string, u *salesBotUser, kind, productID string, amount int64) {
	rt.markEffect("buy_panel")
	u.SessionState = "panel_pay_choice"
	u.Session = salesBotSession{Kind: kind, TopupAmount: amount, PanelProductID: productID}
	rt.touchSession(u)
	// Panel purchase discount (campaign/first-buy) lowers the
	// amount due; the session keeps the list amount.
	due := amount
	var discount int64
	if kind == "panel" {
		q := rt.panelQuoteForID(u.ID, productID, amount)
		due, discount = q.Due, q.Discount
	}
	amount = due
	lines := []string{
		shopText(lang, "💳 <b>پرداخت</b>", "💳 <b>Payment</b>"), "",
		fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "مبلغ", "Amount"), sbFormatPrice(amount, lang)),
		fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "موجودی کیف پول", "Wallet balance"), sbFormatPrice(u.WalletBalance, lang)),
	}
	if discount > 0 {
		lines = append(lines, fmt.Sprintf("%s: <b>%s</b>",
			shopText(lang, "تخفیف", "Discount"), sbFormatPrice(discount, lang)))
	}
	if kind == "panel" {
		settings := rt.ws.loadPaygSettings()
		if product, ok := rt.ws.panelProductByID(productID); ok {
			lines = append(lines, sbEsc(panelProductLabel(lang, product, settings)))
		}
	}
	rows := [][]map[string]any{}
	if rt.walletEnabled() && u.WalletBalance >= amount {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "👛 پرداخت با کیف پول", "👛 Pay with wallet"), "panel:pay:wallet")})
	}
	// Split payment is offered for buying a panel only, never for
	// charging the panel wallet.
	split := kind == "panel" && rt.walletEnabled() &&
		u.WalletBalance > 0 && u.WalletBalance < amount
	share := splitWalletShare(u.WalletBalance, amount)
	if split {
		lines = append(lines, "",
			shopText(lang, "👛 <b>پرداخت ترکیبی</b> — بخشی از کیف پول، باقی‌مانده آنلاین یا کارت‌به‌کارت:",
				"👛 <b>Split payment</b> — part from your wallet, the rest online or by card:"))
		lines = append(lines, splitShareLines(lang, amount, share)...)
	}
	for _, def := range rt.enabledGateways() {
		if split {
			rows = append(rows, []map[string]any{
				kbButton(fmt.Sprintf(shopText(lang,
					"👛+🌐 کیف پول + %s (باقی‌مانده %s)",
					"👛+🌐 Wallet + %s (remaining %s)"),
					def.Label, sbFormatPrice(amount-share, lang)),
					"panel:pay:wallet_online:"+def.ID)})
		}
		rows = append(rows, []map[string]any{
			kbButton("🌐 "+def.Label, "panel:pay:online:"+def.ID)})
	}
	if sbValidCard(rt.cfg.CardNumber) {
		if split {
			rows = append(rows, []map[string]any{
				kbButton(fmt.Sprintf(shopText(lang,
					"👛+💳 کیف پول + کارت‌به‌کارت (باقی‌مانده %s)",
					"👛+💳 Wallet + card-to-card (remaining %s)"),
					sbFormatPrice(amount-share, lang)), "panel:pay:wallet_card")})
		}
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "💳 کارت به کارت", "💳 Card to card"), "panel:pay:card")})
	}
	rows = append(rows, []map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")})
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// panelCallback handles panel:* callbacks; false = not ours.
// In a reseller scope every panel callback is refused.
func (rt *salesBotRuntime) panelCallback(chatID int64, lang string, u *salesBotUser, cb *tgCallback, data string) bool {
	if !strings.HasPrefix(data, "panel:") && data != "menu:panel" {
		return false
	}
	rt.answerCallback(cb.ID, "")
	if !rt.ws.panelSellEnabled() {
		rt.presentHTML(chatID, shopText(lang, "فروش پنل در این ربات فعال نیست.", "Panel sales are not available in this bot."),
			inlineKeyboard(sbMainRow(lang)))
		return true
	}
	settings := rt.ws.loadPaygSettings()
	switch {
	case data == "menu:panel":
		rt.showPanel(chatID, lang, u)
	case data == "panel:buy" || strings.HasPrefix(data, "panel:buy:"):
		productID := strings.TrimPrefix(data, "panel:buy:")
		if data == "panel:buy" {
			productID = ""
		}
		product, ok := rt.ws.panelProductByID(productID)
		if !ok {
			rt.showPanel(chatID, lang, u)
			return true
		}
		amount := settings.PanelMinBalance
		if product.BillingMode == database.BillingManual {
			amount = panelProductEffectivePrice(product)
		}
		rt.showPanelPayChoice(chatID, lang, u, "panel", product.ID, amount)
	case data == "panel:trial":
		order, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", "")
		u.clearSession()
		if err != nil {
			rt.presentHTML(chatID, shopText(lang, "تست پنل برای شما قبلاً فعال شده یا پنل دارید.", "You already have a panel or used the trial."),
				inlineKeyboard(sbMainRow(lang)))
			return true
		}
		_ = order
	case data == "panel:charge":
		if existing := rt.ws.resellerByTelegramID(u.ID); existing != nil {
			if wallet, _ := rt.ws.db.GetResellerWallet(existing.ID); wallet != nil &&
				wallet.BillingMode == database.BillingManual {
				rt.presentHTML(chatID, checkoutErrText(lang, "panel_manual"),
					inlineKeyboard(sbMainRow(lang)))
				return true
			}
		}
		u.SessionState = "awaiting_topup_amount"
		u.Session = salesBotSession{Kind: "panel_wallet"}
		rt.touchSession(u)
		rt.presentHTML(chatID, fmt.Sprintf(shopText(lang,
			"مبلغ شارژ پنل را به تومان بفرستید (حداقل %s).",
			"Send the panel charge amount in Toman (minimum %s)."),
			sbFormatPrice(settings.MinCharge, lang)),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "panel:pay:"):
		if u.SessionState != "panel_pay_choice" {
			rt.showPanel(chatID, lang, u)
			return true
		}
		kind, amount := u.Session.Kind, u.Session.TopupAmount
		method := strings.TrimPrefix(data, "panel:pay:")
		switch {
		case method == "card" || method == "wallet_card":
			if kind == "panel" {
				amount = rt.panelQuoteForID(u.ID, u.Session.PanelProductID, amount).Due
			}
			u.SessionState = "awaiting_topup_receipt"
			u.Session.PayMethod = method
			u.Session.WalletShare = 0
			lines := []string{shopText(lang, "💳 <b>کارت به کارت</b>", "💳 <b>Card to card</b>"), ""}
			if method == "wallet_card" && kind == "panel" && rt.walletEnabled() &&
				u.WalletBalance > 0 && u.WalletBalance < amount {
				u.Session.WalletShare = splitWalletShare(u.WalletBalance, amount)
				lines = append(lines, splitShareLines(lang, amount, u.Session.WalletShare)...)
				lines = append(lines, shopText(lang,
					"فقط باقی‌مانده را کارت‌به‌کارت کنید؛ سهم کیف پول هنگام ثبت سفارش از موجودی کم می‌شود.",
					"Transfer only the remaining amount; the wallet share is deducted when the order is registered."))
			} else {
				u.Session.PayMethod = "card"
				lines = append(lines,
					fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "مبلغ", "Amount"), sbFormatPrice(amount, lang)))
			}
			rt.touchSession(u)
			if rt.cfg.CardNumber != "" {
				lines = append(lines, "<code>"+sbEsc(rt.cfg.CardNumber)+"</code>")
			}
			if rt.cfg.CardHolder != "" {
				lines = append(lines, sbEsc(rt.cfg.CardHolder))
			}
			lines = append(lines, "", sbTr(lang, "receipt_prompt"))
			rt.presentHTML(chatID, strings.Join(lines, "\n"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
		case method == "wallet" || strings.HasPrefix(method, "online:") ||
			strings.HasPrefix(method, "wallet_online:"):
			gatewayID := strings.TrimPrefix(method, "online:")
			payMethod := "wallet"
			if strings.HasPrefix(method, "online:") {
				payMethod = "online"
			}
			if strings.HasPrefix(method, "wallet_online:") {
				payMethod = "wallet_online"
				gatewayID = strings.TrimPrefix(method, "wallet_online:")
			}
			order, payURL, note, err := rt.createPanelOrderProduct(u, kind, u.Session.PanelProductID, amount, payMethod, gatewayID, "")
			u.clearSession()
			if err != nil {
				code := "plan_unavailable"
				if ce, ok := err.(*checkoutError); ok {
					code = ce.code
				}
				rt.presentHTML(chatID, checkoutErrText(lang, code), inlineKeyboard(sbMainRow(lang)))
				return true
			}
			if payMethod == "online" || payMethod == "wallet_online" {
				text := fmt.Sprintf("%s\n\n%s: <code>%s</code>\n%s: <b>%s</b>",
					shopText(lang, "🌐 <b>پرداخت آنلاین</b>\nبا دکمهٔ زیر پرداخت کنید؛ پنل بعد از پرداخت خودکار فعال می‌شود.",
						"🌐 <b>Online payment</b>\nPay with the button below; the panel activates automatically."),
					sbTr(lang, "order_code"), sbOrderCode(order.ID),
					shopText(lang, "مبلغ", "Amount"), sbFormatPrice(orderExternalDue(order), lang))
				if order.WalletUsed > 0 {
					text += "\n\n" + strings.Join(splitShareLines(lang, order.Price, order.WalletUsed), "\n") +
						"\n" + shopText(lang, "سهم کیف پول از موجودی شما کم شد.",
						"The wallet share was deducted from your balance.")
				}
				if note != "" {
					text += "\n\n" + note
				}
				rows := [][]map[string]any{}
				if payURL != "" {
					rows = append(rows, []map[string]any{
						kbURLButton(shopText(lang, "🌐 پرداخت", "🌐 Pay now"), payURL)})
				}
				rows = append(rows, sbMainRow(lang))
				rt.presentHTML(chatID, text, inlineKeyboard(rows...))
			}
			// wallet: delivery was already sent by settle.
		default:
			rt.showPanel(chatID, lang, u)
		}
	default:
		rt.showPanel(chatID, lang, u)
	}
	return true
}

// panelSessionMessage handles typed panel steps reusing the topup
// session states; true = handled.
func (rt *salesBotRuntime) panelSessionMessage(chatID int64, lang string, u *salesBotUser, msg *tgMessage, text string) bool {
	if !isPanelOrderKind(u.Session.Kind) {
		return false
	}
	if !rt.ws.panelSellEnabled() {
		u.clearSession()
		return true
	}
	settings := rt.ws.loadPaygSettings()
	switch u.SessionState {
	case "awaiting_topup_amount":
		amount, ok := sbParseAmount(text)
		if !ok || amount < settings.MinCharge || amount > shopPanelOrderMax {
			rt.presentHTML(chatID, "⚠️ "+checkoutErrText(lang, "amount_invalid"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return true
		}
		rt.showPanelPayChoice(chatID, lang, u, u.Session.Kind, u.Session.PanelProductID, amount)
		return true
	case "awaiting_topup_receipt":
		receipt := text
		if receipt == "" {
			receipt = strings.TrimSpace(msg.Caption)
		}
		fileID, fileKind, rejectedDoc := receiptFileFromMessage(msg)
		if rejectedDoc {
			rt.presentHTML(chatID, sbTr(lang, "receipt_image_only"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return true
		}
		if receipt == "" && fileID == "" {
			rt.presentHTML(chatID, sbTr(lang, "receipt_prompt"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return true
		}
		kind, amount := u.Session.Kind, u.Session.TopupAmount
		due := amount
		if kind == "panel" {
			due = rt.panelQuoteForID(u.ID, u.Session.PanelProductID, amount).Due
		}
		if receipt == "" {
			receipt = sbTr(lang, "receipt_photo")
		}
		payMethod := "card"
		if u.Session.PayMethod == "wallet_card" {
			// Same guard as plan split card: debit the quoted share
			// only if the balance still yields exactly it.
			if kind != "panel" || !rt.walletEnabled() ||
				u.Session.WalletShare <= 0 || u.Session.WalletShare >= due ||
				splitWalletShare(u.WalletBalance, due) != u.Session.WalletShare {
				u.clearSession()
				rt.presentHTML(chatID, shopText(lang,
					"⚠️ موجودی کیف پول از وقتی سهم‌ها را دیدید تغییر کرده؛ سفارش ثبت و مبلغی کم نشد. دوباره از بخش پنل اقدام کنید. اگر مبلغی کارت‌به‌کارت کرده‌اید، به پشتیبانی پیام بدهید.",
					"⚠️ Your wallet balance changed since the shares were quoted; no order was registered and nothing was deducted. Start again from the panel section. If you already transferred money, message support."),
					inlineKeyboard(sbMainRow(lang)))
				return true
			}
			payMethod = "wallet_card"
		}
		order, _, note, err := rt.createPanelOrderProduct(u, kind, u.Session.PanelProductID, amount, payMethod, "", receipt, fileID, fileKind)
		u.clearSession()
		if err != nil {
			code := "amount_invalid"
			if ce, ok := err.(*checkoutError); ok {
				code = ce.code
			}
			rt.presentHTML(chatID, checkoutErrText(lang, code), inlineKeyboard(sbMainRow(lang)))
			return true
		}
		text := fmt.Sprintf("%s\n\n%s: <code>%s</code>",
			shopText(lang, "⏳ <b>درخواست ثبت شد</b>\nبعد از بررسی رسید، پنل فعال/شارژ می‌شود.",
				"⏳ <b>Registered</b>\nThe panel activates/charges after the receipt is checked."),
			sbTr(lang, "order_code"), sbOrderCode(order.ID))
		if note != "" {
			text += "\n\n" + receiptNotifyWarning(lang)
		}
		rt.presentHTML(chatID, text, inlineKeyboard(sbMainRow(lang)))
		return true
	}
	return false
}

// --- mini app panel actions (master only) --------------------------------------

// handleSalesBotWebhookEntry is the master webhook entry: panel
// mini-app actions are intercepted, everything else delegates to the
// existing handler unchanged.
func (ws *WebServer) handleSalesBotWebhookEntry(w http.ResponseWriter, r *http.Request) {
	if !salesPublicRateGate(w, r) {
		return
	}
	if r.URL.Query().Get("app") == "api" && r.Method == http.MethodPost {
		body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		var probe struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(body, &probe)
		if strings.HasPrefix(probe.Action, "panel_") {
			ws.runSalesPass(r.Context(), func() {
				ws.handlePanelMiniAppAPI(w, r, body)
			})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	ws.handleSalesBotWebhook(w, r)
}

// handlePanelMiniAppAPI serves panel mini-app actions through the
// exact same gated path as the main mini app (origin, blocked,
// rules, expected_wallet_share, settle reporting). Caller holds
// salesBotMu.
func (ws *WebServer) handlePanelMiniAppAPI(w http.ResponseWriter, r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	ws.handleMiniAppAPI(w, r)
}
