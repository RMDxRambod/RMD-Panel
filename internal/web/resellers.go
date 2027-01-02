package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service"
)

// Multi-tenant resellers on the server panel, mirroring the host
// panel: the master admin creates resellers and sets their caps,
// allowed plans/nodes and node mode; a reseller logs in with its own
// scoped session and only ever sees its own users, panel wallet,
// sales scope, nodes and brand/bot settings. Isolation is enforced
// in this session/route layer (single-domain server: no separate
// reseller domain), and every reseller-owned record carries
// OwnerResellerID.

const roleReseller = "reseller"

// maxTrafficGB caps any float64 GB figure (reseller cap, per-user
// limit) far below the int64 byte overflow point: 2^33 GB is 8 EiB,
// and float64(gb)*2^30 converted to int64 past ~8.6e9 GB wrapped
// negative, turning a huge cap into no cap / a bypassed check.
const maxTrafficGB = 1 << 33

// trafficGBToBytes converts GB to bytes overflow-safely: NaN/Inf/
// negative become 0, anything past the cap saturates at MaxInt64.
func trafficGBToBytes(gb float64) int64 {
	if math.IsNaN(gb) || gb <= 0 {
		return 0
	}
	if gb >= maxTrafficGB {
		return math.MaxInt64
	}
	return int64(gb * 1024 * 1024 * 1024)
}

func validTrafficGB(gb float64) bool {
	return !math.IsNaN(gb) && !math.IsInf(gb, 0) && gb >= 0 && gb <= maxTrafficGB
}

// saturatingAddInt64 adds without wrapping (allocated-traffic sums).
func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

var resellerUsernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)

// requireAdminOnly: reseller/node management is admin-role only —
// operator/viewer sessions and reseller sessions are refused.
func (ws *WebServer) requireAdminOnly(next http.HandlerFunc) http.HandlerFunc {
	return ws.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if ws.sessionIdentity(r).Role != roleAdmin {
			httpx.WriteJSONError(w, http.StatusForbidden, "فقط مدیر مستر به این بخش دسترسی دارد")
			return
		}
		next(w, r)
	})
}

// resellerFromRequest resolves a scoped reseller session. The
// identity username carries "reseller:<id>"; role is "reseller", so
// the dashboard role gate already refuses it on every admin route.
func (ws *WebServer) resellerFromRequest(r *http.Request) (*database.Reseller, bool) {
	token := presentedSessionToken(r)
	if ws.sessions == nil || token == "" {
		return nil, false
	}
	id, ok := ws.sessions.Identity(token)
	if !ok || id.Role != roleReseller {
		return nil, false
	}
	resellerID := strings.TrimPrefix(id.Username, "reseller:")
	reseller, err := ws.db.GetReseller(resellerID)
	if err != nil || reseller == nil || !reseller.Enabled {
		return nil, false
	}
	return reseller, true
}

func (ws *WebServer) requireReseller(next func(w http.ResponseWriter, r *http.Request, reseller *database.Reseller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reseller, ok := ws.resellerFromRequest(r)
		if !ok {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Unauthorized: session expired, please login again")
			return
		}
		next(w, r, reseller)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// --- views (secrets never leave) ----------------------------------------------

type resellerView struct {
	database.Reseller
	PasswordHash     string `json:"password_hash,omitempty"`
	BotToken         string `json:"bot_token,omitempty"`
	BotWebhookSecret string `json:"bot_webhook_secret,omitempty"`
	BotGatewaysJSON  string `json:"bot_gateways_json,omitempty"`
	BotPlansJSON     string `json:"bot_plans_json,omitempty"`
	HasBotToken      bool   `json:"has_bot_token"`
	HasSubLogo       bool   `json:"has_sub_logo"`
	Wallet           any    `json:"wallet,omitempty"`
	Users            int    `json:"users"`
	ServiceActive    bool   `json:"service_active"`
	// BillingMode mirrors wallet.billing_mode at the top level
	// (payg|manual|trial|legacy) so list/form code reads the
	// panel's model without digging into the wallet object.
	BillingMode string `json:"billing_mode"`
	// ManualTrafficUsedBytes is the manual term's consumed
	// volume (cap: traffic_cap_bytes, 0 = unlimited).
	ManualTrafficUsedBytes int64 `json:"manual_traffic_used_bytes"`
	// The reseller bot's own message effects / reactions (separate
	// from the master bot's; stored in its scoped shop config).
	BotMessageEffects map[string]string `json:"bot_message_effects,omitempty"`
	BotReactions      map[string]string `json:"bot_reactions,omitempty"`
}

func (ws *WebServer) viewReseller(r *database.Reseller, now int64) resellerView {
	if r == nil {
		return resellerView{Reseller: database.Reseller{
			AllowedPlans: []string{"gaming"}, AllowedNodeIDs: []string{},
		}}
	}
	wallet, active := ws.resellerWalletState(r, now, true)
	users := 0
	// Billing heads, not raw records: counting users never needs
	// a per-client secret decryption (round 16).
	if heads, err := ws.db.ListClientBillingHeads(); err == nil {
		for i := range heads {
			if heads[i].OwnerResellerID == r.ID {
				users++
			}
		}
	}
	v := buildResellerView(r, wallet, active, users, ws.loadPaygSettings())
	if st := ws.loadSalesBotStateForScope(r.ID); st != nil {
		st.Shop.ensure()
		v.BotMessageEffects = st.Shop.MessageEffects
		v.BotReactions = st.Shop.Reactions
		// Round 19: the scoped shop config is what the reseller
		// bot actually runs with, so the portal view reads
		// pause/FAQ/banner/referral from there. The reseller row
		// is only the legacy fallback for values never seeded
		// into the shop yet (syncResellerShopConfig mirrors the
		// shop back onto the row after every scoped pass).
		if st.Shop.PauseDNS {
			v.BotPauseDNS = true
		}
		if st.Shop.ReferralPercent != 0 {
			v.BotReferralPercent = st.Shop.ReferralPercent
		}
		if faq := st.Shop.Texts["faq"]; faq != "" {
			v.BotFAQ = faq
		}
		if banner := st.Shop.Texts["banner"]; banner != "" {
			v.BotBanner = banner
		}
	}
	return v
}

func buildResellerView(r *database.Reseller, wallet *database.ResellerWallet, active bool, users int, prices paygSettings) resellerView {
	v := resellerView{Reseller: *r, HasBotToken: r.BotToken != "",
		HasSubLogo: r.SubLogoData != "", Users: users}
	v.PasswordHash, v.BotToken, v.BotWebhookSecret = "", "", ""
	v.BotGatewaysJSON, v.BotPlansJSON = "", ""
	if v.AllowedPlans == nil {
		v.AllowedPlans = []string{"gaming"}
	}
	if v.AllowedNodeIDs == nil {
		v.AllowedNodeIDs = []string{}
	}
	v.ServiceActive = active
	if wallet != nil {
		v.Wallet = walletView(wallet, prices)
		v.BillingMode = wallet.BillingMode
		v.ManualTrafficUsedBytes = wallet.ManualTrafficUsedBytes
	}
	return v
}

// viewResellers builds the list view in O(R + C), not O(R x C)
// (round 16): one grouped billing sweep settles every wallet
// (the per-record view re-scanned every client, node and
// gateway for each reseller's manual sync / PAYG segments, and
// decrypted every client record to count users), then wallets,
// user counts and prices are each loaded once and grouped.
func (ws *WebServer) viewResellers(all []database.Reseller, now int64) []resellerView {
	ws.billAllResellerWallets(now)
	wallets, _ := ws.db.ListResellerWallets()
	walletByID := make(map[string]*database.ResellerWallet, len(wallets))
	for i := range wallets {
		walletByID[wallets[i].ResellerID] = &wallets[i]
	}
	counts := map[string]int{}
	if heads, err := ws.db.ListClientBillingHeads(); err == nil {
		for i := range heads {
			if heads[i].OwnerResellerID != "" {
				counts[heads[i].OwnerResellerID]++
			}
		}
	}
	prices := ws.loadPaygSettings()
	views := make([]resellerView, 0, len(all))
	for i := range all {
		r := &all[i]
		wallet := walletByID[r.ID]
		if wallet == nil {
			// No wallet row yet (legacy panel never billed):
			// materialise it exactly like the single view did.
			wallet, _ = ws.ensureResellerWallet(r.ID, database.BillingLegacy, now, 0)
		}
		active := database.ResellerServiceActive(r, wallet, now)
		view := buildResellerView(r, wallet, active, counts[r.ID], prices)
		// The logo data URL belongs on the single-record view,
		// not repeated for every row of the list.
		view.SubLogoData = ""
		views = append(views, view)
	}
	return views
}

func walletView(w *database.ResellerWallet, prices paygSettings) map[string]any {
	if w == nil {
		w = &database.ResellerWallet{}
	}
	return map[string]any{
		"reseller_id": w.ResellerID, "billing_mode": w.BillingMode,
		"balance_micro": w.BalanceMicro, "balance_toman": fmtMicro(w.BalanceMicro),
		"trial_ends_at": w.TrialEndsAt, "last_billed_at": w.LastBilledAt,
		"suspended": w.Suspended,
		// Manual («دستی») volume: bytes consumed in the current
		// term. The cap itself is the reseller's
		// traffic_cap_bytes (0 = unlimited).
		"manual_traffic_used_bytes": w.ManualTrafficUsedBytes,
		"prices": map[string]any{
			"display_dns_price": prices.DisplayDNSPrice,
			"fixed_hourly":      prices.FixedHourly, "user_hourly": prices.UserHourly,
			"min_charge": prices.MinCharge, "panel_min_balance": prices.PanelMinBalance,
			"panel_duration_days": prices.PanelDurationDays, "panel_max_users": prices.PanelMaxUsers,
			// Round 31: no panel_products here. The upstream
			// panel-product catalogue is the master's shop
			// (sold/renewed through the master bot, which reads
			// enabledPanelProducts server-side); the reseller
			// wallet view never rendered it and must not leak
			// the upstream catalogue/prices to the reseller.
		},
	}
}

// allowedNodeIDsFor: own mode = nodes on the reseller's own gateways;
// master mode = admin-assigned master nodes only.
func (ws *WebServer) allowedNodeIDsFor(reseller *database.Reseller) []string {
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	return allowedNodeIDsFrom(reseller, nodes, gateways)
}

// allowedNodeIDsFrom is allowedNodeIDsFor over a preloaded
// snapshot, so callers that already listed gateways/nodes (mini
// app server status, reseller node views) never scan twice
// (round 18, Go8).
func allowedNodeIDsFrom(reseller *database.Reseller, nodes []database.LogicalNode, gateways []database.Gateway) []string {
	owner := map[string]string{}
	for _, g := range gateways {
		owner[g.ID] = g.OwnerResellerID
	}
	var out []string
	assigned := map[string]bool{}
	for _, id := range reseller.AllowedNodeIDs {
		assigned[id] = true
	}
	own := database.NormalizeNodeMode(reseller.NodeMode) == database.NodeModeOwn
	for _, n := range nodes {
		// Round 33: explicit admin assignment shares the node
		// whatever the mode/owner; own mode also gets its own
		// gateways' nodes.
		if assigned[n.ID] || (own && owner[n.GatewayID] == reseller.ID) {
			out = append(out, n.ID)
		}
	}
	return out
}

// resellerServingNodeIDs is allowedNodeIDsFor filtered to nodes
// that can actually serve a buyer right now: logical node
// enabled, gateway enabled and (external) approved.
func (ws *WebServer) resellerServingNodeIDs(reseller *database.Reseller) []string {
	if ws.db == nil || reseller == nil {
		return nil
	}
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	allowed := map[string]bool{}
	for _, id := range allowedNodeIDsFrom(reseller, nodes, gateways) {
		allowed[id] = true
	}
	var out []string
	for i := range nodes {
		n := &nodes[i]
		if allowed[n.ID] && n.Enabled && gatewayAdvertisable(byID[n.GatewayID]) {
			out = append(out, n.ID)
		}
	}
	return out
}

// ownNodeMissing reports whether the current sales scope is an
// own-mode reseller with no serving node of its own (round 18,
// Go4). Such a shop must not sell or deliver a paid subscription:
// there is no node to serve the buyer, and the old flow took the
// money and delivered a client riding the master node.
func (ws *WebServer) ownNodeMissing() bool {
	if ws.salesScope == "" || ws.db == nil {
		return false
	}
	reseller, err := ws.db.GetReseller(ws.salesScope)
	if err != nil || reseller == nil {
		return true // fail closed: an unreadable tenant sells nothing
	}
	if database.NormalizeNodeMode(reseller.NodeMode) != database.NodeModeOwn {
		return false
	}
	return len(ws.resellerServingNodeIDs(reseller)) == 0
}

// ownNodeWarningText is the buyer/operator-facing "add a node
// first" warning shown in the buy path, education and FAQ.
func ownNodeWarningText(lang string) string {
	return shopText(lang,
		"⚠️ این فروشگاه هنوز نود ندارد و فروش اشتراک ممکن نیست؛ اول نود بزن (مدیر فروشگاه: از داخل پنل، بخش نودها، سرور خودتان را وصل کنید) و بعد خرید کنید. مبلغی از شما گرفته نشده است.",
		"⚠️ This shop has no node yet, so subscriptions cannot be sold; add a node first (shop owner: connect your server from the panel's Nodes section), then buy. No money was taken.")
}

// resellerAllowedPlans is the effective profile-plan set a
// reseller may sell (round 78, host parity): nil AllowedPlans is
// a legacy record and means unrestricted (gaming, the only plan);
// an explicit empty list means NO plan — the admin cleared every
// plan and the reseller must stop selling, never fall back to
// gaming (the old len==0 check was fail-open). Legacy
// social/combined entries migrate to gaming, unknown entries
// drop (so ["junk"] is also no plan, not gaming).
func (ws *WebServer) resellerAllowedPlans(reseller *database.Reseller) []string {
	if reseller.AllowedPlans == nil {
		return []string{"gaming"}
	}
	return matcher.NormalizePlans(reseller.AllowedPlans)
}

// --- admin: reseller CRUD ------------------------------------------------------

// subDomainMu serialises SubDomain uniqueness check + save
// (round 11): two resellers claiming the same domain concurrently
// must not both pass the check.
var subDomainMu sync.Mutex

// telegramUserIDMu serialises TelegramUserID uniqueness check +
// save (round 16): the id is the buyer's panel identity in the
// sales bot (resellerByTelegramID returns the first match), so
// two panels carrying one id made renewals/credits land on an
// arbitrary panel. Lock order: cap lock -> telegramUserIDMu;
// create/provision take it alone around check+save.
var telegramUserIDMu sync.Mutex

// validateTelegramUserID: empty is allowed (admin panel without
// a bot identity); a set id must be a positive numeric Telegram
// id, exactly the shape resellerByTelegramID matches.
func validateTelegramUserID(id string) error {
	if id == "" {
		return nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		return fmt.Errorf("آیدی عددی تلگرام نماینده نامعتبر است")
	}
	return nil
}

// checkTelegramUserIDFree refuses an id another panel already
// carries. Caller holds telegramUserIDMu across check+save.
func (ws *WebServer) checkTelegramUserIDFree(id, selfID string) error {
	if id == "" {
		return nil
	}
	all, err := ws.db.ListResellers()
	if err != nil {
		return internalOpErr(err)
	}
	for i := range all {
		if all[i].ID != selfID && all[i].TelegramUserID == id {
			return fmt.Errorf("این آیدی تلگرام قبلاً برای پنل دیگری ثبت شده است")
		}
	}
	return nil
}

// checkDaysCap bounds every day-count a reseller surface accepts
// (round 13): int64(days)*86400 and time.Duration(days)*24h both
// wrap for huge inputs, landing the expiry in the past instead
// of failing. One cap, shared with the client service.
func checkDaysCap(days int) error {
	if days < 0 || days > service.MaxValidityDays {
		return fmt.Errorf("مدت باید بین ۰ تا %d روز باشد", service.MaxValidityDays)
	}
	return nil
}

type resellerInput struct {
	Username     string  `json:"username"`
	Password     string  `json:"password"`
	Name         string  `json:"name"`
	BrandName    string  `json:"brand_name"`
	NeonColor    string  `json:"neon_color"`
	Enabled      *bool   `json:"enabled"`
	MaxUsers     int     `json:"max_users"`
	TrafficCapGB float64 `json:"traffic_cap_gb"`
	ExpiresAt    int64   `json:"expires_at"`
	// PanelOfferExpiresAt: purchased panel duration end (unix,
	// 0 = none). Present-gated on update like expires_at.
	PanelOfferExpiresAt int64    `json:"panel_offer_expires_at"`
	AllowedPlans        []string `json:"allowed_plans"`
	NodeMode            string   `json:"node_mode"`
	AllowedNodeIDs      []string `json:"allowed_node_ids"`
	BillingMode         string   `json:"billing_mode"`
	TrialDays           int      `json:"trial_days"`
	// DurationDays is the manual («دستی») fixed term in days:
	// required on manual creation (or an explicit future
	// panel_offer_expires_at), and on update it extends the
	// term from max(now, current end) like a renewal.
	DurationDays   int    `json:"duration_days"`
	TelegramUserID string `json:"telegram_user_id"`
	// SubThemeID assigns a subscription theme to this reseller
	// ("" clears back to the panel theme). Pointer: absent = keep.
	SubThemeID *string `json:"sub_theme_id"`
	// AssignedThemeID is the host-panel alias of sub_theme_id
	// (admin-assigned theme); both set differently is refused.
	AssignedThemeID *string `json:"assigned_theme_id"`
	// AllowedThemeIDs is the admin theme allowlist (empty = no
	// restriction). Pointer: absent = keep.
	AllowedThemeIDs *[]string `json:"allowed_theme_ids"`
	SubLocked       *bool     `json:"sub_locked"`
	// IdempotencyKey makes a manual renewal retry-safe (round 17):
	// the dashboard sends one key per renewal intent (header
	// Idempotency-Key or this field); a double-click/retry with
	// the same key replays instead of extending term+volume again.
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

func (ws *WebServer) handleAdminResellers(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		all, err := ws.db.ListResellers()
		if err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		views := ws.viewResellers(all, now)
		writeJSON(w, http.StatusOK, map[string]any{
			"resellers": views, "payg": ws.loadPaygSettings(),
		})
	case http.MethodPost:
		var in resellerInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		reseller, err := ws.createReseller(in, now)
		if err != nil {
			writeOpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ws.viewReseller(reseller, now))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) createReseller(in resellerInput, now int64) (*database.Reseller, error) {
	username := strings.TrimSpace(in.Username)
	if !resellerUsernameRe.MatchString(username) {
		return nil, fmt.Errorf("نام کاربری نماینده نامعتبر است")
	}
	if _, err := ws.db.GetResellerByUsername(username); err == nil {
		return nil, fmt.Errorf("این نام کاربری قبلاً استفاده شده است")
	}
	password := in.Password
	if password == "" {
		password = sbRandomHex(9)
	}
	if err := crypto.ValidatePasswordStrength(username, password); err != nil {
		return nil, err
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, internalOpErr(err)
	}
	nodeMode := in.NodeMode
	if nodeMode == "" {
		nodeMode = ws.defaultPanelNodeMode()
	}
	if nodeMode != database.NodeModeMaster && nodeMode != database.NodeModeOwn {
		return nil, fmt.Errorf("حالت سرور نامعتبر است")
	}
	// Validate the assigned theme before anything is saved, exactly
	// like updateReseller — a create must not persist a theme id
	// that does not exist.
	themeID := ""
	if in.SubThemeID != nil && in.AssignedThemeID != nil &&
		strings.TrimSpace(*in.SubThemeID) != strings.TrimSpace(*in.AssignedThemeID) {
		return nil, fmt.Errorf("sub_theme_id and assigned_theme_id disagree")
	}
	if in.SubThemeID != nil {
		themeID = strings.TrimSpace(*in.SubThemeID)
	} else if in.AssignedThemeID != nil {
		themeID = strings.TrimSpace(*in.AssignedThemeID)
	}
	if themeID != "" && !ws.themeExists(themeID) {
		return nil, fmt.Errorf("تم پیدا نشد")
	}
	var allowedThemes []string
	if in.AllowedThemeIDs != nil {
		var err error
		allowedThemes, err = ws.normalizeAllowedThemeIDs(nil, *in.AllowedThemeIDs)
		if err != nil {
			return nil, err
		}
	}
	if in.MaxUsers < 0 || in.MaxUsers > maxPanelMaxUsers || in.ExpiresAt < 0 ||
		in.PanelOfferExpiresAt < 0 || !validTrafficGB(in.TrafficCapGB) {
		return nil, fmt.Errorf("سقف نماینده نامعتبر است")
	}
	if err := checkDaysCap(in.TrialDays); err != nil {
		return nil, err
	}
	if err := checkDaysCap(in.DurationDays); err != nil {
		return nil, err
	}
	if err := validateTelegramUserID(strings.TrimSpace(in.TelegramUserID)); err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	// Round 78: only an ABSENT allowed_plans (nil) defaults to
	// gaming on create. An explicit [] is the admin saying "no
	// plan may be sold" and must persist as [] — forcing gaming
	// here was fail-open. A non-empty list is canonicalised
	// (legacy social/combined -> gaming, unknowns drop).
	plans := in.AllowedPlans
	if plans == nil {
		plans = []string{"gaming"}
	} else {
		plans = matcher.NormalizePlans(plans)
	}
	// The panel model is chosen explicitly at creation — Pay as
	// you go or دستی (manual); there is no default. A missing or
	// unknown billing_mode is a clear error, never a silent
	// PAYG/legacy panel. (Explicit legacy/trial remain accepted
	// for API compatibility; the panel form offers the two
	// models.)
	mode := strings.TrimSpace(in.BillingMode)
	switch mode {
	case database.BillingPayg, database.BillingManual,
		database.BillingTrial, database.BillingLegacy:
	default:
		return nil, fmt.Errorf("نوع پنل را انتخاب کنید: Pay as you go یا دستی (billing_mode باید payg یا manual باشد)")
	}
	var trialEnds int64
	maxUsers, expiresAt := in.MaxUsers, in.ExpiresAt
	panelOfferExpiresAt := in.PanelOfferExpiresAt
	if in.DurationDays > 0 {
		panelOfferExpiresAt = now + int64(in.DurationDays)*86400
	}
	if mode == database.BillingManual {
		// Fixed term is the model: duration_days, or an explicit
		// future panel_offer_expires_at / expires_at.
		if panelOfferExpiresAt <= now && expiresAt > now {
			panelOfferExpiresAt = expiresAt
		}
		if panelOfferExpiresAt <= now {
			return nil, fmt.Errorf("برای پنل دستی مدت ثابت لازم است؛ duration_days را بیشتر از صفر بفرستید")
		}
		expiresAt = 0 // the term lives in PanelOfferExpiresAt
	}
	if mode == database.BillingTrial {
		days := in.TrialDays
		if days <= 0 {
			days = 1
		}
		trialEnds = now + int64(days)*86400
		if maxUsers == 0 {
			maxUsers = 5
			expiresAt = trialEnds
		}
	}
	reseller := &database.Reseller{
		ID: sbRandomHex(16), Username: username, PasswordHash: hash,
		Name: strings.TrimSpace(in.Name), BrandName: strings.TrimSpace(in.BrandName),
		NeonColor: strings.TrimSpace(in.NeonColor), Enabled: enabled,
		MaxUsers: maxUsers, ExpiresAt: expiresAt, AllowedPlans: plans,
		PanelOfferExpiresAt: panelOfferExpiresAt,
		// An explicit admin cap binds PAYG too; a manual panel's
		// cap (0 = explicitly unlimited) always binds.
		UserCapEnforced: in.MaxUsers > 0 || mode == database.BillingManual,
		NodeMode:        nodeMode, AllowedNodeIDs: in.AllowedNodeIDs,
		TelegramUserID: strings.TrimSpace(in.TelegramUserID),
		SubThemeMode:   "dark", CreatedAt: now, UpdatedAt: now,
		SubThemeID: themeID, SubThemeAssigned: themeID != "",
		AllowedThemeIDs: allowedThemes,
		SubLocked:       in.SubLocked != nil && *in.SubLocked,
	}
	if in.TrafficCapGB > 0 {
		reseller.TrafficCapBytes = trafficGBToBytes(in.TrafficCapGB)
	}
	// Round 16: Telegram id uniqueness check + save are one
	// section (see telegramUserIDMu).
	telegramUserIDMu.Lock()
	if err := ws.checkTelegramUserIDFree(reseller.TelegramUserID, reseller.ID); err != nil {
		telegramUserIDMu.Unlock()
		return nil, err
	}
	if err := ws.db.SaveReseller(*reseller); err != nil {
		telegramUserIDMu.Unlock()
		return nil, internalOpErr(err)
	}
	telegramUserIDMu.Unlock()
	// From here a failure must not leave an orphan reseller (with
	// or without a wallet) behind a reported error.
	compensate := func(err error) (*database.Reseller, error) {
		_ = ws.db.DeleteResellerWallet(reseller.ID)
		if derr := ws.db.DeleteReseller(reseller.ID); derr != nil {
			return nil, internalOpErr(fmt.Errorf("%v (compensating delete also failed: %v)", err, derr))
		}
		return nil, internalOpErr(err)
	}
	if _, err := ws.ensureResellerWallet(reseller.ID, mode, now, trialEnds); err != nil {
		return compensate(err)
	}
	if mode == database.BillingTrial {
		err := ws.setWalletBillingMode(reseller.ID, mode, now, trialEnds, func(w *database.ResellerWallet) {
			w.TrialEndsAt, w.Suspended = trialEnds, false
		})
		if err != nil {
			return compensate(err)
		}
	}
	ws.emitPublicEvent("reseller.created", map[string]any{
		"id": reseller.ID, "username": reseller.Username, "name": reseller.Name,
	})
	return reseller, nil
}

func (ws *WebServer) handleAdminResellerItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/resellers/"), "/")
	parts := strings.Split(rest, "/")
	// Exact arity before anything mutates: <id>, <id>/wallet and
	// <id>/clients only — /wallet/extra or /clients/extra is a 404,
	// never a wallet charge or a client create.
	if len(parts) > 2 || (len(parts) == 2 && parts[1] != "wallet" && parts[1] != "clients") {
		httpx.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	id := parts[0]
	reseller, err := ws.db.GetReseller(id)
	if err != nil || reseller == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "نماینده پیدا نشد")
		return
	}
	now := time.Now().Unix()
	if len(parts) == 2 {
		switch parts[1] {
		case "wallet":
			ws.handleAdminResellerWallet(w, r, reseller, now)
		case "clients":
			ws.handleAdminResellerClients(w, r, reseller, now)
		}
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, ws.viewReseller(reseller, now))
	case http.MethodPut, http.MethodPost:
		// Round 17: a manual renewal from the dashboard is a money
		// operation — honour Idempotency-Key (header, or the
		// idempotency_key body field promoted to it) exactly like
		// the public API, so a double-click/retry replays the
		// first response instead of extending term+volume again.
		// No key = plain run (updateReseller still stamps a body
		// key on the wallet for its own replay guard).
		if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" && r.Body != nil {
			peek, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			r.Body = io.NopCloser(bytes.NewReader(peek))
			var probe struct {
				IdempotencyKey string `json:"idempotency_key"`
			}
			if json.Unmarshal(peek, &probe) == nil &&
				strings.TrimSpace(probe.IdempotencyKey) != "" {
				r.Header.Set("Idempotency-Key", strings.TrimSpace(probe.IdempotencyKey))
			}
		}
		service.RunPublicIdempotent(ws.db, w, r,
			"session:"+ws.sessionIdentity(r).Username,
			func(w http.ResponseWriter, status int, code, message string) {
				httpx.WriteJSONError(w, status, message)
			}, func(w http.ResponseWriter) {
				ws.updateResellerFromDashboard(w, r, reseller, now)
			})
	case http.MethodDelete:
		if err := ws.deleteResellerCascade(reseller, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

func (ws *WebServer) updateResellerFromDashboard(w http.ResponseWriter, r *http.Request, reseller *database.Reseller, now int64) {
	// Parse a present-map exactly like the public API: a field the panel
	// form omits keeps its stored value; an explicit zero/empty clears.
	// Round 65: a 200KB logo is ~273KB of base64 inside
	// this JSON; the old 64KB cap rejected the WHOLE
	// settings save for any logo over ~48KB.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 320<<10))
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	var in resellerInput
	if err := json.Unmarshal(body, &in); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	present := map[string]bool{}
	for k := range raw {
		present[k] = true
	}
	if err := ws.updateReseller(reseller, in, now, present); err != nil {
		writeOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws.viewReseller(reseller, now))
}

// deleteResellerCascade deletes the tenant and everything it
// owns ATOMICALLY (round 13): one bolt transaction in the
// database layer (clients, billing segments, gateways/nodes/join
// codes, wallet/ledger, sales-bot state, dangling node
// assignments, the reseller row last). The old sequence of
// independent deletes pressed on after a failure and removed
// the reseller row over a partial cascade, so the leftovers
// could never be retried (the route 404s once the row is gone).
// Now a failure rolls everything back and the delete is simply
// retryable; deleted:true is only reported after the full
// cascade committed.
func (ws *WebServer) deleteResellerCascade(reseller *database.Reseller, now int64) error {
	// Round 14: the delete shares its locks with every operation
	// that could resurrect the tenant — salesBotMu (bot passes),
	// the tenant's cap lock (panel client create/edit, reseller
	// update/settings) and paygMu (bill/credit/debit/sweep) — in
	// the global order salesBotMu -> cap -> paygMu. The old
	// sales-only lock let a concurrent PAYG credit or panel edit
	// save its stale snapshot back over the cascade.
	ws.salesBotMu.Lock()
	unlockCaps := lockResellerCaps(reseller.ID)
	paygMu.Lock()
	// A gateway callback mid-verification (phase 1 reserved the
	// attempt, the network verify runs lock-free) must settle or
	// refund first: deleting now would clear the order/state the
	// verified money needs to land in. Refuse with a clear,
	// retryable error instead of stranding the payment.
	if st, err := ws.loadSalesBotStateForScopeErr(reseller.ID); err == nil && st != nil {
		for _, o := range st.Orders {
			if o != nil && o.CallbackInFlightAt > 0 &&
				now-o.CallbackInFlightAt < callbackInFlightWindowSecs {
				paygMu.Unlock()
				unlockCaps()
				ws.salesBotMu.Unlock()
				return fmt.Errorf("پرداخت آنلاین این نماینده در حال تأیید است؛ چند لحظه بعد دوباره حذف را امتحان کنید تا پول خریدار گم نشود")
			}
		}
	}
	err := ws.db.DeleteResellerCascadeAtomic(reseller.ID,
		salesBotStateKey(reseller.ID), &salesBotState{})
	paygMu.Unlock()
	unlockCaps()
	ws.salesBotMu.Unlock()
	if err != nil {
		return err
	}
	// Round 48: the deleted reseller's bot must stop receiving
	// updates at Telegram too. The cascade committed, so this
	// is best-effort (a Telegram failure cannot un-delete the
	// tenant, and the webhook secret is already gone with the
	// row, so anything still delivered is refused here) — but
	// it must be deleteWebhook, never a re-registering sync.
	if strings.TrimSpace(reseller.BotToken) != "" {
		ctx, cancel := context.WithTimeout(context.Background(),
			15*time.Second)
		if err := ws.telegramCall(ctx, reseller.BotToken,
			"deleteWebhook",
			map[string]any{"drop_pending_updates": false},
			nil); err != nil {
			log.Printf("[Resellers] deleteWebhook after deleting reseller %s failed: %v", reseller.ID, err)
		}
		cancel()
	}
	if ws.sessions != nil {
		ws.sessions.DeleteForUser("reseller:" + reseller.ID)
	}
	// The delete has committed; a gateway-config bump failure
	// must not report the cascade as failed (it cannot be
	// retried — the tenant is gone). Log it; gateways re-pull on
	// their next config version/heartbeat cycle.
	if err := ws.bumpAllGatewayConfigsErr(now); err != nil {
		log.Printf("[Resellers] gateway bump after deleting reseller %s failed: %v", reseller.ID, err)
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
}

// updateReseller applies an admin reseller edit. Only fields in the
// present-set are applied, so omission never clears a stored value
// (a bot or a partial panel form toggling "enabled" cannot wipe
// name/caps); an explicit zero/empty in the payload does clear.
// present==nil applies no present-gated field at all.
func (ws *WebServer) updateReseller(reseller *database.Reseller, in resellerInput, now int64, present map[string]bool) error {
	has := func(k string) bool { return present != nil && present[k] }
	// Validate everything rejectable before mutating anything, so a
	// refused edit cannot kill sessions or half-apply.
	if in.NodeMode != "" && in.NodeMode != database.NodeModeMaster && in.NodeMode != database.NodeModeOwn {
		return fmt.Errorf("حالت سرور نامعتبر است")
	}
	in.BillingMode = strings.TrimSpace(in.BillingMode)
	if in.BillingMode != "" {
		switch in.BillingMode {
		case database.BillingLegacy, database.BillingPayg,
			database.BillingTrial, database.BillingManual:
		default:
			return fmt.Errorf("حالت صورتحساب نامعتبر است؛ نوع پنل Pay as you go یا دستی است")
		}
	}
	if in.SubThemeID != nil && in.AssignedThemeID != nil &&
		strings.TrimSpace(*in.SubThemeID) != strings.TrimSpace(*in.AssignedThemeID) {
		return fmt.Errorf("sub_theme_id and assigned_theme_id disagree")
	}
	assignedTheme := in.SubThemeID
	if assignedTheme == nil {
		assignedTheme = in.AssignedThemeID
	}
	if assignedTheme != nil {
		if themeID := strings.TrimSpace(*assignedTheme); themeID != "" &&
			!ws.themeValidForReseller(reseller, themeID) {
			return fmt.Errorf("تم پیدا نشد")
		}
	}
	var allowedThemes []string
	if in.AllowedThemeIDs != nil {
		var err error
		allowedThemes, err = ws.normalizeAllowedThemeIDs(reseller, *in.AllowedThemeIDs)
		if err != nil {
			return err
		}
	}
	if (has("max_users") && (in.MaxUsers < 0 || in.MaxUsers > maxPanelMaxUsers)) ||
		(has("expires_at") && in.ExpiresAt < 0) ||
		(has("panel_offer_expires_at") && in.PanelOfferExpiresAt < 0) ||
		(has("traffic_cap_gb") && !validTrafficGB(in.TrafficCapGB)) {
		return fmt.Errorf("سقف نماینده نامعتبر است")
	}
	if err := checkDaysCap(in.TrialDays); err != nil {
		return err
	}
	if err := checkDaysCap(in.DurationDays); err != nil {
		return err
	}
	if len(strings.TrimSpace(in.IdempotencyKey)) > 128 {
		return fmt.Errorf("کلید idempotency بیش از حد طولانی است")
	}
	if has("telegram_user_id") {
		if err := validateTelegramUserID(strings.TrimSpace(in.TelegramUserID)); err != nil {
			return err
		}
	}
	// Round 14: the edit runs under the tenant's cap lock (the
	// delete cascade takes it too) on a freshly reloaded row. The
	// old path mutated the caller's snapshot unlocked and upserted
	// it: an edit racing a delete resurrected the tenant, and two
	// concurrent edits silently lost each other's fields.
	unlock := lockResellerCaps(reseller.ID)
	defer unlock()
	if has("telegram_user_id") {
		// Round 16: uniqueness check + save are one section
		// (lock order cap -> telegramUserIDMu).
		telegramUserIDMu.Lock()
		defer telegramUserIDMu.Unlock()
		if err := ws.checkTelegramUserIDFree(strings.TrimSpace(in.TelegramUserID), reseller.ID); err != nil {
			return err
		}
	}
	fresh, err := ws.db.GetReseller(reseller.ID)
	if err != nil || fresh == nil {
		return fmt.Errorf("نماینده پیدا نشد؛ ممکن است حذف شده باشد")
	}
	*reseller = *fresh
	if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
		return internalOpErr(err)
	}
	// Current model before the edit, for conversion/renewal
	// accounting below.
	currentMode := database.BillingLegacy
	if wallet, err := ws.db.GetResellerWallet(reseller.ID); err == nil && wallet != nil {
		currentMode = wallet.BillingMode
	}
	oldTrafficCap := reseller.TrafficCapBytes
	// Round 17: an admin manual renewal carrying an idempotency
	// key is applied once. The wallet stamps the key hash plus
	// the absolute term end it granted (beginManualTerm); a retry
	// re-applies that same end and the same volume carry instead
	// of extending term and volume a second time.
	renewalOrderID := ""
	renewalAppliedExpiry := int64(0)
	if key := strings.TrimSpace(in.IdempotencyKey); key != "" &&
		in.BillingMode == database.BillingManual &&
		has("duration_days") && in.DurationDays > 0 {
		sum := sha256.Sum256([]byte(reseller.ID + "|" + key))
		renewalOrderID = "admin-renewal:" + hex.EncodeToString(sum[:16])
		if wallet, werr := ws.db.GetResellerWallet(reseller.ID); werr == nil &&
			wallet != nil && wallet.ManualOrderID == renewalOrderID &&
			wallet.ManualTermExpiresAt > 0 {
			renewalAppliedExpiry = wallet.ManualTermExpiresAt
		}
	}
	if in.Username != "" && in.Username != reseller.Username {
		if !resellerUsernameRe.MatchString(in.Username) {
			return fmt.Errorf("نام کاربری نماینده نامعتبر است")
		}
		if _, err := ws.db.GetResellerByUsername(in.Username); err == nil {
			return fmt.Errorf("این نام کاربری قبلاً استفاده شده است")
		}
		reseller.Username = in.Username
	}
	if in.Password != "" {
		if err := crypto.ValidatePasswordStrength(reseller.Username, in.Password); err != nil {
			return err
		}
		hash, err := crypto.HashPassword(in.Password)
		if err != nil {
			return internalOpErr(err)
		}
		reseller.PasswordHash = hash
	}
	if has("name") {
		reseller.Name = in.Name
	}
	if has("brand_name") {
		reseller.BrandName = in.BrandName
	}
	if has("neon_color") {
		reseller.NeonColor = in.NeonColor
	}
	if in.Enabled != nil {
		reseller.Enabled = *in.Enabled
	}
	if has("max_users") {
		reseller.MaxUsers = in.MaxUsers
		// Explicit admin edit: the cap now binds PAYG as well
		// (0 = explicitly unlimited).
		reseller.UserCapEnforced = true
	}
	if has("expires_at") {
		reseller.ExpiresAt = in.ExpiresAt
	}
	if has("panel_offer_expires_at") {
		reseller.PanelOfferExpiresAt = in.PanelOfferExpiresAt
	}
	if has("traffic_cap_gb") {
		if in.TrafficCapGB > 0 {
			reseller.TrafficCapBytes = trafficGBToBytes(in.TrafficCapGB)
		} else {
			reseller.TrafficCapBytes = 0
		}
	}
	if has("allowed_plans") {
		// Round 78: [] clears every plan (selling stops); null
		// restores legacy unrestricted; a list is canonicalised.
		if in.AllowedPlans == nil {
			reseller.AllowedPlans = nil
		} else {
			reseller.AllowedPlans = matcher.NormalizePlans(in.AllowedPlans)
		}
	}
	if in.NodeMode != "" {
		reseller.NodeMode = in.NodeMode
	}
	if has("allowed_node_ids") {
		reseller.AllowedNodeIDs = in.AllowedNodeIDs
	}
	if has("telegram_user_id") {
		reseller.TelegramUserID = strings.TrimSpace(in.TelegramUserID)
	}
	if assignedTheme != nil {
		reseller.SubThemeID = strings.TrimSpace(*assignedTheme)
		reseller.SubThemeAssigned = reseller.SubThemeID != ""
	}
	if in.AllowedThemeIDs != nil {
		reseller.AllowedThemeIDs = allowedThemes
	}
	if in.SubLocked != nil {
		reseller.SubLocked = *in.SubLocked
	}
	// Manual term extension: duration_days extends from the
	// current future end (renewal never loses paid time), or
	// from now when the term already ran out.
	if renewalAppliedExpiry > 0 {
		reseller.PanelOfferExpiresAt = renewalAppliedExpiry
	} else if has("duration_days") && in.DurationDays > 0 {
		base := now
		if reseller.PanelOfferExpiresAt > base {
			base = reseller.PanelOfferExpiresAt
		}
		reseller.PanelOfferExpiresAt = base + int64(in.DurationDays)*86400
	}
	// Converting to manual, or an explicit manual renewal
	// (billing_mode=manual + duration_days), starts a fresh
	// volume: any unconsumed volume carries over on top of a
	// newly set cap.
	manualRenewal := in.BillingMode == database.BillingManual &&
		(currentMode != database.BillingManual ||
			(has("duration_days") && in.DurationDays > 0))
	if in.BillingMode == database.BillingManual {
		if reseller.PanelOfferExpiresAt <= now && reseller.ExpiresAt > now {
			reseller.PanelOfferExpiresAt = reseller.ExpiresAt
		}
		if reseller.PanelOfferExpiresAt <= now {
			return fmt.Errorf("برای پنل دستی مدت ثابت لازم است؛ duration_days را بیشتر از صفر بفرستید")
		}
		reseller.ExpiresAt = 0
		reseller.UserCapEnforced = true
	}
	if manualRenewal {
		// Round 16: fold + carry + accumulator reset + baseline
		// in one paygMu section (beginManualTerm), after every
		// validation above and before the reseller save. The
		// old flow computed the carry from a stale sync, saved,
		// then baselined with a swallowed read error —
		// consumption in between was free, and a failed baseline
		// emptied the seen map.
		carry, err := ws.beginManualTerm(reseller.ID, renewalOrderID, oldTrafficCap, now, reseller.PanelOfferExpiresAt)
		if err != nil {
			return internalOpErr(err)
		}
		if has("traffic_cap_gb") && currentMode == database.BillingManual &&
			oldTrafficCap > 0 && reseller.TrafficCapBytes > 0 {
			reseller.TrafficCapBytes = saturatingAddInt64(carry, reseller.TrafficCapBytes)
		}
	}
	// Round 17: converting a manual panel to PAYG by admin edit
	// must drop the manual term/traffic cap, exactly like the
	// purchase conversion does. Keeping them left the stale
	// PanelOfferExpiresAt capping every new user's expiry (born
	// dead once it passed) and the manual traffic cap on a wallet
	// panel. Explicit values in this same edit win.
	if in.BillingMode == database.BillingPayg &&
		currentMode == database.BillingManual {
		if !has("panel_offer_expires_at") &&
			!(has("duration_days") && in.DurationDays > 0) {
			reseller.PanelOfferExpiresAt = 0
		}
		if !has("traffic_cap_gb") {
			reseller.TrafficCapBytes = 0
		}
	}
	reseller.UpdatedAt = now
	if err := ws.db.UpdateResellerIfExists(*reseller); err != nil {
		return internalOpErr(err)
	}
	if in.Password != "" && ws.sessions != nil {
		ws.sessions.DeleteForUser("reseller:" + reseller.ID)
	}
	if in.BillingMode != "" && !manualRenewal {
		// Under paygMu on the freshest row: the old unlocked
		// read-modify-write lost concurrent bill/credit updates.
		// A manual renewal already landed its wallet step in
		// beginManualTerm above.
		err := ws.setWalletBillingMode(reseller.ID, in.BillingMode, now, 0, func(wallet *database.ResellerWallet) {
			switch in.BillingMode {
			case database.BillingTrial:
				days := in.TrialDays
				if days <= 0 {
					days = 1
				}
				wallet.TrialEndsAt = now + int64(days)*86400
				wallet.Suspended = false
			case database.BillingManual:
				wallet.TrialEndsAt = 0
				wallet.Suspended = false
			case database.BillingPayg:
				wallet.TrialEndsAt = 0
				wallet.Suspended = wallet.BalanceMicro <= 0
			}
		})
		if err != nil {
			return internalOpErr(err)
		}
	}
	// Re-sync under the new caps/term so a manual panel whose
	// cap or expiry just moved flips suspension immediately
	// (and a PAYG edit settles at the current price).
	if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
		return internalOpErr(err)
	}
	if err := ws.bumpAllGatewayConfigsErr(now); err != nil {
		return internalOpErr(err)
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
}

// walletTxPage reads one bounded page of a reseller's wallet
// ledger for a wallet view (round 15). ?limit= (default 200, max
// 500) and ?offset= page from the oldest entry; without offset
// the latest page is returned, so existing consumers keep seeing
// the most recent transactions in the same ascending order, now
// with tx_total/tx_offset/tx_has_more/tx_has_older alongside.
func (ws *WebServer) walletTxPage(r *http.Request, resellerID string) (map[string]any, error) {
	limit, offset := database.WalletTxPageDefaultLimit, -1
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, database.WalletTxPageMaxLimit)
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	txs, total, effectiveOffset, err := ws.db.ListResellerWalletTxPage(resellerID, limit, offset)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"tx": txs, "tx_total": total, "tx_limit": limit,
		"tx_offset":    effectiveOffset,
		"tx_has_more":  effectiveOffset+len(txs) < total,
		"tx_has_older": effectiveOffset > 0,
	}, nil
}

func (ws *WebServer) handleAdminResellerWallet(w http.ResponseWriter, r *http.Request, reseller *database.Reseller, now int64) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		wallet, active := ws.resellerWalletState(reseller, now, true)
		if wallet == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "wallet unavailable")
			return
		}
		page, err := ws.walletTxPage(r, reseller.ID)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "wallet transactions unavailable")
			return
		}
		page["wallet"] = walletView(wallet, ws.loadPaygSettings())
		page["service_active"] = active
		writeJSON(w, http.StatusOK, page)
	case http.MethodPost:
		var in struct {
			Action  string `json:"action"` // credit|debit
			Amount  int64  `json:"amount"`
			Kind    string `json:"kind"`
			OrderID string `json:"order_id"`
			Detail  string `json:"detail"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.Amount <= 0 {
			httpx.WriteJSONError(w, http.StatusBadRequest, "مبلغ نامعتبر است")
			return
		}
		if err := validatePublicWalletKind(in.Kind, in.OrderID); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		var wallet *database.ResellerWallet
		var done bool
		var err error
		switch in.Action {
		case "credit", "":
			wallet, done, err = ws.creditResellerWallet(reseller.ID, in.Amount, in.Kind, in.OrderID, now, in.Detail)
		case "debit":
			wallet, done, err = ws.debitResellerWallet(reseller.ID, in.Amount, in.Kind, in.OrderID, now, in.Detail)
		default:
			httpx.WriteJSONError(w, http.StatusBadRequest, "عملیات نامعتبر است")
			return
		}
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if wallet == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "wallet unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"wallet": walletView(wallet, ws.loadPaygSettings()), "applied": done,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) handleAdminResellerClients(w http.ResponseWriter, r *http.Request, reseller *database.Reseller, now int64) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, map[string]any{"clients": ws.resellerClientViews(reseller.ID)})
	case http.MethodPost:
		var in resellerClientInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		client, err := ws.createResellerClient(reseller, in, now)
		if err != nil {
			writeOpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ws.clients.ViewClient(client))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) resellerClientViews(resellerID string) []service.ClientView {
	return ws.resellerClientViewsFor(resellerID, false)
}

// resellerClientViewsFor hides the registration secret from the
// reseller surface in no-password mode: the reseller hands the
// buyer only the subscription link then.
func (ws *WebServer) resellerClientViewsFor(resellerID string, hideSecret bool) []service.ClientView {
	clients, _ := ws.db.ListClients()
	views := []service.ClientView{}
	for i := range clients {
		if clients[i].OwnerResellerID == resellerID {
			view := ws.clients.ViewClient(&clients[i])
			if hideSecret {
				view.RegisterSecret = ""
			}
			views = append(views, view)
		}
	}
	return views
}

// --- reseller user creation with caps -------------------------------------------

type resellerClientInput struct {
	Name     string `json:"name"`
	Username string `json:"username"`
	Customer string `json:"customer"`
	Days     int    `json:"days"`
	Months   int    `json:"months"`
	// ExpiresAt is the exact expiry (RFC 3339 from the portal
	// picker, or unix seconds); set, it wins over Days/Months.
	ExpiresAt         *time.Time `json:"expires_at"`
	ExpiresAtUnix     *int64     `json:"expires_at_unix"`
	TrafficResetCycle string     `json:"traffic_reset_cycle"`
	Enabled           *bool      `json:"enabled"`
	DownloadEnabled   *bool      `json:"download_enabled"`
	IP                string     `json:"ip"`
	NodeID            string     `json:"node_id"`
	ProfilePlan       string     `json:"profile_plan"`
	TrafficLimitGB    float64    `json:"traffic_limit_gb"`
	MaxClients        int        `json:"max_clients"`
	CustomPolicies    []string   `json:"custom_policies"`
	AllowedIPs        []string   `json:"allowed_ips"`
	Note              string     `json:"note"`
	// MaxClientsSet distinguishes an explicit max_clients (must
	// be 1..5; explicit 0 is refused, never unlimited) from an
	// omitted one (default 1).
	MaxClientsSet bool `json:"-"`
	// grandfatherPlan: edit of an existing user may keep a plan
	// that is no longer allowed, without extending expiry.
	grandfatherPlan bool
}

func (in *resellerClientInput) UnmarshalJSON(data []byte) error {
	type alias resellerClientInput
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := json.Unmarshal(data, (*alias)(in)); err != nil {
		return err
	}
	_, in.MaxClientsSet = raw["max_clients"]
	return nil
}

// effectiveMaxClients is the device count a reseller-path user
// gets: omitted = 1, explicit must already have passed 1..5.
func (in resellerClientInput) effectiveMaxClients() int {
	if in.MaxClients <= 0 {
		return 1
	}
	return in.MaxClients
}

// resellerCapLocks serialises cap-check + mutation per reseller
// (round 7): concurrent creates each passed the user/traffic cap
// check against the same pre-create snapshot and together exceeded
// it; a traffic edit raced creates the same way. Lock order:
// resellerCapMu -> paygMu -> gatewayMu (caps settle billing, the
// create path bumps gateways); nothing takes a cap lock while
// holding paygMu/gatewayMu. Entries are never removed — bounded by
// the reseller count.
var resellerCapLocks sync.Map // resellerID -> *sync.Mutex

func lockResellerCaps(resellerID string) func() {
	mu, _ := resellerCapLocks.LoadOrStore(resellerID, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// resellerClientExpiryCap is the latest expiry a reseller's user
// may carry (0 = uncapped): the legacy reseller expiry for legacy
// panels, and the purchased panel-offer end in every mode — a user
// must not outlive the panel duration the buyer paid for.
func (ws *WebServer) resellerClientExpiryCap(reseller *database.Reseller, now int64) int64 {
	capAt := int64(0)
	wallet, _ := ws.resellerWalletState(reseller, now, false)
	if reseller.ExpiresAt > 0 && (wallet == nil ||
		wallet.BillingMode == database.BillingLegacy ||
		wallet.BillingMode == database.BillingManual) {
		capAt = reseller.ExpiresAt
	}
	if reseller.PanelOfferExpiresAt > 0 && (capAt == 0 || reseller.PanelOfferExpiresAt < capAt) {
		capAt = reseller.PanelOfferExpiresAt
	}
	return capAt
}

// checkResellerClientCaps enforces the host rules: allowed node,
// allowed plan, service active for new users, user cap (legacy/
// trial always, PAYG when the offer/admin set it), allocated-
// traffic cap and expiry cap.
// defaultNodeChoiceFor resolves an empty node choice (the
// portal's "default node" option) to a node that can actually
// serve this reseller's users (round 19): the built-in default
// node only when it is assigned to a master-mode panel, else
// the first allowed node (like bot provisioning), else "" —
// no serving node exists and the create must refuse instead of
// minting a dead user PAYG then bills for.
func (ws *WebServer) defaultNodeChoiceFor(reseller *database.Reseller) string {
	allowed := ws.allowedNodeIDsFor(reseller)
	for _, id := range allowed {
		if id == database.DefaultInternalNodeID {
			return id
		}
	}
	if len(allowed) > 0 {
		return allowed[0]
	}
	return ""
}

func (ws *WebServer) checkResellerClientCaps(reseller *database.Reseller, in resellerClientInput, existing *database.Client, now int64) error {
	{
		// Round 19: an empty NodeID means the built-in default
		// node, which only serves master-mode panels it was
		// assigned to. Own-mode / unassigned panels used to mint
		// users on it that no engine ever served, while PAYG
		// billed the per-user fee. Editing a user already on
		// that node is grandfathered (never trapped), creating
		// or moving onto it is not.
		effectiveNode := in.NodeID
		if effectiveNode == "" {
			effectiveNode = database.DefaultInternalNodeID
		}
		allowed := false
		for _, id := range ws.allowedNodeIDsFor(reseller) {
			if id == effectiveNode {
				allowed = true
			}
		}
		grandfathered := existing != nil &&
			(existing.NodeID == in.NodeID ||
				(in.NodeID == "" && existing.NodeID == database.DefaultInternalNodeID) ||
				(existing.NodeID == "" && in.NodeID == database.DefaultInternalNodeID))
		if !allowed && !grandfathered {
			if len(ws.allowedNodeIDsFor(reseller)) == 0 {
				return fmt.Errorf("هنوز نودی برای پنل شما فعال نیست؛ اول نود وصل کنید یا از مدیر بخواهید نود اختصاص دهد، بعد کاربر بسازید")
			}
			return fmt.Errorf("این نود به شما اختصاص داده نشده است؛ یک نود مجاز انتخاب کنید")
		}
	}
	plan := in.ProfilePlan
	if plan == "" {
		plan = "gaming"
	}
	planOK := false
	for _, p := range ws.resellerAllowedPlans(reseller) {
		if p == plan {
			planOK = true
		}
	}
	if !planOK {
		// Grandfather (host parity): editing an existing user
		// may keep its now-disallowed plan, but never extend
		// its expiry under that plan. Create/renewal never.
		grandfathered := in.grandfatherPlan && existing != nil &&
			existing.ProfilePlan == plan
		if !grandfathered {
			return fmt.Errorf("این پلن برای شما مجاز نیست")
		}
		// Round 35: months and an exact expiry extend just as
		// surely as days do -- checking Days alone let a
		// grandfathered user be renewed for a year under the
		// removed plan through the new fields.
		if !existing.ExpiresAt.IsZero() {
			var requested int64
			switch {
			case in.ExpiresAt != nil && !in.ExpiresAt.IsZero():
				requested = in.ExpiresAt.Unix()
			case in.ExpiresAtUnix != nil && *in.ExpiresAtUnix > 0:
				requested = *in.ExpiresAtUnix
			case in.Days > 0 || in.Months > 0:
				requested = service.AddCalendarDuration(
					time.Unix(now, 0), in.Months, in.Days).Unix()
			}
			if requested > existing.ExpiresAt.Unix() {
				return fmt.Errorf("این پلن برای شما مجاز نیست؛ تمدید با پلن حذف‌شده ممکن نیست")
			}
		}
	}
	if in.MaxClients > 5 || in.MaxClients < 0 ||
		(in.MaxClientsSet && in.MaxClients < 1) {
		return fmt.Errorf("تعداد دستگاه هر کاربر باید بین ۱ تا ۵ باشد")
	}
	if !validTrafficGB(in.TrafficLimitGB) {
		return fmt.Errorf("حجم یا مدت کاربر نامعتبر است")
	}
	if err := checkDaysCap(in.Days); err != nil {
		return err
	}
	if in.Months < 0 || in.Months > 120 {
		return fmt.Errorf("حجم یا مدت کاربر نامعتبر است")
	}
	// Round 35: the edit path mutates the stored row directly,
	// bypassing ProvisionClient's length validation; enforce
	// the same bounds here so create and edit agree.
	if len([]rune(strings.TrimSpace(in.Name))) > 80 ||
		len([]rune(strings.TrimSpace(in.Username))) > 80 ||
		len([]rune(strings.TrimSpace(in.Customer))) > 80 ||
		len([]rune(in.Note)) > 500 {
		return fmt.Errorf("نام، مشتری یا یادداشت بیش از حد طولانی است")
	}
	if _, ok := service.NormalizeTrafficCycle(in.TrafficResetCycle); !ok {
		return fmt.Errorf("چرخهٔ ریست حجم معتبر نیست")
	}
	wallet, active := ws.resellerWalletState(reseller, now, true)
	mode := database.BillingLegacy
	if wallet != nil {
		mode = wallet.BillingMode
	}
	if existing == nil && !active {
		if manualPanelExpired(reseller, now) ||
			(reseller.PanelOfferExpiresAt > 0 && reseller.PanelOfferExpiresAt <= now) {
			return fmt.Errorf("مدت پنل شما تمام شده است؛ برای ساخت کاربر تازه اول پنل را تمدید کنید")
		}
		if mode == database.BillingManual {
			return fmt.Errorf("حجم پنل شما تمام شده است؛ برای ساخت کاربر تازه اول پنل را تمدید کنید")
		}
		return fmt.Errorf("موجودی کیف پول پنل تمام شده است؛ اول کیف پول پنل را شارژ کنید")
	}
	// Round 19: fail closed. Swallowing this error counted zero
	// users / zero allocated traffic, so a transient read failure
	// waved creates straight past the user and traffic caps.
	clients, err := ws.db.ListClientsRaw()
	if err != nil {
		return internalOpErr(fmt.Errorf("cap check unavailable: %w", err))
	}
	users := 0
	var allocated int64
	for _, c := range clients {
		if c.OwnerResellerID != reseller.ID {
			continue
		}
		users++
		if existing == nil || c.ID != existing.ID {
			allocated = saturatingAddInt64(allocated, trafficGBToBytes(c.TrafficLimitGB))
		}
	}
	// User cap: legacy/trial always enforce MaxUsers; PAYG
	// enforces it when the cap came from a panel-offer purchase
	// or an explicit admin edit (UserCapEnforced) — existing PAYG
	// panels without that mark keep their historical uncapped
	// behaviour until they buy/renew under an offer. Users above
	// a lowered cap are never deleted; new creates stay blocked
	// until the count drops below the cap.
	if existing == nil && reseller.MaxUsers > 0 && users >= reseller.MaxUsers &&
		(mode != database.BillingPayg || reseller.UserCapEnforced) {
		return fmt.Errorf("سقف کاربر پنل شما پر شده است (حداکثر %d کاربر)؛ برای ساخت کاربر تازه اول یک کاربر حذف کنید یا پنل را با سقف بالاتر تمدید کنید", reseller.MaxUsers)
	}
	if mode == database.BillingLegacy && reseller.TrafficCapBytes > 0 {
		if in.TrafficLimitGB <= 0 {
			return fmt.Errorf("برای کاربر سقف حجم تعیین کنید؛ سقف نماینده محدود است")
		}
		if trafficGBToBytes(in.TrafficLimitGB) > reseller.TrafficCapBytes-allocated || allocated > reseller.TrafficCapBytes {
			return fmt.Errorf("سقف حجم نماینده رد می‌شود")
		}
	}
	return nil
}

func (ws *WebServer) createResellerClient(reseller *database.Reseller, in resellerClientInput, now int64) (*database.Client, error) {
	if strings.TrimSpace(in.Name) == "" {
		in.Name = in.Username
	}
	if strings.TrimSpace(in.Name) == "" {
		return nil, fmt.Errorf("نام کاربر لازم است")
	}
	// Cap check and the create it guards are one critical section
	// per reseller; the check re-reads the client set inside it.
	unlock := lockResellerCaps(reseller.ID)
	defer unlock()
	// Round 14: a failed reload is a hard stop, never "continue
	// with the stale object" — that created users (and a wallet)
	// for a tenant deleted while the request was in flight.
	fresh, err := ws.db.GetReseller(reseller.ID)
	if err != nil || fresh == nil {
		return nil, fmt.Errorf("نماینده پیدا نشد؛ ممکن است حذف شده باشد")
	}
	reseller = fresh
	if in.NodeID == "" {
		// Round 19: "default node" resolves to a node that can
		// serve this panel (see defaultNodeChoiceFor); when none
		// exists the cap check below refuses the dead user.
		in.NodeID = ws.defaultNodeChoiceFor(reseller)
	}
	if err := ws.checkResellerClientCaps(reseller, in, nil, now); err != nil {
		return nil, err
	}
	// Round 22: a reseller may register the buyer's public IP
	// manually at creation (host parity) — the portal form sends
	// allowed_ips, older callers the singular ip. Validate BEFORE
	// provisioning so a bad/private/over-cap/duplicate address
	// creates nothing (no ownerless user, no billing row). The
	// IP mutex serialises duplicate-check + save across tenants:
	// two resellers claiming one address must not both win.
	rawIPs := append([]string(nil), in.AllowedIPs...)
	if strings.TrimSpace(in.IP) != "" {
		rawIPs = append(rawIPs, in.IP)
	}
	ips, err := normalizeClientIPs(rawIPs, in.effectiveMaxClients())
	if err != nil {
		return nil, err
	}
	if err := ws.validateManualClientIPs(ips); err != nil {
		return nil, err
	}
	if len(ips) > 0 {
		resellerClientIPMu.Lock()
		defer resellerClientIPMu.Unlock()
		for _, ip := range ips {
			if found, _ := ws.db.IPOwner(ip, ""); found {
				return nil, errDuplicateClientIP
			}
		}
	}
	plan := in.ProfilePlan
	if plan == "" {
		plan = "gaming"
	}
	var expiresAt time.Time
	if in.ExpiresAt != nil && !in.ExpiresAt.IsZero() {
		expiresAt = *in.ExpiresAt
	} else if in.ExpiresAtUnix != nil && *in.ExpiresAtUnix > 0 {
		expiresAt = time.Unix(*in.ExpiresAtUnix, 0)
	}
	client, err := ws.clients.ProvisionClient(service.CreateClientRequest{
		Name: strings.TrimSpace(in.Name), Customer: in.Customer,
		Days: in.Days, Months: in.Months, ExpiresAt: expiresAt,
		TrafficLimitGB: in.TrafficLimitGB, CustomPolicies: in.CustomPolicies,
		TrafficResetCycle: in.TrafficResetCycle,
		Enabled:           in.Enabled, DownloadEnabled: in.DownloadEnabled,
		ProfilePlan: plan, Note: in.Note,
	})
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, internalOpErr(fmt.Errorf("client provisioning returned no client"))
	}
	// Any failure after provisioning compensates by deleting the
	// provisioned client: an error response must not leave an
	// ownerless (or untracked-billing) user behind.
	compensate := func(err error) (*database.Client, error) {
		_ = ws.db.DeleteResellerUserBilling(client.ID)
		if derr := ws.db.DeleteClient(client.ID); derr != nil {
			return nil, internalOpErr(fmt.Errorf("%v (compensating delete also failed: %v)", err, derr))
		}
		if ws.clients != nil {
			ws.clients.Reload()
		}
		return nil, internalOpErr(err)
	}
	raw, err := ws.db.GetClientRaw(client.ID)
	if err != nil || raw == nil {
		if err == nil {
			err = fmt.Errorf("client not found after provisioning")
		}
		return compensate(err)
	}
	raw.OwnerResellerID = reseller.ID
	raw.NodeID = in.NodeID
	raw.MaxClients = in.effectiveMaxClients()
	raw.AllowedIPs = ips
	// Expiry cap: legacy expiry and/or purchased offer end.
	if capAt := ws.resellerClientExpiryCap(reseller, now); capAt > 0 {
		capTime := time.Unix(capAt, 0)
		if raw.ExpiresAt.IsZero() || raw.ExpiresAt.After(capTime) {
			raw.ExpiresAt = capTime
		}
	}
	if err := ws.db.SaveClient(*raw); err != nil {
		return compensate(err)
	}
	if err := ws.trackResellerUserBillingErr(raw.ID, reseller.ID, now); err != nil {
		return compensate(err)
	}
	if err := ws.bumpGatewayForNodeErr(in.NodeID, now); err != nil {
		return compensate(err)
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	freshClient, err := ws.db.GetClient(raw.ID)
	if err != nil || freshClient == nil {
		if err == nil {
			err = fmt.Errorf("client not found after creation")
		}
		return compensate(err)
	}
	return freshClient, nil
}

// --- reseller login + scoped routes ----------------------------------------------

func (ws *WebServer) handleResellerLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	clientIP := netutil.ClientIP(r)
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	loginKey := "reseller\x00" + clientIP + "\x00" + strings.ToLower(strings.TrimSpace(in.Username))
	// Round 87: same atomic reservation as the admin login — the
	// slot is claimed before the KDF queue, so parallel guesses
	// cannot all pass the lockout check before any failure lands.
	if ws.loginLimiter != nil {
		releaseAttempt, verdict := ws.loginLimiter.ReserveAttempt(loginKey)
		switch verdict {
		case service.LoginBlocked:
			httpx.WriteJSONError(w, http.StatusTooManyRequests, "Too many failed login attempts")
			return
		case service.LoginBusy:
			httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
			return
		}
		defer releaseAttempt()
	}
	reseller, err := ws.db.GetResellerByUsername(strings.TrimSpace(in.Username))
	verifier := crypto.DummyPasswordVerifier
	if err == nil {
		verifier = reseller.PasswordHash
	}
	release, acquired := ws.acquireKDF(r.Context())
	if !acquired {
		httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
		return
	}
	ok := crypto.VerifyPassword(verifier, in.Password)
	release()
	if err != nil || !ok || !reseller.Enabled {
		if ws.loginLimiter != nil {
			ws.loginLimiter.RecordFailure(loginKey)
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	if ws.loginLimiter != nil {
		ws.loginLimiter.RecordSuccess(loginKey)
	}
	if ws.sessions == nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "sessions unavailable")
		return
	}
	token := ws.sessions.CreateFor(service.SessionIdentity{
		Username: "reseller:" + reseller.ID, Role: roleReseller,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token": token, "username": reseller.Username, "role": roleReseller,
		"reseller_id": reseller.ID,
	})
}

func (ws *WebServer) handleResellerMe(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	now := time.Now().Unix()
	writeJSON(w, http.StatusOK, map[string]any{
		"reseller": ws.viewReseller(reseller, now),
		"nodes":    ws.nodeViewsForReseller(reseller),
	})
}

func (ws *WebServer) handleResellerWallet(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	now := time.Now().Unix()
	wallet, active := ws.resellerWalletState(reseller, now, true)
	if wallet == nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "wallet unavailable")
		return
	}
	page, err := ws.walletTxPage(r, reseller.ID)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "wallet transactions unavailable")
		return
	}
	page["wallet"] = walletView(wallet, ws.loadPaygSettings())
	page["service_active"] = active
	page["charge"] = ws.walletChargeOptions(reseller)
	writeJSON(w, http.StatusOK, page)
}

func (ws *WebServer) handleResellerClients(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	now := time.Now().Unix()
	noPassword := ws.ipRegisterNoPassword()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// Gaming category catalog for the create/edit form (host
		// parity): unlocked categories only; downloads is its own
		// switch, never a checkbox here.
		catalog := []map[string]any{}
		if ws.matcher != nil {
			for _, e := range ws.matcher.PolicyCatalog() {
				if e.Locked || e.Key == "enable_downloads" {
					continue
				}
				catalog = append(catalog, map[string]any{
					"key": e.Key, "label": e.Label,
				})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"clients":                 ws.resellerClientViewsFor(reseller.ID, noPassword),
			"ip_register_no_password": noPassword,
			"policy_catalog":          catalog,
		})
	case http.MethodPost:
		var in resellerClientInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		client, err := ws.createResellerClient(reseller, in, now)
		if err != nil {
			writeOpError(w, err)
			return
		}
		view := ws.clients.ViewClient(client)
		if noPassword {
			view.RegisterSecret = ""
		}
		writeJSON(w, http.StatusOK, view)
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// ownClient is the isolation gate: another tenant's (or the admin's)
// user is invisible, exactly like a missing one.
func (ws *WebServer) ownClient(reseller *database.Reseller, id string) (*database.Client, bool) {
	client, err := ws.db.GetClientRaw(id)
	if err != nil || client == nil || client.OwnerResellerID != reseller.ID {
		return nil, false
	}
	return client, true
}

var errRenewExpiryPast = errors.New("renewal expiry is in the past")

// mutateOwnClient applies fn to the reseller's client in ONE
// write transaction (round 19): toggle/renew/reset/edit used to
// SaveClient a snapshot read before the request, so a delete
// landing in between was undone by the upsert — the user came
// back. MutateClient refuses a deleted row (ErrClientNotFound)
// and fn re-checks ownership on the freshest record.
func (ws *WebServer) mutateOwnClient(reseller *database.Reseller, id string, fn func(*database.Client) error) (*database.Client, error) {
	return ws.db.MutateClient(id, func(c *database.Client) error {
		if c.OwnerResellerID != reseller.ID {
			return database.ErrClientNotFound
		}
		return fn(c)
	})
}

var errInvalidClientIP = errors.New("IP معتبر نیست یا از سقف تعداد کلاینت بیشتر است")

// errPrivateClientIP is the host panel's exact wording: a router/LAN
// address can never be the source the node sees, so registering it
// would silently serve nobody.
var errPrivateClientIP = errors.New("IP باید IP عمومی اینترنت باشد، نه آدرس داخلی روتر مثل 192.168؛ نود فقط IP عمومی را می‌بیند")

// errDuplicateClientIP never names the owning account (isolation:
// another tenant's user stays invisible, only the conflict shows).
var errDuplicateClientIP = errors.New("این IP قبلاً برای اشتراک دیگری ثبت شده است؛ اول از آن اشتراک حذفش کنید یا IP دیگری بگذارید")

// Round 31 manual-IP refusals, each with its own clear Persian
// reason: documentation/reserved/broadcast addresses, public
// resolvers and the node's/panel's own address can never be the
// buyer's source IP the node sees.
var errReservedClientIP = errors.New("این IP قابل ثبت نیست؛ آدرس مستندات/رزرو/برودکست است و IP عمومی واقعی خریدار نیست")
var errResolverClientIP = errors.New("این IP آدرس DNS عمومی است و IP خریدار نیست؛ IP عمومی اینترنت خریدار را وارد کنید")
var errOwnNodeClientIP = errors.New("این IP آدرس خود نود/پنل است و IP خریدار نیست؛ IP عمومی اینترنت خریدار را وارد کنید")

// resellerClientIPMu serialises manual-IP duplicate-check + save
// across resellers (create and edit). Lock order: per-reseller cap
// lock -> this mutex; nothing takes it the other way round.
var resellerClientIPMu sync.Mutex

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
var benchmarkingPrefix = netip.MustParsePrefix("198.18.0.0/15")

// Documentation/reserved ranges (round 31): TEST-NET-1/2/3,
// 2001:db8::/32, IETF special 192.0.0.0/24, deprecated 6to4 relay
// 192.88.99.0/24, "this network" 0.0.0.0/8, reserved 240.0.0.0/4
// (includes the 255.255.255.255 broadcast), discard 100::/64.
var reservedClientIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
}

func isReservedClientIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range reservedClientIPPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isNonPublicClientIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() ||
		(addr.Is4() && (cgnatPrefix.Contains(addr) ||
			benchmarkingPrefix.Contains(addr)))
}

// validateManualClientIPs refuses the panel's/node's own
// addresses as a manually registered buyer IP (round 31): the
// master public/secondary IP and every gateway's configured,
// reported and guide addresses. Checked on create and edit,
// before anything is saved.
func (ws *WebServer) validateManualClientIPs(ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	own := map[string]bool{}
	add := func(v string) {
		if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(v), "[]")); err == nil {
			own[addr.Unmap().String()] = true
		}
	}
	if ws != nil && ws.settings != nil {
		add(ws.settings.GetPublicIP())
		add(ws.settings.GetSecondaryPublicIP())
		if pub, _ := ws.settings.Endpoint(); pub != "" {
			add(pub)
		}
	}
	if ws != nil && ws.db != nil {
		if gateways, err := ws.db.ListGateways(); err == nil {
			for i := range gateways {
				g := &gateways[i]
				add(g.ServerIP)
				add(g.LastReportedIP)
				add(g.LastReportedSecondaryIP)
				add(g.GuidePrimary)
				add(g.GuideSecondary)
				add(g.GuidePublicIP)
			}
		}
	}
	for _, ip := range ips {
		if own[ip] {
			return errOwnNodeClientIP
		}
	}
	return nil
}

// normalizeIPDigits maps Persian/Arabic digits to ASCII (typed IPs
// on a Persian keyboard), like the host panel's normalize_digits.
func normalizeIPDigits(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '۰' && r <= '۹':
			return '0' + (r - '۰')
		case r >= '٠' && r <= '٩':
			return '0' + (r - '٠')
		}
		return r
	}, s)
}

func normalizeClientIPs(in []string, cap int) ([]string, error) {
	if cap < 1 {
		cap = 1
	}
	out := []string{}
	for _, raw := range in {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
		}) {
			addr, err := netip.ParseAddr(strings.Trim(
				normalizeIPDigits(strings.TrimSpace(part)), "[]"))
			if err != nil || addr.Zone() != "" {
				return nil, errInvalidClientIP
			}
			if isReservedClientIP(addr) {
				return nil, errReservedClientIP
			}
			if isPublicResolver(addr.Unmap().String()) {
				return nil, errResolverClientIP
			}
			if isNonPublicClientIP(addr) {
				return nil, errPrivateClientIP
			}
			v := addr.Unmap().String()
			found := false
			for _, x := range out {
				if x == v {
					found = true
				}
			}
			if !found {
				out = append(out, v)
			}
		}
	}
	if len(out) > cap {
		return nil, errInvalidClientIP
	}
	return out, nil
}

func writeMutateClientErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errInvalidClientIP) ||
		errors.Is(err, errPrivateClientIP) ||
		errors.Is(err, errReservedClientIP) ||
		errors.Is(err, errResolverClientIP) ||
		errors.Is(err, errOwnNodeClientIP) ||
		errors.Is(err, errDuplicateClientIP) {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if errors.Is(err, database.ErrClientNotFound) {
		httpx.WriteJSONError(w, http.StatusNotFound, "کاربر پیدا نشد")
		return
	}
	httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
}

func (ws *WebServer) handleResellerClientItem(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/reseller/clients/"), "/")
	parts := strings.Split(rest, "/")
	// Exact arity: <id> or <id>/toggle|renew|reset-traffic|
	// regenerate-register-secret|ips only.
	if len(parts) > 2 || (len(parts) == 2 && parts[1] != "toggle" && parts[1] != "renew" && parts[1] != "reset-traffic" && parts[1] != "regenerate-register-secret" && parts[1] != "ips") {
		httpx.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	client, ok := ws.ownClient(reseller, parts[0])
	if !ok {
		httpx.WriteJSONError(w, http.StatusNotFound, "کاربر پیدا نشد")
		return
	}
	now := time.Now().Unix()
	if len(parts) > 1 {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		switch parts[1] {
		case "ips":
			// Direct manual IP registration for the reseller's
			// own user (customer report: sub-resellers could not
			// register an IP in the panel). This is deliberately
			// NOT the full client edit: that form re-validates
			// node assignment, plan, traffic allocation and
			// billing settlement, so an IP-only change dead-ended
			// on an unrelated cap (a client whose node is no
			// longer assigned/listed, a legacy traffic cap, a
			// settle failure) and the buyer stayed unserved.
			// Here only ownership, address validity, the
			// cross-tenant duplicate fence and the device cap
			// apply. A new address appends; at the cap it
			// replaces the oldest entry, exactly like buyer
			// registration, so it never dead-ends on a full cap.
			var in struct {
				IP string `json:"ip"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || strings.TrimSpace(in.IP) == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "IP را وارد کنید")
				return
			}
			ips, err := normalizeClientIPs([]string{in.IP}, 1)
			if err == nil {
				err = ws.validateManualClientIPs(ips)
			}
			if err != nil || len(ips) != 1 {
				if err == nil {
					err = errInvalidClientIP
				}
				writeMutateClientErr(w, err)
				return
			}
			ip := ips[0]
			// Same lock order as create/edit: per-reseller cap
			// lock, then the cross-tenant IP mutex, held across
			// duplicate-check + save so two resellers claiming
			// one address cannot both win.
			unlock := lockResellerCaps(reseller.ID)
			resellerClientIPMu.Lock()
			if found, _ := ws.db.IPOwner(ip, client.ID); found {
				resellerClientIPMu.Unlock()
				unlock()
				writeMutateClientErr(w, errDuplicateClientIP)
				return
			}
			updated, err := ws.mutateOwnClient(reseller, client.ID, func(c *database.Client) error {
				capIPs := c.MaxClients
				if capIPs < 1 {
					capIPs = 1
				}
				kept := make([]string, 0, capIPs)
				for _, cur := range c.AllowedIPs {
					if cur != ip {
						kept = append(kept, cur)
					}
				}
				kept = append(kept, ip)
				if len(kept) > capIPs {
					kept = kept[len(kept)-capIPs:]
				}
				c.AllowedIPs = kept
				return nil
			})
			resellerClientIPMu.Unlock()
			unlock()
			if err != nil {
				writeMutateClientErr(w, err)
				return
			}
			client = updated
		case "toggle":
			var in struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.Enabled == nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "enabled is required")
				return
			}
			if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			updated, err := ws.mutateOwnClient(reseller, client.ID, func(c *database.Client) error {
				c.Enabled = *in.Enabled
				c.ServiceSuspended = false
				c.StoredEnabled = *in.Enabled
				return nil
			})
			if err != nil {
				writeMutateClientErr(w, err)
				return
			}
			client = updated
		case "renew":
			var in struct {
				ExtendDays int `json:"extend_days"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
				return
			}
			// Round 19: a negative extend_days used to silently
			// become +30 (the admin path already rejects it).
			// Omitted/zero keeps the historical 30-day default.
			if in.ExtendDays < 0 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "extend_days must be a positive number of days")
				return
			}
			if in.ExtendDays == 0 {
				in.ExtendDays = 30
			}
			if err := checkDaysCap(in.ExtendDays); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			// Round 24: renewal under a now-disallowed plan is
			// refused, same as the edit path's grandfather rule.
			plan := client.ProfilePlan
			if plan == "" {
				plan = "gaming"
			}
			planOK := false
			for _, p := range ws.resellerAllowedPlans(reseller) {
				if p == plan {
					planOK = true
				}
			}
			if !planOK {
				httpx.WriteJSONError(w, http.StatusBadRequest, "این پلن برای شما مجاز نیست؛ تمدید با پلن حذف‌شده ممکن نیست")
				return
			}
			if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			capAt := ws.resellerClientExpiryCap(reseller, now)
			// Round 19: when the panel term already ran out, the
			// cap clamped the renewal expiry into the past and
			// the handler still answered success with a dead
			// user. Refuse clearly; nothing is saved.
			if capAt > 0 && capAt <= now {
				httpx.WriteJSONError(w, http.StatusBadRequest, "مدت پنل شما تمام شده است؛ برای تمدید کاربر اول پنل را تمدید کنید")
				return
			}
			updated, err := ws.mutateOwnClient(reseller, client.ID, func(c *database.Client) error {
				base := now
				if !c.ExpiresAt.IsZero() && c.ExpiresAt.Unix() > base {
					base = c.ExpiresAt.Unix()
				}
				expiry := base + int64(in.ExtendDays)*86400
				if capAt > 0 && expiry > capAt {
					expiry = capAt
				}
				if expiry <= now {
					return errRenewExpiryPast
				}
				c.ExpiresAt = time.Unix(expiry, 0)
				c.Enabled = true
				c.ServiceSuspended = false
				c.StoredEnabled = true
				return nil
			})
			if err != nil {
				if errors.Is(err, errRenewExpiryPast) {
					httpx.WriteJSONError(w, http.StatusBadRequest, "مدت پنل شما تمام شده است؛ برای تمدید کاربر اول پنل را تمدید کنید")
					return
				}
				writeMutateClientErr(w, err)
				return
			}
			client = updated
			if err := ws.trackResellerUserBillingErr(client.ID, reseller.ID, now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
		case "reset-traffic":
			// Round 16: settle first so the manual accumulator
			// folds the pre-reset total; the delta since the
			// last sync must not become free volume. Pending
			// local bytes are discarded with the stored zero,
			// exactly like the service reset.
			if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			if ws.clients != nil {
				ws.clients.DiscardPendingTraffic(client.ID)
			}
			updated, err := ws.mutateOwnClient(reseller, client.ID, func(c *database.Client) error {
				c.TrafficUsedBytes = 0
				// Strictly increasing: the node applies a reset only
				// when the stamp advances past the last one it saw,
				// so a second reset in the same second still counts.
				if now <= c.TrafficManualResetAt {
					c.TrafficManualResetAt++
				} else {
					c.TrafficManualResetAt = now
				}
				return nil
			})
			if err != nil {
				writeMutateClientErr(w, err)
				return
			}
			client = updated
		case "regenerate-register-secret":
			// The reseller re-issues their own buyer's registration
			// secret (lost/leaked) without master involvement; the
			// ownClient gate above already proved ownership. The old
			// secret dies immediately, like the admin action.
			if ws.clients == nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, "client service unavailable")
				return
			}
			secret, err := ws.clients.RegenerateRegisterSecret(client.ID)
			if err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			if bumpFailed(w, ws.bumpGatewayForNodeErr(client.NodeID, now)) {
				return
			}
			ws.clients.Reload()
			writeJSON(w, http.StatusOK, map[string]string{"register_secret": secret})
			return
		default:
			httpx.WriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		// Reload the internal engine before the gateway bump:
		// the mutation is already saved, so even if notifying
		// an external node fails (answered 500 below), the
		// built-in DNS engine must serve the new state — an
		// IP registration in particular must not stay
		// unapplied locally because a gateway save failed.
		if ws.clients != nil {
			ws.clients.Reload()
		}
		if bumpFailed(w, ws.bumpGatewayForNodeErr(client.NodeID, now)) {
			return
		}
		fresh, err := ws.db.GetClient(client.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "client reload failed")
			return
		}
		writeJSON(w, http.StatusOK, ws.clients.ViewClient(fresh))
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		fresh, err := ws.db.GetClient(client.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "client reload failed")
			return
		}
		writeJSON(w, http.StatusOK, ws.clients.ViewClient(fresh))
	case http.MethodPut, http.MethodPost:
		// Present-map semantics: an omitted field keeps its stored
		// value (traffic limit and note were silently cleared by
		// the old full-form edit); an explicit zero/empty clears.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		var in resellerClientInput
		if err := json.Unmarshal(body, &in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		present := func(k string) bool { _, ok := raw[k]; return ok }
		// Traffic-cap edit under the same per-reseller lock as
		// creates (round 7), re-reading client + reseller inside
		// it so the cap check and the save see one snapshot.
		unlock := lockResellerCaps(reseller.ID)
		defer unlock()
		if fresh, ok := ws.ownClient(reseller, parts[0]); ok {
			client = fresh
		} else {
			httpx.WriteJSONError(w, http.StatusNotFound, "کاربر پیدا نشد")
			return
		}
		if fresh, err := ws.db.GetReseller(reseller.ID); err == nil && fresh != nil {
			reseller = fresh
		} else {
			// Deleted mid-edit: never continue on the stale row.
			httpx.WriteJSONError(w, http.StatusNotFound, "نماینده پیدا نشد؛ ممکن است حذف شده باشد")
			return
		}
		oldNodeID := client.NodeID
		if !present("node_id") {
			in.NodeID = client.NodeID
		} else if in.NodeID == "" {
			// Round 19: an explicit empty node_id is the portal's
			// "default node" choice, not "keep the old node" —
			// resolve it to a serving node; "" here means none
			// exists and the cap check refuses the move.
			in.NodeID = ws.defaultNodeChoiceFor(reseller)
		}
		if !present("profile_plan") || in.ProfilePlan == "" {
			in.ProfilePlan = client.ProfilePlan
		}
		if !present("traffic_limit_gb") {
			in.TrafficLimitGB = client.TrafficLimitGB
		}
		if !present("max_clients") {
			in.MaxClients = client.MaxClients
			if in.MaxClients <= 0 {
				in.MaxClients = 1 // legacy unlimited normalises to 1
			}
		}
		in.grandfatherPlan = true
		// The same caps create enforces — node, plan, devices,
		// allocated traffic — checked against the effective
		// (post-edit) values, not just the sent ones.
		if err := ws.checkResellerClientCaps(reseller, in, client, now); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		// Round 22: manual IPs on edit get the same duplicate
		// fence as create (another tenant's address must not be
		// claimable by editing), checked before the mutation
		// under the cross-tenant IP mutex. Private/router
		// addresses are refused inside normalizeClientIPs.
		if present("allowed_ips") {
			ips, err := normalizeClientIPs(
				in.AllowedIPs, in.effectiveMaxClients())
			if err == nil {
				err = ws.validateManualClientIPs(ips)
			}
			if err != nil {
				writeMutateClientErr(w, err)
				return
			}
			if len(ips) > 0 {
				resellerClientIPMu.Lock()
				defer resellerClientIPMu.Unlock()
				for _, ip := range ips {
					if found, _ := ws.db.IPOwner(ip, client.ID); found {
						writeMutateClientErr(w, errDuplicateClientIP)
						return
					}
				}
			}
		}
		if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		capAt := ws.resellerClientExpiryCap(reseller, now)
		// Round 61: every extension shape hits the term guard,
		// not only days (months/expires_at used to clamp into
		// the past and still report success).
		extending := in.Days > 0 || in.Months > 0 ||
			(in.ExpiresAt != nil && !in.ExpiresAt.IsZero()) ||
			(in.ExpiresAtUnix != nil && *in.ExpiresAtUnix > 0)
		if extending && capAt > 0 && capAt <= now {
			httpx.WriteJSONError(w, http.StatusBadRequest, "مدت پنل شما تمام شده است؛ برای تمدید کاربر اول پنل را تمدید کنید")
			return
		}
		updated, err := ws.mutateOwnClient(reseller, client.ID, func(c *database.Client) error {
			if present("name") && in.Name != "" {
				c.Name = in.Name
			}
			if present("customer") {
				c.Customer = strings.TrimSpace(in.Customer)
			}
			if present("traffic_reset_cycle") {
				cycle, _ := service.NormalizeTrafficCycle(in.TrafficResetCycle)
				if cycle != service.TrafficCycleNone && c.TrafficResetCycle != cycle {
					c.TrafficResetAnchor = time.Unix(now, 0)
					c.TrafficResetCount = 0
				}
				c.TrafficResetCycle = cycle
			}
			if in.Enabled != nil {
				c.Enabled = *in.Enabled
				c.ServiceSuspended = false
				c.StoredEnabled = *in.Enabled
			}
			c.NodeID = in.NodeID
			c.ProfilePlan = in.ProfilePlan
			c.TrafficLimitGB = in.TrafficLimitGB
			c.MaxClients = in.effectiveMaxClients()
			if present("custom_policies") && in.CustomPolicies != nil {
				// Filtered exactly like create: a reseller edit
				// must not store locked/non-gaming policies the
				// create path would have stripped.
				c.CustomPolicies = ws.clients.FilterPoliciesForPlan(c.ProfilePlan, in.CustomPolicies)
				if c.CustomPolicies == nil {
					c.CustomPolicies = []string{}
				}
			}
			if in.DownloadEnabled != nil {
				kept := c.CustomPolicies[:0]
				for _, p := range c.CustomPolicies {
					if p != "enable_downloads" {
						kept = append(kept, p)
					}
				}
				c.CustomPolicies = kept
				if *in.DownloadEnabled {
					c.CustomPolicies = append(c.CustomPolicies, "enable_downloads")
				}
				if c.CustomPolicies == nil {
					c.CustomPolicies = []string{}
				}
			}
			if present("note") {
				c.Note = in.Note
			}
			if present("allowed_ips") {
				// Round 19 customer report: resellers could not
				// set an IP for their clients. Edit sets/deletes/
				// resets the list directly; IPs stay until
				// manually removed (no daily expiry).
				ips, err := normalizeClientIPs(in.AllowedIPs, c.MaxClients)
				if err != nil {
					return err
				}
				c.AllowedIPs = ips
			} else if len(c.AllowedIPs) > c.MaxClients {
				// Round 20: lowering the cap trims the excess
				// (newest kept) instead of leaving the account
				// over its own limit until the next registration.
				c.AllowedIPs = append([]string(nil),
					c.AllowedIPs[len(c.AllowedIPs)-c.MaxClients:]...)
			}
			if in.ExpiresAt != nil && !in.ExpiresAt.IsZero() {
				expiry := in.ExpiresAt.Unix()
				if capAt > 0 && expiry > capAt {
					expiry = capAt
				}
				c.ExpiresAt = time.Unix(expiry, 0)
			} else if in.ExpiresAtUnix != nil && *in.ExpiresAtUnix > 0 {
				// Round 61: edit honours expires_at_unix like
				// create does (it was silently ignored).
				expiry := *in.ExpiresAtUnix
				if capAt > 0 && expiry > capAt {
					expiry = capAt
				}
				c.ExpiresAt = time.Unix(expiry, 0)
			} else if in.Days > 0 || in.Months > 0 {
				expiry := service.AddCalendarDuration(time.Unix(now, 0), in.Months, in.Days).Unix()
				// Expiry cap, exactly like create/renew.
				if capAt > 0 && expiry > capAt {
					expiry = capAt
				}
				c.ExpiresAt = time.Unix(expiry, 0)
			}
			return nil
		})
		if err != nil {
			writeMutateClientErr(w, err)
			return
		}
		client = updated
		// A move between nodes bumps both gateways: the old one
		// must drop the user, the new one must pick them up.
		var bumpErr error
		if oldNodeID != client.NodeID {
			bumpErr = ws.bumpGatewayForNodeErr(oldNodeID, now)
		}
		if err := ws.bumpGatewayForNodeErr(client.NodeID, now); bumpErr == nil {
			bumpErr = err
		}
		// Internal engine first (see the action tail above):
		// a failed external bump must not leave the saved
		// edit — IPs included — unapplied locally.
		if ws.clients != nil {
			ws.clients.Reload()
		}
		if bumpFailed(w, bumpErr) {
			return
		}
		fresh, err := ws.db.GetClient(client.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "client reload failed")
			return
		}
		writeJSON(w, http.StatusOK, ws.clients.ViewClient(fresh))
	case http.MethodDelete:
		var first error
		note := func(err error) {
			if err != nil && first == nil {
				first = err
			}
		}
		// Round 16: fold usage into the manual accumulator
		// before the counter disappears with the user.
		if err := ws.settleResellerBilling(reseller.ID, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		// Round 12: delete + ended segment in ONE transaction.
		deleteErr := ws.db.DeleteClientsAndEndBilling([]string{client.ID}, now, true)
		note(deleteErr)
		if deleteErr == nil {
			note(ws.bumpGatewayForNodeErr(client.NodeID, now))
		}
		if ws.clients != nil {
			ws.clients.Reload()
		}
		if first != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, first)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

// --- reseller brand / bot settings ----------------------------------------------

type resellerSettingsInput struct {
	BrandName          string            `json:"brand_name"`
	NeonColor          string            `json:"neon_color"`
	SubSlogan          string            `json:"sub_slogan"`
	SubDomain          string            `json:"sub_domain"`
	SubThemeMode       string            `json:"sub_theme_mode"`
	SubBgColor         string            `json:"sub_bg_color"`
	SubThemeID         string            `json:"sub_theme_id"`
	SubLogoData        string            `json:"sub_logo_data"`
	SubLogoRemove      bool              `json:"sub_logo_remove"`
	BotToken           string            `json:"bot_token"`
	ClearBotToken      bool              `json:"clear_bot_token"`
	BotEnabled         *bool             `json:"bot_enabled"`
	BotAdminTelegramID string            `json:"bot_admin_telegram_id"`
	BotCardNumber      string            `json:"bot_card_number"`
	BotCardHolder      string            `json:"bot_card_holder"`
	BotSupport         string            `json:"bot_support"`
	BotWelcome         string            `json:"bot_welcome"`
	BotRules           string            `json:"bot_rules"`
	BotFAQ             string            `json:"bot_faq"`
	BotTrialDays       int               `json:"bot_trial_days"`
	BotReferralPercent int               `json:"bot_referral_percent"`
	BotBanner          string            `json:"bot_banner"`
	BotPauseDNS        *bool             `json:"bot_pause_dns"`
	BotMessageEffects  map[string]string `json:"bot_message_effects"`
	BotReactions       map[string]string `json:"bot_reactions"`
	// NodeMode in a reseller payload is deliberately ignored: the
	// server mode is master-admin only, the buyer never chooses it.
	NodeMode string `json:"node_mode"`
}

func (ws *WebServer) handleResellerSettings(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	now := time.Now().Unix()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, ws.viewReseller(reseller, now))
	case http.MethodPut, http.MethodPost:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		var in resellerSettingsInput
		if err := json.Unmarshal(body, &in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		present := func(k string) bool { _, ok := raw[k]; return ok }
		// Round 14: settings edit under the tenant's cap lock (the
		// delete cascade takes it too) on a freshly reloaded row —
		// the session snapshot mutated unlocked and upserted, so a
		// save racing a delete resurrected the tenant and a save
		// racing an admin edit lost fields. The lock is released
		// before the Telegram reconcile network calls.
		unlockCaps := lockResellerCaps(reseller.ID)
		defer func() {
			if unlockCaps != nil {
				unlockCaps()
			}
		}()
		freshRow, err := ws.db.GetReseller(reseller.ID)
		if err != nil || freshRow == nil || !freshRow.Enabled {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Unauthorized: session expired, please login again")
			return
		}
		*reseller = *freshRow
		// Validate everything rejectable before mutating: an
		// unknown theme id and a brand change under SubLocked are
		// explicit errors, never a silent success that kept the
		// old values. Only fields actually sent count as a brand
		// change attempt, so a bot-only save under lock still works.
		if present("sub_theme_id") && in.SubThemeID != "" &&
			!ws.themeAllowedForReseller(reseller, in.SubThemeID) {
			httpx.WriteJSONError(w, http.StatusBadRequest, "تم پیدا نشد")
			return
		}
		logoData := ""
		if present("sub_logo_data") && strings.TrimSpace(in.SubLogoData) != "" {
			validated, err := validateImageDataURL(in.SubLogoData, maxResellerLogoBytes)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			logoData = validated
		}
		if present("bot_trial_days") {
			if err := checkDaysCap(in.BotTrialDays); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		// Round 19: an out-of-range referral percent used to be
		// stored verbatim; the startup cross-ref check then
		// refused to boot the panel (101 = dead on restart).
		if present("bot_referral_percent") &&
			(in.BotReferralPercent < 0 || in.BotReferralPercent > 100) {
			httpx.WriteJSONError(w, http.StatusBadRequest, "درصد کمیسیون زیرمجموعه‌گیری باید بین ۰ تا ۱۰۰ باشد")
			return
		}
		if reseller.SubLocked {
			brandChanged :=
				(present("brand_name") && in.BrandName != reseller.BrandName) ||
					(present("neon_color") && in.NeonColor != reseller.NeonColor) ||
					(present("sub_slogan") && in.SubSlogan != reseller.SubSlogan) ||
					(present("sub_domain") && strings.ToLower(strings.TrimSpace(in.SubDomain)) != reseller.SubDomain) ||
					(present("sub_theme_mode") && in.SubThemeMode != reseller.SubThemeMode) ||
					(present("sub_bg_color") && in.SubBgColor != reseller.SubBgColor) ||
					(present("sub_theme_id") && in.SubThemeID != reseller.SubThemeID) ||
					(logoData != "" && logoData != reseller.SubLogoData) ||
					(in.SubLogoRemove && reseller.SubLogoData != "")
			if brandChanged {
				httpx.WriteJSONError(w, http.StatusForbidden, "برند اشتراک شما توسط مدیر قفل شده است و قابل تغییر نیست")
				return
			}
		}
		if !in.ClearBotToken && strings.TrimSpace(in.BotToken) != "" &&
			!botTokenRe.MatchString(strings.TrimSpace(in.BotToken)) {
			httpx.WriteJSONError(w, http.StatusBadRequest, "توکن ربات نامعتبر است")
			return
		}
		// Round 11: SubDomain format + master-domain rejection +
		// uniqueness, checked before any mutation and held under
		// subDomainMu until the save lands.
		normalizedSubDomain := ""
		subDomainLocked := false
		if present("sub_domain") && !reseller.SubLocked {
			ws.releaseExpiredSubDomainClaims(now)
			subDomainMu.Lock()
			subDomainLocked = true
			host, err := ws.validateResellerSubDomain(reseller.ID, in.SubDomain)
			if err != nil {
				subDomainMu.Unlock()
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			normalizedSubDomain = host
		}
		if !reseller.SubLocked {
			if present("brand_name") {
				reseller.BrandName = in.BrandName
			}
			if present("neon_color") {
				reseller.NeonColor = in.NeonColor
			}
			if present("sub_slogan") {
				reseller.SubSlogan = in.SubSlogan
			}
			if present("sub_domain") {
				applySubDomainClaim(reseller, normalizedSubDomain, now)
			}
			if logoData != "" {
				reseller.SubLogoData = logoData
			}
			if in.SubLogoRemove {
				reseller.SubLogoData = ""
			}
			if present("sub_theme_mode") {
				reseller.SubThemeMode = in.SubThemeMode
			}
			if present("sub_bg_color") {
				reseller.SubBgColor = in.SubBgColor
			}
			if present("sub_theme_id") {
				reseller.SubThemeID = in.SubThemeID
				reseller.SubThemeAssigned = false
			}
		}
		// Round 30 reauth: a token rotation/clear kills the old
		// bot's credentials in the SAME save that stores the new
		// token — the webhook secret rotates here, before any
		// Telegram call, so the old bot's updates stop
		// authenticating immediately even when reconcile then
		// fails (no HTTPS origin, getMe/setWebhook refused). The
		// old code kept the stored secret until a successful
		// reconnect, so a failed rotation left the OLD bot fully
		// authenticated against the new token's scope, and a clear
		// never deleted the old webhook at Telegram at all (the
		// token was already gone when reconcile looked). Mini-app
		// sessions die with the token too: they are bound to its
		// hash (sales_miniapp.go).
		oldBotToken := reseller.BotToken
		oldBotEnabled := reseller.BotEnabled
		tokenChanged := false
		if in.ClearBotToken {
			reseller.BotToken, reseller.BotUsername = "", ""
			reseller.BotEnabled = false
			tokenChanged = oldBotToken != ""
		} else if strings.TrimSpace(in.BotToken) != "" {
			if strings.TrimSpace(in.BotToken) != oldBotToken {
				reseller.BotToken = strings.TrimSpace(in.BotToken)
				reseller.BotUsername = ""
				tokenChanged = true
			}
		}
		if tokenChanged {
			reseller.BotWebhookSecret = sbRandomHex(16)
			reseller.BotWebhookConnected = false
			reseller.BotWebhookURL = ""
		}
		if in.BotEnabled != nil {
			reseller.BotEnabled = *in.BotEnabled && reseller.BotToken != ""
		}
		if present("bot_admin_telegram_id") {
			reseller.BotAdminTelegramID = strings.TrimSpace(in.BotAdminTelegramID)
		}
		if present("bot_card_number") {
			reseller.BotCardNumber = in.BotCardNumber
		}
		if present("bot_card_holder") {
			reseller.BotCardHolder = in.BotCardHolder
		}
		if present("bot_support") {
			reseller.BotSupport = in.BotSupport
		}
		if present("bot_welcome") {
			reseller.BotWelcome = in.BotWelcome
		}
		if present("bot_rules") {
			reseller.BotRules = in.BotRules
		}
		if present("bot_faq") {
			reseller.BotFAQ = in.BotFAQ
		}
		if present("bot_trial_days") {
			reseller.BotTrialDays = in.BotTrialDays
		}
		if present("bot_referral_percent") {
			reseller.BotReferralPercent = in.BotReferralPercent
		}
		if present("bot_banner") {
			reseller.BotBanner = in.BotBanner
		}
		if in.BotPauseDNS != nil {
			reseller.BotPauseDNS = *in.BotPauseDNS
		}
		reseller.UpdatedAt = now
		saveErr := ws.db.UpdateResellerIfExists(*reseller)
		if subDomainLocked {
			subDomainMu.Unlock()
		}
		unlockCaps()
		unlockCaps = nil
		if saveErr != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, saveErr)
			return
		}
		if present("bot_message_effects") || present("bot_reactions") ||
			in.BotPauseDNS != nil || present("bot_faq") ||
			present("bot_banner") || present("bot_referral_percent") {
			// The reseller bot's own effects/reactions — and, since
			// round 19, its pause switch, FAQ, banner and referral
			// percent — live in its scoped shop config, separate
			// from the master bot: that is what the runtime reads.
			// The old code stored pause/FAQ/banner/percent only on
			// the reseller row and answered 200 while the bot kept
			// running with the old shop values (and the next scoped
			// pass mirrored the stale percent back over the row).
			// A load/save failure is reported, never dressed as
			// success (round 18, Go7).
			ws.salesBotMu.Lock()
			st, err := ws.loadSalesBotStateForScopeErr(reseller.ID)
			if err == nil && st == nil {
				err = fmt.Errorf("reseller bot state unavailable")
			}
			if err == nil {
				st.Shop.ensure()
				if present("bot_message_effects") {
					st.Shop.MessageEffects = sanitizeMessageEffects(in.BotMessageEffects)
				}
				if present("bot_reactions") {
					st.Shop.Reactions = sanitizeReactions(in.BotReactions)
				}
				if in.BotPauseDNS != nil {
					st.Shop.PauseDNS = *in.BotPauseDNS
				}
				if present("bot_referral_percent") {
					st.Shop.ReferralPercent = in.BotReferralPercent
				}
				if present("bot_faq") {
					if st.Shop.Texts == nil {
						st.Shop.Texts = map[string]string{}
					}
					st.Shop.Texts["faq"] = in.BotFAQ
				}
				if present("bot_banner") {
					if st.Shop.Texts == nil {
						st.Shop.Texts = map[string]string{}
					}
					st.Shop.Texts["banner"] = in.BotBanner
				}
				err = ws.saveSalesBotStateForScope(reseller.ID, st)
			}
			ws.salesBotMu.Unlock()
			if err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError,
					"ذخیرهٔ تنظیمات ربات انجام نشد؛ دوباره تلاش کنید / Saving bot settings failed; please retry")
				return
			}
		}
		if tokenChanged && oldBotToken != "" {
			// The replaced/cleared bot must stop receiving
			// updates at Telegram too, not just fail the secret
			// check here. Best effort: the rotated secret above
			// already refuses anything it still sends.
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			_ = ws.telegramCall(ctx, oldBotToken, "deleteWebhook",
				map[string]any{"drop_pending_updates": false}, nil)
			cancel()
		}
		// Reconcile on rotation/clear, on enable (connect/repair),
		// and on disable — the old condition skipped the disable
		// save entirely, so turning the bot off left its webhook
		// registered at Telegram and its secret live.
		if tokenChanged || reseller.BotEnabled || oldBotEnabled {
			ws.reconcileResellerBot(r.Context(), reseller)
		}
		fresh, err := ws.db.GetReseller(reseller.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "reseller reload failed")
			return
		}
		writeJSON(w, http.StatusOK, ws.viewReseller(fresh, now))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT")
	}
}

// handleResellerSales summarises the reseller's own bot scope.
func (ws *WebServer) handleResellerSales(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	st := ws.loadSalesBotStateForScope(reseller.ID)
	orders := []map[string]any{}
	for _, o := range st.Orders {
		orders = append(orders, map[string]any{
			"id": o.ID, "kind": o.Kind, "status": o.Status, "price": o.Price,
			"telegram_user_id": o.TelegramUserID, "created_at": o.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scope": reseller.ID, "sell_mode": "dns",
		"bot_enabled": reseller.BotEnabled, "bot_username": reseller.BotUsername,
		"users": len(st.Users), "orders": orders,
		"webhook_path": salesBotWebhookPath + "/" + reseller.ID,
	})
}

// constant-time helper kept for webhook secret checks in scope code.
func secretEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var _ = context.Background
var _ = strconv.Itoa
