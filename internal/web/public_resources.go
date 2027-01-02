package web

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/publicapi"
	"whiteprivatedns/internal/service"
)

// Public-API resources (1.0.36): nodes, resellers (+PAYG wallet
// charge), bot-user wallet, orders, tickets, plans, API keys and
// webhooks. Every handler answers the {ok,data} envelope; money
// operations honour Idempotency-Key.

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	pubErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
}

// --- nodes ------------------------------------------------------------------

func (ws *WebServer) nodeView(n database.LogicalNode, gw *database.Gateway, now int64) map[string]any {
	// Round 79: the same verdict as the main gateway view
	// (approval + serving/degraded included), never a local
	// heartbeat-only approximation.
	online, status := ws.gatewayOnlineStatus(gw, now)
	v := map[string]any{
		"id": n.ID, "name": n.Name, "tenant_id": n.TenantID, "enabled": n.Enabled,
		"plan": n.Plan, "gateway_id": n.GatewayID, "online": online,
		"status":  status,
		"clients": n.LastClientCount, "usage_bytes": n.UsageBytes,
		"is_internal": isInternalNode(&n),
		"sni_domains": n.SNIDomains, "created_at": n.CreatedAt, "updated_at": n.UpdatedAt,
	}
	if gw != nil {
		v["gateway_name"] = gw.Name
		v["owner_reseller_id"] = gw.OwnerResellerID
		v["domain"] = gw.Domain
		v["server_ip"] = gw.ServerIP
		if v["server_ip"] == "" {
			v["server_ip"] = gw.LastReportedIP
		}
		v["version"] = gw.Version
		v["last_heartbeat_at"] = gw.LastHeartbeatAt
		v["approval_status"] = gw.ApprovalStatus
	}
	return v
}

func (ws *WebServer) pubNodes(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) > 2 {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if ws.db == nil {
		pubErr(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
		return
	}
	now := time.Now().Unix()
	ws.ensureDefaultNode(now)
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	if len(parts) > 1 && parts[1] != "" {
		for _, n := range nodes {
			if n.ID == parts[1] || n.TenantID == parts[1] {
				pubOK(w, http.StatusOK, ws.nodeView(n, byID[n.GatewayID], now))
				return
			}
		}
		// A gateway id resolves to the physical node itself.
		if g := byID[parts[1]]; g != nil {
			online, status := ws.gatewayOnlineStatus(g, now)
			pubOK(w, http.StatusOK, map[string]any{
				"id": g.ID, "name": g.Name, "kind": "gateway", "enabled": g.Enabled,
				"online": online, "status": status,
				"owner_reseller_id": g.OwnerResellerID, "domain": g.Domain,
				"server_ip": g.ServerIP, "version": g.Version,
				"approval_status": g.ApprovalStatus, "last_heartbeat_at": g.LastHeartbeatAt,
				"clients": g.LastClientCount, "usage_bytes": g.UsageBytes,
			})
			return
		}
		pubErr(w, http.StatusNotFound, "not_found", "node not found")
		return
	}
	items := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		items = append(items, ws.nodeView(n, byID[n.GatewayID], now))
	}
	limit, offset := pubPagination(r)
	page, total := pubPage(items, limit, offset)
	pubOK(w, http.StatusOK, map[string]any{"items": page, "total": total, "limit": limit, "offset": offset})
}

// viewResellerForIdent redacts payout/identity secrets for a
// read-only scoped key (no resellers:write): card number/holder and
// Telegram ids are not read data.
func redactResellerView(v resellerView, ident *pubIdentity) resellerView {
	if ident.readOnlyFor(publicapi.ScopeWalletWrite) {
		v.Wallet = nil
		v.BillingMode = ""
		v.ManualTrafficUsedBytes = 0
	}
	if ident.readOnlyFor(publicapi.ScopeResellersWrite) {
		v.BotCardNumber, v.BotCardHolder = "", ""
		v.TelegramUserID, v.BotAdminTelegramID = "", ""
		v.BotWebhookURL, v.BotWebhookError = "", ""
		v.SubDomainToken = ""
		v.BotSupport, v.BotWelcome = "", ""
		v.BotRules, v.BotFAQ, v.BotBanner = "", "", ""
		v.SubLogoData, v.PanelOfferOrderID = "", ""
		v.SubDomainDetail = nil
	}
	return v
}

func (ws *WebServer) viewResellerForIdent(r *database.Reseller, now int64, ident *pubIdentity) resellerView {
	v := ws.viewReseller(r, now)
	return redactResellerView(v, ident)
}

// --- resellers ---------------------------------------------------------------

func (ws *WebServer) pubResellers(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	// Exact arity: resellers, resellers/<id>, resellers/<id>/wallet
	// and the host-parity wallet/charge|adjust aliases.
	if len(parts) > 4 || (len(parts) == 3 && parts[2] != "wallet") ||
		(len(parts) == 4 && (parts[2] != "wallet" ||
			(parts[3] != "charge" && parts[3] != "adjust"))) {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	now := time.Now().Unix()
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			all, err := ws.db.ListResellers()
			if err != nil {
				pubErr(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			views := ws.viewResellers(all, now)
			for i := range views {
				views[i] = redactResellerView(views[i], ident)
			}
			limit, offset := pubPagination(r)
			page, total := pubPage(views, limit, offset)
			pubOK(w, http.StatusOK, map[string]any{"items": page, "total": total, "limit": limit, "offset": offset})
		case http.MethodPost:
			// Round 16: Idempotency-Key honoured like the wallet
			// operations — a retried create replays instead of
			// minting (or colliding with) a second panel.
			ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
				var in resellerInput
				if !pubDecode(w, r, &in) {
					return
				}
				reseller, err := ws.createReseller(in, now)
				if err != nil {
					if isInternalOp(err) {
						pubErr(w, http.StatusInternalServerError, "internal", err.Error())
					} else {
						pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
					}
					return
				}
				pubOK(w, http.StatusCreated, ws.viewResellerForIdent(reseller, now, ident))
			})
		default:
			methodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	reseller, err := ws.db.GetReseller(parts[1])
	if err != nil || reseller == nil {
		// Username is a friendly alias for bots that store it.
		if byName, err2 := ws.db.GetResellerByUsername(parts[1]); err2 == nil && byName != nil {
			reseller, err = byName, nil
		}
	}
	if err != nil || reseller == nil {
		pubErr(w, http.StatusNotFound, "not_found", "reseller not found")
		return
	}
	if len(parts) == 3 {
		ws.pubResellerWallet(w, r, ident, reseller, now)
		return
	}
	if len(parts) == 4 {
		ws.pubResellerWalletAlias(w, r, ident, reseller, now, parts[3])
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		pubOK(w, http.StatusOK, ws.viewResellerForIdent(reseller, now, ident))
	case http.MethodPut, http.MethodPatch:
		// Round 16: a manual renewal (billing_mode=manual +
		// duration_days) is a money operation — retrying it
		// extended the term and re-granted volume again. The
		// whole update honours Idempotency-Key like the wallet
		// charge, so a retry replays the first response.
		ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
			var raw map[string]json.RawMessage
			body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err := json.Unmarshal(body, &raw); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
				return
			}
			var in resellerInput
			if err := json.Unmarshal(body, &in); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
				return
			}
			present := map[string]bool{}
			for k := range raw {
				present[k] = true
			}
			if err := ws.updateReseller(reseller, in, now, present); err != nil {
				if isInternalOp(err) {
					pubErr(w, http.StatusInternalServerError, "internal", err.Error())
				} else {
					pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				}
				return
			}
			fresh, err := ws.db.GetReseller(reseller.ID)
			if err != nil || fresh == nil {
				pubErr(w, http.StatusInternalServerError, "internal", "reseller reload failed")
				return
			}
			pubOK(w, http.StatusOK, ws.viewResellerForIdent(fresh, now, ident))
		})
	default:
		methodNotAllowed(w, "GET, HEAD, PUT, PATCH")
	}
}

// pubResellerWallet: GET balance, POST charge/debit the PAYG panel
// wallet. Idempotency-Key (or order_id) makes a charge apply once.
func (ws *WebServer) pubResellerWallet(w http.ResponseWriter, r *http.Request, ident *pubIdentity, reseller *database.Reseller, now int64) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		wallet, active := ws.resellerWalletState(reseller, now, true)
		if wallet == nil {
			pubErr(w, http.StatusInternalServerError, "internal", "wallet unavailable")
			return
		}
		page, err := ws.walletTxPage(r, reseller.ID)
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", "wallet transactions unavailable")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{
			"wallet":         walletView(wallet, ws.loadPaygSettings()),
			"service_active": active, "transactions": page["tx"],
			"transactions_total": page["tx_total"],
			"limit":              page["tx_limit"], "offset": page["tx_offset"],
			"has_more": page["tx_has_more"], "has_older": page["tx_has_older"],
		})
	case http.MethodPost:
		ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
			var in struct {
				Action  string `json:"action"` // credit|debit (required)
				Amount  int64  `json:"amount"` // Toman
				Kind    string `json:"kind"`
				OrderID string `json:"order_id"`
				Detail  string `json:"detail"`
			}
			if !pubDecode(w, r, &in) {
				return
			}
			if in.Amount <= 0 || in.Amount > 1_000_000_000_000 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "amount must be positive (Toman)")
				return
			}
			if in.Action != "credit" && in.Action != "debit" {
				pubErr(w, http.StatusBadRequest, "invalid_request", "action must be credit or debit")
				return
			}
			if err := validatePublicWalletKind("", in.OrderID); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			// Host parity: API wallet kind is fixed, never
			// caller-chosen (api_charge credit / api_adjust debit).
			kind := "api_charge"
			if in.Action == "debit" {
				kind = "api_adjust"
			}
			var wallet *database.ResellerWallet
			var done bool
			var err error
			if in.Action == "debit" {
				wallet, done, err = ws.debitResellerWallet(reseller.ID, in.Amount, kind, in.OrderID, now, in.Detail)
			} else {
				wallet, done, err = ws.creditResellerWallet(reseller.ID, in.Amount, kind, in.OrderID, now, in.Detail)
			}
			if err != nil {
				pubErr(w, http.StatusBadRequest, "wallet_error", err.Error())
				return
			}
			if wallet == nil {
				pubErr(w, http.StatusInternalServerError, "internal", "wallet unavailable")
				return
			}
			// wallet.charged is emitted centrally by
			// creditResellerWalletLocked; emitting here too
			// delivered every charge twice.
			pubOK(w, http.StatusOK, map[string]any{
				"wallet": walletView(wallet, ws.loadPaygSettings()), "applied": done,
			})
		})
	default:
		methodNotAllowed(w, "GET, HEAD, POST")
	}
}

// --- bot-user wallet ----------------------------------------------------------

func (ws *WebServer) pubWallet(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	// /wallet/{telegram_user_id} GET, /wallet/{id}/adjust POST,
	// /wallet/adjust POST {user_id,delta}. Exact arity: any extra
	// segment is a 404 before any wallet mutation.
	if len(parts) > 3 || (len(parts) == 3 && parts[2] != "adjust") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	if len(parts) == 2 && parts[1] == "adjust" && r.Method == http.MethodPost {
		ws.pubWalletAdjust(w, r, ident, 0)
		return
	}
	if len(parts) >= 2 && parts[1] == "adjust" {
		// /wallet/adjust/<anything> is not the adjust route (and
		// "adjust" is not a telegram id either).
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	if len(parts) < 2 {
		pubErr(w, http.StatusBadRequest, "invalid_request", "telegram_user_id is required: /wallet/{id}")
		return
	}
	userID, err := strconv.ParseInt(parts[1], 10, 64)
	// Round 87: a Telegram USER id is positive; a negative id
	// (group/channel shape) must not open or move a wallet.
	if err != nil || userID <= 0 {
		pubErr(w, http.StatusBadRequest, "invalid_request", "telegram_user_id must be a positive number")
		return
	}
	if len(parts) == 3 {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		ws.pubWalletAdjust(w, r, ident, userID)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotState()
	u := st.Users[strconv.FormatInt(userID, 10)]
	txns := []salesWalletTxn{}
	for _, t := range st.WalletTxns {
		if t.TelegramUser == userID {
			txns = append(txns, t)
		}
	}
	ws.salesBotMu.Unlock()
	if u == nil {
		pubOK(w, http.StatusOK, map[string]any{
			"telegram_user_id": userID, "balance_toman": 0, "exists": false, "transactions": txns,
		})
		return
	}
	if len(txns) > 100 {
		txns = txns[len(txns)-100:]
	}
	pubOK(w, http.StatusOK, map[string]any{
		"telegram_user_id": userID, "username": u.Username, "exists": true,
		"balance_toman": u.WalletBalance, "transactions": txns,
	})
}

func (ws *WebServer) pubWalletAdjust(w http.ResponseWriter, r *http.Request, ident *pubIdentity, pathUserID int64) {
	ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
		var in struct {
			UserID int64  `json:"user_id"`
			Delta  int64  `json:"delta"` // Toman, +/- (or amount with action)
			Amount int64  `json:"amount"`
			Action string `json:"action"` // credit|debit
			Kind   string `json:"kind"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		if in.Action != "" && in.Action != "credit" && in.Action != "debit" {
			pubErr(w, http.StatusBadRequest, "invalid_request", "action must be credit or debit")
			return
		}
		// Round 19: contradictory fields are refused, never
		// silently resolved — a body user_id different from the
		// path id was ignored (money moved on the path user),
		// and delta+amount/action disagreements applied delta
		// alone, so {delta:100, amount:50, action:debit}
		// CREDITED 100.
		if pathUserID != 0 && in.UserID != 0 && in.UserID != pathUserID {
			pubErr(w, http.StatusBadRequest, "invalid_request", "user_id does not match the path user")
			return
		}
		userID := pathUserID
		if userID == 0 {
			userID = in.UserID
		}
		delta := in.Delta
		if in.Amount != 0 {
			// amount is a magnitude: a negative amount with
			// action=credit used to DEBIT, and vice versa.
			if in.Amount < 0 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "amount must be positive")
				return
			}
			if in.Action == "" {
				pubErr(w, http.StatusBadRequest, "invalid_request", "action must be credit or debit")
				return
			}
			signed := in.Amount
			if in.Action == "debit" {
				signed = -in.Amount
			}
			if delta != 0 && delta != signed {
				pubErr(w, http.StatusBadRequest, "invalid_request", "delta and amount/action disagree")
				return
			}
			delta = signed
		} else if in.Action != "" && delta != 0 &&
			((in.Action == "credit" && delta < 0) || (in.Action == "debit" && delta > 0)) {
			pubErr(w, http.StatusBadRequest, "invalid_request", "delta sign disagrees with action")
			return
		}
		if delta > 1_000_000_000_000 || delta < -1_000_000_000_000 {
			pubErr(w, http.StatusBadRequest, "invalid_request", "delta out of range")
			return
		}
		if userID <= 0 || delta == 0 {
			pubErr(w, http.StatusBadRequest, "invalid_request", "user_id must be a positive telegram user id and a non-zero delta/amount is required")
			return
		}
		kind := "api_adjust" // fixed API kind (host parity)
		ws.salesBotMu.Lock()
		bot := ws.loadSalesBot()
		rt := ws.newSalesBotRuntime(r.Context(), bot)
		rt.suppressWalletEvent = true
		balance, ok := rt.walletMove(userID, delta, kind, "")
		var saveErr error
		if ok {
			saveErr = rt.saveState()
		}
		ws.salesBotMu.Unlock()
		if !ok {
			pubErr(w, http.StatusBadRequest, "insufficient_balance", "balance would go negative")
			return
		}
		if saveErr != nil {
			// No fake success, no event: the movement did not
			// persist.
			pubErr(w, http.StatusInternalServerError, "internal", "wallet state could not be saved")
			return
		}
		if delta > 0 {
			ws.emitPublicEvent("wallet.charged", map[string]any{
				"kind": kind, "telegram_user_id": userID,
				"amount_toman": delta, "balance_toman": balance,
			})
		}
		pubOK(w, http.StatusOK, map[string]any{
			"telegram_user_id": userID, "balance_toman": balance, "applied": true,
		})
	})
}

// --- orders / tickets / plans -------------------------------------------------

// orderView is the identity-less view (webhook events): the
// discount code is masked. orderViewFor unmasks it only for
// orders:write / admin / session identities (round 7: a read-only
// key could harvest live coupon codes from order history).
func orderView(o *salesBotOrder) map[string]any {
	return orderViewFor(o, nil)
}

func orderViewFor(o *salesBotOrder, ident *pubIdentity) map[string]any {
	discountCode := ""
	if o.DiscountCode != "" {
		discountCode = "•••"
		if ident.canSeeSensitive(publicapi.ScopeOrdersRead, publicapi.ScopeOrdersWrite) {
			discountCode = o.DiscountCode
		}
	}
	// Receipt material and gateway references never leave via API.
	view := map[string]any{
		"id": o.ID, "kind": o.Kind, "status": o.Status,
		"telegram_user_id": o.TelegramUserID, "username": o.Username,
		"plan_id": o.PlanID, "profile": o.Profile, "price_toman": o.Price,
		"list_price_toman": o.ListPrice, "discount_code": discountCode,
		"discount_toman": o.DiscountAmount, "days": o.Days, "duration_months": o.Months, "quota_gb": o.QuotaGB,
		"pay_method": o.PayMethod, "gateway_id": o.GatewayID,
		"paid": o.Paid, "paid_at": o.PaidAt, "wallet_used_toman": o.WalletUsed,
		"panel_client_id": o.PanelClientID, "created_at": o.CreatedAt, "updated_at": o.UpdatedAt,
	}
	if isPanelOrderKind(o.Kind) {
		// Round 16: panel orders carry their product snapshot
		// in the API view and the order.paid webhook — model
		// (payg|manual), duration/user/traffic caps — so an
		// external system can reconcile what was bought
		// without guessing from the price. panel_reseller_id
		// is the target panel (PlanID's meaning for panel
		// kinds), named explicitly.
		view["panel_reseller_id"] = o.PlanID
		view["panel_product_id"] = o.PanelProductID
		view["panel_billing_mode"] = orderPanelMode(o)
		view["panel_offer_snapshot"] = o.PanelOfferSnapshot
		view["panel_duration_days"] = o.PanelDurationDays
		view["panel_max_users"] = o.PanelMaxUsers
		view["panel_traffic_cap_gb"] = o.PanelTrafficCapGB
	}
	return view
}

// resolvePubScope maps an owner/scope name to a reseller
// (nil = master). "" and "master" are the master scope; a
// reseller id or username names that tenant. "main" is the
// host panel's name for the same central scope (round 77):
// an integration written against either panel must resolve
// the central bot on both, never 404 on one of them.
func (ws *WebServer) resolvePubScope(owner string) (*database.Reseller, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || owner == "master" || owner == "main" {
		return nil, nil
	}
	if ws.db == nil {
		return nil, errPubScopeNotFound
	}
	if r, err := ws.db.GetReseller(owner); err == nil && r != nil {
		return r, nil
	}
	if r, err := ws.db.GetResellerByUsername(owner); err == nil && r != nil {
		return r, nil
	}
	return nil, errPubScopeNotFound
}

var errPubScopeNotFound = pubScopeError("owner not found")

type pubScopeError string

func (e pubScopeError) Error() string { return string(e) }

// loadScopedSalesState loads one scope's bot state under the
// sales lock (master when reseller is nil).
func (ws *WebServer) loadScopedSalesState(reseller *database.Reseller) *salesBotState {
	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()
	if reseller == nil {
		return ws.loadSalesBotState()
	}
	var st *salesBotState
	_ = ws.withResellerBotScope(reseller, func() {
		st = ws.loadSalesBotState()
	})
	if st == nil {
		st = &salesBotState{Orders: map[string]*salesBotOrder{},
			Users: map[string]*salesBotUser{}}
	}
	return st
}

func (ws *WebServer) pubOrders(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	if len(parts) > 3 || (len(parts) == 3 &&
		parts[2] != "approve" && parts[2] != "reject") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	owner, err := ws.resolvePubScope(r.URL.Query().Get("owner"))
	if err != nil {
		pubErr(w, http.StatusNotFound, "not_found", "owner not found")
		return
	}
	ownerName := "master"
	if owner != nil {
		ownerName = owner.ID
	}
	if len(parts) == 3 {
		// POST /orders/{id}/approve|reject (host parity). The
		// orders:write scope gate already ran in pubAuth.
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var in struct {
			Reason string `json:"reason"`
			Owner  string `json:"owner"`
		}
		if r.ContentLength != 0 {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in)
		}
		if in.Owner != "" {
			owner, err = ws.resolvePubScope(in.Owner)
			if err != nil {
				pubErr(w, http.StatusNotFound, "not_found", "owner not found")
				return
			}
			ownerName = "master"
			if owner != nil {
				ownerName = owner.ID
			}
		}
		action := "approve"
		if parts[2] == "reject" {
			action = "reject"
		}
		data, _ := json.Marshal(map[string]any{
			"id": parts[1], "action": action, "reason": in.Reason,
		})
		var result any
		var doErr error
		var scopeErr error
		ws.runSalesPass(r.Context(), func() {
			run := func() {
				result, doErr = ws.salesPanelDo(r.Context(),
					salesPanelAction{Action: "order_decide", Data: data,
						primaryAdmin: ident != nil && ident.Primary})
			}
			if owner == nil {
				run()
			} else {
				scopeErr = ws.withResellerBotScope(owner, run)
			}
		})
		if scopeErr != nil {
			pubErr(w, http.StatusInternalServerError, "internal", scopeErr.Error())
			return
		}
		if doErr != nil {
			status := http.StatusBadRequest
			if pe, ok := doErr.(*panelActionError); ok {
				status = pe.status
			}
			pubErr(w, status, "order_error", doErr.Error())
			return
		}
		st := ws.loadScopedSalesState(owner)
		if o := st.Orders[parts[1]]; o != nil {
			view := orderViewFor(o, ident)
			view["owner"] = ownerName
			pubOK(w, http.StatusOK, view)
			return
		}
		pubOK(w, http.StatusOK, result)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	st := ws.loadScopedSalesState(owner)
	if len(parts) > 1 && parts[1] != "" {
		if o := st.Orders[parts[1]]; o != nil {
			view := orderViewFor(o, ident)
			view["owner"] = ownerName
			pubOK(w, http.StatusOK, view)
			return
		}
		pubErr(w, http.StatusNotFound, "not_found", "order not found")
		return
	}
	status := r.URL.Query().Get("status")
	kind := r.URL.Query().Get("kind")
	userID := r.URL.Query().Get("telegram_user_id")
	items := []map[string]any{}
	for _, o := range st.Orders {
		if o == nil {
			continue
		}
		if status != "" && o.Status != status {
			continue
		}
		if kind != "" && o.Kind != kind {
			continue
		}
		if userID != "" && strconv.FormatInt(o.TelegramUserID, 10) != userID {
			continue
		}
		view := orderViewFor(o, ident)
		view["owner"] = ownerName
		items = append(items, view)
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["created_at"].(int64) > items[j]["created_at"].(int64) })
	limit, offset := pubPagination(r)
	page, total := pubPage(items, limit, offset)
	pubOK(w, http.StatusOK, map[string]any{"items": page, "total": total, "limit": limit, "offset": offset})
}

// ticketForIdent copies a ticket with message texts redacted for
// a read-only scoped key (no tickets:write).
func ticketForIdent(t *salesTicket, ident *pubIdentity) *salesTicket {
	if t == nil || ident.canSeeSensitive(publicapi.ScopeTicketsRead, publicapi.ScopeTicketsWrite) {
		return t
	}
	cp := *t
	cp.Messages = make([]salesTicketMsg, len(t.Messages))
	for i, m := range t.Messages {
		m.Text = ""
		cp.Messages[i] = m
	}
	return &cp
}

// Public-API ticket caps are the shared ticket caps
// (sales_shop.go): same 20 open tickets per buyer and 200
// messages per ticket as the bot and mini-app.
const (
	pubTicketTextMaxRunes   = ticketTextMaxRunes
	pubTicketOpenPerUserMax = ticketOpenPerUserMax
	pubTicketMessagesMax    = ticketMessagesMax
)

func (ws *WebServer) pubTickets(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	if len(parts) > 3 || (len(parts) == 3 && parts[2] != "reply" && parts[2] != "close") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			ws.salesBotMu.Lock()
			st := ws.loadSalesBotState()
			ws.salesBotMu.Unlock()
			status := r.URL.Query().Get("status")
			items := []*salesTicket{}
			for _, t := range st.Tickets {
				if status == "" || t.Status == status {
					items = append(items, ticketForIdent(t, ident))
				}
			}
			sort.Slice(items, func(i, j int) bool { return items[i].UpdatedAt > items[j].UpdatedAt })
			limit, offset := pubPagination(r)
			page, total := pubPage(items, limit, offset)
			pubOK(w, http.StatusOK, map[string]any{"items": page, "total": total, "limit": limit, "offset": offset})
		case http.MethodPost:
			var in struct {
				TelegramUserID int64  `json:"telegram_user_id"`
				Username       string `json:"username"`
				Text           string `json:"text"`
				Department     string `json:"department"`
			}
			if !pubDecode(w, r, &in) {
				return
			}
			text := strings.TrimSpace(in.Text)
			if in.TelegramUserID == 0 || text == "" {
				pubErr(w, http.StatusBadRequest, "invalid_request", "telegram_user_id and text are required")
				return
			}
			if len([]rune(text)) > pubTicketTextMaxRunes ||
				len([]rune(in.Username)) > 128 ||
				len([]rune(in.Department)) > 64 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "ticket text is too long")
				return
			}
			// Admin notification sends queue and flush after the
			// lock (round 10): createTicketDeptErr announces via
			// Telegram, which used to run under salesBotMu.
			queue := &[]telegramSendJob{}
			ws.salesBotMu.Lock()
			ws.salesSendQueue = queue
			bot := ws.loadSalesBot()
			rt := ws.newSalesBotRuntime(r.Context(), bot)
			open := 0
			for _, existing := range rt.state.Tickets {
				if existing != nil && existing.TelegramUserID == in.TelegramUserID &&
					existing.Status != "closed" {
					open++
				}
			}
			if open >= pubTicketOpenPerUserMax {
				ws.salesSendQueue = nil
				ws.salesBotMu.Unlock()
				pubErr(w, http.StatusTooManyRequests, "rate_limited", "too many open tickets for this user")
				return
			}
			u := rt.walletUser(in.TelegramUserID)
			if in.Username != "" {
				u.Username = in.Username
			}
			t, err := rt.createTicketDeptErr(u, text, strings.TrimSpace(in.Department))
			ws.salesSendQueue = nil
			ws.salesBotMu.Unlock()
			ws.flushTelegramSends(r.Context(), queue)
			if err != nil {
				pubErr(w, http.StatusInternalServerError, "internal", "ticket could not be saved")
				return
			}
			pubOK(w, http.StatusCreated, t)
		default:
			methodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	id := parts[1]
	if len(parts) == 3 {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var in struct {
			Text string `json:"text"`
		}
		if parts[2] == "reply" && !pubDecode(w, r, &in) {
			return
		}
		text := strings.TrimSpace(in.Text)
		if parts[2] == "reply" {
			if text == "" {
				pubErr(w, http.StatusBadRequest, "invalid_request", "text is required")
				return
			}
			if len([]rune(text)) > pubTicketTextMaxRunes {
				pubErr(w, http.StatusBadRequest, "invalid_request", "ticket text is too long")
				return
			}
		}
		ws.salesBotMu.Lock()
		st := ws.loadSalesBotState()
		t := st.Tickets[id]
		if t == nil {
			ws.salesBotMu.Unlock()
			pubErr(w, http.StatusNotFound, "not_found", "ticket not found")
			return
		}
		if parts[2] == "reply" {
			if len(t.Messages) >= pubTicketMessagesMax {
				ws.salesBotMu.Unlock()
				pubErr(w, http.StatusTooManyRequests, "rate_limited", "ticket message limit reached")
				return
			}
			if err := appendTicketMessage(t, "admin", text, time.Now().Unix()); err != nil {
				ws.salesBotMu.Unlock()
				pubErr(w, http.StatusTooManyRequests, "rate_limited", "ticket message limit reached")
				return
			}
			t.Status = "answered"
		} else {
			t.Status = "closed"
		}
		t.UpdatedAt = time.Now().Unix()
		if err := ws.saveSalesBotState(st); err != nil {
			ws.salesBotMu.Unlock()
			pubErr(w, http.StatusInternalServerError, "internal", "ticket could not be saved")
			return
		}
		// Buyer notification queues and flushes after the lock
		// (round 10): the Telegram send used to run under
		// salesBotMu, stalling every bot update behind it.
		queue := &[]telegramSendJob{}
		ws.salesSendQueue = queue
		bot := ws.loadSalesBot()
		rt := ws.newSalesBotRuntime(r.Context(), bot)
		lang := rt.langOf(t.TelegramUserID)
		if parts[2] == "reply" {
			_ = rt.sendHTML(t.TelegramUserID, "🎫 <b>"+shopText(lang, "پاسخ پشتیبانی", "Support reply")+" #"+id+"</b>\n\n"+sbEsc(text), inlineKeyboard(sbMainRow(lang)))
		} else {
			_ = rt.sendHTML(t.TelegramUserID, shopText(lang, "🎫 تیکت #"+id+" بسته شد.", "🎫 Ticket #"+id+" was closed."), inlineKeyboard(sbMainRow(lang)))
		}
		ws.salesSendQueue = nil
		ws.salesBotMu.Unlock()
		ws.flushTelegramSends(r.Context(), queue)
		if parts[2] == "reply" {
			ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID})
		}
		pubOK(w, http.StatusOK, t)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotState()
	t := st.Tickets[id]
	ws.salesBotMu.Unlock()
	if t == nil {
		pubErr(w, http.StatusNotFound, "not_found", "ticket not found")
		return
	}
	pubOK(w, http.StatusOK, ticketForIdent(t, ident))
}

func planView(p service.SalesPlan, owner string) map[string]any {
	return map[string]any{
		"id": p.ID, "name": p.Name, "label_fa": p.LabelFA, "label_en": p.LabelEN,
		"title_fa": p.LabelFA, "title_en": p.LabelEN,
		"profile_plan": "gaming", "plan": "gaming",
		"price_toman": p.Price, "price": p.Price,
		"currency": p.Currency,
		"days":     p.Days, "duration_days": p.Days,
		"duration_months": p.Months, "quota_gb": p.TrafficGB,
		"traffic_gb": p.TrafficGB, "traffic_cap_gb": p.TrafficGB,
		"traffic_cap_bytes":   trafficGBToBytes(p.TrafficGB),
		"traffic_reset_cycle": p.TrafficReset,
		"max_clients":         p.MaxClients, "max_users": p.MaxClients,
		"stock_limit": p.StockLimit, "category": p.Category,
		"enabled": p.Enabled, "owner": owner, "kind": "dns",
		"billing_mode": "",
	}
}

// panelPlanView is a panel product (kind=reseller) in the
// public plans contract (round 84, host parity): manual and
// PAYG products list beside DNS plans with their model, caps
// and price. A PAYG product's price is the minimum starting
// balance (also min_balance); a monthly manual product's
// price is the derived per-user-month total.
func panelPlanView(p panelProduct, settings paygSettings) map[string]any {
	price := panelProductEffectivePrice(p)
	if p.BillingMode == database.BillingPayg {
		price = settings.PanelMinBalance
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "title_fa": p.Name, "title_en": p.Name,
		"label_fa": p.Name, "label_en": p.Name,
		"owner": "master", "kind": "reseller",
		"billing_mode":         p.BillingMode,
		"duration_months":      p.DurationMonths,
		"duration_days":        p.DurationDays,
		"days":                 p.DurationDays,
		"max_users":            p.MaxUsers,
		"max_clients":          p.MaxUsers,
		"traffic_cap_gb":       p.TrafficCapGB,
		"quota_gb":             p.TrafficCapGB,
		"traffic_gb":           p.TrafficCapGB,
		"traffic_cap_bytes":    trafficGBToBytes(p.TrafficCapGB),
		"price":                price,
		"price_toman":          price,
		"price_per_user_month": p.PricePerUserMonth,
		"min_balance":          settings.PanelMinBalance,
		"enabled":              p.Enabled,
		"profile_plan":         "gaming", "plan": "gaming",
	}
}

// pubPlanInput is the plans write body: a DNS plan plus the
// panel-product fields. Raw presence (fields map) drives the
// true partial PATCH merge.
type pubPlanInput struct {
	service.SalesPlan
	Owner             string   `json:"owner"`
	Kind              string   `json:"kind"`
	BillingMode       string   `json:"billing_mode"`
	PriceToman        *int64   `json:"price_toman"`
	DurationDays      *int     `json:"duration_days"`
	MaxUsers          *int     `json:"max_users"`
	TrafficCapGB      *float64 `json:"traffic_cap_gb"`
	PricePerUserMonth *int64   `json:"price_per_user_month"`
	TitleFA           string   `json:"title_fa"`
}

// panelProductFromInput builds a panel product from a write
// body (POST/PUT replace shape).
func panelProductFromInput(in pubPlanInput, fields map[string]json.RawMessage) panelProduct {
	p := panelProduct{
		ID: in.ID, Name: in.Name, BillingMode: in.BillingMode,
		Enabled: in.Enabled, DurationDays: in.Days,
		DurationMonths: in.Months, MaxUsers: in.MaxClients,
		TrafficCapGB: in.TrafficGB, Price: in.Price,
	}
	if p.Name == "" {
		p.Name = in.TitleFA
	}
	if in.DurationDays != nil {
		p.DurationDays = *in.DurationDays
	}
	if in.MaxUsers != nil {
		p.MaxUsers = *in.MaxUsers
	}
	if in.TrafficCapGB != nil {
		p.TrafficCapGB = *in.TrafficCapGB
	}
	if in.PricePerUserMonth != nil {
		p.PricePerUserMonth = *in.PricePerUserMonth
	}
	if _, ok := fields["enabled"]; !ok {
		p.Enabled = true
	}
	return p
}

// mergePanelProductPatch applies only the fields present in
// the raw body onto the stored product (round 84: a
// price-only PATCH must not zero duration/caps/model).
func mergePanelProductPatch(p panelProduct, raw json.RawMessage, in pubPlanInput, fields map[string]json.RawMessage) panelProduct {
	// Canonical fields first (name, billing_mode, enabled,
	// duration_months, max_users, traffic_cap_gb, price,
	// price_per_user_month ride panelProduct's own tags).
	_ = json.Unmarshal(raw, &p)
	// Aliases.
	if _, ok := fields["days"]; ok {
		p.DurationDays = in.Days
	}
	if in.DurationDays != nil {
		p.DurationDays = *in.DurationDays
	}
	if _, ok := fields["max_clients"]; ok && in.MaxUsers == nil {
		p.MaxUsers = in.MaxClients
	}
	if _, ok := fields["traffic_gb"]; ok && in.TrafficCapGB == nil {
		p.TrafficCapGB = in.TrafficGB
	}
	if _, ok := fields["quota_gb"]; ok && in.TrafficCapGB == nil {
		p.TrafficCapGB = in.TrafficGB
	}
	if in.PriceToman != nil {
		p.Price = *in.PriceToman
	}
	if p.Name == "" && in.TitleFA != "" {
		p.Name = in.TitleFA
	}
	// A monthly product whose rate/cap/months changed without
	// an explicit price re-derives its total instead of
	// failing the stored-price match.
	if p.PricePerUserMonth > 0 {
		if _, hasPrice := fields["price"]; !hasPrice && in.PriceToman == nil {
			p.Price = 0
		}
	}
	return p
}

// savePanelCatalogue persists a panel-product catalogue edit
// through the one settings save (validation + settle rules).
func (ws *WebServer) savePanelCatalogue(products []panelProduct) error {
	settings := ws.loadPaygSettings()
	settings.PanelProducts = products
	settings.PanelProductsSet = true
	return ws.savePaygSettings(settings)
}

// pubPlans: GET list/detail plus create/update/delete (host
// parity), for the master catalogue or one reseller's own
// (?owner=<reseller id|username>, or "owner" in the body).
// Writes need plans:write (pubAuth scope gate). Round 84:
// the master list also carries the panel products
// (kind=reseller, manual/PAYG) and they are addressable by
// id for GET/PUT/PATCH/DELETE; POST kind=reseller creates
// one. A reseller owner never sees or sells panel products.
// PATCH is a true partial merge for both kinds.
func (ws *WebServer) pubPlans(w http.ResponseWriter, r *http.Request, parts []string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost,
		http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		methodNotAllowed(w, "GET, HEAD, POST, PUT, PATCH, DELETE")
		return
	}
	if len(parts) > 2 {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	ownerName := r.URL.Query().Get("owner")
	var bodyPlan *service.SalesPlan
	var in pubPlanInput
	var rawBody json.RawMessage
	fields := map[string]json.RawMessage{}
	if r.Method == http.MethodPost || r.Method == http.MethodPut ||
		r.Method == http.MethodPatch {
		if !pubDecode(w, r, &rawBody) {
			return
		}
		if err := json.Unmarshal(rawBody, &in); err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
			return
		}
		_ = json.Unmarshal(rawBody, &fields)
		if in.Owner != "" {
			ownerName = in.Owner
		}
		if in.PriceToman != nil {
			in.Price = *in.PriceToman
		}
		// Round 85: the alias fields the views emit
		// (duration_days/max_users/traffic_cap_gb) bind on
		// POST/PUT too, not only PATCH. Dropping them
		// silently minted a lifetime, unlimited-traffic DNS
		// plan from a body that asked for 30 days / 50 GB.
		if in.DurationDays != nil {
			in.Days = *in.DurationDays
		}
		if in.MaxUsers != nil {
			in.MaxClients = *in.MaxUsers
		}
		if in.TrafficCapGB != nil {
			in.TrafficGB = *in.TrafficCapGB
		}
		if in.LabelFA == "" && in.TitleFA != "" {
			in.LabelFA = in.TitleFA
		}
		plan := in.SalesPlan
		bodyPlan = &plan
	}
	owner, err := ws.resolvePubScope(ownerName)
	if err != nil {
		pubErr(w, http.StatusNotFound, "not_found", "owner not found")
		return
	}
	ownerLabel := "master"
	if owner != nil {
		ownerLabel = owner.ID
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind != "" && kind != "dns" && kind != "reseller" {
		pubErr(w, http.StatusBadRequest, "invalid_request", "kind must be dns or reseller")
		return
	}
	if kind == "reseller" && owner != nil {
		pubErr(w, http.StatusBadRequest, "invalid_request", "reseller plans are main-owner only")
		return
	}

	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()

	// Panel-product target? Explicit kind=reseller, or an id
	// that is a panel product and not a DNS plan (master only).
	settings := ws.loadPaygSettings()
	catalogue := panelProductsOf(settings)
	planID := ""
	if len(parts) > 1 {
		planID = parts[1]
	}
	panelIdx := -1
	if owner == nil && planID != "" {
		dnsHas := false
		for _, p := range ws.loadSalesBot().Plans {
			if p.ID == planID {
				dnsHas = true
			}
		}
		if !dnsHas {
			for i, p := range catalogue {
				if p.ID == planID {
					panelIdx = i
				}
			}
		}
	}
	if owner == nil && (kind == "reseller" || panelIdx >= 0) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if panelIdx < 0 {
				pubErr(w, http.StatusNotFound, "not_found", "plan not found")
				return
			}
			pubOK(w, http.StatusOK, panelPlanView(catalogue[panelIdx], settings))
		case http.MethodPost:
			if planID != "" {
				pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
				return
			}
			p := panelProductFromInput(in, fields)
			if p.ID == "" {
				p.ID = "pp-" + sbRandomHex(4)
			}
			for _, e := range catalogue {
				if e.ID == p.ID {
					pubErr(w, http.StatusConflict, "invalid_request", "plan id already exists")
					return
				}
			}
			for _, e := range ws.loadSalesBot().Plans {
				if e.ID == p.ID {
					pubErr(w, http.StatusConflict, "invalid_request", "plan id already exists")
					return
				}
			}
			next := append(append([]panelProduct{}, catalogue...), p)
			if err := ws.savePanelCatalogue(next); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			saved := panelProductsOf(ws.loadPaygSettings())
			for _, e := range saved {
				if e.ID == p.ID {
					pubOK(w, http.StatusCreated, panelPlanView(e, ws.loadPaygSettings()))
					return
				}
			}
			pubOK(w, http.StatusCreated, panelPlanView(p, settings))
		case http.MethodPut, http.MethodPatch:
			if panelIdx < 0 {
				pubErr(w, http.StatusNotFound, "not_found", "plan not found")
				return
			}
			var p panelProduct
			if r.Method == http.MethodPatch {
				p = mergePanelProductPatch(catalogue[panelIdx], rawBody, in, fields)
			} else {
				p = panelProductFromInput(in, fields)
			}
			p.ID = planID
			next := append([]panelProduct{}, catalogue...)
			next[panelIdx] = p
			if err := ws.savePanelCatalogue(next); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			saved := panelProductsOf(ws.loadPaygSettings())
			for _, e := range saved {
				if e.ID == planID {
					pubOK(w, http.StatusOK, panelPlanView(e, ws.loadPaygSettings()))
					return
				}
			}
			pubErr(w, http.StatusNotFound, "not_found", "plan not found")
		case http.MethodDelete:
			if panelIdx < 0 {
				pubErr(w, http.StatusNotFound, "not_found", "plan not found")
				return
			}
			next := append([]panelProduct{}, catalogue[:panelIdx]...)
			next = append(next, catalogue[panelIdx+1:]...)
			if err := ws.savePanelCatalogue(next); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			pubOK(w, http.StatusOK, map[string]any{"deleted": true, "id": planID})
		}
		return
	}

	// One locked scope pass for read or write.
	var plans []service.SalesPlan
	var opErr error
	var status int
	run := func() {
		bot := ws.loadSalesBot()
		plans = bot.Plans
		allowed, _ := ws.allowedPlans()
		if owner != nil {
			allowed = owner.AllowedPlans
		}
		save := func(next []service.SalesPlan) {
			validated, err := service.ValidateSalesPlans(next, allowed)
			if err != nil {
				opErr, status = err, http.StatusBadRequest
				return
			}
			if owner != nil && len(validated) == 0 {
				if err := ws.db.MutateReseller(owner.ID, func(fresh *database.Reseller) error {
					fresh.BotPlansJSON = ""
					fresh.UpdatedAt = time.Now().Unix()
					return nil
				}); err != nil {
					opErr, status = err, http.StatusInternalServerError
					return
				}
				plans = ws.loadSalesBot().Plans
				return
			}
			bot.Plans = validated
			bot.PlansUpdatedAt = time.Now().Unix()
			if err := ws.saveSalesBot(bot); err != nil {
				opErr, status = err, http.StatusInternalServerError
				return
			}
			plans = validated
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if len(parts) > 1 && parts[1] != "" {
				opErr, status = errPubScopeNotFound, http.StatusNotFound
				return
			}
			if bodyPlan.ID == "" {
				bodyPlan.ID = "plan-" + sbRandomHex(4)
			}
			for _, p := range plans {
				if p.ID == bodyPlan.ID {
					opErr, status = pubScopeError("plan id already exists"), http.StatusConflict
					return
				}
			}
			if owner == nil {
				for _, p := range catalogue {
					if p.ID == bodyPlan.ID {
						opErr, status = pubScopeError("plan id already exists"), http.StatusConflict
						return
					}
				}
			}
			save(append(append([]service.SalesPlan{}, plans...), *bodyPlan))
		case http.MethodPut, http.MethodPatch:
			if len(parts) < 2 || parts[1] == "" {
				opErr, status = pubScopeError("plan id is required"), http.StatusBadRequest
				return
			}
			next := append([]service.SalesPlan{}, plans...)
			found := false
			for i := range next {
				if next[i].ID == parts[1] {
					if r.Method == http.MethodPatch {
						// True partial merge (round 84):
						// only present fields overwrite;
						// a price-only PATCH keeps name,
						// duration, quota and enabled.
						merged := next[i]
						_ = json.Unmarshal(rawBody, &merged)
						if in.PriceToman != nil {
							merged.Price = *in.PriceToman
						}
						if in.DurationDays != nil {
							merged.Days = *in.DurationDays
						}
						if in.MaxUsers != nil {
							merged.MaxClients = *in.MaxUsers
						}
						if in.TrafficCapGB != nil {
							merged.TrafficGB = *in.TrafficCapGB
						}
						merged.ID = parts[1]
						next[i] = merged
					} else {
						bodyPlan.ID = parts[1]
						next[i] = *bodyPlan
					}
					found = true
				}
			}
			if !found {
				opErr, status = errPubScopeNotFound, http.StatusNotFound
				return
			}
			save(next)
		case http.MethodDelete:
			if len(parts) < 2 || parts[1] == "" {
				opErr, status = pubScopeError("plan id is required"), http.StatusBadRequest
				return
			}
			next := []service.SalesPlan{}
			found := false
			for _, p := range plans {
				if p.ID == parts[1] {
					found = true
					continue
				}
				next = append(next, p)
			}
			if !found {
				opErr, status = errPubScopeNotFound, http.StatusNotFound
				return
			}
			save(next)
		default:
			opErr, status = pubScopeError("method not allowed"), http.StatusBadRequest
		}
	}
	if owner == nil {
		run()
	} else if err := ws.withResellerBotScope(owner, run); err != nil {
		opErr, status = err, http.StatusInternalServerError
	}
	if opErr != nil {
		code := "invalid_request"
		if status == http.StatusNotFound {
			code = "not_found"
		}
		if status == http.StatusConflict {
			code = "invalid_request"
		}
		pubErr(w, status, code, opErr.Error())
		return
	}
	if r.Method == http.MethodDelete {
		pubOK(w, http.StatusOK, map[string]any{"deleted": true, "id": parts[1]})
		return
	}
	if len(parts) > 1 && parts[1] != "" && r.Method != http.MethodPost {
		for _, p := range plans {
			if p.ID == parts[1] {
				pubOK(w, http.StatusOK, planView(p, ownerLabel))
				return
			}
		}
		pubErr(w, http.StatusNotFound, "not_found", "plan not found")
		return
	}
	if r.Method == http.MethodPost && bodyPlan != nil {
		for _, p := range plans {
			if p.ID == bodyPlan.ID {
				pubOK(w, http.StatusCreated, planView(p, ownerLabel))
				return
			}
		}
	}
	items := make([]map[string]any, 0, len(plans))
	for _, p := range plans {
		items = append(items, planView(p, ownerLabel))
	}
	if owner == nil {
		// Panel products ride the master list (round 84).
		fresh := ws.loadPaygSettings()
		for _, p := range panelProductsOf(fresh) {
			items = append(items, panelPlanView(p, fresh))
		}
	}
	pubOK(w, http.StatusOK, map[string]any{
		"items": items, "plans": items, "total": len(items),
	})
}

// --- API keys -----------------------------------------------------------------

func apiKeyView(k database.PublicAPIKey) map[string]any {
	rate := k.RatePerMin
	if k.RateUnlimited {
		rate = 0
	} else if rate <= 0 {
		rate = publicapi.DefaultRatePerMin
	}
	return map[string]any{
		"id": k.ID, "name": k.Name, "prefix": k.Prefix, "scopes": k.Scopes,
		"rate_per_min": rate, "rate_limit_per_minute": rate,
		"rate_unlimited": k.RateUnlimited,
		"enabled":        !k.Disabled, "expires_at": k.ExpiresAt,
		"expired":      k.ExpiresAt != 0 && k.ExpiresAt <= time.Now().Unix(),
		"created_at":   k.CreatedAt,
		"last_used_at": k.LastUsedAt, "revoked": k.RevokedAt != 0, "revoked_at": k.RevokedAt,
	}
}

// sensitiveKeyScopes: any write scope (or admin) makes a key a
// durable mutation credential. Gating only literal "admin" let a
// stolen session mint a near-full key (every write scope) with no
// reauth at all. Round 13: creating or rotating ANY key — even a
// read-only one — requires reauth from a session, because even a
// read key is a durable credential that outlives the session and
// reads subscriber data; sensitiveKeyScopes now only decides the
// scope-upgrade (PATCH) gate.
func sensitiveKeyScopes(scopes []string) bool {
	for _, s := range scopes {
		if s != publicapi.ScopeRead {
			return true
		}
	}
	return false
}

// requireSessionReauth gates a sensitive management action from a
// dashboard SESSION (round 15 extends the round-13 API-key rule to
// webhook management, key revoke and rate-limit raises): a stolen
// session must not silently mint/rotate/revoke a durable
// credential, repoint a webhook at an attacker receiver, or widen
// a key's budget. API-key callers (master/scoped, scope already
// enforced by pubAuth) skip reauth — they already ARE a durable
// credential, and the key contract must not break. Guesses spend
// the shared reauth budget (same key as the dashboard surfaces).
func (ws *WebServer) requireSessionReauth(w http.ResponseWriter, r *http.Request, ident *pubIdentity, password, code, action string) bool {
	if ident == nil || !ident.Session {
		return true
	}
	username := ident.Username
	if username == "" {
		username = ws.primaryUsername()
	}
	key := reauthAttemptKey(r, username)
	tracker := ws.reauthTracker()
	if tracker.IsBlocked(key) {
		pubErr(w, http.StatusTooManyRequests, "reauth_locked",
			"too many failed re-authentication attempts; try again later")
		return false
	}
	ok := false
	if ident.Username == "" || ident.Username == ws.primaryUsername() {
		ok = ws.reauthCurrentPassword(password)
		if ok && ws.authSettings.TOTPEnabledNow() {
			ok = ws.totpGateQuiet(code)
		}
	} else if _, found := ws.verifyPanelAdmin(ident.Username, password); found {
		ok = true
		if secret, enabled := ws.panelAdminTOTP(ident.Username); enabled {
			ok = auth.ValidateTOTP(secret, strings.TrimSpace(code)) &&
				ws.spendTOTP(ident.Username, strings.TrimSpace(code))
		}
	}
	if !ok {
		// Only an actual guess spends the budget, exactly like
		// requireSensitiveReauth: an empty submission is a
		// missing-credential refusal, not a guess, and must not
		// lock the real admin out.
		if strings.TrimSpace(password) != "" {
			tracker.RecordFailure(key)
		}
		pubErr(w, http.StatusUnauthorized, "reauth_required",
			"current_password (and two-factor code when enabled) is required to "+action)
		return false
	}
	tracker.RecordSuccess(key)
	return true
}

// effectiveKeyRate resolves a stored rate_per_min to the budget
// the limiter actually applies (0 = default, capped at the max).
func effectiveKeyRateFor(k database.PublicAPIKey) int {
	if k.RateUnlimited {
		return int(^uint(0) >> 1) // effectively infinite for raise checks
	}
	return effectiveKeyRate(k.RatePerMin)
}

func effectiveKeyRate(rate int) int {
	if rate <= 0 {
		return publicapi.DefaultRatePerMin
	}
	if rate > publicapi.MaxRatePerMin {
		return publicapi.MaxRatePerMin
	}
	return rate
}

// requireAdminKeyReauth is requireSessionReauth for key
// minting/rotation (round 13 wording kept for existing clients).
func (ws *WebServer) requireAdminKeyReauth(w http.ResponseWriter, r *http.Request, ident *pubIdentity, password, code string) bool {
	return ws.requireSessionReauth(w, r, ident, password, code, "create or rotate an API key")
}

// parseReauthBody reads the optional {current_password, code}
// body of a body-less management call (webhook rotate/delete, key
// revoke). DELETE bodies are dropped by some proxies, so the
// X-Current-Password / X-TOTP-Code headers are accepted as a
// fallback; an absent/unreadable body is simply empty credentials
// (the reauth gate then refuses a session caller, while API-key
// callers proceed exactly as before).
func parseReauthBody(w http.ResponseWriter, r *http.Request) (password, code string) {
	password = r.Header.Get("X-Current-Password")
	code = r.Header.Get("X-TOTP-Code")
	if r.Body == nil {
		return password, code
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10)); len(body) > 0 {
		_ = json.Unmarshal(body, &in)
	}
	if in.CurrentPassword != "" {
		password = in.CurrentPassword
	}
	if in.Code != "" {
		code = in.Code
	}
	return password, code
}

func (ws *WebServer) pubAPIKeys(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	// Exact arity: api-keys, api-keys/<id>, api-keys/<id>/revoke|rotate.
	if len(parts) > 3 || (len(parts) == 3 && parts[2] != "revoke" && parts[2] != "rotate") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	now := time.Now().Unix()
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			st := ws.db.LoadPublicAPIState()
			items := make([]map[string]any, 0, len(st.Keys))
			for _, k := range st.Keys {
				items = append(items, apiKeyView(k))
			}
			pubOK(w, http.StatusOK, map[string]any{
				"items": items, "scopes": publicapi.AllScopes,
				"master_key": map[string]any{"scopes": []string{"admin"}, "note": "legacy master key stays valid as admin"},
			})
		case http.MethodPost:
			var in struct {
				Name            string   `json:"name"`
				Scopes          []string `json:"scopes"`
				RatePerMin      *int     `json:"rate_per_min"`
				ExpiresAt       int64    `json:"expires_at"`
				Enabled         *bool    `json:"enabled"`
				CurrentPassword string   `json:"current_password"`
				Code            string   `json:"code"`
			}
			if !pubDecode(w, r, &in) {
				return
			}
			scopes, ok := publicapi.NormalizeScopes(in.Scopes)
			if !ok {
				pubErr(w, http.StatusBadRequest, "invalid_request", "scopes must be a list of: "+strings.Join(publicapi.AllScopes, ", "))
				return
			}
			if len(scopes) == 0 {
				scopes = []string{publicapi.ScopeRead} // empty = read (host)
			}
			rate, unlimited := publicapi.DefaultRatePerMin, false
			if in.RatePerMin != nil {
				if *in.RatePerMin < 0 || *in.RatePerMin > publicapi.MaxRatePerMin {
					pubErr(w, http.StatusBadRequest, "invalid_request", "rate_per_min out of range")
					return
				}
				rate, unlimited = *in.RatePerMin, *in.RatePerMin == 0
			}
			if in.ExpiresAt != 0 && in.ExpiresAt <= now {
				pubErr(w, http.StatusBadRequest, "invalid_request", "expires_at must be in the future")
				return
			}
			if !ws.requireAdminKeyReauth(w, r, ident, in.CurrentPassword, in.Code) {
				return
			}
			if strings.TrimSpace(in.Name) == "" {
				in.Name = "API key"
			}
			raw := publicapi.GenerateKey()
			key := database.PublicAPIKey{
				ID: sbRandomHex(8), Name: strings.TrimSpace(in.Name),
				Prefix: publicapi.KeyDisplayPrefix(raw), Hash: publicapi.HashKey(raw),
				Scopes: scopes, RatePerMin: rate, RateUnlimited: unlimited,
				ExpiresAt: in.ExpiresAt, Disabled: in.Enabled != nil && !*in.Enabled,
				CreatedAt: now,
			}
			if err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
				st.Keys = append(st.Keys, key)
				return nil
			}); err != nil {
				pubErr(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			// Shown exactly once; only the hash is stored.
			pubOK(w, http.StatusCreated, map[string]any{"key": apiKeyView(key), "api_key": raw})
		default:
			methodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	id := parts[1]
	// revokeKey reports (found, saveErr) separately: a failed save
	// is a 500, never a revoked:true the store does not back.
	revokeKey := func() (bool, error) {
		var found bool
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for i := range st.Keys {
				if st.Keys[i].ID == id && st.Keys[i].RevokedAt == 0 {
					st.Keys[i].RevokedAt = now
					found = true
				}
			}
			return nil
		})
		return found, err
	}
	if len(parts) == 3 && parts[2] == "revoke" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		// Round 15: revoking a key from a dashboard session needs
		// reauth like minting one — a stolen session must not be
		// able to kill the operator's integrations (or cover its
		// tracks) with the bare session. API-key callers skip.
		password, code := parseReauthBody(w, r)
		if !ws.requireSessionReauth(w, r, ident, password, code, "revoke an API key") {
			return
		}
		found, err := revokeKey()
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if !found {
			pubErr(w, http.StatusNotFound, "not_found", "api key not found")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
		return
	}
	if len(parts) == 3 && parts[2] == "rotate" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var rin struct {
			CurrentPassword string `json:"current_password"`
			Code            string `json:"code"`
		}
		if body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10)); len(body) > 0 {
			_ = json.Unmarshal(body, &rin)
		}
		// Rotation mints a fresh durable credential whatever the
		// scopes — read-only included (round 13) — so a session
		// always reauths. requireAdminKeyReauth itself skips
		// master/admin-key callers.
		if !ws.requireAdminKeyReauth(w, r, ident, rin.CurrentPassword, rin.Code) {
			return
		}
		raw := publicapi.GenerateKey()
		var found *database.PublicAPIKey
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for i := range st.Keys {
				if st.Keys[i].ID == id && st.Keys[i].RevokedAt == 0 {
					st.Keys[i].Hash = publicapi.HashKey(raw)
					st.Keys[i].Prefix = publicapi.KeyDisplayPrefix(raw)
					cp := st.Keys[i]
					found = &cp
				}
			}
			return nil
		})
		if err != nil {
			// The new secret was not stored; it is not shown.
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if found == nil {
			pubErr(w, http.StatusNotFound, "not_found", "api key not found")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"key": apiKeyView(*found), "api_key": raw})
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		st := ws.db.LoadPublicAPIState()
		for _, k := range st.Keys {
			if k.ID == id {
				pubOK(w, http.StatusOK, map[string]any{"key": apiKeyView(k)})
				return
			}
		}
		pubErr(w, http.StatusNotFound, "not_found", "api key not found")
	case http.MethodPatch, http.MethodPut:
		var in struct {
			Name            *string   `json:"name"`
			Scopes          *[]string `json:"scopes"`
			RatePerMin      *int      `json:"rate_per_min"`
			ExpiresAt       *int64    `json:"expires_at"`
			Enabled         *bool     `json:"enabled"`
			CurrentPassword string    `json:"current_password"`
			Code            string    `json:"code"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		// Round 15: a rate-limit RAISE is a widening of a durable
		// credential exactly like a scope upgrade, so it takes the
		// same session reauth. Compared on the EFFECTIVE rate
		// (0 = the 300/min default): setting 0 on a 100/min key is
		// a raise, setting 200 on a default key is a cut. Lowering
		// or renaming stays reauth-free; API-key callers skip.
		needsReauth := false
		action := "create or rotate an API key"
		if in.Scopes != nil {
			if scopes, ok := publicapi.NormalizeScopes(*in.Scopes); ok &&
				sensitiveKeyScopes(scopes) {
				needsReauth = true
				action = "upgrade an API key"
			}
		}
		if ident != nil && ident.Session &&
			(in.RatePerMin != nil || in.ExpiresAt != nil || in.Enabled != nil) {
			st := ws.db.LoadPublicAPIState()
			for _, k := range st.Keys {
				if k.ID != id {
					continue
				}
				if in.RatePerMin != nil &&
					(*in.RatePerMin == 0 && !k.RateUnlimited ||
						(*in.RatePerMin != 0 && effectiveKeyRate(*in.RatePerMin) > effectiveKeyRateFor(k))) {
					needsReauth = true
					if action == "create or rotate an API key" {
						action = "raise an API key rate limit"
					}
				}
				// Round 20: extending a key's life is a widening
				// exactly like a scope/rate upgrade — pushing the
				// expiry forward, or clearing it to unlimited,
				// takes the same session reauth. Shortening the
				// expiry stays reauth-free. An already-unlimited
				// key (ExpiresAt 0) cannot be extended further.
				if in.ExpiresAt != nil && k.ExpiresAt != 0 &&
					(*in.ExpiresAt == 0 || *in.ExpiresAt > k.ExpiresAt) {
					needsReauth = true
					if action == "create or rotate an API key" {
						action = "extend an API key expiry"
					}
				}
				// Round 20: re-enabling a disabled key resurrects
				// a durable credential an operator deliberately
				// switched off — reauth. Disabling stays free.
				if in.Enabled != nil && *in.Enabled && k.Disabled {
					needsReauth = true
					if action == "create or rotate an API key" {
						action = "re-enable an API key"
					}
				}
			}
		}
		if needsReauth &&
			!ws.requireSessionReauth(w, r, ident, in.CurrentPassword, in.Code, action) {
			return
		}
		var found *database.PublicAPIKey
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for i := range st.Keys {
				if st.Keys[i].ID != id {
					continue
				}
				if in.Name != nil {
					name := strings.TrimSpace(*in.Name)
					if len(name) > 80 {
						name = name[:80]
					}
					st.Keys[i].Name = name
				}
				if in.Scopes != nil {
					scopes, ok := publicapi.NormalizeScopes(*in.Scopes)
					if !ok {
						return errInvalidScopes
					}
					if len(scopes) == 0 {
						scopes = []string{publicapi.ScopeRead}
					}
					st.Keys[i].Scopes = scopes
				}
				if in.RatePerMin != nil {
					if *in.RatePerMin < 0 || *in.RatePerMin > publicapi.MaxRatePerMin {
						return errInvalidScopes
					}
					st.Keys[i].RatePerMin = *in.RatePerMin
					st.Keys[i].RateUnlimited = *in.RatePerMin == 0
				}
				if in.ExpiresAt != nil {
					if *in.ExpiresAt != 0 && *in.ExpiresAt <= now {
						return errInvalidScopes
					}
					st.Keys[i].ExpiresAt = *in.ExpiresAt
				}
				if in.Enabled != nil {
					if *in.Enabled && st.Keys[i].ExpiresAt != 0 &&
						st.Keys[i].ExpiresAt <= now {
						return errInvalidScopes
					}
					st.Keys[i].Disabled = !*in.Enabled
				}
				cp := st.Keys[i]
				found = &cp
			}
			return nil
		})
		if err == errInvalidScopes {
			pubErr(w, http.StatusBadRequest, "invalid_request", "invalid scopes")
			return
		}
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if found == nil {
			pubErr(w, http.StatusNotFound, "not_found", "api key not found")
			return
		}
		pubOK(w, http.StatusOK, apiKeyView(*found))
	case http.MethodDelete:
		password, code := parseReauthBody(w, r)
		if !ws.requireSessionReauth(w, r, ident, password, code, "revoke an API key") {
			return
		}
		found, err := revokeKey()
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if !found {
			pubErr(w, http.StatusNotFound, "not_found", "api key not found")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
	default:
		methodNotAllowed(w, "GET, HEAD, PATCH, PUT, DELETE")
	}
}

var errInvalidScopes = &pubError{"invalid scopes"}

type pubError struct{ s string }

func (e *pubError) Error() string { return e.s }

// --- gateways / wallets / wallet aliases (round 34) -------------

// pubGateways is the host-parity gateway surface: the physical
// node gateways behind /nodes, list + detail.
func (ws *WebServer) pubGateways(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) > 2 {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if ws.db == nil {
		pubErr(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
		return
	}
	now := time.Now().Unix()
	ws.ensureDefaultNode(now)
	gateways, _ := ws.db.ListGateways()
	nodes, _ := ws.db.ListLogicalNodes("")
	nodeCount := map[string]int{}
	for _, n := range nodes {
		nodeCount[n.GatewayID]++
	}
	view := func(g *database.Gateway) map[string]any {
		online, status := ws.gatewayOnlineStatus(g, now)
		serverIP := g.ServerIP
		if serverIP == "" {
			serverIP = g.LastReportedIP
		}
		return map[string]any{
			"id": g.ID, "name": g.Name, "kind": "gateway",
			"owner_reseller_id": g.OwnerResellerID, "enabled": g.Enabled,
			"online": online,
			"status": status,
			"domain": g.Domain, "server_ip": serverIP, "version": g.Version,
			"approval_status":   g.ApprovalStatus,
			"last_heartbeat_at": g.LastHeartbeatAt,
			"clients":           g.LastClientCount, "usage_bytes": g.UsageBytes,
			"nodes": nodeCount[g.ID], "is_internal": isInternalGateway(g),
		}
	}
	if len(parts) > 1 && parts[1] != "" {
		for i := range gateways {
			if gateways[i].ID == parts[1] {
				pubOK(w, http.StatusOK, view(&gateways[i]))
				return
			}
		}
		pubErr(w, http.StatusNotFound, "not_found", "gateway not found")
		return
	}
	items := make([]map[string]any, 0, len(gateways))
	for i := range gateways {
		items = append(items, view(&gateways[i]))
	}
	limit, offset := pubPagination(r)
	page, total := pubPage(items, limit, offset)
	pubOK(w, http.StatusOK, map[string]any{
		"items": page, "total": total, "limit": limit, "offset": offset,
	})
}

// pubResellerWalletAlias: POST /resellers/{id}/wallet/charge
// (credit amount) and .../adjust (signed delta), host parity.
// Idempotency-Key honoured like the wallet route.
func (ws *WebServer) pubResellerWalletAlias(w http.ResponseWriter, r *http.Request, ident *pubIdentity, reseller *database.Reseller, now int64, action string) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
		var in struct {
			Amount  int64  `json:"amount"`
			Delta   int64  `json:"delta"`
			OrderID string `json:"order_id"`
			Detail  string `json:"detail"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		if err := validatePublicWalletKind("", in.OrderID); err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		delta := in.Delta
		if action == "charge" {
			if in.Amount <= 0 || in.Amount > 1_000_000_000_000 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "amount must be positive (Toman)")
				return
			}
			if delta != 0 && delta != in.Amount {
				pubErr(w, http.StatusBadRequest, "invalid_request", "amount and delta disagree")
				return
			}
			delta = in.Amount
		} else {
			if delta == 0 && in.Amount != 0 {
				delta = in.Amount
			}
			if delta == 0 || delta > 1_000_000_000_000 || delta < -1_000_000_000_000 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "delta must be non-zero (Toman)")
				return
			}
		}
		kind := "api_charge"
		var wallet *database.ResellerWallet
		var done bool
		var err error
		if delta < 0 {
			kind = "api_adjust"
			wallet, done, err = ws.debitResellerWallet(reseller.ID, -delta, kind, in.OrderID, now, in.Detail)
		} else {
			wallet, done, err = ws.creditResellerWallet(reseller.ID, delta, kind, in.OrderID, now, in.Detail)
		}
		if err != nil {
			pubErr(w, http.StatusBadRequest, "wallet_error", err.Error())
			return
		}
		if wallet == nil {
			pubErr(w, http.StatusInternalServerError, "internal", "wallet unavailable")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{
			"wallet": walletView(wallet, ws.loadPaygSettings()), "applied": done,
		})
	})
}

// pubWallets is the host-parity buyer-wallet surface:
// GET /wallets/{scope}/{telegram_user_id} and
// POST /wallets/{scope}/{telegram_user_id}/adjust, where scope
// is "master" or a reseller id/username. (The legacy
// /wallet/{id} route keeps its master-buyer meaning.)
func (ws *WebServer) pubWallets(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	if len(parts) < 3 || len(parts) > 4 ||
		(len(parts) == 4 && parts[3] != "adjust") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	owner, err := ws.resolvePubScope(parts[1])
	if err != nil {
		pubErr(w, http.StatusNotFound, "not_found", "owner not found")
		return
	}
	userID, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || userID <= 0 {
		pubErr(w, http.StatusBadRequest, "invalid_request", "telegram_user_id must be a positive number")
		return
	}
	ownerLabel := "master"
	if owner != nil {
		ownerLabel = owner.ID
	}
	if len(parts) == 4 {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		ws.pubIdempotent(w, r, ident, func(w http.ResponseWriter) {
			var in struct {
				Delta  int64  `json:"delta"`
				Amount int64  `json:"amount"`
				Action string `json:"action"`
			}
			if !pubDecode(w, r, &in) {
				return
			}
			// Round 77: same contradictory-field refusal as
			// pubWalletAdjust (round 19) -- this alias ignored
			// action when amount was absent, so
			// {delta:-100, action:"credit"} DEBITED and an
			// unknown action rode along silently.
			if in.Action != "" && in.Action != "credit" && in.Action != "debit" {
				pubErr(w, http.StatusBadRequest, "invalid_request", "action must be credit or debit")
				return
			}
			delta := in.Delta
			if in.Amount != 0 {
				if in.Amount < 0 || (in.Action != "credit" && in.Action != "debit") {
					pubErr(w, http.StatusBadRequest, "invalid_request", "amount needs action credit or debit")
					return
				}
				signed := in.Amount
				if in.Action == "debit" {
					signed = -in.Amount
				}
				if delta != 0 && delta != signed {
					pubErr(w, http.StatusBadRequest, "invalid_request", "delta and amount/action disagree")
					return
				}
				delta = signed
			} else if in.Action != "" && delta != 0 &&
				((in.Action == "credit" && delta < 0) || (in.Action == "debit" && delta > 0)) {
				pubErr(w, http.StatusBadRequest, "invalid_request", "delta sign disagrees with action")
				return
			}
			if delta == 0 || delta > 1_000_000_000_000 || delta < -1_000_000_000_000 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "a non-zero delta/amount is required")
				return
			}
			var balance int64
			var okMove bool
			var saveErr error
			ws.salesBotMu.Lock()
			run := func() {
				rt := ws.newSalesBotRuntime(r.Context(), ws.loadSalesBot())
				rt.suppressWalletEvent = true
				balance, okMove = rt.walletMove(userID, delta, "api_adjust", "")
				if okMove {
					saveErr = rt.saveState()
				}
			}
			if owner == nil {
				run()
			} else if err := ws.withResellerBotScope(owner, run); err != nil {
				saveErr = err
			}
			ws.salesBotMu.Unlock()
			if saveErr != nil {
				pubErr(w, http.StatusInternalServerError, "internal", "wallet state could not be saved")
				return
			}
			if !okMove {
				pubErr(w, http.StatusBadRequest, "insufficient_balance", "balance would go negative")
				return
			}
			if delta > 0 && owner == nil {
				ws.emitPublicEvent("wallet.charged", map[string]any{
					"kind": "api_adjust", "telegram_user_id": userID,
					"amount_toman": delta, "balance_toman": balance,
				})
			}
			pubOK(w, http.StatusOK, map[string]any{
				"owner": ownerLabel, "telegram_user_id": userID,
				"balance_toman": balance, "exists": true,
			})
		})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	st := ws.loadScopedSalesState(owner)
	u := st.Users[strconv.FormatInt(userID, 10)]
	txns := []salesWalletTxn{}
	for _, t := range st.WalletTxns {
		if t.TelegramUser == userID {
			txns = append(txns, t)
		}
	}
	if len(txns) > 100 {
		txns = txns[len(txns)-100:]
	}
	if u == nil {
		pubOK(w, http.StatusOK, map[string]any{
			"owner": ownerLabel, "telegram_user_id": userID,
			"balance_toman": 0, "exists": false, "transactions": txns,
		})
		return
	}
	pubOK(w, http.StatusOK, map[string]any{
		"owner": ownerLabel, "telegram_user_id": userID,
		"username": u.Username, "exists": true,
		"balance_toman": u.WalletBalance, "transactions": txns,
	})
}
