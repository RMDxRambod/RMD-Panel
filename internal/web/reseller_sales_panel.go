package web

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// Round 34 host parity: the reseller's own bot web panel — plans,
// payment gateways, orders (approve/reject + receipt), tickets,
// broadcast, coupons, bot users. It runs the same salesPanelDo
// engine as the master panel, inside this reseller's scope, with
// an explicit action ALLOWLIST: master-only actions (save_payg,
// backup, report, panel-wallet bulk) are refused before they can
// run, and the view carries no master PAYG prices, no other
// tenants and no master bot config.

var resellerSalesPanelActions = map[string]bool{
	"save_plans":         true,
	"save_shop":          true,
	"save_gateway":       true,
	"gateway_delete":     true,
	"bulk_price":         true,
	"coupon_save":        true,
	"coupon_delete":      true,
	"wallet_adjust":      true,
	"user_block":         true,
	"bulk_users":         true, // mode=bot only (guarded in salesPanelDo)
	"ticket_reply":       true,
	"ticket_close":       true,
	"order_decide":       true, // own DNS orders only (guarded)
	"callback_reset":     true,
	"broadcast_send":     true,
	"broadcast_schedule": true,
	"broadcast_cancel":   true,
	"gateway_test":       true,
	"join_test":          true,
}

func (ws *WebServer) handleResellerSalesPanel(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		var view map[string]any
		var scopeErr error
		ws.salesBotMu.Lock()
		scopeErr = ws.withResellerBotScope(reseller, func() {
			view = ws.salesPanelView()
		})
		ws.salesBotMu.Unlock()
		if scopeErr != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, scopeErr.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(view)
	case http.MethodPost:
		var req salesPanelAction
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSalesPanelBody)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if !resellerSalesPanelActions[req.Action] {
			httpx.WriteJSONError(w, http.StatusForbidden,
				"این بخش برای پنل نماینده در دسترس نیست")
			return
		}
		var result any
		var err error
		var view map[string]any
		var scopeErr error
		ws.runSalesPass(r.Context(), func() {
			scopeErr = ws.withResellerBotScope(reseller, func() {
				result, err = ws.salesPanelDo(r.Context(), req)
				if err == nil {
					view = ws.salesPanelView()
				}
			})
		})
		if scopeErr != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, scopeErr.Error())
			return
		}
		if err != nil {
			status := http.StatusBadRequest
			if pe, ok := err.(*panelActionError); ok {
				status = pe.status
			}
			httpx.WriteJSONError(w, status, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": result, "panel": view,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) handleResellerSalesPanelExport(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	var orders []*salesBotOrder
	ws.salesBotMu.Lock()
	err := ws.withResellerBotScope(reseller, func() {
		st := ws.loadSalesBotState()
		for _, o := range st.Orders {
			if o != nil {
				cp := *o
				cp.ReceiptData = ""
				orders = append(orders, &cp)
			}
		}
	})
	ws.salesBotMu.Unlock()
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sort.Slice(orders, func(i, j int) bool { return orders[i].CreatedAt > orders[j].CreatedAt })
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sales-orders.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "kind", "telegram_user_id", "username", "plan_id", "price_toman", "days", "quota_gb", "pay_method", "gateway", "status", "created_at"})
	for _, o := range orders {
		_ = cw.Write([]string{csvSafe(o.ID), csvSafe(o.Kind), strconv.FormatInt(o.TelegramUserID, 10), csvSafe(o.Username), csvSafe(o.PlanID),
			strconv.FormatInt(o.Price, 10), strconv.Itoa(o.Days), strconv.FormatFloat(o.QuotaGB, 'f', -1, 64),
			csvSafe(o.PayMethod), csvSafe(o.GatewayID), csvSafe(o.Status), time.Unix(o.CreatedAt, 0).Format(time.RFC3339)})
	}
	cw.Flush()
}

func (ws *WebServer) handleResellerSalesPanelReceipt(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	// Load inside this reseller's scope: another reseller's
	// order id is simply not found. The network fetch happens
	// after the lock/scope are released.
	orderID := strings.TrimSpace(r.URL.Query().Get("order"))
	var order *salesBotOrder
	var bot salesBotSettings
	ws.salesBotMu.Lock()
	err := ws.withResellerBotScope(reseller, func() {
		st := ws.loadSalesBotState()
		if o := st.Orders[orderID]; o != nil {
			cp := *o
			order = &cp
		}
		bot = ws.loadSalesBot()
	})
	ws.salesBotMu.Unlock()
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ws.serveSalesReceipt(w, r, order, bot)
}
