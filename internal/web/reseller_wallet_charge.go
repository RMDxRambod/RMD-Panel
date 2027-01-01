package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// Round 34 host parity: a reseller charges their own PAYG panel
// wallet from the web panel. The order is a master-scope
// panel_wallet order targeted at the SESSION reseller (never a
// body-supplied id): card-to-card with a receipt image waits for
// admin approval exactly like the bot flow, an online gateway
// settles through the existing callback. A manual panel has no
// wallet to charge.

const maxReceiptBytes = 600 << 10

// walletChargeOptions describes the charge methods actually
// available right now, so the portal never renders a dead form.
func (ws *WebServer) walletChargeOptions(reseller *database.Reseller) map[string]any {
	settings := ws.loadPaygSettings()
	wallet, _ := ws.db.GetResellerWallet(reseller.ID)
	manual := wallet != nil && wallet.BillingMode == database.BillingManual
	out := map[string]any{
		"manual":     manual,
		"min_charge": settings.MinCharge,
		"max_charge": int64(shopPanelOrderMax),
		"card":       nil,
		"gateways":   []map[string]any{},
	}
	if manual {
		return out
	}
	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()
	if ws.salesScope != "" {
		return out
	}
	bot := ws.loadMasterSalesBot()
	rt := ws.newSalesBotRuntime(context.Background(), bot)
	if rt.cardEnabled() && sbValidCard(rt.cfg.CardNumber) {
		out["card"] = map[string]any{
			"card_number": rt.cfg.CardNumber,
			"card_holder": rt.cfg.CardHolder,
		}
	}
	gateways := []map[string]any{}
	for _, def := range rt.enabledGateways() {
		gateways = append(gateways, map[string]any{
			"id": def.ID, "label_fa": def.Label, "label_en": def.LabelE,
		})
	}
	out["gateways"] = gateways
	return out
}

func (ws *WebServer) handleResellerWalletCharge(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var in struct {
		Amount         int64  `json:"amount"`
		Method         string `json:"method"` // card|online
		GatewayID      string `json:"gateway_id"`
		ReceiptData    string `json:"receipt_data"`
		ReceiptText    string `json:"receipt_text"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	if key := strings.TrimSpace(r.Header.Get("Idempotency-Key")); key != "" {
		in.IdempotencyKey = key
	}
	if len(in.IdempotencyKey) > 128 {
		httpx.WriteJSONError(w, http.StatusBadRequest, "idempotency_key is too long")
		return
	}
	settings := ws.loadPaygSettings()
	if in.Amount < settings.MinCharge || in.Amount > shopPanelOrderMax {
		httpx.WriteJSONError(w, http.StatusBadRequest,
			fmt.Sprintf("مبلغ شارژ باید بین %d تا %d تومان باشد",
				settings.MinCharge, int64(shopPanelOrderMax)))
		return
	}
	wallet, _ := ws.db.GetResellerWallet(reseller.ID)
	if wallet != nil && wallet.BillingMode == database.BillingManual {
		httpx.WriteJSONError(w, http.StatusBadRequest,
			"پنل دستی کیف پول ندارد؛ برای تمدید از خرید محصول دستی استفاده کنید")
		return
	}
	receiptData := ""
	switch in.Method {
	case "card":
		if strings.TrimSpace(in.ReceiptData) == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "عکس رسید لازم است")
			return
		}
		validated, err := validateImageDataURL(in.ReceiptData, maxReceiptBytes)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		receiptData = validated
	case "online":
		if strings.TrimSpace(in.GatewayID) == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "درگاه پرداخت را انتخاب کنید")
			return
		}
	default:
		httpx.WriteJSONError(w, http.StatusBadRequest, "روش پرداخت نامعتبر است")
		return
	}

	now := time.Now().Unix()
	var order *salesBotOrder
	var payURL string
	var chargeErr error
	ws.runSalesPass(r.Context(), func() {
		if ws.salesScope != "" {
			chargeErr = fmt.Errorf("panel sale is master-only")
			return
		}
		bot := ws.loadMasterSalesBot()
		rt := ws.newSalesBotRuntime(r.Context(), bot)
		if rt.state.loadErr != nil {
			chargeErr = fmt.Errorf("bot state could not be read")
			return
		}
		dedupe := ""
		if in.IdempotencyKey != "" {
			dedupe = "webcharge:" + reseller.ID + ":" + in.IdempotencyKey
			for _, o := range rt.state.Orders {
				if o != nil && o.DedupeKey == dedupe {
					order = o // replay: same order, no second charge
					return
				}
			}
		}
		// One in-flight web charge per panel, like the bot's
		// duplicate guard.
		for _, o := range rt.state.Orders {
			if o != nil && o.Kind == "panel_wallet" &&
				o.WebResellerID == reseller.ID &&
				(o.Status == "pending" || o.Status == "awaiting_payment") {
				chargeErr = fmt.Errorf("یک درخواست شارژ در انتظار دارید؛ اول تکلیف همان مشخص شود")
				return
			}
		}
		// Round 61: hash the receipt image and refuse reuse,
		// like every bot/mini-app card path. Without this the
		// same screenshot could charge the panel wallet again
		// and again (auto-approved when review mode is none).
		receiptHash := ""
		if receiptData != "" {
			sum := sha256.Sum256([]byte("web|" + receiptData))
			receiptHash = hex.EncodeToString(sum[:])
			for _, o := range rt.state.Orders {
				if o != nil && o.ReceiptHash == receiptHash && o.Status != "rejected" {
					chargeErr = fmt.Errorf("این رسید قبلاً استفاده شده است؛ رسید تازه بفرستید")
					return
				}
			}
		}
		telegramID := int64(0)
		if id, err := strconv.ParseInt(reseller.TelegramUserID, 10, 64); err == nil {
			telegramID = id
		}
		order = &salesBotOrder{
			ID: sbRandomHex(8), Kind: "panel_wallet",
			TelegramUserID: telegramID, Username: reseller.Username,
			PlanID: reseller.ID, WebResellerID: reseller.ID,
			Price: in.Amount, ListPrice: in.Amount,
			ReceiptText: sbTruncateRunes(strings.TrimSpace(in.ReceiptText), 500),
			ReceiptData: receiptData, ReceiptHash: receiptHash, DedupeKey: dedupe,
			CreatedAt: now, UpdatedAt: now,
		}
		switch in.Method {
		case "card":
			if !rt.cardEnabled() || !sbValidCard(rt.cfg.CardNumber) {
				chargeErr = fmt.Errorf("پرداخت کارت‌به‌کارت فعال نیست")
				order = nil
				return
			}
			order.PayMethod = "card"
			order.Status = "pending"
			rt.state.Orders[order.ID] = order
			if err := rt.saveState(); err != nil {
				delete(rt.state.Orders, order.ID)
				chargeErr = fmt.Errorf("ذخیرهٔ درخواست شارژ انجام نشد؛ دوباره تلاش کنید")
				order = nil
				return
			}
			rt.notifyAdminOrder(order)
		case "online":
			def, ok := salesGatewayDefByID(in.GatewayID)
			cfg := rt.gatewayConfig(in.GatewayID)
			if !ok || cfg == nil || !cfg.Enabled || !cfg.configured(def) {
				chargeErr = fmt.Errorf("این درگاه فعال نیست")
				order = nil
				return
			}
			order.PayMethod = "online"
			order.GatewayID = in.GatewayID
			order.Status = "awaiting_payment"
			order.PaymentExpiresAt = orderPaymentDeadlineFor(order, now)
			rt.state.Orders[order.ID] = order
			// Round 63: never mint a gateway link for an order
			// that is not persisted; the callback would have
			// nowhere to land the paid money.
			if err := rt.saveState(); err != nil {
				delete(rt.state.Orders, order.ID)
				chargeErr = fmt.Errorf("ذخیرهٔ درخواست شارژ انجام نشد؛ دوباره تلاش کنید")
				order = nil
				return
			}
			url, _, err := rt.startOnlinePayment(order, in.GatewayID)
			if err != nil {
				rt.discardOrderAfterFailedStart(order)
				_ = rt.saveState()
				chargeErr = err
				order = nil
				return
			}
			payURL = url
			if err := rt.saveState(); err != nil {
				chargeErr = fmt.Errorf("لینک پرداخت ساخته شد ولی ثبت آن کامل نشد؛ دوباره تلاش نکنید و با پشتیبانی تماس بگیرید")
				order = nil
				payURL = ""
				return
			}
		}
	})
	if chargeErr != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, chargeErr.Error())
		return
	}
	if order == nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "charge failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "order_id": order.ID, "status": order.Status,
		"amount": order.Price, "pay_url": payURL,
	})
}
