package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Online payment for the sales bot, mirroring the host panel's gateway
// contract (panel-host/gateways.py) for the gateways that verify
// server-to-server with no extra state: Zarinpal, TonPay, BluPal and
// the signed custom API / payment connector (identical canonical
// signing, so a connector built for the host works here unchanged).
//
// Money rules, same as the host: a buyer return proves nothing; an
// order is paid only after the gateway itself confirms the exact
// amount for the exact order/ref. Gateway secrets live in the shop
// config inside the encrypted sales_bot_state blob and are never sent
// to buyers, logged, or echoed back to the admin (masked only).
//
// Outbound calls are SSRF-guarded: fixed gateway hosts for the named
// gateways, and for operator-configured base URLs an HTTPS public
// host whose DNS answers are all global IPs, dialled pinned to a
// validated address with the hostname kept for TLS. Redirects are
// never followed and responses are capped.

type salesGatewayField struct {
	Name   string
	Label  string // fa
	LabelE string // en
	Secret bool
}

type salesGatewayDef struct {
	ID     string
	Label  string // fa buyer label
	LabelE string
	Fields []salesGatewayField
	// Custom marks the operator-base-URL gateways (SSRF surface).
	Custom bool
}

var salesGatewayDefs = []salesGatewayDef{
	{ID: "zarinpal", Label: "زرین‌پال", LabelE: "Zarinpal", Fields: []salesGatewayField{
		{Name: "merchant_id", Label: "مرچنت آیدی", LabelE: "Merchant ID", Secret: true},
	}},
	{ID: "tonpay", Label: "تون‌پی", LabelE: "TonPay", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "blupal", Label: "بلوپال", LabelE: "BluPal", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "custom_api", Label: "پرداخت آنلاین", LabelE: "Online payment", Custom: true, Fields: []salesGatewayField{
		{Name: "label_optional", Label: "برچسب نمایشی برای خریدار (اختیاری)", LabelE: "Buyer-facing label (optional)"},
		{Name: "base_url", Label: "آدرس پایه (https عمومی)", LabelE: "Base URL (public https)"},
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "signing_secret", Label: "سیکرت امضای درخواست", LabelE: "Request signing secret", Secret: true},
		{Name: "webhook_secret", Label: "سیکرت امضای وب‌هوک", LabelE: "Webhook signing secret", Secret: true},
	}},
	{ID: "payment_connector", Label: "پرداخت آنلاین", LabelE: "Online payment", Custom: true, Fields: []salesGatewayField{
		{Name: "label_optional", Label: "برچسب نمایشی برای خریدار (اختیاری)", LabelE: "Buyer-facing label (optional)"},
		{Name: "base_url", Label: "آدرس پایه کانکتور (https عمومی)", LabelE: "Connector base URL (public https)"},
		{Name: "merchant_id", Label: "شناسه پذیرنده", LabelE: "Merchant ID"},
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "signing_secret", Label: "سیکرت امضای درخواست", LabelE: "Request signing secret", Secret: true},
		{Name: "webhook_secret", Label: "سیکرت امضای وب‌هوک", LabelE: "Webhook signing secret", Secret: true},
	}},
}

func salesGatewayDefByID(id string) (salesGatewayDef, bool) {
	for _, d := range salesGatewayDefs {
		if d.ID == id {
			return d, true
		}
	}
	return salesGatewayDef{}, false
}

// salesGatewayConfig is one gateway's operator configuration. Fields
// holds the def's field values (secrets included, encrypted at rest
// with the rest of the state blob).
type salesGatewayConfig struct {
	Enabled bool              `json:"enabled,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func (c *salesGatewayConfig) field(name string) string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.Fields[name])
}

// configured reports whether every required field is present (and, for
// custom gateways, the base URL is a public HTTPS address).
func (c *salesGatewayConfig) configured(def salesGatewayDef) bool {
	if c == nil {
		return false
	}
	for _, f := range def.Fields {
		if strings.HasSuffix(f.Name, "_optional") {
			continue
		}
		if c.field(f.Name) == "" {
			return false
		}
	}
	if def.Custom && validatePublicHTTPSBase(c.field("base_url")) != nil {
		return false
	}
	return true
}

func (c *salesGatewayConfig) buyerLabel(def salesGatewayDef, lang string) string {
	if def.Custom {
		if label := cleanGatewayLabel(c.field("label_optional")); label != "" {
			return label
		}
	}
	if lang == "fa" {
		return def.Label
	}
	return def.LabelE
}

func cleanGatewayLabel(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > 48 {
		r = r[:48]
	}
	return strings.TrimSpace(string(r))
}

// --- outbound HTTP seam ---------------------------------------------------

// salesGatewayDo performs one gateway HTTP call and decodes a JSON
// object answer. It is a package var so tests can stand in for the
// gateway; production goes through the SSRF-guarded client below.
// pinnedHost, when non-empty, is the operator-configured host whose
// DNS answers must all be global and which is dialled pinned.
type salesGatewayRequest struct {
	Method     string
	URL        string
	JSONBody   any
	Headers    map[string]string
	PinnedHost string
}

var salesGatewayDo = func(ctx context.Context, req salesGatewayRequest) (int, map[string]any, error) {
	var body io.Reader
	if req.JSONBody != nil {
		raw, err := json.Marshal(req.JSONBody)
		if err != nil {
			return 0, nil, fmt.Errorf("gateway request encode failed")
		}
		body = bytes.NewReader(raw)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, body)
	if err != nil {
		return 0, nil, fmt.Errorf("gateway request build failed")
	}
	if req.JSONBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if req.PinnedHost != "" {
		transport, err := pinnedTransport(ctx, req.PinnedHost)
		if err != nil {
			return 0, nil, err
		}
		client.Transport = transport
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, nil, fmt.Errorf("gateway unreachable")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var data map[string]any
	_ = json.Unmarshal(raw, &data)
	if data == nil {
		data = map[string]any{}
	}
	return resp.StatusCode, data, nil
}

// validatePublicHTTPSBase checks syntax only: https, no userinfo, a
// domain host (never an IP literal, so DNS pinning decides), port
// 443 or omitted. DNS answers are validated again at dial time.
func validatePublicHTTPSBase(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" {
		return fmt.Errorf("base_url must be a public https URL")
	}
	if net.ParseIP(u.Hostname()) != nil || !strings.Contains(u.Hostname(), ".") {
		return fmt.Errorf("base_url host must be a public domain")
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("base_url port must be 443")
	}
	return nil
}

func isGlobalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// pinnedTransport resolves host, refuses unless every answer is a
// global IP, and dials a validated address directly (TLS keeps the
// hostname for SNI/verification) so a rebinding answer between check
// and dial cannot reach an internal address.
func pinnedTransport(ctx context.Context, host string) (*http.Transport, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("gateway host does not resolve")
	}
	for _, ip := range ips {
		if !isGlobalIP(ip) {
			return nil, fmt.Errorf("gateway host resolves to a non-public address")
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				port = "443"
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSClientConfig:     &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
	}, nil
}

// --- helpers ----------------------------------------------------------------

func gwDig(data map[string]any, keys ...string) any {
	var cur any = data
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func gwString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case json.Number:
		return t.String()
	}
	return ""
}

func gwAmountOK(v any, amount int64) bool {
	switch t := v.(type) {
	case float64:
		return t == float64(amount)
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return err == nil && n == amount
	}
	return false
}

func gwHTTPSURL(v any) string {
	s := gwString(v)
	if strings.HasPrefix(s, "https://") {
		return s
	}
	return ""
}

func gwCleanRef(v any) string {
	ref := gwString(v)
	if ref == "" || len(ref) > 128 || strings.ContainsAny(ref, " \t\r\n") {
		return ""
	}
	return ref
}

// --- create / verify ----------------------------------------------------------

// gatewayCreate starts a payment and returns the buyer redirect URL
// and the gateway reference to store on the order.
func gatewayCreate(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, error) {
	if amount <= 0 || orderID == "" || !cfg.configured(def) {
		return "", "", fmt.Errorf("gateway not configured")
	}
	switch def.ID {
	case "zarinpal":
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method: http.MethodPost,
			URL:    "https://api.zarinpal.com/pg/v4/payment/request.json",
			JSONBody: map[string]any{
				"merchant_id": cfg.field("merchant_id"), "currency": "IRT",
				"amount": amount, "callback_url": callbackURL,
				"description": "order " + orderID,
				"metadata":    map[string]any{"order_id": orderID},
			},
		})
		if err != nil {
			return "", "", err
		}
		authority := gwCleanRef(gwDig(data, "data", "authority"))
		if authority == "" {
			return "", "", fmt.Errorf("zarinpal request failed")
		}
		return "https://www.zarinpal.com/pg/StartPay/" + authority, authority, nil
	case "tonpay":
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:  http.MethodPost,
			URL:     "https://tonpays.online/api/v1/invoices/create",
			Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
			JSONBody: map[string]any{
				"amount": amount, "order_id": orderID, "callback_url": callbackURL,
			},
		})
		if err != nil {
			return "", "", err
		}
		payURL := gwHTTPSURL(data["invoice_url"])
		if payURL == "" {
			payURL = gwHTTPSURL(data["web_invoice_url"])
		}
		ref := gwCleanRef(data["invoice_id"])
		if payURL == "" || ref == "" {
			return "", "", fmt.Errorf("tonpay invoice failed")
		}
		return payURL, ref, nil
	case "blupal":
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:   http.MethodPost,
			URL:      "https://blupal.net/api/v1/invoices/create",
			Headers:  map[string]string{"X-API-Key": cfg.field("api_key")},
			JSONBody: map[string]any{"amount": amount * 10}, // rial
		})
		if err != nil {
			return "", "", err
		}
		payURL := gwHTTPSURL(data["payment_link"])
		ref := gwCleanRef(data["invoice_id"])
		if data["success"] != true || payURL == "" || ref == "" {
			return "", "", fmt.Errorf("blupal invoice failed")
		}
		return payURL, ref, nil
	default: // custom_api / payment_connector
		return customGatewayCreate(ctx, def, cfg, amount, orderID, callbackURL)
	}
}

// gatewayVerify confirms a payment server-to-server. params are the
// callback's query/form values; rawBody/headers carry a signed
// webhook when one arrived. ok is true only when the gateway itself
// confirms the exact amount for this order.
func gatewayVerify(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params url.Values,
	rawBody []byte, headers http.Header) (bool, string) {
	if amount <= 0 || order == nil || !cfg.configured(def) {
		return false, ""
	}
	switch def.ID {
	case "zarinpal":
		authority := params.Get("Authority")
		if authority == "" {
			authority = order.GatewayRef
		}
		if status := params.Get("Status"); status != "" && status != "OK" {
			return false, ""
		}
		if authority == "" || (order.GatewayRef != "" && authority != order.GatewayRef) {
			return false, ""
		}
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method: http.MethodPost,
			URL:    "https://api.zarinpal.com/pg/v4/payment/verify.json",
			JSONBody: map[string]any{
				"merchant_id": cfg.field("merchant_id"),
				"amount":      amount, "authority": authority,
			},
		})
		if err != nil {
			return false, ""
		}
		if msg := gwString(gwDig(data, "data", "message")); msg == "Verified" || msg == "Paid" {
			tx := gwCleanRef(gwDig(data, "data", "ref_id"))
			if tx == "" {
				tx = authority
			}
			return true, tx
		}
		return false, ""
	case "tonpay":
		invoiceID := order.GatewayRef
		if invoiceID == "" {
			invoiceID = params.Get("invoice_id")
		}
		if invoiceID == "" || (params.Get("invoice_id") != "" && params.Get("invoice_id") != invoiceID) {
			return false, ""
		}
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:  http.MethodGet,
			URL:     "https://tonpays.online/api/v1/invoices/check/" + url.PathEscape(invoiceID),
			Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
		})
		if err != nil || gwString(data["order_id"]) != order.ID ||
			data["status"] != "completed" ||
			!(data["paid"] == true || data["paid"] == "true") ||
			!gwAmountOK(data["request_amount"], amount) ||
			data["final_amount"] == nil {
			return false, ""
		}
		return true, "tonpay:" + invoiceID
	case "blupal":
		invoiceID := order.GatewayRef
		if invoiceID == "" {
			invoiceID = params.Get("invoice_id")
		}
		if invoiceID == "" {
			return false, ""
		}
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:  http.MethodGet,
			URL:     "https://blupal.net/api/v1/invoices/" + url.PathEscape(invoiceID),
			Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
		})
		if err != nil || data["success"] != true ||
			gwString(data["invoice_id"]) != invoiceID ||
			data["status"] != "PAID" ||
			!gwAmountOK(data["amount"], amount*10) ||
			data["final_amount"] == nil {
			return false, ""
		}
		return true, "blupal:" + invoiceID
	default:
		return customGatewayVerify(ctx, def, cfg, amount, order, rawBody, headers)
	}
}

// --- custom API / payment connector (host-identical contract) ----------------

func customIdempotencyKey(gatewayID, orderID string) string {
	sum := sha256.Sum256([]byte("rmd-panel:v1:" + gatewayID + ":" + orderID))
	return hex.EncodeToString(sum[:])
}

// canonicalJSON renders body the way the host contract signs it:
// sorted keys, compact separators. Values are only strings/ints here.
func canonicalJSON(body map[string]any) string {
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(body[k])
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.String()
}

func customSignedHeaders(def salesGatewayDef, cfg *salesGatewayConfig, rawURL string, body map[string]any) map[string]string {
	u, _ := url.Parse(rawURL)
	path := "/"
	if u != nil && u.Path != "" {
		path = u.Path
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	canonical := strings.Join([]string{def.ID, timestamp, "POST", path, canonicalJSON(body)}, "\n")
	mac := hmac.New(sha256.New, []byte(cfg.field("signing_secret")))
	mac.Write([]byte(canonical))
	return map[string]string{
		"Authorization":   "Bearer " + cfg.field("api_key"),
		"X-RMD-Timestamp": timestamp,
		"X-RMD-Signature": "sha256=" + hex.EncodeToString(mac.Sum(nil)),
	}
}

func customEchoOK(data map[string]any, orderID string, amount int64, status, ref string) bool {
	if gwString(data["order_id"]) != orderID ||
		!gwAmountOK(data["amount_toman"], amount) ||
		gwString(data["status"]) != status {
		return false
	}
	if ref != "" && gwCleanRef(data["ref"]) != ref {
		return false
	}
	return true
}

func customBase(cfg *salesGatewayConfig) (string, string, error) {
	base := strings.TrimRight(cfg.field("base_url"), "/")
	if err := validatePublicHTTPSBase(base); err != nil {
		return "", "", err
	}
	u, _ := url.Parse(base)
	return base, u.Hostname(), nil
}

func customGatewayCreate(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, error) {
	if u, err := url.Parse(callbackURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", "", fmt.Errorf("callback_url must be https")
	}
	base, host, err := customBase(cfg)
	if err != nil {
		return "", "", err
	}
	idem := customIdempotencyKey(def.ID, orderID)
	body := map[string]any{
		"order_id": orderID, "amount_toman": amount, "currency": "IRT",
		"callback_url": callbackURL, "return_url": callbackURL,
		"idempotency_key": idem,
	}
	if def.ID == "payment_connector" {
		body["merchant_id"] = cfg.field("merchant_id")
	}
	reqURL := base + "/payments"
	headers := customSignedHeaders(def, cfg, reqURL, body)
	headers["Idempotency-Key"] = idem
	status, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method: http.MethodPost, URL: reqURL, JSONBody: body,
		Headers: headers, PinnedHost: host,
	})
	if err != nil {
		return "", "", err
	}
	ref := gwCleanRef(data["ref"])
	payURL := gwHTTPSURL(data["payment_url"])
	if status < 200 || status >= 300 || !customEchoOK(data, orderID, amount, "pending", "") ||
		ref == "" || payURL == "" {
		return "", "", fmt.Errorf("custom gateway order failed")
	}
	return payURL, ref, nil
}

func customGatewayVerify(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, rawBody []byte, headers http.Header) (bool, string) {
	ref := gwCleanRef(order.GatewayRef)
	if ref == "" {
		return false, ""
	}
	signature := headers.Get("X-RMD-Webhook-Signature")
	timestamp := headers.Get("X-RMD-Webhook-Timestamp")
	if len(rawBody) > 0 || signature != "" || timestamp != "" {
		// A signed webhook: the signature over the exact raw body is
		// mandatory and only the signed JSON is trusted.
		if len(rawBody) == 0 || signature == "" || timestamp == "" {
			return false, ""
		}
		sentAt, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil || time.Now().Unix()-sentAt > 300 || sentAt-time.Now().Unix() > 300 {
			return false, ""
		}
		mac := hmac.New(sha256.New, []byte(cfg.field("webhook_secret")))
		mac.Write([]byte(def.ID + "." + timestamp + "."))
		mac.Write(rawBody)
		expected := hex.EncodeToString(mac.Sum(nil))
		given := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(signature)), "sha256=")
		if subtle.ConstantTimeCompare([]byte(expected), []byte(given)) != 1 {
			return false, ""
		}
		var payload map[string]any
		if err := json.Unmarshal(rawBody, &payload); err != nil ||
			!customEchoOK(payload, order.ID, amount, "paid", ref) {
			return false, ""
		}
	}
	// Always confirm server-to-server; an unsigned buyer return only
	// reaches this inquiry and proves nothing by itself.
	base, host, err := customBase(cfg)
	if err != nil {
		return false, ""
	}
	body := map[string]any{"order_id": order.ID, "ref": ref, "amount_toman": amount}
	if def.ID == "payment_connector" {
		body["merchant_id"] = cfg.field("merchant_id")
	}
	reqURL := base + "/payments/verify"
	status, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method: http.MethodPost, URL: reqURL, JSONBody: body,
		Headers: customSignedHeaders(def, cfg, reqURL, body), PinnedHost: host,
	})
	if err != nil || status < 200 || status >= 300 ||
		!customEchoOK(data, order.ID, amount, "paid", ref) {
		return false, ""
	}
	tx := gwCleanRef(data["transaction_id"])
	if tx == "" {
		tx = def.ID + ":" + ref
	}
	return true, tx
}

// --- payment callback ---------------------------------------------------------

// handleGatewayCallback is the public return/webhook endpoint for
// online payments (?pay=callback&gw=<id>&order=<id> on the webhook
// path). It trusts nothing in the request: the order must be
// awaiting payment, attempts are capped, and the gateway itself
// must confirm the exact amount server-to-server before anything is
// credited or provisioned. Repeat callbacks on a settled order are
// a harmless success page. Caller holds salesBotMu.
func (ws *WebServer) handleGatewayCallback(w http.ResponseWriter, r *http.Request) {
	page := func(ok bool, fa, en string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		icon := "✅"
		if !ok {
			icon = "⚠️"
		}
		botLink := ""
		if bot := ws.loadSalesBot(); bot.BotUsername != "" {
			botLink = "<p><a href=\"https://t.me/" + bot.BotUsername +
				"\" style=\"color:#7c5cff\">بازگشت به ربات / Back to the bot</a></p>"
		}
		_, _ = w.Write([]byte("<!DOCTYPE html><html lang=\"fa\" dir=\"rtl\"><meta charset=\"utf-8\">" +
			"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
			"<body style=\"font-family:sans-serif;background:#0b0b0f;color:#eee;padding:24px;text-align:center\">" +
			"<h2>" + icon + "</h2><p>" + fa + "</p><p dir=\"ltr\">" + en + "</p>" + botLink + "</body></html>"))
	}
	fail := func() {
		page(false,
			"پرداخت تأیید نشد. اگر مبلغی از حساب شما کم شده، با کد سفارش به پشتیبانی ربات پیام بدهید.",
			"Payment was not confirmed. If you were charged, message bot support with your order code.")
	}
	if ws.salesPublicOrigin() == "" {
		page(false, shopNoDomainFA, shopNoDomainEN)
		return
	}
	bot := ws.loadSalesBot()
	if !bot.Enabled || bot.Token == "" {
		fail()
		return
	}
	gatewayID := r.URL.Query().Get("gw")
	orderID := r.URL.Query().Get("order")
	def, ok := salesGatewayDefByID(gatewayID)
	if !ok || orderID == "" {
		fail()
		return
	}
	// Callback params: query plus form body (some gateways POST).
	// A signed webhook's raw JSON body is read separately below.
	var rawBody []byte
	if r.Method == http.MethodPost {
		rawBody, _ = io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	}
	params := r.URL.Query()
	if r.Method == http.MethodPost &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(rawBody)); err == nil {
			for k, vs := range form {
				if params.Get(k) == "" && len(vs) > 0 {
					params.Set(k, vs[0])
				}
			}
			rawBody = nil // form posts are not signed webhooks
		}
	}
	rt := ws.newSalesBotRuntime(r.Context(), bot)
	order, exists := rt.state.Orders[orderID]
	if !exists || order.GatewayID != gatewayID {
		fail()
		return
	}
	if order.Status == "approved" {
		page(true, "پرداخت شما قبلاً تأیید شده است.", "Your payment was already confirmed.")
		return
	}
	if order.Status != "awaiting_payment" {
		fail()
		return
	}
	order.CallbackAttempts++
	rt.saveState()
	if order.CallbackAttempts > 10 {
		fail()
		return
	}
	cfg := rt.gatewayConfig(gatewayID)
	verified, txID := gatewayVerify(r.Context(), def, cfg, order.Price, order, params, rawBody, r.Header)
	if !verified {
		fail()
		return
	}
	if err := rt.completeOnlineOrder(order, txID); err != nil {
		// Money is verified and recorded; provisioning is in the
		// admin queue and the buyer was told in the bot.
		page(true,
			"پرداخت تأیید شد؛ اشتراک شما در حال آماده‌سازی است و در ربات ارسال می‌شود.",
			"Payment confirmed; your subscription is being prepared and will arrive in the bot.")
		return
	}
	if order.Kind == "topup" {
		page(true, "پرداخت تأیید و کیف پول شما شارژ شد.", "Payment confirmed and your wallet was topped up.")
		return
	}
	page(true,
		"پرداخت تأیید شد؛ اشتراک شما در ربات ارسال شد.",
		"Payment confirmed; your subscription was sent in the bot.")
}
