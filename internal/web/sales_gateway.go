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
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/netutil"
)

// Online payment for the sales bot, mirroring the host panel's gateway
// contract (panel-host/gateways.py) for every gateway it offers:
// Zarinpal, Tronado, TonPay, CubePay, BluPal, Variza, AbanGateway,
// NOWPayments, Plisio, AtlasPay, Rialit, Tetraminator, Residesh and
// the signed custom API / payment connector (identical canonical
// signing, so a connector built for the host works here unchanged).
// The ten adapters after BluPal live in sales_gateway_extra.go.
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
	// Custom marks the signed custom API / payment connector
	// (operator base URL + optional buyer label).
	Custom bool
	// BaseURL marks gateways whose operator-configured base_url is
	// an SSRF surface (AbanGateway, Residesh): same public-HTTPS
	// validation and pinned dialling as the custom gateways.
	BaseURL bool
}

// salesPanelWebhookGateways mirrors the host's
// PANEL_WEBHOOK_GATEWAYS: the seller registers the panel webhook
// URL in the gateway's own panel (no per-order callback), so the
// callback arrives without an order id and the order is resolved
// by gateway reference.
var salesPanelWebhookGateways = map[string]bool{
	"blupal": true, "variza": true, "atlaspay": true, "rialit": true,
	// Residesh also receives the per-order callback_url, and its
	// webhook address is shown for manual registration as a belt
	// and braces (the seller registers it in Residesh's panel).
	"residesh": true,
}

var salesGatewayDefs = []salesGatewayDef{
	{ID: "zarinpal", Label: "زرین‌پال", LabelE: "Zarinpal", Fields: []salesGatewayField{
		{Name: "merchant_id", Label: "مرچنت آیدی", LabelE: "Merchant ID", Secret: true},
	}},
	{ID: "tronado", Label: "ترونادو (ترون)", LabelE: "Tronado (TRX)", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "wallet_address", Label: "آدرس کیف پول TRX", LabelE: "TRX wallet"},
		{Name: "ipn_secret", Label: "کلید امضای IPN", LabelE: "IPN signing key", Secret: true},
		{Name: "wage_percent_optional", Label: "درصد کارمزد از فروشنده (اختیاری)", LabelE: "Fee % from seller (optional)"},
	}},
	{ID: "tonpay", Label: "تون‌پی", LabelE: "TonPay", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "cubepay", Label: "کیوب‌پی", LabelE: "CubePay", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "fee_optional", Label: "کارمزد (٪ تا ۱۰۰، بالاتر مبلغ ثابت؛ اختیاری)", LabelE: "Fee (% up to 100, else fixed Toman; optional)"},
	}},
	{ID: "blupal", Label: "بلوپال", LabelE: "BluPal", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "variza", Label: "واریزا", LabelE: "Variza", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "webhook_secret", Label: "سیکرت وب‌هوک", LabelE: "Webhook secret", Secret: true},
	}},
	{ID: "abangateway", Label: "آبان گیت‌وی", LabelE: "AbanGateway", BaseURL: true, Fields: []salesGatewayField{
		{Name: "base_url", Label: "آدرس پایه درگاه (https)", LabelE: "Gateway base URL"},
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "nowpayments", Label: "ناوپیمنتس (کریپتو)", LabelE: "NOWPayments", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "ipn_secret", Label: "سیکرت IPN", LabelE: "IPN secret", Secret: true},
		{Name: "toman_per_usd", Label: "نرخ هر دلار به تومان", LabelE: "Toman per USD"},
	}},
	{ID: "plisio", Label: "پلیسیو (ترون)", LabelE: "Plisio (TRX)", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "toman_per_trx", Label: "نرخ هر ترون به تومان", LabelE: "Toman per TRX"},
	}},
	{ID: "atlaspay", Label: "اطلس‌پی", LabelE: "AtlasPay", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "webhook_secret_optional", Label: "سیکرت وب‌هوک (اختیاری)", LabelE: "Webhook secret (optional)", Secret: true},
	}},
	{ID: "rialit", Label: "ریالیت", LabelE: "Rialit", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
		{Name: "trusted_ips_optional", Label: "IPهای مجاز وب‌هوک (اختیاری)", LabelE: "Trusted webhook IPs (optional)"},
	}},
	{ID: "tetraminator", Label: "تترامیناتور", LabelE: "Tetraminator", Fields: []salesGatewayField{
		{Name: "api_key", Label: "کلید API", LabelE: "API key", Secret: true},
	}},
	{ID: "residesh", Label: "رسیدش (کارت دقیق)", LabelE: "Residesh", BaseURL: true, Fields: []salesGatewayField{
		{Name: "base_url", Label: "آدرس پایه درگاه (https)", LabelE: "Gateway base URL"},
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

// gatewayTestAmount is the panel gateway-test invoice amount
// (round 48): 1,000 Toman normally, but Rialit refuses anything
// under its 50,000 minimum, so its test invoice is exactly
// that minimum — the old flat 1,000 test could never succeed
// for Rialit and read as a broken gateway.
func gatewayTestAmount(gatewayID string) int64 {
	if gatewayID == "rialit" {
		return 50000
	}
	return 1000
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
	// DisabledAt is when the gateway was switched off; callbacks
	// for orders created before that instant may still settle.
	DisabledAt int64 `json:"disabled_at,omitempty"`
}

// setGatewayEnabled flips a gateway and stamps DisabledAt on the
// off transition (callback settlement exception window).
func setGatewayEnabled(cfg *salesGatewayConfig, enabled bool, now int64) {
	if cfg.Enabled && !enabled {
		cfg.DisabledAt = now
	}
	if enabled {
		cfg.DisabledAt = 0
	}
	cfg.Enabled = enabled
}

// callbackInFlightWindowSecs bounds how long a reserved callback
// attempt blocks a reseller delete (round 14): verification is a
// single gateway round-trip (seconds), so ten minutes only ever
// covers a crashed callback, never a live one.
const callbackInFlightWindowSecs = 600

// gatewayCallbackAllowed: a disabled gateway settles nothing,
// except orders created before it was switched off.
func gatewayCallbackAllowed(cfg *salesGatewayConfig, order *salesBotOrder) bool {
	if cfg == nil || order == nil {
		return false
	}
	if cfg.Enabled {
		return true
	}
	return cfg.DisabledAt != 0 && order.CreatedAt < cfg.DisabledAt
}

// callbackAttemptsExhausted applies the rolling failed-attempt
// window; after it expires the counter resets so a paid order is
// never locked forever by invalid-signature spam.
func callbackAttemptsExhausted(order *salesBotOrder, now int64) bool {
	if now-order.CallbackWindowAt > 3600 {
		order.CallbackAttempts = 0
		order.CallbackWindowAt = now
	}
	return order.CallbackAttempts >= 10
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
	if (def.Custom || def.BaseURL) && validatePublicHTTPSBase(c.field("base_url")) != nil {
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
	Method   string
	URL      string // may carry a query string (Plisio create is a GET)
	JSONBody any
	// FormBody, when set, is sent form-encoded instead of JSON.
	FormBody   url.Values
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
	} else if req.FormBody != nil {
		body = strings.NewReader(req.FormBody.Encode())
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, body)
	if err != nil {
		return 0, nil, fmt.Errorf("gateway request build failed")
	}
	if req.JSONBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	} else if req.FormBody != nil {
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// Same identity the host panel sends (gateways.py default_http).
	httpReq.Header.Set("User-Agent", "RMD-PANEL/1.0")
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
		u.User != nil || u.Fragment != "" || u.RawQuery != "" {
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

// nonGlobalPrefixes are the IANA special-purpose ranges Go's
// IsGlobalUnicast still calls global (round 12): CGNAT shared
// address space, benchmarking, documentation, AS112/AMT anycast,
// reserved, and the IPv6 translation/tunnelling ranges that embed
// an IPv4 address (NAT64/Teredo/6to4 can embed a private one).
// A gateway base_url resolving into any of these is an SSRF
// target, not a public gateway.
var nonGlobalPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/32", "2001:2::/48", "2001:db8::/32",
		"2001:20::/28", "2002::/16", "2620:4f:8000::/48",
		"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isGlobalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonGlobalPrefixes {
		if p.Addr().Is4() == addr.Is4() && p.Contains(addr) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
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
	// Round 63: host parity. A bare https:// prefix let a
	// hostile/broken gateway answer carry userinfo
	// (trusted.example@evil.example), controls or a bad
	// port into the buyer redirect.
	s := gwString(v)
	if s == "" || len(s) > 2048 || strings.ContainsAny(s, " \t\r\n\\") {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return ""
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	return s
}

// zarinpalCodeOK is the host's code rule: data.code, when the
// gateway sends one, must be 100 (success) or 101 (already
// verified); an error code beside a "Verified" message (or an
// authority) must not settle/create.
func zarinpalCodeOK(data map[string]any) bool {
	code := gwDig(data, "data", "code")
	if code == nil {
		return true
	}
	n, ok := gwNum(code)
	return ok && (n == 100 || n == 101)
}

func gwCleanRef(v any) string {
	ref := gwString(v)
	if ref == "" || len(ref) > 128 || strings.ContainsAny(ref, " \t\r\n/?#\\") {
		return ""
	}
	return ref
}

// --- create / verify ----------------------------------------------------------

// gatewayCreate starts a payment and returns the buyer redirect URL,
// the gateway reference to store on the order, and an optional
// buyer-facing note (fa, Telegram HTML built by the adapter: the
// exact payable amount, or Residesh's exact-amount card, where the
// URL is empty). Mirrors gateways.py create_payment.
func gatewayCreate(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	if amount <= 0 || orderID == "" || !cfg.configured(def) {
		return "", "", "", fmt.Errorf("gateway not configured")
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
			return "", "", "", err
		}
		authority := gwCleanRef(gwDig(data, "data", "authority"))
		if authority == "" || !zarinpalCodeOK(data) {
			return "", "", "", fmt.Errorf("zarinpal request failed")
		}
		return "https://www.zarinpal.com/pg/StartPay/" + authority, authority, "", nil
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
			return "", "", "", err
		}
		payURL := gwHTTPSURL(data["invoice_url"])
		if payURL == "" {
			payURL = gwHTTPSURL(data["web_invoice_url"])
		}
		ref := gwCleanRef(data["invoice_id"])
		if payURL == "" || ref == "" {
			return "", "", "", fmt.Errorf("tonpay invoice failed")
		}
		return payURL, ref, "", nil
	case "blupal":
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:   http.MethodPost,
			URL:      "https://blupal.net/api/v1/invoices/create",
			Headers:  map[string]string{"X-API-Key": cfg.field("api_key")},
			JSONBody: map[string]any{"amount": amount * 10}, // rial
		})
		if err != nil {
			return "", "", "", err
		}
		payURL := gwHTTPSURL(data["payment_link"])
		ref := gwCleanRef(data["invoice_id"])
		if data["success"] != true || payURL == "" || ref == "" {
			return "", "", "", fmt.Errorf("blupal invoice failed")
		}
		return payURL, ref, "", nil
	case "custom_api", "payment_connector":
		return customGatewayCreate(ctx, def, cfg, amount, orderID, callbackURL)
	default:
		return extraGatewayCreate(ctx, def, cfg, amount, orderID, callbackURL)
	}
}

// gatewayVerify confirms a payment server-to-server. params are the
// callback's merged query/form/JSON values with their original
// types (the host's params dict); rawBody/headers carry a signed
// webhook when one arrived, clientIP is the callback's source
// address (Rialit's trusted-IP check). ok is true only when the
// gateway itself confirms the exact amount for this order.
func gatewayVerify(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any,
	rawBody []byte, headers http.Header, clientIP string) (bool, string) {
	if amount <= 0 || order == nil || !cfg.configured(def) {
		return false, ""
	}
	if params == nil {
		params = map[string]any{}
	}
	switch def.ID {
	case "zarinpal":
		// Host parity (round 12): the authority comes only from
		// the stored ref, a callback Authority that disagrees
		// rejects, and Status must be present and "OK" — a
		// callback without it settled before.
		authority := order.GatewayRef
		if authority == "" || gwParamStr(params, "Status") != "OK" {
			return false, ""
		}
		if v, present := gwParam(params, "Authority"); present &&
			pyStr(v) != authority {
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
		if msg := gwString(gwDig(data, "data", "message")); (msg == "Verified" || msg == "Paid") && zarinpalCodeOK(data) {
			tx := gwCleanRef(gwDig(data, "data", "ref_id"))
			if tx == "" {
				tx = authority
			}
			return true, "zarinpal:" + tx
		}
		return false, ""
	case "tonpay":
		// Host parity (round 10): the invoice id comes only from
		// the stored gateway ref — a callback-supplied id proves
		// nothing — and final_amount must be a positive number,
		// not merely present.
		invoiceID := order.GatewayRef
		if invoiceID == "" {
			return false, ""
		}
		if v, present := gwParam(params, "invoice_id"); present && pyStr(v) != invoiceID {
			return false, ""
		}
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:  http.MethodGet,
			URL:     "https://tonpays.online/api/v1/invoices/check/" + url.PathEscape(invoiceID),
			Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
		})
		final, finalOK := gwNum(data["final_amount"])
		if err != nil || gwString(data["order_id"]) != order.ID ||
			data["status"] != "completed" ||
			!gwPaidFlag(data["paid"]) ||
			!gwAmountOK(data["request_amount"], amount) ||
			!finalOK || final <= 0 {
			return false, ""
		}
		if v, present := gwParam(data, "invoice_id"); present && pyStr(v) != invoiceID {
			return false, ""
		}
		return true, "tonpay:" + invoiceID
	case "blupal":
		// Host parity (round 10): stored ref only, a callback
		// invoice_id that disagrees rejects, and final_amount
		// must be a positive number, not merely present.
		invoiceID := order.GatewayRef
		if invoiceID == "" {
			return false, ""
		}
		if v, present := gwParam(params, "invoice_id"); present && pyStr(v) != invoiceID {
			return false, ""
		}
		if event, present := gwParam(params, "event"); present && event != "payment.completed" {
			return false, ""
		}
		_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
			Method:  http.MethodGet,
			URL:     "https://blupal.net/api/v1/invoices/" + url.PathEscape(invoiceID),
			Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
		})
		final, finalOK := gwNum(data["final_amount"])
		if err != nil || data["success"] != true ||
			gwString(data["invoice_id"]) != invoiceID ||
			data["status"] != "PAID" ||
			!gwAmountOK(data["amount"], amount*10) ||
			!finalOK || final <= 0 {
			return false, ""
		}
		return true, "blupal:" + invoiceID
	case "custom_api", "payment_connector":
		return customGatewayVerify(ctx, def, cfg, amount, order, rawBody, headers)
	default:
		return extraGatewayVerify(ctx, def, cfg, amount, order, params, rawBody, headers, clientIP)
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
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	if u, err := url.Parse(callbackURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", "", "", fmt.Errorf("callback_url must be https")
	}
	base, host, err := customBase(cfg)
	if err != nil {
		return "", "", "", err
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
		return "", "", "", err
	}
	ref := gwCleanRef(data["ref"])
	payURL := gwHTTPSURL(data["payment_url"])
	if status < 200 || status >= 300 || !customEchoOK(data, orderID, amount, "pending", "") ||
		ref == "" || payURL == "" {
		return "", "", "", fmt.Errorf("custom gateway order failed")
	}
	return payURL, ref, "", nil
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
		tx = ref
	}
	// Round 12: always gateway-prefixed, so the same raw tx id on
	// two gateways can never collide in the uniqueness check.
	return true, def.ID + ":" + tx
}

// --- payment callback ---------------------------------------------------------

// resolveGatewayCallbackOrder finds the order a callback belongs
// to. With an order id in the URL it is that order (gateway must
// match). Panel-registered webhooks (salesPanelWebhookGateways and
// friends) carry no order id: like the host, resolve by the
// gateway reference the webhook echoes (invoice_id/slug/txn_id/
// orderId/token/id/PaymentId/PaymentID, nested data.id; a stored
// composite ref "gatewayOrder:extra" matches its first part,
// newest order first), then by the order ref it echoes back
// (order_id/order_number/merchantOrderRef/ref, top level or nested
// under data). The gateway must match either way; verification
// itself still has to confirm the payment.
// gatewayCallbackCandidates lists the gateway-reference values a
// callback may echo, in host precedence order.
func gatewayCallbackCandidates(params map[string]any) []string {
	data, _ := params["data"].(map[string]any)
	var out []string
	for _, key := range []string{"invoice_id", "slug", "txn_id", "orderId",
		"token", "id", "PaymentId", "PaymentID"} {
		if v := params[key]; v != nil && v != "" {
			out = append(out, pyStr(v))
		}
	}
	if data != nil {
		if v := data["id"]; v != nil && v != "" {
			out = append(out, pyStr(v))
		}
	}
	return out
}

// gatewayCallbackHasOrderRef reports whether the callback carries
// anything an order could be resolved by (round 11 early reject:
// a callback with no order id and no reference must not load the
// whole state under salesBotMu just to find nothing).
func gatewayCallbackHasOrderRef(orderID string, params map[string]any) bool {
	if orderID != "" || len(gatewayCallbackCandidates(params)) > 0 {
		return true
	}
	data, _ := params["data"].(map[string]any)
	for _, key := range []string{"order_id", "order_number", "merchantOrderRef", "ref"} {
		if gwTruthy(params[key]) || (data != nil && gwTruthy(data[key])) {
			return true
		}
	}
	return false
}

func resolveGatewayCallbackOrder(rt *salesBotRuntime, gatewayID, orderID string,
	params map[string]any) *salesBotOrder {
	if orderID != "" {
		if order, exists := rt.state.Orders[orderID]; exists && order.GatewayID == gatewayID {
			return order
		}
		return nil
	}
	// Round 11: one pass builds a ref index instead of scanning
	// every order per candidate (9 x N under salesBotMu). A stored
	// composite ref "gatewayOrder:extra" is indexed under every
	// colon-boundary prefix, matching the old HasPrefix(ref+":")
	// rule; newest order wins per ref, as before.
	candidates := gatewayCallbackCandidates(params)
	if len(candidates) > 0 {
		byRef := map[string]*salesBotOrder{}
		for _, order := range rt.state.Orders {
			if order.GatewayID != gatewayID || order.GatewayRef == "" {
				continue
			}
			refs := []string{order.GatewayRef}
			for i := 0; i < len(order.GatewayRef); i++ {
				if order.GatewayRef[i] == ':' && i > 0 {
					refs = append(refs, order.GatewayRef[:i])
				}
			}
			for _, ref := range refs {
				best := byRef[ref]
				if best == nil || order.CreatedAt > best.CreatedAt ||
					(order.CreatedAt == best.CreatedAt && order.ID > best.ID) {
					byRef[ref] = order
				}
			}
		}
		for _, ref := range candidates {
			if best := byRef[ref]; best != nil {
				return best
			}
		}
	}
	data, _ := params["data"].(map[string]any)
	for _, key := range []string{"order_id", "order_number", "merchantOrderRef", "ref"} {
		value := params[key]
		if !gwTruthy(value) && data != nil {
			value = data[key]
		}
		if !gwTruthy(value) {
			continue
		}
		if order, exists := rt.state.Orders[pyStr(value)]; exists && order.GatewayID == gatewayID {
			return order
		}
	}
	return nil
}

// refundToMasterWallet returns a verified reseller-scope payment
// to the buyer's MASTER bot wallet (round 14): the reseller was
// disabled or deleted mid-payment, so its own wallet/service can
// no longer honour the money. Idempotent per order via a
// tombstone ledger row; caller holds salesBotMu. Returns false
// when the refund could not be persisted (caller must not claim
// success).
func (ws *WebServer) refundToMasterWallet(order *salesBotOrder) bool {
	if order == nil || order.TelegramUserID == 0 {
		return false
	}
	total := orderExternalDue(order)
	if order.WalletUsed > 0 && !order.WalletRefunded {
		total += order.WalletUsed
	}
	if total <= 0 {
		return false
	}
	prevScope := ws.salesScope
	ws.salesScope = ""
	defer func() { ws.salesScope = prevScope }()
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadMasterSalesBot())
	if rt.state.loadErr != nil {
		return false
	}
	tombstone := order.ID + ":scope-refund"
	for _, txn := range rt.state.WalletTxns {
		if txn.TelegramUser == order.TelegramUserID && txn.Kind == "refund" &&
			txn.OrderID == tombstone {
			return true // already returned
		}
	}
	if _, ok := rt.walletMove(order.TelegramUserID, total, "refund", tombstone); !ok {
		return false
	}
	return rt.saveState() == nil
}

// handleGatewayCallbackScoped is the public return/webhook
// endpoint for online payments (?pay=callback&gw=<id>[&order=<id>]
// on the webhook path). It trusts nothing in the request: the order
// must be awaiting payment, attempts are capped, and the gateway
// itself must confirm the exact amount server-to-server before
// anything is credited or provisioned. Repeat callbacks on a
// settled order are a harmless success page.
//
// Round 9 lock split: phase 1 (resolve/check) and phase 2 (settle)
// run under salesBotMu in the right scope; the gateway's
// server-to-server verification — the network part — runs between
// them with no lock held, and Telegram sends from settling flush
// after unlock. reseller is nil for the master bot.
func (ws *WebServer) handleGatewayCallbackScoped(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	botUsername := ""
	page := func(ok bool, fa, en string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		icon := "✅"
		if !ok {
			icon = "⚠️"
		}
		botLink := ""
		if botUsername != "" {
			botLink = "<p><a href=\"https://t.me/" + botUsername +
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
	// Callback params, merged like the host: query, then form body,
	// then JSON body (later wins), types preserved. The raw body
	// and headers are kept untouched for webhook signatures.
	// Parsing needs no lock.
	gatewayID := r.URL.Query().Get("gw")
	orderID := r.URL.Query().Get("order")
	params := map[string]any{}
	for k, vs := range r.URL.Query() {
		if len(vs) > 0 {
			params[k] = vs[0]
		}
	}
	bodyParams := map[string]any{}
	var rawBody []byte
	if r.Method == http.MethodPost {
		rawBody, _ = io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	}
	if len(rawBody) > 0 {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			if form, err := url.ParseQuery(string(rawBody)); err == nil {
				for k, vs := range form {
					if len(vs) > 0 {
						params[k] = vs[0]
						bodyParams[k] = vs[0]
					}
				}
			}
		} else {
			dec := json.NewDecoder(bytes.NewReader(rawBody))
			dec.UseNumber()
			var payload map[string]any
			if err := dec.Decode(&payload); err == nil {
				for k, v := range payload {
					params[k] = v
					bodyParams[k] = v
				}
			}
		}
	}
	if len(bodyParams) == 0 {
		for k, v := range params {
			switch k {
			case "pay", "gw", "order", "json":
			default:
				bodyParams[k] = v
			}
		}
	}

	// Round 11 early reject, before any lock or state load: an
	// unknown gateway or a callback carrying nothing to resolve
	// an order by can never settle.
	if _, ok := salesGatewayDefByID(gatewayID); !ok {
		fail()
		return
	}
	if !gatewayCallbackHasOrderRef(orderID, params) {
		fail()
		return
	}

	// Phase 1 under the lock, in scope: resolve + check + snapshot.
	var def salesGatewayDef
	var cfg *salesGatewayConfig
	var orderSnap salesBotOrder
	var verifyParams map[string]any
	var verifyRaw []byte
	var amountDue int64
	handled := false
	phase1 := func() bool {
		bot := ws.loadSalesBot()
		botUsername = bot.BotUsername
		// Round 14: a reseller callback is never refused for the
		// reseller/bot being disabled (or its token cleared) — the
		// money already moved; phase 2 settles or refunds it. The
		// master bot keeps its historical gate.
		if reseller == nil && (!bot.Enabled || bot.Token == "") {
			fail()
			return true
		}
		var ok bool
		def, ok = salesGatewayDefByID(gatewayID)
		if !ok {
			fail()
			return true
		}
		verifyRaw = rawBody
		if def.Custom &&
			strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			verifyRaw = nil // form posts are not signed custom webhooks
		}
		rt := ws.newSalesBotRuntime(r.Context(), bot)
		if rt.state.loadErr != nil {
			http.Error(w, "state unavailable", http.StatusInternalServerError)
			return true
		}
		order := resolveGatewayCallbackOrder(rt, gatewayID, orderID, params)
		if order == nil {
			fail()
			return true
		}
		// Round 65: no success page for an approved order
		// before verification -- anyone holding the callback
		// URL got "already confirmed" with no payment/signature
		// (host parity). Approved orders verify like the rest;
		// phase 2 answers already-confirmed after verify.
		// Round 13: a manually rejected awaiting_payment order is
		// the same late-payment shape as an expired one — verify
		// and refund to the wallet instead of stranding the money.
		lateExpired := orderLatePaymentRefundable(order)
		// A provisioning order is a paid order stranded
		// mid-provisioning: a repeat callback may finish it
		// (round 10 recovery), it is not a dead end.
		if order.Status != "awaiting_payment" && order.Status != "provisioning" && order.Status != "approved" && !lateExpired {
			fail()
			return true
		}
		cfg = rt.gatewayConfig(gatewayID)
		if cfg == nil || !cfg.configured(def) {
			fail()
			return true
		}
		if !gatewayCallbackAllowed(cfg, order) {
			fail()
			return true
		}
		if callbackAttemptsExhausted(order, rt.now) {
			fail()
			return true
		}
		// Round 9: reserve the attempt NOW, under the lock, before
		// the lock-free verification. Counting only failed
		// verifications in phase 2 let N parallel callbacks all
		// pass the cap check and verify at once. A verified
		// payment resets the counter in phase 2.
		order.CallbackAttempts++
		if order.CallbackWindowAt == 0 {
			order.CallbackWindowAt = rt.now
		}
		// Round 14: mark the verification in flight so a reseller
		// delete during the lock-free verify is refused (retryable)
		// instead of clearing the order under the verified money.
		order.CallbackInFlightAt = rt.now
		if err := rt.saveState(); err != nil {
			fail()
			return true
		}
		// Split payment: verify only the external share.
		verifyParams = params
		if gatewayID == "nowpayments" || gatewayID == "plisio" {
			verifyParams = bodyParams
		}
		orderSnap = *order
		amountDue = orderExternalDue(order)
		cfgCopy := *cfg
		cfg = &cfgCopy
		return false
	}
	ws.salesBotMu.Lock()
	if reseller != nil {
		if err := ws.withResellerBotScope(reseller, func() { handled = phase1() }); err != nil {
			// Tenant deleted before verification could start:
			// nothing was verified, nothing to refund here.
			handled = true
			fail()
		}
	} else {
		handled = phase1()
	}
	ws.salesBotMu.Unlock()
	if handled {
		return
	}

	// Verification network call: NO lock held.
	verified, txID := gatewayVerify(r.Context(), def, cfg, amountDue, &orderSnap,
		verifyParams, verifyRaw, r.Header, netutil.ClientIP(r))

	// Phase 2 under the lock, in scope: reload, recheck, settle.
	// Telegram sends queue and flush after unlock.
	queue := &[]telegramSendJob{}
	phase2 := func() {
		bot := ws.loadSalesBot()
		rt := ws.newSalesBotRuntime(r.Context(), bot)
		if rt.state.loadErr != nil {
			http.Error(w, "state unavailable", http.StatusInternalServerError)
			return
		}
		order := rt.state.Orders[orderSnap.ID]
		if order == nil {
			// State cleared under a verified payment (tenant
			// deleted mid-verify): the money still returns.
			if verified && reseller != nil && ws.refundToMasterWallet(&orderSnap) {
				page(true,
					"پرداخت تأیید شد؛ مبلغ به کیف پول شما برگشت.",
					"Payment confirmed; the amount was returned to your wallet.")
				return
			}
			fail()
			return
		}
		order.CallbackInFlightAt = 0
		if order.Status == "approved" {
			// Round 66: round 65 made approved orders verify,
			// but phase 2 ignored the result -- a bad
			// signature still got the green already-confirmed
			// page (payment-status oracle).
			if !verified {
				rt.saveState()
				fail()
				return
			}
			order.CallbackAttempts = 0
			// Round 86: verified is not enough — a second
			// payment (different tx than the one that settled
			// this order) is extra money and returns to the
			// buyer's wallet instead of a bare already-confirmed
			// page that stranded it. The original tx stays a
			// no-op success below.
			switch rt.refundDuplicateApprovedPayment(order, txID) {
			case dupRefundRefunded, dupRefundAlready:
				rt.saveState()
				page(true,
					"پرداخت دوم شما تأیید شد؛ چون این سفارش قبلاً پرداخت شده بود، مبلغ اضافه به کیف پول شما برگشت.",
					"Your second payment was confirmed; since this order was already paid, the extra amount was returned to your wallet.")
				return
			case dupRefundPending:
				rt.saveState()
				page(true,
					"پرداخت شما تأیید شد و در حال بررسی است؛ نتیجه در ربات به شما اطلاع داده می‌شود.",
					"Your payment was confirmed and is under review; the result will be sent to you in the bot.")
				return
			}
			rt.saveState()
			page(true, "پرداخت شما قبلاً تأیید شده است.", "Your payment was already confirmed.")
			return
		}
		lateExpired := orderLatePaymentRefundable(order)
		if order.Status != "awaiting_payment" && order.Status != "provisioning" && !lateExpired {
			rt.saveState()
			fail()
			return
		}
		// Round 9: re-check enablement on fresh state — the bot or
		// the gateway may have been switched off while verification
		// ran outside the lock, and a disabled gateway settles
		// nothing (gatewayCallbackAllowed still honours orders
		// created before the disable). Round 14: that gate is
		// master-only; a disabled reseller/bot settles or refunds
		// below instead of stranding verified money.
		if reseller == nil && (!bot.Enabled || bot.Token == "") {
			rt.saveState()
			fail()
			return
		}
		if cfg2 := rt.gatewayConfig(gatewayID); cfg2 == nil || !cfg2.configured(def) ||
			!gatewayCallbackAllowed(cfg2, order) {
			rt.saveState()
			fail()
			return
		}
		if !verified {
			// Attempt already reserved in phase 1; do not count twice.
			rt.saveState()
			fail()
			return
		}
		order.CallbackAttempts = 0
		// Round 14: the reseller was disabled mid-payment. Its
		// service/wallet cannot honour the order, so the verified
		// money returns to the buyer's master wallet instead of
		// provisioning into a dead panel or sitting pending.
		if reseller != nil && !lateExpired {
			if fresh, err := ws.db.GetReseller(reseller.ID); err != nil || fresh == nil || !fresh.Enabled {
				if ws.refundToMasterWallet(order) {
					order.Paid, order.PaidAt = true, rt.now
					order.GatewayTxID = txID
					order.ExternalRefunded = true
					order.WalletRefunded = true
					order.Status = "rejected"
					order.RejectReason = "reseller_disabled"
					order.UpdatedAt = rt.now
					rt.saveState()
					page(true,
						"پرداخت تأیید شد؛ مبلغ به کیف پول شما برگشت.",
						"Payment confirmed; the amount was returned to your wallet.")
					return
				}
				rt.saveState()
				fail()
				return
			}
		}
		rt.saveState()
		if err := rt.completeOnlineOrder(order, txID); err != nil {
			// Round 65: a tx conflict/mismatch will never
			// provision; the green "being prepared" page left
			// the buyer waiting forever (host parity: fail).
			if strings.Contains(err.Error(), "gateway tx") {
				fail()
				return
			}
			page(true,
				"پرداخت تأیید شد؛ اشتراک شما در حال آماده‌سازی است و در ربات ارسال می‌شود.",
				"Payment confirmed; your subscription is being prepared and will arrive in the bot.")
			return
		}
		if order.Status == "rejected" && order.ExternalRefunded {
			// Late payment on a dead order: refunded to the wallet,
			// nothing provisioned — say exactly that.
			page(true,
				"پرداخت تأیید شد؛ چون سفارش لغو شده بود، مبلغ به کیف پول شما برگشت.",
				"Payment confirmed; the order had been cancelled, so the amount was returned to your wallet.")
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
	ws.salesBotMu.Lock()
	ws.salesSendQueue = queue
	if reseller != nil {
		if err := ws.withResellerBotScope(reseller, phase2); err != nil {
			// Deleted mid-verification (the delete guard normally
			// refuses this; a direct/legacy delete can still land
			// here): verified money returns to the master wallet,
			// never stranded at the gateway.
			if verified && ws.refundToMasterWallet(&orderSnap) {
				page(true,
					"پرداخت تأیید شد؛ مبلغ به کیف پول شما برگشت.",
					"Payment confirmed; the amount was returned to your wallet.")
			} else {
				fail()
			}
		}
	} else {
		phase2()
	}
	ws.salesSendQueue = nil
	ws.salesBotMu.Unlock()
	ws.flushTelegramSends(r.Context(), queue)
}
