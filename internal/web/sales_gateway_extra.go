package web

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// The remaining host gateways, ported adapter-for-adapter from
// panel-host/gateways.py (the _<id>_create/_<id>_verify functions):
// Tronado, CubePay, Variza, AbanGateway, NOWPayments, Plisio,
// AtlasPay, Rialit, Tetraminator and Residesh. Same endpoints,
// request fields, signatures and verify rules; amounts are Toman
// here and converted to each gateway's unit exactly like the host.
//
// Two deliberate hardenings over the host, both already the rule
// for the custom gateways on this side: AbanGateway/Residesh base
// URLs must be public HTTPS and are dialled pinned (SSRF), and the
// gateway-supplied card fields in Residesh's note are HTML-escaped
// before they reach the buyer.

func extraGatewayCreate(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	switch def.ID {
	case "tronado":
		return tronadoCreate(ctx, cfg, amount, orderID, callbackURL)
	case "cubepay":
		return cubepayCreate(ctx, cfg, amount, orderID, callbackURL)
	case "variza":
		return varizaCreate(ctx, cfg, amount, orderID, callbackURL)
	case "abangateway":
		return abanCreate(ctx, cfg, amount, orderID, callbackURL)
	case "nowpayments":
		return nowpaymentsCreate(ctx, cfg, amount, orderID, callbackURL)
	case "plisio":
		return plisioCreate(ctx, cfg, amount, orderID, callbackURL)
	case "atlaspay":
		return atlaspayCreate(ctx, cfg, amount, orderID, callbackURL)
	case "rialit":
		return rialitCreate(ctx, cfg, amount, orderID, callbackURL)
	case "tetraminator":
		return tetraminatorCreate(ctx, cfg, amount, orderID, callbackURL)
	case "residesh":
		return resideshCreate(ctx, cfg, amount, orderID, callbackURL)
	}
	return "", "", "", fmt.Errorf("unknown gateway")
}

func extraGatewayVerify(ctx context.Context, def salesGatewayDef, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any,
	rawBody []byte, headers http.Header, clientIP string) (bool, string) {
	switch def.ID {
	case "tronado":
		return tronadoVerify(cfg, amount, order, params, rawBody, headers)
	case "cubepay":
		return cubepayVerify(ctx, cfg, amount, order, params)
	case "variza":
		return varizaVerify(cfg, amount, order, params, rawBody, headers)
	case "abangateway":
		return abanVerify(ctx, cfg, amount, order)
	case "nowpayments":
		return nowpaymentsVerify(cfg, amount, order, params, headers)
	case "plisio":
		return plisioVerify(cfg, amount, order, params)
	case "atlaspay":
		return atlaspayVerify(ctx, cfg, amount, order, params, rawBody, headers)
	case "rialit":
		return rialitVerify(ctx, cfg, amount, order, params, clientIP)
	case "tetraminator":
		return tetraminatorVerify(ctx, cfg, amount, order, params)
	case "residesh":
		return resideshVerify(ctx, cfg, amount, order, params, rawBody, headers)
	}
	return false, ""
}

// --- Python-semantics helpers (gateways.py _num/_int/_cfg/str) ---------------

// gwNum is the host's _num: float(value), None when unparsable.
func gwNum(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		// Round 72: NaN/Inf must fail closed -- NaN cover
		// comparisons are false and passed amount checks.
		return t, !math.IsNaN(t) && !math.IsInf(t, 0)
	case json.Number:
		f, err := t.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case bool:
		// Booleans are not amounts (Python _num parity).
		return 0, false
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	}
	return 0, false
}

// gwInt is the host's _int: int(float(value)), truncated.
func gwInt(v any) (int64, bool) {
	f, ok := gwNum(v)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f > 9e18 || f < -9e18 {
		return 0, false
	}
	return int64(f), true
}

// gwTruthy is Python truthiness for JSON-shaped values.
func gwTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case json.Number:
		f, err := t.Float64()
		return err == nil && f != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case int64:
		return t != 0
	case int:
		return t != 0
	}
	return true
}

// gwPaidFlag is `value in (True, "true", 1)` with Python equality
// (1.0 == 1, but "1" is not in the tuple).
func gwPaidFlag(v any) bool {
	if v == true || v == "true" {
		return true
	}
	if f, ok := gwNum(v); ok && v != "1" {
		if _, isStr := v.(string); !isStr && f == 1 {
			return true
		}
	}
	return false
}

// pyStr renders a value the way Python str() would in the host's
// string interpolations ("None"/"True"/"False", float repr).
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return t
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return strconv.FormatInt(i, 10)
		}
		if f, err := t.Float64(); err == nil {
			return pyFloatStr(f)
		}
		return t.String()
	case float64:
		return pyFloatStr(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	}
	return fmt.Sprintf("%v", v)
}

// pyFloatStr is Python repr(float): shortest round-trip, ".0" on
// integral values, scientific outside [1e-4, 1e16).
func pyFloatStr(f float64) string {
	if math.IsNaN(f) {
		return "nan"
	}
	if math.IsInf(f, 1) {
		return "inf"
	}
	if math.IsInf(f, -1) {
		return "-inf"
	}
	if f != 0 && (math.Abs(f) >= 1e16 || math.Abs(f) < 1e-4) {
		s := strconv.FormatFloat(f, 'e', -1, 64) // 1e+16 / 1.5e-05
		mant, exp, _ := strings.Cut(s, "e")
		sign := "+"
		if strings.HasPrefix(exp, "-") {
			sign, exp = "-", exp[1:]
		}
		exp = strings.TrimPrefix(exp, "+")
		if len(exp) < 2 {
			exp = "0" + exp
		}
		return mant + "e" + sign + exp
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// gwParam returns params[key] when present and not JSON null (the
// host's `params.get(key) is not None`).
func gwParam(params map[string]any, key string) (any, bool) {
	v, ok := params[key]
	return v, ok && v != nil
}

// gwParamStr is str(params.get(key) or "").
func gwParamStr(params map[string]any, key string) string {
	if v, ok := gwParam(params, key); ok && gwTruthy(v) {
		return pyStr(v)
	}
	return ""
}

// cfgNum reads a numeric config field like _num(config.get(field)).
func cfgNum(cfg *salesGatewayConfig, field string) (float64, bool) {
	return gwNum(cfg.field(field))
}

// gatewayRateField names the conversion-rate config field of the
// rate-based gateways ("" for every other gateway).
func gatewayRateField(gatewayID string) string {
	switch gatewayID {
	case "nowpayments":
		return "toman_per_usd"
	case "plisio":
		return "toman_per_trx"
	}
	return ""
}

// gatewayConfiguredRate reads the currently configured rate for a
// rate-based gateway; ok=false when absent or not positive/finite.
func gatewayConfiguredRate(cfg *salesGatewayConfig, gatewayID string) (float64, bool) {
	field := gatewayRateField(gatewayID)
	if field == "" || cfg == nil {
		return 0, false
	}
	rate, ok := cfgNum(cfg, field)
	if !ok || rate <= 0 || math.IsNaN(rate) || math.IsInf(rate, 0) {
		return 0, false
	}
	return rate, true
}

// gatewayOrderRate is the rate verify must judge against: the
// snapshot stored on the order at creation (round 13), falling
// back to the configured rate only for legacy orders created
// before the snapshot existed.
func gatewayOrderRate(cfg *salesGatewayConfig, order *salesBotOrder, gatewayID string) (float64, bool) {
	if order != nil && order.GatewayRate > 0 &&
		!math.IsNaN(order.GatewayRate) && !math.IsInf(order.GatewayRate, 0) {
		return order.GatewayRate, true
	}
	return gatewayConfiguredRate(cfg, gatewayID)
}

// gwHMACOK is the host's _hmac_ok: hex HMAC of the raw body,
// optional sha256=/sha512= prefix, constant-time compare.
func gwHMACOK(newHash func() hash.Hash, secret string, body []byte, given string) bool {
	given = strings.ToLower(strings.TrimSpace(given))
	given = strings.TrimPrefix(given, "sha256=")
	given = strings.TrimPrefix(given, "sha512=")
	if secret == "" || given == "" {
		return false
	}
	mac := hmac.New(newHash, []byte(secret))
	mac.Write(body)
	return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(given))
}

// gwPayableNote is the exact-payable-amount note CubePay,
// AbanGateway and AtlasPay share.
func gwPayableNote(payable, amount int64) string {
	if payable != 0 && payable != amount {
		return fmt.Sprintf("مبلغ دقیق قابل پرداخت: %s تومان", gwComma(payable))
	}
	return ""
}

// gwComma formats like Python's {:,} for an integer.
func gwComma(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var parts []string
	for len(s) > 3 {
		parts = append([]string{s[len(s)-3:]}, parts...)
		s = s[:len(s)-3]
	}
	parts = append([]string{s}, parts...)
	out := strings.Join(parts, ",")
	if neg {
		out = "-" + out
	}
	return out
}

// gwCeil is the host's math.ceil(x * 10**digits) / 10**digits
// (round 48): a crypto invoice amount is always rounded UP to
// the gateway's precision, never half-to-even down — rounding
// down under-collected the order (and could round a small
// amount to zero), while the host panel already ceiled.
func gwCeil(x float64, digits int) float64 {
	p := math.Pow(10, float64(digits))
	return math.Ceil(x*p) / p
}

// gatewayBaseURL validates an operator base_url and returns it
// (trailing slash trimmed) with the host to dial pinned.
func gatewayBaseURL(cfg *salesGatewayConfig) (string, string, error) {
	return customBase(cfg)
}

// --- Tronado ---------------------------------------------------------------

func tronadoCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	_, price, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:   http.MethodPost,
		URL:      "https://bot.tronado.cloud/Tron/GetPriceToToman",
		JSONBody: map[string]any{},
	})
	if err != nil {
		return "", "", "", err
	}
	tronPrice, ok := gwNum(firstTruthy(price["TronPriceToman"],
		gwDig(price, "Data", "TronPriceToman")))
	if !ok || tronPrice == 0 {
		return "", "", "", fmt.Errorf("tronado price unavailable")
	}
	tronAmount := gwCeil(float64(amount)/tronPrice, 6)
	wage, _ := gwInt(cfg.field("wage_percent_optional"))
	if wage < 0 {
		wage = 0
	}
	if wage > 100 {
		wage = 100
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method: http.MethodPost,
		URL: fmt.Sprintf("https://bot.tronado.cloud/api/v5/GetOrderToken"+
			"?wageFromBusinessPercentage=%d", wage),
		Headers: map[string]string{"x-api-key": cfg.field("api_key")},
		JSONBody: map[string]any{
			"PaymentID":     orderID,
			"WalletAddress": cfg.field("wallet_address"),
			"TronAmount":    json.Number(pyFloatStr(tronAmount)),
			"CallbackUrl":   callbackURL,
		},
	})
	if err != nil {
		return "", "", "", err
	}
	token := gwString(firstTruthy(data["Token"], gwDig(data, "Data", "Token")))
	if token == "" {
		return "", "", "", fmt.Errorf("tronado order failed")
	}
	// urllib.parse.quote(token): "/" stays, space is %20.
	quoted := strings.NewReplacer("+", "%20", "%2F", "/").
		Replace(url.QueryEscape(token))
	return "https://t.me/tronado_robot/customerpayment?startapp=" +
		quoted, orderID, "", nil
}

func tronadoVerify(cfg *salesGatewayConfig, amount int64, order *salesBotOrder,
	params map[string]any, rawBody []byte, headers http.Header) (bool, string) {
	if !gwHMACOK(sha512.New, cfg.field("ipn_secret"), rawBody,
		headers.Get("x-tronado-sig")) {
		return false, ""
	}
	paymentID := gwParamStr(params, "PaymentId")
	if paymentID == "" {
		paymentID = gwParamStr(params, "PaymentID")
	}
	if paymentID != order.ID {
		return false, ""
	}
	// Host parity (round 10): BOTH the paid status and the paid
	// flag are required — either alone used to settle here.
	statusID, _ := gwInt(params["OrderStatusID"])
	if statusID != 30 || !gwPaidFlag(params["IsPaid"]) {
		return false, ""
	}
	// Both Toman fields are mandatory in v5; the amount the user
	// paid must cover the order and the credited amount must be
	// positive (the host's rule; max() of the two let a short
	// user payment settle on the wage-side figure alone).
	userPaid, ok1 := gwNum(params["UserPaidTomanAmount"])
	withoutWage, ok2 := gwNum(params["TomanAmountWithoutWage"])
	if !ok1 || !ok2 || userPaid < float64(amount) || withoutWage <= 0 {
		return false, ""
	}
	return true, "tronado:" + paymentID
}

func firstTruthy(values ...any) any {
	for _, v := range values {
		if gwTruthy(v) {
			return v
		}
	}
	return nil
}

// --- CubePay ---------------------------------------------------------------

func cubepayCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	fee, _ := cfgNum(cfg, "fee_optional")
	price := amount
	switch {
	case fee <= 0:
	case fee <= 100:
		price = int64(math.Ceil(float64(amount) * (1 + fee/100.0)))
	default:
		price = amount + int64(fee)
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     "https://cubevps.ir/pay/create-order.php",
		Headers: map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{
			"order_id": orderID, "price_amount": price,
			"callback_url": callbackURL, "redirect_after_payment": false,
		},
	})
	if err != nil {
		return "", "", "", err
	}
	payURL := gwHTTPSURL(data["pay_page_url"])
	authority := gwCleanRef(data["authority"])
	if !gwTruthy(data["success"]) || payURL == "" || authority == "" {
		return "", "", "", fmt.Errorf("cubepay order failed")
	}
	payable, _ := gwInt(data["pay_amount_toman"])
	return payURL, authority, gwPayableNote(payable, amount), nil
}

func cubepayVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any) (bool, string) {
	// Round 11 (host parity): the authority must be the STORED one
	// from order creation. The old fallback to the callback's
	// authority let a caller name the payment, and payment_id —
	// not covered by the crypto signature — was used as the tx id,
	// so a signed callback could poison/collide with another
	// payment's transaction id. The tx id binds to the stored
	// authority in both branches.
	authority := order.GatewayRef
	if authority == "" {
		return false, ""
	}
	if given := gwParamStr(params, "authority"); given != "" && given != authority {
		// Crypto callback carries a signature instead of authority.
		sig := gwParamStr(params, "sig")
		mac := hmac.New(sha256.New, []byte(cfg.field("api_key")))
		fmt.Fprintf(mac, "%s|%s|%s", pyStr(params["order_id"]),
			pyStr(params["status"]), pyStr(params["amount"]))
		expected := hex.EncodeToString(mac.Sum(nil))
		if sig == "" || !hmac.Equal([]byte(expected),
			[]byte(strings.ToLower(sig))) {
			return false, ""
		}
		if params["status"] != "paid" || pyStr(params["order_id"]) != order.ID {
			return false, ""
		}
		// The signed amount must cover the order, exactly like the
		// server-to-server branch below.
		paid, _ := gwNum(params["amount"])
		if paid < float64(amount) {
			return false, ""
		}
		return true, "cubepay:" + authority
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:   http.MethodPost,
		URL:      "https://cubevps.ir/smspay/api/verify-payment.php",
		Headers:  map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{"authority": authority},
	})
	if err != nil || !gwTruthy(data["success"]) ||
		gwString(data["order_id"]) != order.ID {
		return false, ""
	}
	if data["status"] != nil {
		switch strings.ToLower(gwString(data["status"])) {
		case "paid", "completed", "success":
		default:
			return false, ""
		}
	}
	paid, _ := gwNum(data["amount"])
	if paid < float64(amount) {
		return false, ""
	}
	return true, "cubepay:" + authority
}

// --- Variza ----------------------------------------------------------------

func varizaCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     "https://variza.ir/api/v1/pay",
		Headers: map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{
			"amount": amount, "return_url": callbackURL,
			"title": "order " + orderID, "expires_in": "1h",
		},
	})
	if err != nil {
		return "", "", "", err
	}
	payURL := gwHTTPSURL(data["pay_url"])
	slug := gwCleanRef(data["slug"])
	if payURL == "" || slug == "" {
		return "", "", "", fmt.Errorf("variza payment failed")
	}
	return payURL, slug, "", nil
}

func varizaVerify(cfg *salesGatewayConfig, amount int64, order *salesBotOrder,
	params map[string]any, rawBody []byte, headers http.Header) (bool, string) {
	// Return URL alone proves nothing; only the signed webhook does.
	if !gwHMACOK(sha256.New, cfg.field("webhook_secret"), rawBody,
		headers.Get("x-webhook-signature")) {
		return false, ""
	}
	// Round 75 parity: an empty stored ref must never match
	// an empty slug (host: `not order.gateway_ref` refuses).
	if order.GatewayRef == "" ||
		params["event"] != "payment.paid" ||
		gwParamStr(params, "slug") != order.GatewayRef {
		return false, ""
	}
	paid, ok := gwNum(params["amount"])
	if !ok || paid < float64(amount) {
		return false, ""
	}
	return true, "variza:" + gwParamStr(params, "slug")
}

// --- AbanGateway -----------------------------------------------------------

func abanCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	base, host, err := gatewayBaseURL(cfg)
	if err != nil {
		return "", "", "", err
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     base + "/create",
		Headers: map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{
			"amount": amount, "order_id": orderID, "callback_url": callbackURL,
		},
		PinnedHost: host,
	})
	if err != nil {
		return "", "", "", err
	}
	authority := gwCleanRef(data["authority"])
	payURL := gwHTTPSURL(data["payment_link"])
	if payURL == "" && authority != "" {
		if u, err := url.Parse(base); err == nil {
			payURL = u.Scheme + "://" + u.Host + "/pay/" +
				strings.Replace(authority, "abn_", "", 1)
		}
	}
	if !gwTruthy(data["success"]) || authority == "" || payURL == "" {
		return "", "", "", fmt.Errorf("abangateway order failed")
	}
	payable, _ := gwInt(data["payable_toman"])
	return payURL, authority, gwPayableNote(payable, amount), nil
}

func abanVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder) (bool, string) {
	authority := order.GatewayRef
	if authority == "" {
		return false, ""
	}
	base, host, err := gatewayBaseURL(cfg)
	if err != nil {
		return false, ""
	}
	status, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:     http.MethodPost,
		URL:        base + "/verify",
		Headers:    map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody:   map[string]any{"authority": authority, "order_id": order.ID},
		PinnedHost: host,
	})
	if err != nil || status < 200 || status >= 300 ||
		!gwTruthy(data["success"]) || gwString(data["order_id"]) != order.ID {
		return false, ""
	}
	// Round 75 parity: when the verify answer echoes an
	// authority it must be OUR authority (host checks the
	// echo; a different authority's success must not settle
	// this order).
	if echoed, present := data["authority"]; present &&
		echoed != nil && gwString(echoed) != authority {
		return false, ""
	}
	paid, _ := gwNum(data["amount"])
	if paid < float64(amount*10) { // rial
		return false, ""
	}
	return true, "aban:" + authority
}

// --- NOWPayments -----------------------------------------------------------

func nowpaymentsCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	rate, ok := gatewayConfiguredRate(cfg, "nowpayments")
	if !ok {
		return "", "", "", fmt.Errorf("nowpayments rate missing")
	}
	usd := gwCeil(float64(amount)/rate, 2)
	if usd <= 0 {
		return "", "", "", fmt.Errorf("nowpayments amount too small")
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     "https://api.nowpayments.io/v1/invoice",
		Headers: map[string]string{"x-api-key": cfg.field("api_key")},
		JSONBody: map[string]any{
			"price_amount": json.Number(pyFloatStr(usd)), "price_currency": "usd",
			"order_id": orderID, "order_description": "order " + orderID,
			"ipn_callback_url": callbackURL,
		},
	})
	if err != nil {
		return "", "", "", err
	}
	payURL := gwHTTPSURL(data["invoice_url"])
	ref := gwCleanRef(data["id"])
	if payURL == "" || ref == "" {
		return "", "", "", fmt.Errorf("nowpayments invoice failed")
	}
	return payURL, ref, "", nil
}

func nowpaymentsVerify(cfg *salesGatewayConfig, amount int64, order *salesBotOrder,
	params map[string]any, headers http.Header) (bool, string) {
	if gwParamStr(params, "order_id") != order.ID ||
		gwParamStr(params, "invoice_id") != order.GatewayRef {
		return false, ""
	}
	body := map[string]any{}
	for k, v := range params {
		if !strings.HasPrefix(k, "_") {
			body[k] = v
		}
	}
	if !gwHMACOK(sha512.New, cfg.field("ipn_secret"),
		[]byte(pyCanonicalJSON(body)), headers.Get("x-nowpayments-sig")) {
		return false, ""
	}
	// Host parity (round 12): "sending" is not settled, and every
	// accepted status must carry actually_paid covering a positive
	// pay_amount plus a price_amount that covers the order at the
	// configured rate. The old optional-if-present checks settled
	// a signed-but-thin IPN with no amounts at all.
	if order.GatewayRef == "" {
		return false, ""
	}
	switch gwParamStr(params, "payment_status") {
	case "finished", "confirmed", "partially_paid":
	default:
		return false, ""
	}
	actually, actuallyOK := gwNum(params["actually_paid"])
	expected, expectedOK := gwNum(params["pay_amount"])
	if !actuallyOK || !expectedOK || expected <= 0 ||
		actually < expected-0.000001 {
		return false, ""
	}
	// Judge against the rate snapshot from creation, not today's
	// configured rate (round 13).
	rate, rateOK := gatewayOrderRate(cfg, order, "nowpayments")
	priceUSD, priceOK := gwNum(params["price_amount"])
	if !rateOK || !priceOK ||
		priceUSD*rate < float64(amount)*0.98 {
		return false, ""
	}
	if v, present := gwParam(params, "price_currency"); present &&
		!strings.EqualFold(pyStr(v), "usd") {
		return false, ""
	}
	if tx := gwParamStr(params, "payment_id"); tx != "" {
		return true, "nowpayments:" + tx
	}
	return true, "nowpayments:" + gwParamStr(params, "invoice_id")
}

// pyCanonicalJSON is json.dumps(body, sort_keys=True,
// separators=(",", ":")) with Python's default ensure_ascii.
func pyCanonicalJSON(v any) string {
	var b strings.Builder
	pyWriteJSON(&b, v)
	return b.String()
}

func pyWriteJSON(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		pyWriteJSONString(b, t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			b.WriteString(strconv.FormatInt(i, 10))
		} else if f, err := t.Float64(); err == nil {
			b.WriteString(pyFloatStr(f))
		} else {
			b.WriteString(t.String())
		}
	case float64:
		b.WriteString(pyFloatStr(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case int:
		b.WriteString(strconv.Itoa(t))
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			pyWriteJSON(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pyWriteJSONString(b, k)
			b.WriteByte(':')
			pyWriteJSON(b, t[k])
		}
		b.WriteByte('}')
	default:
		pyWriteJSONString(b, pyStr(v))
	}
}

func pyWriteJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 || r > 0x7e {
				if r > 0xffff {
					r -= 0x10000
					fmt.Fprintf(b, `\u%04x\u%04x`,
						0xd800+(r>>10), 0xdc00+(r&0x3ff))
				} else {
					fmt.Fprintf(b, `\u%04x`, r)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// --- Plisio ----------------------------------------------------------------

func plisioCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	rate, ok := gatewayConfiguredRate(cfg, "plisio")
	if !ok {
		return "", "", "", fmt.Errorf("plisio rate missing")
	}
	trx := gwCeil(float64(amount)/rate, 6)
	// The host appends "?json=true"; our callback URL already
	// carries a query, so join with the right separator.
	sep := "?"
	if strings.Contains(callbackURL, "?") {
		sep = "&"
	}
	query := url.Values{
		"currency":             {"TRX"},
		"amount":               {pyFloatStr(trx)},
		"order_number":         {orderID},
		"email":                {"customer@plisio.net"},
		"order_name":           {"order " + orderID},
		"language":             {"fa"},
		"callback_url":         {callbackURL + sep + "json=true"},
		"success_callback_url": {callbackURL},
		"success_invoice_url":  {callbackURL},
		"fail_callback_url":    {callbackURL},
		"fail_invoice_url":     {callbackURL},
		"api_key":              {cfg.field("api_key")},
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method: http.MethodGet,
		URL:    "https://api.plisio.net/api/v1/invoices/new?" + query.Encode(),
	})
	if err != nil {
		return "", "", "", err
	}
	payURL := gwHTTPSURL(gwDig(data, "data", "invoice_url"))
	txnID := gwCleanRef(gwDig(data, "data", "txn_id"))
	if payURL == "" || txnID == "" {
		return "", "", "", fmt.Errorf("plisio invoice failed")
	}
	return payURL, txnID, "", nil
}

// phpSerialize is PHP serialize() for the scalar/dict shapes
// Plisio signs (host's _php_serialize).
func phpSerialize(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		fmt.Fprintf(&b, "a:%d:{", len(t))
		for _, k := range keys {
			b.WriteString(phpSerialize(k))
			b.WriteString(phpSerialize(t[k]))
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		var b strings.Builder
		fmt.Fprintf(&b, "a:%d:{", len(t))
		for i, item := range t {
			b.WriteString(phpSerialize(strconv.Itoa(i)))
			b.WriteString(phpSerialize(item))
		}
		b.WriteByte('}')
		return b.String()
	}
	text := ""
	switch {
	case v == true:
		text = "1"
	case v == false || v == nil:
		text = ""
	default:
		text = pyStr(v)
	}
	return fmt.Sprintf("s:%d:\"%s\";", len(text), text)
}

func plisioVerify(cfg *salesGatewayConfig, amount int64, order *salesBotOrder,
	params map[string]any) (bool, string) {
	// Round 75 parity: an empty stored ref must never match
	// an empty txn_id (host refuses `not gateway_ref`).
	if order.GatewayRef == "" ||
		gwParamStr(params, "order_number") != order.ID ||
		gwParamStr(params, "txn_id") != order.GatewayRef {
		return false, ""
	}
	given := strings.ToLower(gwParamStr(params, "verify_hash"))
	body := map[string]any{}
	for k, v := range params {
		if k != "verify_hash" && !strings.HasPrefix(k, "_") {
			body[k] = v
		}
	}
	serialized := phpSerialize(body)
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	form := url.Values{}
	for _, k := range keys {
		form.Set(k, pyStr(body[k]))
	}
	key := []byte(cfg.field("api_key"))
	candidates := []string{
		gwHMACWith(md5.New, key, []byte(serialized)),
		gwHMACWith(sha1.New, key, []byte(serialized)),
		gwHMACWith(md5.New, key, []byte(form.Encode())),
	}
	matched := false
	for _, c := range candidates {
		if given != "" && hmac.Equal([]byte(c), []byte(given)) {
			matched = true
		}
	}
	if !matched || params["status"] != "completed" {
		return false, ""
	}
	// Amount check: the signed TRX amount must cover the order at
	// the rate snapshot from creation (round 13; 2% tolerance for
	// rounding/fees), not today's configured rate.
	rate, ok := gatewayOrderRate(cfg, order, "plisio")
	// Round 75 parity: source_amount first, amount only as
	// fallback (host order). `amount` can be the fiat-side
	// figure; judging the TRX cover by it approved short
	// payments the host panel refused.
	paid, paidOK := gwNum(params["source_amount"])
	if !paidOK {
		paid, paidOK = gwNum(params["amount"])
	}
	if !ok || !paidOK || paid*rate < float64(amount)*0.98 {
		return false, ""
	}
	// Round 75 parity: source_currency first, currency as
	// fallback, and a present-but-empty currency refuses
	// exactly like the host (`is not None and != TRX`).
	cur, curPresent := "", false
	if gwParamStr(params, "source_currency") != "" {
		cur, curPresent = gwParamStr(params, "source_currency"), true
	} else if _, present := params["currency"]; present {
		cur, curPresent = gwParamStr(params, "currency"), true
	}
	if curPresent && !strings.EqualFold(cur, "TRX") {
		return false, ""
	}
	return true, "plisio:" + gwParamStr(params, "txn_id")
}

func gwHMACWith(newHash func() hash.Hash, key, body []byte) string {
	mac := hmac.New(newHash, key)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// --- AtlasPay --------------------------------------------------------------

func atlaspayCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     "https://api.atlaspay.space/api/v1/orders",
		Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
		JSONBody: map[string]any{
			"merchantOrderRef": orderID, "baseAmountToman": amount,
		},
	})
	if err != nil {
		return "", "", "", err
	}
	payURL := gwHTTPSURL(data["customerStartLink"])
	gatewayOrder := gwCleanRef(data["orderId"])
	if payURL == "" || gatewayOrder == "" {
		return "", "", "", fmt.Errorf("atlaspay order failed")
	}
	total, totalOK := gwInt(data["totalAmountToman"])
	// Round 20: the payable total must cover the order amount.
	// A negative, missing or below-amount total used to be
	// accepted (0 silently became the amount), so the buyer
	// could be charged less than the order price — or the
	// strict verify later compared against a nonsense total.
	if !totalOK || total < amount {
		return "", "", "", fmt.Errorf("atlaspay total below amount")
	}
	// Keep the expected total for strict verification.
	ref := fmt.Sprintf("%s:%d", gatewayOrder, total)
	return payURL, ref, gwPayableNote(total, amount), nil
}

func atlaspayVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any,
	rawBody []byte, headers http.Header) (bool, string) {
	if secret := cfg.field("webhook_secret_optional"); secret != "" {
		if !gwHMACOK(sha256.New, secret, rawBody,
			headers.Get("x-webhook-signature")) {
			return false, ""
		}
	}
	// Host parity (round 10): every field the host requires is
	// required here. The stored ref must carry both the gateway
	// order and the expected total (no callback-supplied order
	// id), paid must be exactly true, the merchant ref and both
	// amounts must be present and exact, and the received amount
	// must be present and cover the total. Each of these used to
	// be optional-if-present, so a thin inquiry answer settled.
	gatewayOrder, expectedTotal, found := strings.Cut(order.GatewayRef, ":")
	if !found || gatewayOrder == "" || expectedTotal == "" {
		return false, ""
	}
	expected, expectedOK := gwNum(expectedTotal)
	if !expectedOK || expected <= 0 {
		return false, ""
	}
	if v, present := gwParam(params, "orderId"); present &&
		pyStr(v) != gatewayOrder {
		return false, ""
	}
	if v, present := gwParam(params, "merchantOrderRef"); present &&
		pyStr(v) != order.ID {
		return false, ""
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodGet,
		URL:     "https://api.atlaspay.space/api/v1/orders/" + url.PathEscape(gatewayOrder),
		Headers: map[string]string{"X-API-Key": cfg.field("api_key")},
	})
	if err != nil {
		return false, ""
	}
	if data["status"] != "confirmed" && data["status"] != "settled" {
		return false, ""
	}
	if data["paid"] != true {
		return false, ""
	}
	if gwString(data["merchantOrderRef"]) != order.ID {
		return false, ""
	}
	if v, present := gwParam(data, "orderId"); present &&
		pyStr(v) != gatewayOrder {
		return false, ""
	}
	if base, ok := gwNum(data["baseAmountToman"]); !ok || base != float64(amount) {
		return false, ""
	}
	total, totalOK := gwNum(data["totalAmountToman"])
	if !totalOK || total != expected {
		return false, ""
	}
	if gwTruthy(data["requiresManualDelivery"]) {
		return false, ""
	}
	if received, ok := gwNum(data["actualReceivedAmountToman"]); !ok ||
		received < total {
		return false, ""
	}
	return true, "atlaspay:" + gatewayOrder
}

// --- Rialit ----------------------------------------------------------------

func rialitCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	if amount < 50000 || amount > 10000000 {
		return "", "", "", fmt.Errorf("rialit amount out of range")
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:   http.MethodPost,
		URL:      "https://api.rialit.io/api/v1/send",
		Headers:  map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{"amount": amount, "order_id": orderID},
	})
	if err != nil {
		return "", "", "", err
	}
	token := gwCleanRef(data["token"])
	if token == "" || !gwAmountOK(data["amount"], amount) {
		return "", "", "", fmt.Errorf("rialit payment failed")
	}
	return "https://pay.rialit.io/v1/" + token, token, "", nil
}

func rialitVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any,
	clientIP string) (bool, string) {
	if trusted := cfg.field("trusted_ips_optional"); trusted != "" {
		allowed := map[string]bool{}
		for _, part := range strings.Split(
			strings.ReplaceAll(trusted, ";", ","), ",") {
			if part = strings.TrimSpace(part); part != "" {
				allowed[part] = true
			}
		}
		if !allowed[clientIP] {
			return false, ""
		}
	}
	if v, present := gwParam(params, "type"); present && v != "payment.paid" {
		return false, ""
	}
	data, _ := params["data"].(map[string]any)
	// Host parity (round 12): the token comes only from the stored
	// gateway ref — a callback-supplied id proves nothing and must
	// never choose which payment gets inquired/settled.
	token := order.GatewayRef
	if token == "" {
		return false, ""
	}
	if data != nil {
		if v, present := gwParam(data, "id"); present && pyStr(v) != token {
			return false, ""
		}
		if v, present := gwParam(data, "order_id"); present && pyStr(v) != order.ID {
			return false, ""
		}
	}
	_, check, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodGet,
		URL:     "https://api.rialit.io/api/v1/status/" + url.PathEscape(token),
		Headers: map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
	})
	if err != nil || check["status"] != "paid" {
		return false, ""
	}
	// The inquiry must echo this token and this order id exactly;
	// optional-if-present let a thin answer settle (round 12).
	if gwString(check["token"]) != token ||
		gwString(check["order_id"]) != order.ID {
		return false, ""
	}
	if !gwAmountOK(check["amount"], amount) {
		return false, ""
	}
	if tx := gwCleanRef(check["reference"]); tx != "" {
		return true, "rialit:" + tx
	}
	return true, "rialit:" + token
}

// --- Tetraminator ----------------------------------------------------------

func tetraminatorCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("tetraminator invoice failed")
	}
	cbToken := hex.EncodeToString(raw)
	sep := "?"
	if strings.Contains(callbackURL, "?") {
		sep = "&"
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     "https://api.tetraminator.com/v1/invoice/create",
		Headers: map[string]string{"X-API-KEY": cfg.field("api_key")},
		JSONBody: map[string]any{
			"price": amount, "callback_url": callbackURL + sep + "cb=" + cbToken,
		},
	})
	if err != nil || data["status"] != true {
		return "", "", "", fmt.Errorf("tetraminator invoice failed")
	}
	payID := gwCleanRef(data["pay_id"])
	payURL := ""
	for _, field := range []string{"url", "gateway_link", "mini_app_link", "payment_link"} {
		if payURL = gwHTTPSURL(data[field]); payURL != "" {
			break
		}
	}
	if payID == "" || payURL == "" {
		return "", "", "", fmt.Errorf("tetraminator invoice failed")
	}
	return payURL, payID + ":" + cbToken, "", nil
}

func tetraminatorVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any) (bool, string) {
	payID, cbToken, found := strings.Cut(order.GatewayRef, ":")
	if !found || payID == "" || cbToken == "" {
		return false, ""
	}
	if gwParamStr(params, "cb") != cbToken {
		return false, ""
	}
	status, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodGet,
		URL:     "https://api.tetraminator.com/v1/payment/inquiry/" + url.PathEscape(payID),
		Headers: map[string]string{"X-API-KEY": cfg.field("api_key")},
	})
	if err != nil || status != 200 ||
		gwString(data["pay_id"]) != payID ||
		data["status"] != true ||
		data["payment_status"] != "paid" ||
		!gwAmountOK(data["amount"], amount) {
		return false, ""
	}
	return true, "tetraminator:" + payID
}

// --- Residesh (exact-amount card, no payment page) -------------------------

func resideshCreate(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, orderID, callbackURL string) (string, string, string, error) {
	base, host, err := gatewayBaseURL(cfg)
	if err != nil {
		return "", "", "", err
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:  http.MethodPost,
		URL:     base + "/api/v1/orders",
		Headers: map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		JSONBody: map[string]any{
			"amount_toman": amount, "ref": orderID,
			"callback_url": callbackURL, "webhook_url": callbackURL,
		},
		PinnedHost: host,
	})
	if err != nil {
		return "", "", "", err
	}
	gatewayOrder := gwCleanRef(data["order_id"])
	if gatewayOrder == "" {
		return "", "", "", fmt.Errorf("residesh order failed")
	}
	// Round 59 (host-panel parity): the gateway must echo this
	// order's ref exactly — a missing ref used to pass — the
	// card must be exactly 16 digits, and the exact amount the
	// buyer is told to transfer must be positive and never
	// below the order amount. Anything else fails the create
	// instead of showing the buyer a wrong card/amount.
	if gwString(data["ref"]) != orderID {
		return "", "", "", fmt.Errorf("residesh order failed")
	}
	cardDigits := ""
	for _, r := range gwString(data["card_number"]) {
		if r >= '0' && r <= '9' {
			cardDigits += string(r)
		}
	}
	if len(cardDigits) != 16 {
		return "", "", "", fmt.Errorf("residesh order failed")
	}
	payToman, ok := gwInt(data["pay_toman"])
	if !ok || payToman <= 0 || payToman < amount {
		return "", "", "", fmt.Errorf("residesh order failed")
	}
	note := fmt.Sprintf("💳 مبلغ دقیق %s تومان را به این کارت واریز کنید:\n"+
		"<code>%s</code>\n%s · %s\n"+
		"بعد از واریز، تحویل خودکار انجام می‌شود.",
		gwComma(payToman),
		cardDigits,
		sbEsc(gwNoteField(data["card_holder"])),
		sbEsc(gwNoteField(data["bank"])))
	return "", gatewayOrder, note, nil
}

// gwNoteField caps a gateway-supplied note field before it reaches
// the buyer.
func gwNoteField(v any) string {
	return sbTruncateRunes(gwString(v), 128)
}

func resideshVerify(ctx context.Context, cfg *salesGatewayConfig,
	amount int64, order *salesBotOrder, params map[string]any,
	rawBody []byte, headers http.Header) (bool, string) {
	// Host parity (round 10): a webhook body must carry a valid
	// signature (an unsigned body used to pass when the header
	// was simply omitted), the gateway order comes only from
	// the stored ref, the inquiry must echo this order's ref,
	// and the amount must be exact, not merely covering.
	if len(rawBody) > 0 &&
		!gwHMACOK(sha256.New, cfg.field("api_key"), rawBody,
			headers.Get("x-residesh-signature")) {
		return false, ""
	}
	if v, present := gwParam(params, "event"); present && v != "order.paid" {
		return false, ""
	}
	gatewayOrder := order.GatewayRef
	if gatewayOrder == "" {
		return false, ""
	}
	if v, present := gwParam(params, "order_id"); present &&
		pyStr(v) != gatewayOrder {
		return false, ""
	}
	if v, present := gwParam(params, "ref"); present && pyStr(v) != order.ID {
		return false, ""
	}
	base, host, err := gatewayBaseURL(cfg)
	if err != nil {
		return false, ""
	}
	_, data, err := salesGatewayDo(ctx, salesGatewayRequest{
		Method:     http.MethodGet,
		URL:        base + "/api/v1/orders/" + url.PathEscape(gatewayOrder),
		Headers:    map[string]string{"Authorization": "Bearer " + cfg.field("api_key")},
		PinnedHost: host,
	})
	if err != nil || data["status"] != "paid" {
		return false, ""
	}
	if gwString(data["ref"]) != order.ID {
		return false, ""
	}
	if v, present := gwParam(data, "order_id"); present &&
		pyStr(v) != gatewayOrder {
		return false, ""
	}
	if paid, ok := gwNum(data["amount_toman"]); !ok || paid != float64(amount) {
		return false, ""
	}
	return true, "residesh:" + gatewayOrder
}
