package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/publicapi"
)

// Outbound webhooks (1.0.36): signed event delivery to a bot/site
// the operator runs. Delivery is async with retry+backoff and never
// blocks or fails the request that produced the event. Signature:
// X-RMD-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t+"."+body)>
// plus X-RMD-Event and X-RMD-Delivery headers.

var PublicWebhookEvents = []string{
	"client.created", "client.renewed", "client.deleted",
	"order.paid", "wallet.charged",
	"ticket.created", "ticket.replied",
	"reseller.created", "node.online", "node.offline",
	"ping",
}

func validWebhookEvent(e string) bool {
	for _, v := range PublicWebhookEvents {
		if v == e {
			return true
		}
	}
	return false
}

// webhookURLAllowed: public HTTPS (SSRF-guarded like gateways) or
// plain HTTP to loopback for a bot on the same box.
func webhookURLAllowed(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid webhook URL")
	}
	if u.User != nil {
		// Credentials in the URL would be stored, listed back and
		// leaked into delivery errors; the signing secret is the
		// authentication mechanism.
		return fmt.Errorf("webhook URL must not contain credentials")
	}
	// Reject an invalid port at create/update (round 22):
	// url.Parse accepts :0 and :99999, which were stored and
	// then failed every delivery. Any explicit port must be
	// a real TCP port, on loopback http URLs too.
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("webhook URL port must be between 1 and 65535")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("webhook URL port must be between 1 and 65535")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if u.Scheme == "http" {
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("webhook URL must be public https (http only for localhost)")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("webhook URL must be https")
	}
	// Webhooks are operator receivers, not payment gateways:
	// any port and a public IP literal are fine (host-panel
	// parity); private/reserved literals are refused here and
	// DNS answers are pinned global at delivery time.
	if ip := net.ParseIP(host); ip != nil {
		if !isGlobalIP(ip) {
			return fmt.Errorf("webhook URL host must be a public address")
		}
		return nil
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return fmt.Errorf("webhook URL host must be a public domain")
	}
	return nil
}

// redactWebhookURL strips any userinfo from a stored webhook URL
// (records written before userinfo was refused at create/update).
func redactWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// redactWebhookError removes the stored URL (and its userinfo) from
// a delivery error before it is persisted/shown: http client errors
// embed the full request URL.
func redactWebhookError(wh database.PublicWebhook, text string) string {
	if wh.URL != "" {
		text = strings.ReplaceAll(text, wh.URL, redactWebhookURL(wh.URL))
	}
	if u, err := url.Parse(wh.URL); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			text = strings.ReplaceAll(text, pw, "***")
		}
		if name := u.User.Username(); name != "" {
			text = strings.ReplaceAll(text, name+"@", "***@")
		}
	}
	return text
}

func webhookView(wh database.PublicWebhook) map[string]any {
	return map[string]any{
		"id": wh.ID, "name": wh.Name, "url": redactWebhookURL(wh.URL), "events": wh.Events,
		"enabled": wh.Enabled, "created_at": wh.CreatedAt, "updated_at": wh.UpdatedAt,
		"has_secret": wh.Secret != "",
	}
}

// webhookViewFor is webhookView for a reader identity (round 78,
// host parity): a loopback webhook is the admin's local
// receiver, so a non-admin (scoped-key) identity listing or
// reading it gets no URL at all — the internal host:port/path
// is not theirs to learn. Its deliveries are admin-only too
// (see pubWebhooks). Create/edit/test/rotate/delete guards are
// unchanged.
func webhookViewFor(ident *pubIdentity, wh database.PublicWebhook) map[string]any {
	v := webhookView(wh)
	if webhookLoopbackForbidden(ident, wh) {
		v["url"] = "***"
	}
	return v
}

const maxPublicWebhooks = 50

// webhookLoopbackURL reports a loopback target (http or https).
// Only an admin identity may point a webhook at the panel host
// itself; a scoped webhooks:write key doing so is an SSRF lever
// into localhost services.
func webhookLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func identIsAdmin(ident *pubIdentity) bool {
	return ident != nil && (ident.Session || ident.KeyID == "master" ||
		publicapi.HasScope(ident.Scopes, publicapi.ScopeAdmin))
}

// webhookLoopbackForbidden reports whether this identity may not
// touch the stored webhook because it targets loopback and the
// caller is not an admin identity (round 59).
func webhookLoopbackForbidden(ident *pubIdentity, wh database.PublicWebhook) bool {
	return webhookLoopbackURL(wh.URL) && !identIsAdmin(ident)
}

func (ws *WebServer) pubWebhooks(w http.ResponseWriter, r *http.Request, ident *pubIdentity, parts []string) {
	// Exact arity: webhooks, webhooks/deliveries, webhooks/<id>,
	// webhooks/<id>/rotate-secret|test|deliveries. Anything else is
	// a 404 before any mutation (a garbage segment must not delete).
	if len(parts) > 3 ||
		(len(parts) == 3 && parts[1] == "deliveries") ||
		(len(parts) == 3 && parts[2] != "rotate-secret" && parts[2] != "test" && parts[2] != "deliveries") {
		pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}
	now := time.Now().Unix()
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			st := ws.db.LoadPublicAPIState()
			items := make([]map[string]any, 0, len(st.Webhooks))
			for _, wh := range st.Webhooks {
				items = append(items, webhookViewFor(ident, wh))
			}
			pubOK(w, http.StatusOK, map[string]any{"items": items, "events": PublicWebhookEvents})
		case http.MethodPost:
			var in struct {
				Name            string   `json:"name"`
				URL             string   `json:"url"`
				Events          []string `json:"events"`
				Secret          string   `json:"secret"`
				Enabled         *bool    `json:"enabled"`
				CurrentPassword string   `json:"current_password"`
				Code            string   `json:"code"`
			}
			if !pubDecode(w, r, &in) {
				return
			}
			if err := webhookURLAllowed(in.URL); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			if webhookLoopbackURL(in.URL) && !identIsAdmin(ident) {
				pubErr(w, http.StatusForbidden, "insufficient_scope",
					"loopback webhook URLs require an admin identity")
				return
			}
			events, err := normalizeWebhookEvents(in.Events)
			if err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			secret := strings.TrimSpace(in.Secret)
			if secret != "" && len(secret) < 16 {
				pubErr(w, http.StatusBadRequest, "invalid_request",
					"secret must be at least 16 characters")
				return
			}
			if secret == "" {
				secret = publicapi.GenerateSecret()
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			// Round 15: webhook management from a dashboard session
			// needs sensitive reauth (like API-key minting, round
			// 13) — a stolen session must not point signed money
			// events at an attacker receiver. API-key callers with
			// the webhooks scope skip; their contract is unchanged.
			if !ws.requireSessionReauth(w, r, ident, in.CurrentPassword, in.Code, "manage webhooks") {
				return
			}
			wh := database.PublicWebhook{
				ID: sbRandomHex(8), Name: strings.TrimSpace(in.Name),
				URL: strings.TrimSpace(in.URL), Events: events, Secret: secret,
				Enabled: enabled, CreatedAt: now, UpdatedAt: now,
			}
			if err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
				if len(st.Webhooks) >= maxPublicWebhooks {
					return errWebhookLimit
				}
				st.Webhooks = append(st.Webhooks, wh)
				return nil
			}); err != nil {
				if err == errWebhookLimit {
					pubErr(w, http.StatusBadRequest, "invalid_request", "webhook limit reached")
					return
				}
				pubErr(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			// Secret shown once (generated or echoed back as set).
			pubOK(w, http.StatusCreated, map[string]any{"webhook": webhookView(wh), "secret": secret})
		default:
			methodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	if parts[1] == "deliveries" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		st := ws.db.LoadPublicAPIState()
		// Round 78: deliveries of a loopback webhook are
		// admin-only — a scoped key must not learn the local
		// receiver's existence, timing or errors from here.
		loopbackIDs := map[string]bool{}
		if !identIsAdmin(ident) {
			for _, wh := range st.Webhooks {
				if webhookLoopbackURL(wh.URL) {
					loopbackIDs[wh.ID] = true
				}
			}
		}
		items := make([]database.PublicWebhookDelivery, 0, len(st.Deliveries))
		for i := len(st.Deliveries) - 1; i >= 0; i-- {
			if loopbackIDs[st.Deliveries[i].WebhookID] {
				continue
			}
			items = append(items, st.Deliveries[i])
		}
		limit, offset := pubPagination(r)
		page, total := pubPage(items, limit, offset)
		pubOK(w, http.StatusOK, map[string]any{
			"items": page, "total": total, "limit": limit, "offset": offset,
			"money_overflow_total": st.MoneyOverflowTotal,
		})
		return
	}
	id := parts[1]
	if len(parts) == 3 && parts[2] == "rotate-secret" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		password, code := parseReauthBody(w, r)
		if !ws.requireSessionReauth(w, r, ident, password, code, "manage webhooks") {
			return
		}
		secret := publicapi.GenerateSecret()
		var found *database.PublicWebhook
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for i := range st.Webhooks {
				if st.Webhooks[i].ID == id {
					if webhookLoopbackForbidden(ident, st.Webhooks[i]) {
						return errWebhookLoopbackForbidden
					}
					st.Webhooks[i].Secret = secret
					st.Webhooks[i].UpdatedAt = now
					cp := st.Webhooks[i]
					found = &cp
				}
			}
			return nil
		})
		if err == errWebhookLoopbackForbidden {
			pubErr(w, http.StatusForbidden, "insufficient_scope", err.Error())
			return
		}
		if err != nil {
			// The new secret was not stored; it is not shown.
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if found == nil {
			pubErr(w, http.StatusNotFound, "not_found", "webhook not found")
			return
		}
		// Shown exactly once, like creation.
		pubOK(w, http.StatusOK, map[string]any{
			"webhook": webhookView(*found), "secret": secret,
			"note": "shown once; store it now"})
		return
	}
	if len(parts) == 3 && parts[2] == "test" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		st := ws.db.LoadPublicAPIState()
		for _, wh := range st.Webhooks {
			if wh.ID == id {
				if webhookLoopbackForbidden(ident, wh) {
					pubErr(w, http.StatusForbidden, "insufficient_scope",
						errWebhookLoopbackForbidden.Error())
					return
				}
				if !wh.Enabled {
					pubErr(w, http.StatusBadRequest, "invalid_request",
						"webhook is disabled; enable it before testing")
					return
				}
				// Round 19: bounded concurrency for test pings —
				// each holds its handler for up to the 12s attempt
				// cap, so unbounded parallel tests could pin every
				// handler goroutine on a dead receiver.
				select {
				case webhookTestSem <- struct{}{}:
				default:
					pubErr(w, http.StatusTooManyRequests, "rate_limited",
						"too many webhook tests in flight; retry shortly")
					return
				}
				delivery := ws.deliverWebhook(wh, "ping", map[string]any{
					"message": "RMD PANEL webhook test", "at": now,
				})
				<-webhookTestSem
				pubOK(w, http.StatusOK, map[string]any{"delivery": delivery})
				return
			}
		}
		pubErr(w, http.StatusNotFound, "not_found", "webhook not found")
		return
	}
	if len(parts) == 3 && parts[2] == "deliveries" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		st := ws.db.LoadPublicAPIState()
		// Round 78: a loopback webhook's deliveries are
		// admin-only, like every other touch of it.
		for _, wh := range st.Webhooks {
			if wh.ID == id && webhookLoopbackForbidden(ident, wh) {
				pubErr(w, http.StatusForbidden, "insufficient_scope",
					errWebhookLoopbackForbidden.Error())
				return
			}
		}
		items := []database.PublicWebhookDelivery{}
		for i := len(st.Deliveries) - 1; i >= 0; i-- {
			if st.Deliveries[i].WebhookID == id {
				items = append(items, st.Deliveries[i])
			}
		}
		pubOK(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		st := ws.db.LoadPublicAPIState()
		for _, wh := range st.Webhooks {
			if wh.ID == id {
				pubOK(w, http.StatusOK, webhookViewFor(ident, wh))
				return
			}
		}
		pubErr(w, http.StatusNotFound, "not_found", "webhook not found")
	case http.MethodPatch, http.MethodPut:
		var in struct {
			Name            *string   `json:"name"`
			URL             *string   `json:"url"`
			Events          *[]string `json:"events"`
			Secret          *string   `json:"secret"`
			Enabled         *bool     `json:"enabled"`
			CurrentPassword string    `json:"current_password"`
			Code            string    `json:"code"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		if in.URL != nil {
			if err := webhookURLAllowed(*in.URL); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			if webhookLoopbackURL(*in.URL) && !identIsAdmin(ident) {
				pubErr(w, http.StatusForbidden, "insufficient_scope",
					"loopback webhook URLs require an admin identity")
				return
			}
		}
		if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" &&
			len(strings.TrimSpace(*in.Secret)) < 16 {
			pubErr(w, http.StatusBadRequest, "invalid_request",
				"secret must be at least 16 characters")
			return
		}
		var events []string
		if in.Events != nil {
			var err error
			events, err = normalizeWebhookEvents(*in.Events)
			if err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
		}
		if !ws.requireSessionReauth(w, r, ident, in.CurrentPassword, in.Code, "manage webhooks") {
			return
		}
		var found *database.PublicWebhook
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for i := range st.Webhooks {
				if st.Webhooks[i].ID != id {
					continue
				}
				// Round 59: any edit of a loopback webhook
				// (enable, events, secret, even moving it off
				// loopback) is admin-only, with or without a
				// URL field in the patch.
				if webhookLoopbackForbidden(ident, st.Webhooks[i]) {
					return errWebhookLoopbackForbidden
				}
				if in.Name != nil {
					st.Webhooks[i].Name = strings.TrimSpace(*in.Name)
				}
				if in.URL != nil {
					st.Webhooks[i].URL = strings.TrimSpace(*in.URL)
				}
				if in.Events != nil {
					st.Webhooks[i].Events = events
				}
				if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
					st.Webhooks[i].Secret = strings.TrimSpace(*in.Secret)
				}
				if in.Enabled != nil {
					st.Webhooks[i].Enabled = *in.Enabled
				}
				st.Webhooks[i].UpdatedAt = now
				cp := st.Webhooks[i]
				found = &cp
			}
			return nil
		})
		if err == errWebhookLoopbackForbidden {
			pubErr(w, http.StatusForbidden, "insufficient_scope", err.Error())
			return
		}
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if found == nil {
			pubErr(w, http.StatusNotFound, "not_found", "webhook not found")
			return
		}
		pubOK(w, http.StatusOK, webhookView(*found))
	case http.MethodDelete:
		password, code := parseReauthBody(w, r)
		if !ws.requireSessionReauth(w, r, ident, password, code, "manage webhooks") {
			return
		}
		var found bool
		err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			for _, wh := range st.Webhooks {
				if wh.ID == id && webhookLoopbackForbidden(ident, wh) {
					return errWebhookLoopbackForbidden
				}
			}
			out := st.Webhooks[:0]
			for _, wh := range st.Webhooks {
				if wh.ID == id {
					found = true
					continue
				}
				out = append(out, wh)
			}
			st.Webhooks = out
			return nil
		})
		if err == errWebhookLoopbackForbidden {
			pubErr(w, http.StatusForbidden, "insufficient_scope", err.Error())
			return
		}
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if !found {
			pubErr(w, http.StatusNotFound, "not_found", "webhook not found")
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	default:
		methodNotAllowed(w, "GET, HEAD, PATCH, PUT, DELETE")
	}
}

func normalizeWebhookEvents(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("events must be a non-empty list")
	}
	seen := map[string]bool{}
	out := []string{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "*" {
			return append([]string{}, PublicWebhookEvents...), nil
		}
		if !validWebhookEvent(e) {
			return nil, fmt.Errorf("unknown event %q (valid: %s)", e, strings.Join(PublicWebhookEvents, ", "))
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, nil
}

// --- delivery engine ----------------------------------------------------------

// webhookRetryDelays is the backoff before each attempt (test
// seam): 5 attempts, host parity 60/300/1800/7200 between them.
var webhookRetryDelays = []time.Duration{0, 60 * time.Second, 300 * time.Second, 1800 * time.Second, 7200 * time.Second}

// webhookSupersetData returns the host+server superset payload:
// flat fields stay for compatibility, the nested resource object
// (client/order/ticket/reseller/wallet/node) is added, plus host
// field aliases. Secrets are never added.
func webhookSupersetData(event string, data map[string]any) map[string]any {
	out := make(map[string]any, len(data)+4)
	for k, v := range data {
		out[k] = v
	}
	alias := func(dst, src string) {
		if _, ok := out[dst]; !ok {
			if v, ok := out[src]; ok {
				out[dst] = v
			}
		}
	}
	alias("price", "price_toman")
	alias("list_price", "list_price_toman")
	alias("payment_method", "pay_method")
	alias("wallet_amount", "wallet_used_toman")
	alias("discount_amount", "discount_toman")
	if price, ok := out["price"].(int64); ok {
		if wallet, ok := out["wallet_amount"].(int64); ok {
			if _, exists := out["external_amount"]; !exists {
				out["external_amount"] = price - wallet
			}
		}
	}
	nested := func(key string) {
		if _, ok := out[key]; ok {
			return
		}
		inner := make(map[string]any, len(out))
		for k, v := range out {
			inner[k] = v
		}
		out[key] = inner
	}
	if _, ok := out["client_id"]; ok {
		nested("client")
	}
	if _, ok := out["order_id"]; ok {
		nested("order")
	}
	if _, ok := out["ticket_id"]; ok {
		nested("ticket")
	}
	if _, ok := out["reseller_id"]; ok {
		nested("reseller")
	}
	switch {
	case strings.HasPrefix(event, "client."):
		nested("client")
	case strings.HasPrefix(event, "order."):
		nested("order")
	case strings.HasPrefix(event, "ticket."):
		nested("ticket")
	case strings.HasPrefix(event, "reseller."):
		nested("reseller")
	case strings.HasPrefix(event, "wallet."):
		nested("wallet")
	case strings.HasPrefix(event, "node."):
		nested("node")
		nested("gateway")
	}
	return out
}

// webhookHTTPDo is the outbound seam (tests stand in a receiver).
var webhookHTTPDo = func(ctx context.Context, req *http.Request) (*http.Response, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// Public HTTPS receivers dial pinned to a validated global IP
	// (same SSRF/rebinding guard as the payment gateways); loopback
	// HTTP receivers are the operator's own box by definition.
	if req.URL.Scheme == "https" {
		transport, err := pinnedTransport(ctx, req.URL.Hostname())
		if err != nil {
			return nil, err
		}
		client.Transport = transport
	}
	return client.Do(req.WithContext(ctx))
}

func signWebhook(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return "t=" + strconv.FormatInt(ts, 10) + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// emitPublicEvent queues an event to every enabled subscribed
// webhook. The event is persisted to the durable outbox first and
// delivered by the capped worker: a restart or a long receiver
// outage no longer loses it, and a burst of events cannot spawn
// unbounded goroutines. Async and panic-safe.
func (ws *WebServer) emitPublicEvent(event string, data map[string]any) {
	ws.emitPublicEvents([]pendingPublicEvent{{event: event, data: data}})
}

// emitPublicEvents is emitPublicEvent for a burst (round 15): the
// subscriptions are read once and every entry lands in ONE
// outbox-record write. The old per-event emit rewrote the whole
// queue per event, so flushing a bulk charge's queued
// wallet.charged events was O(n^2) bytes under publicAPIMu.
// Callers must emit after their money/state commit and outside
// paygMu (creditResellerWallet and saveState both do).
func (ws *WebServer) emitPublicEvents(events []pendingPublicEvent) {
	if ws == nil || ws.db == nil || len(events) == 0 {
		return
	}
	defer func() { _ = recover() }()
	webhooks, err := ws.db.LoadPublicWebhooks()
	if err != nil {
		log.Printf("[WEBHOOK] %d event(s) dropped: subscriptions unreadable: %v", len(events), err)
		return
	}
	now := time.Now().Unix()
	var entries []database.PublicWebhookOutbox
	for _, ev := range events {
		for _, wh := range webhooks {
			if !wh.Enabled {
				continue
			}
			subscribed := false
			for _, e := range wh.Events {
				if e == ev.event {
					subscribed = true
				}
			}
			if !subscribed {
				continue
			}
			deliveryID := sbRandomHex(8)
			payload := map[string]any{
				"id": deliveryID, "event": ev.event, "created_at": now, "data": webhookSupersetData(ev.event, ev.data),
			}
			body, _ := json.Marshal(payload)
			entries = append(entries, database.PublicWebhookOutbox{
				ID: deliveryID, WebhookID: wh.ID, Event: ev.event,
				Body: string(body), NextAt: now, CreatedAt: now,
			})
		}
	}
	if len(entries) == 0 {
		return
	}
	if err := ws.db.AppendPublicWebhookOutbox(entries); err != nil {
		log.Printf("[WEBHOOK] %d event(s) outbox persist failed: %v", len(events), err)
		return
	}
	ws.kickWebhookWorker()
}

// kickWebhookWorker starts the single outbox worker if needed and
// wakes it.
func (ws *WebServer) kickWebhookWorker() {
	ws.webhookWorkerMu.Lock()
	if ws.webhookWake == nil {
		ws.webhookWake = make(chan struct{}, 1)
	}
	if !ws.webhookWorkerRun {
		ws.webhookWorkerRun = true
		go ws.webhookOutboxLoop()
	}
	wake := ws.webhookWake
	ws.webhookWorkerMu.Unlock()
	select {
	case wake <- struct{}{}:
	default:
	}
}

// webhookOutboxLoop drains due outbox entries with at most 4
// concurrent deliveries, retrying with backoff until the attempt
// budget (webhookRetryDelays) is exhausted. It exits after a quiet
// minute; the next emit restarts it. Entries survive restarts in
// the stored state and are picked up on the next emit/kick.
func (ws *WebServer) webhookOutboxLoop() {
	defer func() {
		_ = recover()
		ws.webhookWorkerMu.Lock()
		ws.webhookWorkerRun = false
		ws.webhookWorkerMu.Unlock()
	}()
	sem := make(chan struct{}, 4)
	for {
		worked := ws.drainWebhookOutbox(sem)
		// Round 19: sleep until the next entry is actually due,
		// not a flat minute. The old loop drained once, found
		// the just-rescheduled retry not yet due on its immediate
		// second pass, and slept a full minute (then exited) —
		// a short backoff retry effectively waited 60s+ and the
		// worker could exit with due entries still queued.
		wait, pending := ws.webhookOutboxWait()
		if worked && wait > 2*time.Second {
			wait = 2 * time.Second
		}
		ws.webhookWorkerMu.Lock()
		wake := ws.webhookWake
		ws.webhookWorkerMu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
			if !worked && !pending {
				return
			}
		}
	}
}

// webhookOutboxWait reports whether entries remain queued and
// how long until the earliest one is due (clamped so a due-but-
// unclaimable entry retries soon without spinning, and a far
// backoff still re-checks within the minute).
func (ws *WebServer) webhookOutboxWait() (time.Duration, bool) {
	st, err := ws.db.LoadPublicAPIStateErr()
	if err != nil || len(st.Outbox) == 0 {
		return time.Minute, false
	}
	now := time.Now().Unix()
	wait := time.Minute
	for _, entry := range st.Outbox {
		d := time.Duration(entry.NextAt-now) * time.Second
		if d < wait {
			wait = d
		}
	}
	if wait < 500*time.Millisecond {
		wait = 500 * time.Millisecond
	}
	if wait > time.Minute {
		wait = time.Minute
	}
	return wait, true
}

func (ws *WebServer) drainWebhookOutbox(sem chan struct{}) bool {
	st, err := ws.db.LoadPublicAPIStateErr()
	if err != nil || len(st.Outbox) == 0 {
		return false
	}
	now := time.Now().Unix()
	byID := map[string]database.PublicWebhook{}
	for _, wh := range st.Webhooks {
		byID[wh.ID] = wh
	}
	worked := false
	for _, entry := range st.Outbox {
		if entry.NextAt > now {
			continue
		}
		wh, ok := byID[entry.WebhookID]
		if !ok || !wh.Enabled {
			// Webhook deleted/disabled: drop the queued delivery.
			ws.finishOutboxEntry(entry, database.PublicWebhookDelivery{
				ID: entry.ID, WebhookID: entry.WebhookID, Event: entry.Event,
				CreatedAt: entry.CreatedAt, Attempts: entry.Attempts,
				Error: "webhook deleted or disabled",
			}, true)
			worked = true
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			return worked
		}
		// Claim with a lease before launching: the next drain pass
		// must not launch the same entry again while this attempt
		// is still in flight.
		claimed := false
		_ = ws.db.MutatePublicWebhookQueue(func(st *database.PublicAPIState) error {
			for i := range st.Outbox {
				if st.Outbox[i].ID == entry.ID && st.Outbox[i].NextAt <= now {
					st.Outbox[i].NextAt = now + 60
					claimed = true
				}
			}
			return nil
		})
		if !claimed {
			<-sem
			continue
		}
		worked = true
		go func(entry database.PublicWebhookOutbox, wh database.PublicWebhook) {
			defer func() { <-sem; _ = recover() }()
			ws.attemptOutboxEntry(entry, wh)
		}(entry, wh)
	}
	return worked
}

// attemptOutboxEntry makes one delivery attempt and persists the
// outcome: success/exhaustion removes the entry and records the
// delivery; a retryable failure reschedules it with backoff.
func (ws *WebServer) attemptOutboxEntry(entry database.PublicWebhookOutbox, wh database.PublicWebhook) {
	start := time.Now()
	delivery := database.PublicWebhookDelivery{
		ID: entry.ID, WebhookID: wh.ID, Event: entry.Event,
		CreatedAt: entry.CreatedAt, Attempts: entry.Attempts + 1,
	}
	status, errText, retryable := ws.webhookAttempt(wh, entry.Event, entry.ID, []byte(entry.Body))
	delivery.StatusCode = status
	delivery.Error = errText
	delivery.Success = status >= 200 && status < 300
	delivery.DurationMS = time.Since(start).Milliseconds()
	if delivery.Success || !retryable || delivery.Attempts >= len(webhookRetryDelays) {
		ws.finishOutboxEntry(entry, delivery, true)
		return
	}
	delay := webhookRetryDelays[delivery.Attempts]
	_ = ws.db.MutatePublicWebhookQueue(func(st *database.PublicAPIState) error {
		for i := range st.Outbox {
			if st.Outbox[i].ID == entry.ID {
				st.Outbox[i].Attempts = delivery.Attempts
				st.Outbox[i].NextAt = time.Now().Add(delay).Unix()
			}
		}
		return nil
	})
	ws.kickWebhookWorker()
}

func (ws *WebServer) finishOutboxEntry(entry database.PublicWebhookOutbox, delivery database.PublicWebhookDelivery, record bool) {
	_ = ws.db.MutatePublicWebhookQueue(func(st *database.PublicAPIState) error {
		out := st.Outbox[:0]
		for _, e := range st.Outbox {
			if e.ID != entry.ID {
				out = append(out, e)
			}
		}
		st.Outbox = out
		if record {
			st.Deliveries = append(st.Deliveries, delivery)
		}
		return nil
	})
}

// webhookAttempt performs one signed POST. Every non-2xx is
// retryable up to the attempt budget (host parity, 4xx included);
// only a disabled/deleted webhook or unreadable secret stops.
func (ws *WebServer) webhookAttempt(wh database.PublicWebhook, event, deliveryID string, body []byte) (int, string, bool) {
	// Round 62: re-validate the STORED url at delivery.
	// Create/update validate, but a legacy/restored record
	// could hold http://192.168.x.x (or an obfuscated
	// loopback like http://2130706433) and the http lane
	// below dials unpinned -- a stored-record SSRF into
	// LAN/localhost services, triggerable by a scoped
	// webhooks:write key via test/enable. Non-retryable:
	// the record must be fixed, not retried.
	if err := webhookURLAllowed(wh.URL); err != nil {
		return 0, err.Error(), false
	}
	ts := time.Now().Unix()
	req, err := http.NewRequest(http.MethodPost, wh.URL, bytes.NewReader(body))
	if err != nil {
		return 0, "invalid URL", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "RMD-PANEL-Webhook/1.0")
	req.Header.Set("X-RMD-Event", event)
	req.Header.Set("X-RMD-Delivery", deliveryID)
	req.Header.Set("X-RMD-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-RMD-Signature", signWebhook(wh.Secret, ts, body))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	resp, err := webhookHTTPDo(ctx, req)
	cancel()
	if err != nil {
		return 0, redactWebhookError(wh, err.Error()), true
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, "", false
	}
	return resp.StatusCode, fmt.Sprintf("receiver answered HTTP %d", resp.StatusCode), true
}

// webhookTestSem bounds concurrent synchronous test pings.
var webhookTestSem = make(chan struct{}, 4)

// deliverWebhook performs ONE signed test attempt and records
// the outcome (round 19). It used to run the full retry chain
// inline — 0+60+300+1800+7200s of sleeps — holding the test
// handler for 2h36m on a dead receiver. Real events still retry
// with that backoff, asynchronously through the durable outbox;
// a test ping answers with its single attempt's result (12s cap
// inside webhookAttempt) so the operator sees the failure now.
func (ws *WebServer) deliverWebhook(wh database.PublicWebhook, event string, data map[string]any) database.PublicWebhookDelivery {
	deliveryID := sbRandomHex(8)
	payload := map[string]any{
		"id": deliveryID, "event": event, "created_at": time.Now().Unix(), "data": webhookSupersetData(event, data),
	}
	body, _ := json.Marshal(payload)
	start := time.Now()
	delivery := database.PublicWebhookDelivery{
		ID: deliveryID, WebhookID: wh.ID, Event: event, CreatedAt: start.Unix(),
		Attempts: 1,
	}
	status, errText, _ := ws.webhookAttempt(wh, event, deliveryID, body)
	delivery.StatusCode = status
	delivery.Error = errText
	delivery.Success = status >= 200 && status < 300
	if delivery.Success {
		delivery.Error = ""
	}
	delivery.DurationMS = time.Since(start).Milliseconds()
	if ws.db != nil {
		if err := ws.db.MutatePublicWebhookQueue(func(st *database.PublicAPIState) error {
			st.Deliveries = append(st.Deliveries, delivery)
			return nil
		}); err != nil {
			// Never swallow a lost delivery record.
			log.Printf("[WEBHOOK] delivery %s (%s) record failed: %v", delivery.ID, event, err)
			delivery.Success = false
			if delivery.Error != "" {
				delivery.Error += "; "
			}
			delivery.Error += "delivery record could not be stored: " + err.Error()
		}
	}
	return delivery
}

// --- node online/offline transitions -------------------------------------------

// sweepNodeOffline emits node.offline once per gateway that was
// online at the last sweep and has since gone stale. State is
// in-memory: a panel restart re-baselines without replaying events.
func (ws *WebServer) sweepNodeOffline(now int64) {
	if ws == nil || ws.db == nil {
		return
	}
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return
	}
	ws.nodeStateMu.Lock()
	if ws.nodeOnlineState == nil {
		ws.nodeOnlineState = map[string]bool{}
	}
	var wentOffline []database.Gateway
	seen := make(map[string]bool, len(gateways))
	for _, g := range gateways {
		seen[g.ID] = true
		online := g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
			g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds &&
			g.LastReportedStatus == "serving"
		if ws.nodeOnlineState[g.ID] && !online && g.LastHeartbeatAt > 0 {
			wentOffline = append(wentOffline, g)
		}
		ws.nodeOnlineState[g.ID] = online
	}
	// Deleted gateways leave the state map (it grew forever).
	for id := range ws.nodeOnlineState {
		if !seen[id] {
			delete(ws.nodeOnlineState, id)
		}
	}
	ws.nodeStateMu.Unlock()
	for _, g := range wentOffline {
		ws.emitPublicEvent("node.offline", map[string]any{
			"gateway_id": g.ID, "name": g.Name, "owner_reseller_id": g.OwnerResellerID,
			"last_heartbeat_at": g.LastHeartbeatAt,
		})
	}
}

// startNodeOfflineWatcher begins the 60s offline sweep on the first
// real node heartbeat (never in a panel with no nodes).
func (ws *WebServer) startNodeOfflineWatcher() {
	ws.nodeWatchOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							log.Printf("[Node] offline sweep panic recovered: %v", rec)
						}
					}()
					ws.sweepNodeOffline(time.Now().Unix())
				}()
			}
		}()
	})
}

var errWebhookLimit = &pubError{"webhook limit reached"}

// errWebhookLoopbackForbidden: round 59 — a scoped
// webhooks:write key must not operate on an admin's loopback
// webhook at all (test, enable/edit, rotate-secret, delete);
// creating one was already admin-only, but those paths let the
// scoped key enable/test/re-key the admin's localhost receiver.
var errWebhookLoopbackForbidden = &pubError{"loopback webhooks require an admin identity"}
