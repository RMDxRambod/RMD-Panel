package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/publicapi"
	"whiteprivatedns/internal/service"
	"whiteprivatedns/internal/version"
)

type API struct {
	db          *database.DB
	clients     *service.ClientService
	stats       *service.StatsService
	cache       *cache.Cache
	matcher     *matcher.Matcher
	upstreams   *upstream.UpstreamPool
	settings    *database.ServerSettings
	tlsSettings *database.TLSSettings
	sessions    *service.SessionManager

	// sensitiveReauthGate is injected by the web server (this
	// package cannot import it) so credential rotation here faces
	// exactly the dashboard's gate (round 13): the caller's OWN
	// current password unconditionally, plus that same admin's
	// TOTP when enrolled, with guessing rate-limited/locked. The
	// old TOTP-only predicate let a hijacked session rotate the
	// master key with nothing when 2FA was off, checked the
	// primary admin's secret even for an additional admin's
	// session, and had no guessing limit. nil (a harness that
	// never wired it) fails CLOSED: rotation is refused rather
	// than silently unguarded.
	sensitiveReauthGate func(w http.ResponseWriter, r *http.Request, password, code string) bool

	// subscriptionBaseFn is injected by the web server for the sales-bot
	// contract endpoints.
	subscriptionBaseFn func() string

	// gatewayBump / gatewayBumpAll are injected by the web server
	// (this package cannot import it) so a client/policy mutation
	// through the public API re-pulls the owning external gateway's
	// config exactly like a dashboard mutation does. Without them
	// the node kept serving the pre-mutation snapshot until some
	// unrelated dashboard change bumped it. nil in harnesses: no
	// external gateway exists there.
	gatewayBump    func(nodeID string) error
	gatewayBumpAll func() error
	// clientBillingSettler is injected by the web server (round
	// 12) so a public-API toggle/edit/renew settles the owning
	// reseller's PAYG billing before the state change, exactly
	// like the dashboard. nil in harnesses: no PAYG there.
	clientBillingSettler func(clientID string) error
	// gatewayFlushAll advances every external gateway's
	// cache-flush sequence (panel-local flush alone never reached
	// the nodes' own caches).
	gatewayFlushAll func() error
}

// SetCacheFlushHook attaches the external-gateway cache flusher.
func (a *API) SetCacheFlushHook(fn func() error) { a.gatewayFlushAll = fn }

// SetClientBillingSettler attaches the PAYG settler run before a
// client toggle/edit/renew; its error blocks the mutation.
func (a *API) SetClientBillingSettler(fn func(clientID string) error) {
	a.clientBillingSettler = fn
}

func (a *API) settleClientBilling(clientID string) error {
	if a.clientBillingSettler == nil {
		return nil
	}
	return a.clientBillingSettler(clientID)
}

// deleteClientAtomic deletes a client and ends its PAYG segment
// in one transaction (round 12), then refreshes the service index
// and fires the lifecycle hook the service delete used to fire.
func (a *API) deleteClientAtomic(id string, before *database.Client) error {
	// Round 16: fold usage into the owning manual panel's
	// accumulator before the counter disappears.
	if err := a.settleClientBilling(id); err != nil {
		return err
	}
	if err := a.db.DeleteClientsAndEndBilling([]string{id}, time.Now().Unix(), true); err != nil {
		return err
	}
	if a.clients != nil {
		a.clients.Reload()
	}
	if service.ClientEventHook != nil && before != nil {
		service.ClientEventHook("client.deleted", before, 0)
	}
	return nil
}

func (a *API) flushGatewayCaches() error {
	if a.gatewayFlushAll == nil {
		return nil
	}
	return a.gatewayFlushAll()
}

// SetGatewayBumpers attaches the external-gateway config bumpers:
// bumpNode for the gateway owning one logical node, bumpAll for
// policy changes that reach every gateway.
func (a *API) SetGatewayBumpers(bumpNode func(nodeID string) error, bumpAll func() error) {
	a.gatewayBump = bumpNode
	a.gatewayBumpAll = bumpAll
}

// bumpNode reports whether the owning gateway was told to re-pull.
// A bump failure is an error the caller must surface (500): the
// mutation is stored, but claiming full success would hide that
// the node still serves the old config.
func (a *API) bumpNode(nodeID string) error {
	if a.gatewayBump == nil {
		return nil
	}
	return a.gatewayBump(nodeID)
}

func (a *API) bumpAllGateways() error {
	if a.gatewayBumpAll == nil {
		return nil
	}
	return a.gatewayBumpAll()
}

// bumpClientNode bumps the gateway owning a client that still
// exists (read after the mutation).
func (a *API) bumpClientNode(clientID string) error {
	client, err := a.clients.GetClient(clientID)
	if err != nil {
		return err
	}
	return a.bumpNode(client.NodeID)
}

// SetSubscriptionBaseProvider attaches the public subscription origin.
func (a *API) SetSubscriptionBaseProvider(fn func() string) {
	a.subscriptionBaseFn = fn
}

// SetSensitiveReauthGate attaches the dashboard's sensitive-action
// reauth (own current password + own TOTP, rate-limited) for
// credential-changing POSTs. The dashboard enforces it on
// /api/settings/regenerate-api-key; the v1 route does the same
// work and must not become the unguarded copy of it.
func (a *API) SetSensitiveReauthGate(g func(w http.ResponseWriter, r *http.Request, password, code string) bool) {
	a.sensitiveReauthGate = g
}

// writeClientErr is httpx.WriteClientError plus the round-13
// validity-days sentinel as a clear 400 (httpx cannot know the
// new sentinel; a huge Days is the caller's typo, not a 500).
func writeClientErr(w http.ResponseWriter, err error) {
	if errors.Is(err, service.ErrInvalidValidityDays) {
		httpx.WriteJSONErrorFor(w, http.StatusBadRequest, err)
		return
	}
	httpx.WriteClientError(w, err)
}

// apiCallerContextKey carries the authenticated caller identity
// (master / scoped key id / session:<username>) for idempotency
// namespacing: one caller must never replay another's response.
type apiCallerContextKey struct{}

func requestCallerID(r *http.Request) string {
	if r == nil {
		return ""
	}
	id, _ := r.Context().Value(apiCallerContextKey{}).(string)
	return id
}

// idempotentClientCreate honours the documented Idempotency-Key
// on POST /clients (round 13) through the same runner the wallet
// operations use: replay of the first response, 409 on a
// different payload, pending reservation before the create.
func (a *API) idempotentClientCreate(w http.ResponseWriter, r *http.Request, run func(http.ResponseWriter)) {
	service.RunPublicIdempotent(a.db, w, r, requestCallerID(r),
		func(w http.ResponseWriter, status int, code, message string) {
			writeAPIError(w, r, status, code, message)
		}, run)
}

func NewAPI(
	db *database.DB,
	clients *service.ClientService,
	stats *service.StatsService,
	cache *cache.Cache,
	matcher *matcher.Matcher,
	upstreams *upstream.UpstreamPool,
	settings *database.ServerSettings,
	tlsSettings *database.TLSSettings,
	sessions *service.SessionManager,
) *API {
	return &API{
		db:          db,
		clients:     clients,
		stats:       stats,
		cache:       cache,
		matcher:     matcher,
		upstreams:   upstreams,
		settings:    settings,
		tlsSettings: tlsSettings,
		sessions:    sessions,
	}
}

// SecurityMiddleware validates APIBind access & API-Key authentication.
// The envelope opt-in wraps the WHOLE middleware (1.0.37) so auth,
// bind, role and rate-limit failures envelop exactly like handler
// answers; without the opt-in nothing changes.
func (a *API) SecurityMiddleware(next http.HandlerFunc) http.HandlerFunc {
	inner := a.securityMiddleware(next)
	return func(w http.ResponseWriter, r *http.Request) {
		serveMaybeEnveloped(w, r, inner)
	}
}

func (a *API) securityMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, Idempotency-Key, X-RMD-Envelope")
		w.Header().Set("Access-Control-Expose-Headers", "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		// 1. Enforce APIBind Security Gate. The gate is decided by the immediate
		// peer, deliberately not by netutil.ClientIP: a forwarding header must
		// never be able to carry a request past a listener the operator bound to
		// localhost. Comparing strings missed 127.0.0.53 and the
		// ::ffff:127.0.0.1 form a dual-stack listener reports, so parse instead.
		peerIP := netutil.PeerIP(r)
		isLoopback := false
		if ip := net.ParseIP(peerIP); ip != nil {
			isLoopback = ip.IsLoopback()
		}

		if a.settings.GetAPIBind() != "0.0.0.0" && !isLoopback {
			// Reject external calls if bound only to localhost
			httpx.WriteJSONError(w, http.StatusForbidden, "REST API is strictly bound to localhost (127.0.0.1). Enable Public API in Settings to allow external access.")
			return
		}

		// 2. Validate Authentication (X-API-Key, Bearer Token, or live dashboard session)
		apiKey := r.Header.Get("X-API-Key")
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			apiKey = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}

		// One read of the master key, not two: the emptiness test and the comparison
		// used to be separate field reads, so a rotation landing between them meant
		// the request was compared against a key different from the one that had just
		// been found non-empty.
		// The legacy master key keeps the implicit admin scope; scoped
		// keys (rmd_live_…) are checked against their scopes and their
		// own rate budget (1.0.36 public API).
		var authorized bool
		rateID, rateLimit := "", 0
		if master := a.settings.GetAPIKey(); apiKey != "" && master != "" {
			if subtle.ConstantTimeCompare([]byte(apiKey), []byte(master)) == 1 {
				authorized = true
				rateID, rateLimit = "master", publicapi.MasterRatePerMin
			}
		}
		if !authorized && apiKey != "" && a.db != nil {
			if key := a.db.FindPublicAPIKeyByHash(publicapi.HashKey(apiKey)); key != nil {
				if !publicapi.Allowed(key.Scopes, r.Method, r.URL.Path) {
					writeAPIError(w, r, http.StatusForbidden, "insufficient_scope",
						"This API key does not have the "+publicapi.RequiredScope(r.Method, r.URL.Path)+" scope")
					return
				}
				authorized = true
				rateID, rateLimit = key.ID, publicapi.KeyRateLimit(key.RateUnlimited, key.RatePerMin)
				r = r.WithContext(context.WithValue(r.Context(), apiKeyIDContextKey{}, key.ID))
				r = r.WithContext(context.WithValue(r.Context(), apiScopesContextKey{}, key.Scopes))
				// last_used_at is best-effort and throttled to once a
				// minute per key so reads do not rewrite the record.
				a.db.NotePublicAPIKeyUsed(key.ID)
			}
		}
		if !authorized && a.sessions != nil {
			if id, isSession := a.sessions.Identity(apiKey); isSession {
				if !apiRoleAllowed(id.Role, r.Method, r.URL.Path) {
					httpx.WriteJSONError(w, http.StatusForbidden,
						"Your panel role ("+id.Role+") cannot perform this action")
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), apiRoleContextKey{}, id.Role))
				// Sessions draw from a rate budget too: a hijacked
				// or runaway session must not be unlimited while
				// keys are capped.
				rateID, rateLimit = "session:"+id.Username, publicapi.MasterRatePerMin
				authorized = true
			}
		}
		if !authorized {
			if !publicapi.NoteAuthFailure(peerIP) {
				w.Header().Set("Retry-After", "60")
				writeAPIError(w, r, http.StatusTooManyRequests, "rate_limited", "Too many failed authentication attempts")
				return
			}
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Unauthorized: Invalid or missing API Key")
			return
		}
		if rateID != "" {
			r = r.WithContext(context.WithValue(r.Context(), apiCallerContextKey{}, rateID))
			ok, limit, remaining, reset := publicapi.Shared.Allow(rateID, rateLimit)
			publicapi.SetRateHeaders(w, limit, remaining, reset)
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(reset).Seconds()))))
				writeAPIError(w, r, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded for this API key")
				return
			}
		}

		next(w, r)
	}
}

// BindGate applies the APIBind exposure rule to the routes that carry no
// key: build metadata and the docs page. When the REST API is bound to
// localhost, an external caller gets the same 403 every authenticated route
// gives — the endpoint map and the build version are part of the API surface
// and do not leak past a localhost bind either. Without this gate the docs
// page (and only it) answered remote browsers on an install whose operator
// believed the whole REST surface was loopback-only.
func (a *API) BindGate(next http.HandlerFunc) http.HandlerFunc {
	inner := func(w http.ResponseWriter, r *http.Request) {
		peerIP := netutil.PeerIP(r)
		isLoopback := false
		if ip := net.ParseIP(peerIP); ip != nil {
			isLoopback = ip.IsLoopback()
		}
		if a.settings.GetAPIBind() != "0.0.0.0" && !isLoopback {
			httpx.WriteJSONError(w, http.StatusForbidden, "REST API is strictly bound to localhost (127.0.0.1). Enable Public API in Settings to allow external access.")
			return
		}
		next(w, r)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		serveMaybeEnveloped(w, r, inner)
	}
}

// RegisterRoutes attaches all /api/v1/ endpoints to the HTTP mux. Every
// authenticated route carries the v1 deprecation markers (v2 is the
// successor contract; the versioned transition keeps v1 working — with the
// same security fixes — until its sunset).
func (a *API) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/version", a.DeprecateV1(a.BindGate(a.handleVersion)))
	mux.HandleFunc("/api/v1/status", a.DeprecateV1(a.SecurityMiddleware(a.handleStatus)))
	mux.HandleFunc("/api/v1/clients", a.DeprecateV1(a.SecurityMiddleware(a.handleClients)))
	mux.HandleFunc("/api/v1/clients/", a.DeprecateV1(a.SecurityMiddleware(a.handleClientAction)))
	mux.HandleFunc("/api/v1/policies", a.DeprecateV1(a.SecurityMiddleware(a.handlePolicies)))
	mux.HandleFunc("/api/v1/sales-bot/status", a.SecurityMiddleware(a.handleV1SalesBotStatus))
	mux.HandleFunc("/api/v1/sales-bot/plans", a.SecurityMiddleware(a.handleV1SalesBotPlans))
	mux.HandleFunc("/api/v1/sales-bot/clients", a.SecurityMiddleware(a.handleV1SalesBotClients))
	mux.HandleFunc("/api/v1/cache/flush", a.DeprecateV1(a.SecurityMiddleware(a.handleFlushCache)))
	mux.HandleFunc("/api/v1/api-key", a.DeprecateV1(a.SecurityMiddleware(a.handleAPIKey)))
	mux.HandleFunc("/api/v1/docs", a.DeprecateV1(a.BindGate(a.handleDocs)))
	// /api/server/restart is a dashboard route owned by the web mux
	// (session auth); registering it here too panicked the mux and
	// the API-key gate rejected dashboard sessions.
	mux.HandleFunc("/api/v1/stats", a.DeprecateV1(a.SecurityMiddleware(a.handleStats)))
	mux.HandleFunc("/api/v1/stream/ws", a.DeprecateV1(a.SecurityMiddleware(a.handleStreamWS)))

	// v2: the successor contract (RFC 9457 errors, cursor pagination,
	// symmetric DTOs, strict decoding).
	a.RegisterRoutesV2(mux)
}

// handleVersion is intentionally unauthenticated: build metadata is not sensitive.
//
// GET and HEAD only, like every other read-only endpoint here. This one and handleStatus
// were the two the method-guard pass missed, and both answered a PUT or a DELETE with 200
// and a body — a caller using the wrong verb was told it had worked.
func (a *API) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(version.Get())
}

func (a *API) handleStatus(w http.ResponseWriter, r *http.Request) {
	// SecurityMiddleware has already answered OPTIONS by the time this runs, so this is
	// only ever a real request with a verb this endpoint has no meaning for.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	stats := a.stats.GetLiveStats()
	publicIP, apiBind := a.settings.Endpoint()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    "healthy",
		"healthy":   true,
		"version":   version.Get(),
		"clients":   a.clients.Count(),
		"timestamp": time.Now(),
		"telemetry": stats,
		"public_ip": publicIP,
		"api_bind":  apiBind,
	})
}

func (a *API) handleClients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	// HEAD runs the read path and net/http discards the body, so it costs nothing and
	// answers the uptime probes that send it. RFC 9110 §9.1 expects any resource serving
	// GET to serve HEAD; every readable endpoint in this file now does.
	case http.MethodGet, http.MethodHead:
		// Views, not stored records: an integration reading this list should not have
		// to reimplement the quota rule or the clamped-month arithmetic to know who is
		// cut off and when their allowance returns. Every field of the stored record is
		// still present and in the same place — the struct is embedded, so it flattens.
		clients, err := a.clients.ListClientViews()
		if err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		// Optional limit/offset pagination (absent = full list,
		// the historical shape); total always reported.
		total := len(clients)
		if raw := r.URL.Query().Get("limit"); raw != "" {
			limit, err := strconv.Atoi(raw)
			if err != nil || limit < 1 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
				return
			}
			if limit > 500 {
				limit = 500
			}
			offset := 0
			if rawOff := r.URL.Query().Get("offset"); rawOff != "" {
				n, err := strconv.Atoi(rawOff)
				if err != nil || n < 0 {
					httpx.WriteJSONError(w, http.StatusBadRequest, "offset must be a non-negative integer")
					return
				}
				offset = n
			}
			if offset > total {
				offset = total
			}
			end := min(offset+limit, total)
			clients = clients[offset:end]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": a.wireClients(r, clients),
				"total":   total, "limit": limit, "offset": offset,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"clients": a.wireClients(r, clients), "total": total,
		})

	case http.MethodPost:
		a.idempotentClientCreate(w, r, func(w http.ResponseWriter) {
			a.handleClientsCreate(w, r)
		})

	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// handleClientsCreate is the POST /api/v1/clients body, run under
// the idempotency runner by handleClients.
func (a *API) handleClientsCreate(w http.ResponseWriter, r *http.Request) {
	{
		var req struct {
			Name            string   `json:"name"`
			Username        string   `json:"username"` // host-panel alias of name
			Customer        string   `json:"customer"`
			Days            int      `json:"days"`
			Months          int      `json:"months"`
			ValidityDays    int      `json:"validity_days"` // host-panel alias of days
			ExpiresDays     int      `json:"expires_days"`
			ExpiresAt       *int64   `json:"expires_at"`   // unix seconds, host form
			ClientLimit     int      `json:"client_limit"` // host-panel IP cap
			MaxClients      int      `json:"max_clients"`
			IP              string   `json:"ip"`
			AllowedIPs      []string `json:"allowed_ips"`
			RegisteredIPs   []string `json:"registered_ips"`
			RegisteredIP    string   `json:"registered_ip"`
			Enabled         *bool    `json:"enabled"`
			DownloadEnabled *bool    `json:"download_enabled"`
			NodeID          string   `json:"node_id"`
			TrafficLimitGB  float64  `json:"traffic_limit_gb"`
			CustomPolicies  []string `json:"custom_policies"`
			ProfilePlan     string   `json:"profile_plan"`
			Note            string   `json:"note"`

			// "", "daily", "weekly" or "monthly": the period after which the quota
			// above comes back on its own. Omitting it keeps the pre-v1.5.0 behaviour,
			// where a spent limit stays spent until an operator resets it by hand.
			TrafficResetCycle string `json:"traffic_reset_cycle"`
		}
		// Bounded like the PUT below. An authenticated caller is still a caller: an
		// unbounded decode lets one request name a client whose length is whatever the
		// sender feels like sending, and the daemon holds all of it.
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if req.Name == "" {
			req.Name = req.Username
		}
		if req.Days == 0 {
			req.Days = req.ValidityDays
		}
		if req.Days == 0 {
			req.Days = req.ExpiresDays
		}
		if req.ClientLimit == 0 {
			req.ClientLimit = req.MaxClients
		}
		if req.Name == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload: name (or username) is required")
			return
		}
		// One write, so nothing can half-succeed. This used to create the account and
		// then update it to attach the quota, the cycle, the note and the policies, with
		// the second error swallowed so the request still answered 201 — an integration
		// that provisioned a 50 GB monthly plan and lost that write got back a live
		// account with no limit at all. ProvisionClient also refuses an unsupported
		// cycle, and refuses it before anything is stored.
		var expiresAt time.Time
		if req.ExpiresAt != nil && *req.ExpiresAt > 0 {
			expiresAt = time.Unix(*req.ExpiresAt, 0)
		}
		ips := append([]string(nil), req.AllowedIPs...)
		ips = append(ips, req.RegisteredIPs...)
		if req.RegisteredIP != "" {
			ips = append(ips, req.RegisteredIP)
		}
		client, err := a.clients.ProvisionClient(service.CreateClientRequest{
			Name:            req.Name,
			Customer:        req.Customer,
			Days:            req.Days,
			Months:          req.Months,
			ExpiresAt:       expiresAt,
			IP:              req.IP,
			IPs:             ips,
			Enabled:         req.Enabled,
			DownloadEnabled: req.DownloadEnabled,
			NodeID:          req.NodeID,

			TrafficLimitGB:    req.TrafficLimitGB,
			TrafficResetCycle: req.TrafficResetCycle,

			Note:           req.Note,
			CustomPolicies: req.CustomPolicies,
			ProfilePlan:    req.ProfilePlan,
			MaxClients:     req.ClientLimit,
		})
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpNode(client.NodeID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(a.wireClient(r, a.clients.ViewClient(client)))
	}
}

type clientIdempotentCtxKey struct{}

// Round 57: PUT /clients/{id} with days_to_add and POST
// /clients/{id}/renew are relative renewals -- a retried
// request after a lost response extended the subscription
// twice, because Idempotency-Key was honoured on create
// and wallet operations but not here. Run those two
// through the same runner (no header = plain, as before).
func (a *API) handleClientAction(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(clientIdempotentCtxKey{}) == nil &&
		r.Header.Get("Idempotency-Key") != "" &&
		(r.Method == http.MethodPut ||
			(r.Method == http.MethodPost &&
				strings.HasSuffix(r.URL.Path, "/renew"))) {
		r2 := r.WithContext(context.WithValue(
			r.Context(), clientIdempotentCtxKey{}, true))
		service.RunPublicIdempotent(a.db, w, r2, requestCallerID(r),
			func(w http.ResponseWriter, status int, code, message string) {
				writeAPIError(w, r, status, code, message)
			}, func(rw http.ResponseWriter) {
				a.handleClientAction(rw, r2)
			})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/clients/")
	id = strings.TrimSpace(strings.TrimSuffix(id, "/"))

	// Both sub-actions mutate state and are documented as POST, so anything else
	// is rejected rather than silently treated as a POST.
	if clientID, ok := strings.CutSuffix(id, "/regenerate-uuid"); ok {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		newUUID, err := a.clients.RegenerateUUID(clientID)
		if err != nil {
			// Not a blanket 404: this reached the database, and a bbolt write failure
			// answering "no such client" sends an integration hunting for a record
			// that is sitting right there in the list.
			writeClientErr(w, err)
			return
		}
		if err := a.bumpClientNode(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"uuid": newUUID})
		return
	}

	if clientID, ok := strings.CutSuffix(id, "/reset-traffic"); ok {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		// Round 16: settle the owning panel before the counter
		// is erased (manual accumulator fold).
		if err := a.settleClientBilling(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		if err := a.clients.ResetClientTraffic(clientID); err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpClientNode(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"reset": true})
		return
	}

	// Public-API actions (1.0.36): renew / toggle / IP bind-unbind /
	// secret rotation, so a separate bot never has to fake them with
	// a full PUT. Each returns the updated client view.
	if clientID, ok := strings.CutSuffix(id, "/renew"); ok {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		var req struct {
			Days int `json:"days"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Days <= 0 {
			httpx.WriteJSONError(w, http.StatusBadRequest, "days must be a positive integer")
			return
		}
		if err := a.settleClientBilling(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		if err := a.clients.RenewClient(clientID, req.Days); err != nil {
			writeClientErr(w, err)
			return
		}
		client, err := a.clients.GetClient(clientID)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpNode(client.NodeID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(redactViewForRole(r, a.clients.ViewClient(client)))
		return
	}
	if clientID, ok := strings.CutSuffix(id, "/toggle"); ok {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		current, err := a.clients.GetClient(clientID)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusNotFound, "Client not found")
			return
		}
		enabled := !current.Enabled
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if err := a.settleClientBilling(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		updated, err := a.clients.ToggleClient(clientID, enabled)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpNode(updated.NodeID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(redactViewForRole(r, a.clients.ViewClient(updated)))
		return
	}
	// /regenerate-token is the host-parity alias (round 34).
	if clientID, ok := cutSuffixAny(id, "/regenerate-secret", "/regenerate-token"); ok {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		secret, err := a.clients.RegenerateRegisterSecret(clientID)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpClientNode(clientID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"register_secret": secret, "token": secret})
		return
	}
	if idx := strings.Index(id, "/ips"); idx > 0 && (id[idx:] == "/ips" || strings.HasPrefix(id[idx:], "/ips/")) {
		clientID := id[:idx]
		ipInPath := strings.TrimPrefix(id[idx:], "/ips/")
		if ipInPath == id[idx:] {
			ipInPath = ""
		}
		var req struct {
			IP string `json:"ip"`
		}
		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		ip := strings.TrimSpace(req.IP)
		// Host-parity aliases: POST /ips/add, POST /ips/remove.
		alias := ""
		if ipInPath == "add" || ipInPath == "remove" {
			alias = ipInPath
			ipInPath = ""
		}
		if ip == "" {
			ip = ipInPath
		}
		if alias != "" && r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		switch {
		case alias == "add":
			if ip == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "ip is required")
				return
			}
			if err := a.clients.SetClientIP(clientID, ip); err != nil {
				writeClientErr(w, err)
				return
			}
		case alias == "remove":
			if ip == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "ip is required")
				return
			}
			if err := a.clients.RemoveClientIP(clientID, ip); err != nil {
				writeClientErr(w, err)
				return
			}
		case r.Method == http.MethodPost:
			if ip == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "ip is required")
				return
			}
			if err := a.clients.SetClientIP(clientID, ip); err != nil {
				writeClientErr(w, err)
				return
			}
		case r.Method == http.MethodDelete:
			if ip == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "ip is required")
				return
			}
			if err := a.clients.RemoveClientIP(clientID, ip); err != nil {
				writeClientErr(w, err)
				return
			}
		default:
			httpx.WriteMethodNotAllowed(w, "POST, DELETE")
			return
		}
		client, err := a.clients.GetClient(clientID)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if err := a.bumpNode(client.NodeID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(redactViewForRole(r, a.clients.ViewClient(client)))
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		client, err := a.clients.GetClient(id)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusNotFound, "Client not found")
			return
		}
		// Decorated with the live usage total, so a billing integration polling this
		// route sees what the resolver sees rather than what the last flush wrote.
		_ = json.NewEncoder(w).Encode(redactViewForRole(r, a.clients.ViewClient(client)))

	case http.MethodPut:
		var req service.UpdateClientRequest
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		before, _ := a.clients.GetClient(id)
		if req.Enabled != nil || req.ExpiresAt != nil ||
			req.DaysToAdd != nil || req.NodeID != nil {
			if err := a.settleClientBilling(id); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
		}
		updated, err := a.clients.UpdateClient(id, req)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if before != nil && before.NodeID != updated.NodeID {
			if err := a.bumpNode(before.NodeID); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
		}
		if err := a.bumpNode(updated.NodeID); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		// Changing the cycle moves the next reset, so the response carries the new
		// boundary rather than leaving the caller to derive it from the name it sent.
		_ = json.NewEncoder(w).Encode(redactViewForRole(r, a.clients.ViewClient(updated)))

	case http.MethodDelete:
		// The owning node must be read before the row disappears;
		// the bump itself lands after the delete so the re-pull
		// already sees the client gone.
		before, _ := a.clients.GetClient(id)
		// Round 12: delete + segment end in ONE transaction, so a
		// crash between them cannot erase the unbilled debt.
		if err := a.deleteClientAtomic(id, before); err != nil {
			writeClientErr(w, err)
			return
		}
		if before != nil {
			if err := a.bumpNode(before.NodeID); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": true})

	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, PUT, DELETE")
	}
}

func (a *API) handlePolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		policies, err := a.db.ListPolicies()
		if err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		// API.md has always described this route as "every gaming and streaming
		// preset", and it never was: ListPolicies returns the persisted *overrides*, so
		// a fresh install answered with an empty array and an integration reading it had
		// no way to learn which policy keys exist. The catalogue is what that
		// description promised, and it comes from the matcher — the package that decides
		// what a key means — rather than from a second list kept in step by hand.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"policies": policies,
			"catalog":  a.matcher.PolicyCatalog(),
		})

	case http.MethodPost:
		var p database.Policy
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.Key == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		// Plan lock: out-of-plan categories are stored (and answered) off
		// even when the caller asks for on; the matcher refuses them anyway.
		if a.matcher != nil && a.matcher.IsLockedPolicy(p.Key) {
			p.Enabled = false
		}
		if err := a.db.SavePolicy(p); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		if a.matcher != nil {
			a.matcher.SetRuleEnabled(p.Key, p.Enabled)
		}
		if err := a.bumpAllGateways(); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(p)

	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *API) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	// POST-only, as API.md and the OpenAPI spec below both document it. It used to
	// accept any method, so a GET emptied the resolver's cache — and a GET is what a
	// link preview, a prefetcher or a browser's address-bar completion will issue on
	// its own. Every cached answer being dropped is not fatal, but it is a latency
	// spike on the next query for every subscriber at once, which on a resolver sold
	// for its ping is the whole product misbehaving.
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	if a.cache != nil {
		a.cache.Flush()
	}
	if err := a.flushGatewayCaches(); err != nil {
		httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"flushed": true})
}

func (a *API) handleAPIKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// The master key is shown exactly once, at rotation
		// (POST). A GET that echoes it turns any read of this
		// endpoint into full credential disclosure.
		key := a.settings.GetAPIKey()
		bind := a.settings.GetAPIBind()
		masked := ""
		if len(key) > 8 {
			masked = key[:8] + "…"
		} else if key != "" {
			masked = "…"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":     true,
			"api_key_set": key != "",
			"api_key":     masked,
			"api_bind":    bind,
			"data": map[string]any{
				"api_key_set": key != "",
				"api_key":     masked,
				"api_bind":    bind,
			},
		})
	case http.MethodPost:
		// Regenerate Master API Key, behind exactly the dashboard's
		// gate (round 13): the caller's own current password
		// unconditionally (2FA off is no exception — a hijacked
		// session must not mint a durable credential), plus that
		// same admin's TOTP when enrolled, guessing rate-limited.
		// Credentials ride the JSON body only, never the query
		// string where access logs copy them.
		var payload struct {
			CurrentPassword string `json:"current_password"`
			Code            string `json:"code"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&payload)
		}
		if a.sensitiveReauthGate == nil {
			httpx.WriteJSONError(w, http.StatusServiceUnavailable,
				"reauth_required: current_password (and two-factor code when enabled) is required for this action")
			return
		}
		if !a.sensitiveReauthGate(w, r, payload.CurrentPassword, payload.Code) {
			return // the gate wrote the refusal (401/429)
		}
		newKey := crypto.GenerateAPIKey()

		// The persist error used to be discarded, so a failed write answered with the
		// new key while the database kept the old one: every integration the operator
		// then reconfigured worked until the next restart and failed together after
		// it. UpdateAndPersist rolls the in-memory value back instead.
		if err := a.settings.UpdateAndPersist(
			func(m *database.MutableSettings) { m.APIKey = newKey },
			func(s *database.ServerSettings) error { return a.db.SetSetting("server", s) },
		); err != nil {
			log.Printf("[API] Could not persist the regenerated API key: %v", err)
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the new API key")
			return
		}
		log.Printf("[API] REST API key regenerated")

		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"api_key": newKey,
			"data": map[string]string{
				"api_key": newKey,
			},
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *API) handleDocs(w http.ResponseWriter, r *http.Request) {
	// The third endpoint the method-guard pass missed, and the only one of the three that is
	// both unauthenticated and reachable from a browser, so it is the one most likely to be
	// poked with an arbitrary verb. GET/HEAD, and the 405 goes out before the text/html header
	// below so the error still carries the JSON content type every other error in this file has.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Swagger UI is vendored (web/swagger/, embedded, served same-origin under
	// the admin namespace), so this page runs under the dashboard-wide 'self'
	// policy with no per-route override — the CDN exception is gone.
	html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <title>RMD PANEL REST API v1 Documentation</title>
  <meta charset="utf-8"/>
  <link rel="stylesheet" type="text/css" href="%s/swagger/swagger-ui.css">
  <style>
    body { margin: 0; background: #0b0f19; }
    .swagger-ui { filter: invert(88%%) hue-rotate(180deg); }
    #offline-notice { max-width: 52rem; margin: 0 auto; padding: 2.5rem 1.5rem; color: #e5e7eb;
      font-family: ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif; line-height: 1.65; }
    #offline-notice h1 { color: #00f0ff; font-size: 1.5rem; margin: 0 0 .25rem; }
    #offline-notice h2 { color: #e5e7eb; font-size: 1rem; margin: 2rem 0 .5rem; }
    #offline-notice p { color: #9ca3af; margin: .5rem 0; }
    #offline-notice code, #offline-notice li { font-family: ui-monospace, "Cascadia Code", Consolas, monospace; }
    #offline-notice code { color: #00f0ff; }
    #offline-notice ul { list-style: none; padding: 0; margin: .5rem 0; }
    #offline-notice li { border-left: 2px solid #1f2937; padding: .3rem 0 .3rem .75rem; font-size: .9rem; }
    #offline-notice b { color: #10b981; font-weight: 600; }
  </style>
</head>
<body>
  <div id="offline-notice">
    <h1>RMD PANEL REST API v1</h1>
    <p>The interactive viewer normally loads here, but this browser could not load it
      from this origin. <b>The API itself is running normally</b> &mdash; only the viewer is
      missing. Every endpoint below is live right now; from the server itself:</p>
    <p><code>curl -s "http://127.0.0.1:8080/&lt;admin-path&gt;/api/v1/version"</code></p>
    <h2>Endpoints</h2>
    <ul>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/version &mdash; build version and sync hash (no key)</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/docs &mdash; this page (no key)</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/status &mdash; live telemetry: QPS, cache, latency, relays</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/stats &mdash; full live dashboard telemetry snapshot</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/stream/ws &mdash; authenticated WebSocket query stream;
        send the bearer token in the handshake header</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/clients &mdash; list subscriber accounts, wrapped as <code>{"clients":[...]}</code></li>
      <li>POST&nbsp;&nbsp;/api/v1/clients &mdash; create one; body needs at least <code>name</code>, and
        omitting <code>days</code> creates an account that <b>never expires</b></li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/clients/{id} &mdash; one subscriber, unwrapped</li>
      <li>PUT&nbsp;&nbsp;&nbsp;/api/v1/clients/{id} &mdash; <code>days_to_add</code> renews (from now if the plan
        already lapsed); <code>allowed_ip</code> rebinds, and <code>""</code> unbinds; also
        <code>name</code>, <code>uuid</code>, <code>enabled</code>, <code>traffic_limit_gb</code>,
        <code>traffic_reset_cycle</code>, <code>expires_at</code>, <code>custom_policies</code>,
        <code>note</code>. Unknown field names are ignored silently</li>
      <li>DELETE /api/v1/clients/{id} &mdash; delete permanently</li>
      <li>POST&nbsp;&nbsp;/api/v1/clients/{id}/regenerate-uuid &mdash; invalidates the old UUID at once</li>
      <li>POST&nbsp;&nbsp;/api/v1/clients/{id}/reset-traffic &mdash; consumed bytes back to zero</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/policies &mdash; <code>catalog</code>: every preset with its label and
        whether it blocks; <code>policies</code>: the ones whose state was changed from the default</li>
      <li>POST&nbsp;&nbsp;/api/v1/policies &mdash; toggle one: <code>{"key":"enable_riot","enabled":true}</code>;
        a key that is not in <code>catalog</code> is saved and answered 200 but matches nothing</li>
      <li>POST&nbsp;&nbsp;/api/v1/cache/flush &mdash; empty the DNS cache</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/api-key &mdash; read the master key and its bind address</li>
      <li>POST&nbsp;&nbsp;/api/v1/api-key &mdash; rotate it; every integration must be reconfigured</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/sales-bot/status &mdash; sales-bot availability, allowed_plans and enabled plans</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/sales-bot/plans &mdash; plan catalogue with updated_at; PUT replaces it (bot-side price edits)</li>
      <li>POST&nbsp;&nbsp;/api/v1/sales-bot/clients &mdash; create a subscriber from {plan_id,name,ip,note}</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v2/sales-bot/config &mdash; texts, payment, rules, plans and allowed profiles for the sales bot</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1|v2/nodes, /resellers, /wallet/{telegram_id}, /orders, /tickets, /plans &mdash; public-API resources, {ok:true,data} envelope</li>
      <li>POST&nbsp;&nbsp;/api/v1|v2/resellers/{id}/wallet &mdash; charge the PAYG panel wallet (Idempotency-Key safe)</li>
      <li>GET/POST /api/v1|v2/api-keys &mdash; scoped API keys (admin; shown once, stored hashed)</li>
      <li>GET/POST /api/v1|v2/webhooks &mdash; signed event webhooks + delivery log + ping test</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v1/openapi.json, /api/v2/openapi.json &mdash; full OpenAPI 3 spec</li>
      <li>GET&nbsp;&nbsp;&nbsp;/api/v2/docs?lang=fa &mdash; راهنمای فارسی API عمومی (English: ?lang=en)</li>
      <li>POST&nbsp;&nbsp;/api/v2/backup &mdash; {passphrase} returns the encrypted panel backup archive</li>
    </ul>
    <h2>Selling access</h2>
    <p>Suspending or expiring an account only stops the resolver <i>recognising</i> it. While
      <code>access.allow_all</code> is at its default of <b>true</b> the daemon is an open resolver, so
      the address behind that account is then served as anonymous <code>Public</code> &mdash; which has no
      plan to expire and no quota to exceed. Traffic limits are still enforced on accounts it does
      recognise, but <b>revocation does nothing until <code>access.allow_all</code> is false</b>. Turn it
      off on any server you sell access to.</p>
    <h2>Public API guide / راهنمای API عمومی</h2>
    <p>Scoped keys (<code>rmd_live_…</code>, created on the panel API page) carry scopes:
      <code>read, clients:write, resellers:write, wallet:write, orders:write, tickets:write,
      nodes:write, webhooks:write, admin</code>. The legacy master key stays valid as admin.
      Each key is rate-limited per minute (<code>X-RateLimit-*</code>, 429 when exceeded).
      New resources answer <code>{ok:true,data:…}</code>; send <code>X-RMD-Envelope: 1</code>
      (or <code>?envelope=1</code>) to get the same standard envelope
      <code>{ok:true,data:…}</code> / <code>{ok:false,error:{code,message}}</code> on
      EVERY endpoint, legacy routes and errors included. Money operations accept
      <code>Idempotency-Key</code>. Full bilingual guide with curl/Python/Node/PHP examples:
      <code>/api/v2/docs?lang=fa</code> (فارسی) or <code>?lang=en</code>; spec:
      <code>/api/v1/openapi.json</code>.</p>
    <p>کلیدهای scoped از صفحهٔ API پنل ساخته می‌شوند و هرکدام دسترسی جدا و محدودیت نرخ
      دقیقه‌ای دارند؛ کلید مستر قدیمی همچنان ادمین است. برای ساخت ربات جدا یا اتصال سایت،
      راهنمای کامل فارسی در <code>/api/v2/docs?lang=fa</code> است.</p>
    <h2>Authenticating</h2>
    <p>Send the master API key from Settings as <code>X-API-Key: &lt;key&gt;</code>, or as
      <code>Authorization: Bearer &lt;key&gt;</code>. Both are accepted everywhere except
      <code>/version</code> and this page, which need no key at all.</p>
    <p>A <b>403</b> instead of a 401 means the key is not the problem: the REST API is bound to
      localhost and the request did not come from the server itself. Turn on Public API in Settings,
      or call it over an SSH tunnel.</p>
    <h2>Getting the viewer back</h2>
    <p>The viewer ships inside this binary (<code>web/swagger/</code>); if it is missing, read
      <b>API.md</b> in the project root &mdash; it documents every endpoint above with request and
      response bodies.</p>
  </div>
  <div id="swagger-ui"></div>
  <script src="%s/swagger/swagger-ui-bundle.js"></script>
  <script>
    // The viewer is vendored same-origin, so a load failure now means a broken embed rather
    // than an unreachable CDN. When that happens SwaggerUIBundle is never defined, and calling it
    // throws inside an inline script: nothing renders and the operator gets a dark rectangle with no
    // explanation, indistinguishable from a broken server. So the static list above ships visible
    // and is hidden only once the real viewer is known to be here to replace it.
    var viewerLoaded = typeof SwaggerUIBundle === 'function';
    if (viewerLoaded) document.getElementById('offline-notice').style.display = 'none';
    if (viewerLoaded) SwaggerUIBundle({
      dom_id: '#swagger-ui',
      // The live generated spec (same handlers, both versions):
      // the old embedded copy drifted and documented dead routes.
      url: "openapi.json"
    });
  </script>
</body>
</html>`, adminServerURL(a.settings.GetAdminPath()), adminServerURL(a.settings.GetAdminPath()))
	_, _ = w.Write([]byte(html))
}

// adminServerURL builds the OpenAPI "servers" entry from the install's hidden
// admin path. The spec document is served below the same namespace it
// describes, so an absolute path is what Try it out needs; a relative "/"
// would resolve every request against the host root, where nothing has been
// mounted since v2.1. A record with no path (never migrated) degrades to the
// pre-v2.1 root, which is the honest answer for that build state.
func adminServerURL(adminPath string) string {
	if adminPath == "" {
		return "/"
	}
	return "/" + adminPath
}

func (a *API) handleStreamWS(w http.ResponseWriter, r *http.Request) {
	a.stats.ServeWS(w, r)
}

func (a *API) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	st := a.stats.GetLiveStats()
	var upstreamStats any = []struct{}{}
	if a.upstreams != nil {
		upstreamStats = a.upstreams.GetUpstreamStats()
	}

	resp := map[string]any{
		"qps":                     st.QPS,
		"total_queries":           st.TotalQueries,
		"cache_entries":           st.CacheItems,
		"cache_hits":              st.CacheHits,
		"cache_misses":            st.CacheMisses,
		"cache_hit_ratio":         st.CacheHitRate,
		"active_proxy_conns":      st.ActiveRelays,
		"total_proxy_conns":       st.TotalRelays,
		"bytes_sent":              st.BytesSent,
		"bytes_recv":              st.BytesRecv,
		"ram_usage_mb":            st.RAMUsageMB,
		"cpu_usage":               st.CPUUsage,
		"alloc_memory_mb":         st.AllocMemoryMB,
		"sys_memory_mb":           st.SysMemoryMB,
		"cpu_usage_percent":       st.CPUUsagePercent,
		"num_cpu":                 st.NumCPU,
		"num_goroutines":          st.NumGoroutines,
		"speed_in_kbps":           st.SpeedInKBps,
		"speed_out_kbps":          st.SpeedOutKBps,
		"total_bytes_transferred": st.BytesSent + st.BytesRecv,
		"uptime_sec":              st.UptimeSec,
		"rate_limited":            st.RateLimited,
		"access_denied":           st.AccessDenied,
		"rate_limit_qps":          st.RateLimitQPS,
		"system_cpu_percent":      st.SystemCPUPercent,
		"system_mem_used_mb":      st.SystemMemUsedMB,
		"system_mem_total_mb":     st.SystemMemTotalMB,
		"system_mem_percent":      st.SystemMemPercent,
		"stale_served":            st.StaleServed,
		"refresh_started":         st.RefreshStarted,
		"refresh_failed":          st.RefreshFailed,
		"refresh_dropped":         st.RefreshDropped,
		"relays_refused":          st.RelaysRefused,
		"relays_unreadable":       st.RelaysUnreadable,
		"latency":                 st.Latency,
		"latency_uncached":        st.LatencyUncached,
		"upstreams":               upstreamStats,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// apiRoleContextKey carries the dashboard-session role (when the caller
// authenticated with a session rather than the master key) from
// SecurityMiddleware to the handlers.
type apiRoleContextKey struct{}

// requestRole is the session role behind this request, or "" for the
// master API key (full access, as integrations expect).
func requestRole(r *http.Request) string {
	if r == nil {
		return ""
	}
	role, _ := r.Context().Value(apiRoleContextKey{}).(string)
	return role
}

// redactViewForRole empties the credential/identity/note fields for a
// viewer session; every other caller (admin, operator, master key)
// keeps the full record.
func redactViewForRole(r *http.Request, view service.ClientView) service.ClientView {
	if requestRole(r) == "viewer" || scopedReadOnly(r, publicapi.ScopeClientsWrite) {
		return view.RedactedForViewer()
	}
	return view
}

func redactViewsForRole(r *http.Request, views []service.ClientView) []service.ClientView {
	if requestRole(r) != "viewer" && !scopedReadOnly(r, publicapi.ScopeClientsWrite) {
		return views
	}
	out := make([]service.ClientView, len(views))
	for i, v := range views {
		out[i] = v.RedactedForViewer()
	}
	return out
}

// clientWire is the v1 client shape plus the delivery fields both
// panels return on create/read: subscription_url, dns_primary,
// dns_secondary, ip_password (the host panel's contract, now
// identical here so one integration works against either panel).
type clientWire struct {
	service.ClientView
	SubscriptionURL string `json:"subscription_url"`
	DNSPrimary      string `json:"dns_primary"`
	DNSSecondary    string `json:"dns_secondary"`
	// DNSPairStatus: single | none. "single" means only the
	// Primary is delivered — dns_secondary is always empty and
	// the second field must stay blank on every device/network.
	DNSPairStatus string `json:"dns_pair_status"`
	IPPassword    string `json:"ip_password"`
	Username      string `json:"username"`
	ClientLimit   int    `json:"client_limit"`
}

// apiPairStatus names the honest delivery state: "single" (the
// one delivered address; dns_secondary always empty, second
// field stays blank) or "none" — never "pair".
func apiPairStatus(primary, secondary string) string {
	if primary == "" {
		return "none"
	}
	return "single"
}

// apiPublicResolverIPs mirrors internal/web's public-resolver set
// (this package cannot import web): a public resolver is never
// handed out as this service's DNS, primary or secondary.
var apiPublicResolverIPs = map[string]bool{"1.1.1.1": true, "1.0.0.1": true, "1.1.1.2": true, "1.0.0.2": true, "1.1.1.3": true, "1.0.0.3": true, "2606:4700:4700::1111": true, "2606:4700:4700::1001": true, "2606:4700:4700::1112": true, "2606:4700:4700::1002": true, "2606:4700:4700::1113": true, "2606:4700:4700::1003": true, "8.8.8.8": true, "8.8.4.4": true, "2001:4860:4860::8888": true, "2001:4860:4860::8844": true, "9.9.9.9": true, "149.112.112.112": true, "9.9.9.10": true, "149.112.112.10": true, "9.9.9.11": true, "149.112.112.11": true, "2620:fe::fe": true, "2620:fe::9": true, "208.67.222.222": true, "208.67.220.220": true, "208.67.222.123": true, "208.67.220.123": true, "2620:119:35::35": true, "2620:119:53::53": true, "94.140.14.14": true, "94.140.15.15": true, "94.140.14.15": true, "94.140.15.16": true, "2a10:50c0::ad1:ff": true, "2a10:50c0::ad2:ff": true, "185.228.168.9": true, "185.228.169.9": true, "185.228.168.10": true, "185.228.169.10": true, "185.228.168.168": true, "185.228.169.168": true, "8.26.56.26": true, "8.20.247.20": true, "4.2.2.1": true, "4.2.2.2": true, "4.2.2.3": true, "4.2.2.4": true, "4.2.2.5": true, "4.2.2.6": true, "77.88.8.8": true, "77.88.8.1": true, "77.88.8.2": true, "77.88.8.3": true, "77.88.8.7": true, "223.5.5.5": true, "223.6.6.6": true, "180.76.76.76": true, "185.222.222.222": true, "45.11.45.11": true, "76.76.2.0": true, "76.76.10.0": true, "45.90.28.0": true, "45.90.30.0": true, "194.242.2.2": true, "84.200.69.80": true, "84.200.70.40": true, "156.154.70.1": true, "156.154.71.1": true, "195.46.39.39": true, "195.46.39.40": true, "1.2.4.8": true, "210.2.4.8": true, "114.114.114.114": true, "114.114.115.115": true}

// apiUsableNodeIP is web.usableNodeIP's rule for the API surface:
// a publicly routable plain-DNS address only — no private/LAN,
// link-local, CGNAT, loopback, hostname or public resolver.
func apiUsableNodeIP(value string) string {
	v := strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	ip := net.ParseIP(strings.Trim(v, "[]"))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return ""
		}
	}
	if apiPublicResolverIPs[ip.String()] {
		return ""
	}
	return ip.String()
}

// deliveryResolver resolves delivery DNS for many clients against
// one snapshot of gateways + logical nodes (round 18): list
// surfaces never rescan the store per client.
type deliveryResolver struct {
	gateways map[string]*database.Gateway
	nodes    map[string]*database.LogicalNode
	// modes: reseller id -> node mode (owner filter, round 18).
	modes map[string]string
	// allowed: reseller id -> explicitly assigned node ids
	// (AllowedNodeIDs, round 46 API parity with web/miniapp
	// secondary_dns.go): a sub-reseller client on a shared
	// parent/admin node gets that node's Primary in API
	// v1/v2 too, whatever the mode/owner shape.
	allowed  map[string]map[string]bool
	fallback string // master public IP; master-owned/no-node only
}

func (a *API) newDeliveryResolver() *deliveryResolver {
	r := &deliveryResolver{
		gateways: map[string]*database.Gateway{},
		nodes:    map[string]*database.LogicalNode{},
		modes:    map[string]string{},
		allowed:  map[string]map[string]bool{},
	}
	if a.settings != nil {
		r.fallback, _ = a.settings.Endpoint()
	}
	if a.db != nil {
		if gateways, err := a.db.ListGateways(); err == nil {
			for i := range gateways {
				r.gateways[gateways[i].ID] = &gateways[i]
			}
		}
		if nodes, err := a.db.ListLogicalNodes(""); err == nil {
			for i := range nodes {
				r.nodes[nodes[i].ID] = &nodes[i]
			}
		}
		if resellers, err := a.db.ListResellers(); err == nil {
			for i := range resellers {
				r.modes[resellers[i].ID] = database.NormalizeNodeMode(resellers[i].NodeMode)
				set := map[string]bool{}
				for _, id := range resellers[i].AllowedNodeIDs {
					set[id] = true
				}
				r.allowed[resellers[i].ID] = set
			}
		}
	}
	return r
}

// pair applies the single-DNS rule (round 31, same as
// internal/web dnsPairResolver): only the Primary is handed
// out and dns_secondary is ALWAYS empty (leave the second DNS
// field blank on every device/network) — never a repeat of the
// Primary, never another node's address, never the master
// address for a reseller-owned client, never a public resolver
// or a private/LAN address. A disabled/unapproved serving node
// (or a disabled logical node, or another reseller's node) is
// not advertised at all.
func (r *deliveryResolver) pair(c *database.Client) (string, string) {
	if c != nil && c.NodeID != "" {
		node := r.nodes[c.NodeID]
		if node == nil || !node.Enabled {
			return "", ""
		}
		g := r.gateways[node.GatewayID]
		if g == nil || !g.Enabled {
			return "", ""
		}
		if !g.IsInternal && !database.IsDefaultInternalGateway(g.ID) &&
			g.ApprovalStatus != database.GatewayApproved {
			return "", ""
		}
		// Round 46 (web/miniapp parity): an explicit admin
		// assignment (AllowedNodeIDs) shares the node
		// whatever the mode/owner -- a sub-reseller's client
		// on the shared parent/admin node must get its
		// Primary here too. Secondary stays empty below.
		if c.OwnerResellerID != "" && !r.allowed[c.OwnerResellerID][node.ID] {
			switch r.modes[c.OwnerResellerID] {
			case database.NodeModeOwn:
				if g.OwnerResellerID != c.OwnerResellerID {
					return "", ""
				}
			case database.NodeModeMaster:
				if g.OwnerResellerID != "" {
					return "", ""
				}
			default:
				return "", ""
			}
		}
		// Only proven addresses of this gateway: an operator-typed
		// guide value could name another node and must not leak.
		// Round 31: the node's second address is never handed
		// out; Primary choice is unchanged.
		serverIP := apiUsableNodeIP(g.ServerIP)
		reportedIP := apiUsableNodeIP(g.LastReportedIP)
		if sec := apiUsableNodeIP(g.LastReportedSecondaryIP); sec != "" {
			primary := reportedIP
			if primary == "" || primary == sec {
				primary = serverIP
			}
			return primary, ""
		}
		primary := serverIP
		if primary == "" {
			primary = reportedIP
		}
		return primary, ""
	}
	if c != nil && c.OwnerResellerID != "" {
		return "", ""
	}
	if p := apiUsableNodeIP(r.fallback); p != "" {
		return p, ""
	}
	return "", ""
}

func (a *API) deliveryFields(r *http.Request, c *database.Client) (subURL, primary, secondary, ipPassword string) {
	return a.deliveryFieldsWith(r, c, nil)
}

func (a *API) deliveryFieldsWith(r *http.Request, c *database.Client, res *deliveryResolver) (subURL, primary, secondary, ipPassword string) {
	if c == nil {
		return "", "", "", ""
	}
	if base := a.subscriptionBaseURL(r); base != "" && c.Token != "" {
		subURL = base + "/sub/" + c.Token
	}
	if res == nil {
		res = a.newDeliveryResolver()
	}
	primary, secondary = res.pair(c)
	ipPassword = c.RegisterSecret
	if requestRole(r) == "viewer" || scopedReadOnly(r, publicapi.ScopeClientsWrite) {
		subURL, ipPassword = "", ""
	}
	return subURL, primary, secondary, ipPassword
}

func (a *API) wireClient(r *http.Request, view service.ClientView) clientWire {
	return a.wireClientWith(r, view, nil)
}

func (a *API) wireClientWith(r *http.Request, view service.ClientView, res *deliveryResolver) clientWire {
	view = redactViewForRole(r, view)
	subURL, primary, secondary, ipPassword := a.deliveryFieldsWith(r, &view.Client, res)
	return clientWire{
		ClientView: view, SubscriptionURL: subURL,
		DNSPrimary: primary, DNSSecondary: secondary,
		DNSPairStatus: apiPairStatus(primary, secondary),
		IPPassword:    ipPassword, Username: view.Name,
		ClientLimit: view.MaxClients,
	}
}

func (a *API) wireClients(r *http.Request, views []service.ClientView) []clientWire {
	res := a.newDeliveryResolver()
	out := make([]clientWire, 0, len(views))
	for _, v := range views {
		out = append(out, a.wireClientWith(r, v, res))
	}
	return out
}

// apiRoleAllowed is the REST mirror of the dashboard role matrix.
// The master API key itself never reaches here (it is not a session and
// keeps full access, as integrations expect).
func apiRoleAllowed(role, method, path string) bool {
	switch role {
	case "admin", "":
		return true
	case "viewer", "operator":
		// Credential-bearing reads stay admin-only for both roles.
		if path == "/api/v1/api-key" || path == "/api/v2/backup" ||
			path == "/api/v2/sales-bot/config" {
			return false
		}
		if method == http.MethodGet || method == http.MethodHead ||
			method == http.MethodOptions {
			return true
		}
		if role == "viewer" {
			return false
		}
		// Operators run subscribers and policies, nothing else.
		for _, prefix := range []string{
			"/api/v1/clients", "/api/v2/clients",
			"/api/v1/policies", "/api/v2/policies",
			"/api/v1/cache/flush", "/api/v2/cache/flush",
		} {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return true
			}
		}
		return false
	}
	return false
}

// --- scoped keys, rate limit, opt-in envelope (1.0.36) ---------------------

type apiKeyIDContextKey struct{}

type apiScopesContextKey struct{}

// requestScopes is the scoped key's scopes, or nil for the master
// key / a dashboard session (both full-access identities).
func requestScopes(r *http.Request) []string {
	if r == nil {
		return nil
	}
	scopes, _ := r.Context().Value(apiScopesContextKey{}).([]string)
	return scopes
}

// scopedReadOnly reports a scoped key without the write scope for
// the resource: it may read, but credential/secret fields are
// redacted — a read-only integration key must not become a
// credential dump.
func scopedReadOnly(r *http.Request, writeScope string) bool {
	scopes := requestScopes(r)
	if scopes == nil {
		return false
	}
	return !publicapi.HasScope(scopes, writeScope)
}

// writeAPIError answers in the public-API error envelope. Used for
// the new failure modes (scope, rate limit); legacy errors keep
// their historical shape unless the caller opted into the envelope.
func writeAPIError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    false,
		"error": map[string]any{"code": code, "message": message},
	})
}

type envelopeRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (e *envelopeRecorder) WriteHeader(status int) {
	if e.status == 0 {
		e.status = status
	}
}
func (e *envelopeRecorder) Write(b []byte) (int, error) {
	if e.status == 0 {
		e.status = http.StatusOK
	}
	return e.body.Write(b)
}

// Flush/Hijack passthroughs keep streaming handlers working; they
// simply bypass enveloping because headers are already committed.
func (e *envelopeRecorder) Flush() {
	if f, ok := e.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// serveMaybeEnveloped wraps a legacy handler's JSON answer in the
// public-API envelope {ok:true,data:…} / {ok:false,error:{code,
// message}} when the caller asks with X-RMD-Envelope: 1 (or
// ?envelope=1). Without the opt-in the historical v1/v2 shapes are
// byte-identical, so deployed bots never break; new integrations
// get one shape across legacy and new resources alike.
func serveMaybeEnveloped(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	want := publicapi.EnvelopeWanted(r)
	if !want || strings.HasSuffix(r.URL.Path, "/stream/ws") {
		next(w, r)
		return
	}
	rec := &envelopeRecorder{ResponseWriter: w}
	next(rec, r)
	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	raw := bytes.TrimSpace(rec.body.Bytes())
	ct := w.Header().Get("Content-Type")
	if status == http.StatusNoContent || len(raw) == 0 || !strings.Contains(ct, "json") {
		w.WriteHeader(status)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	var payload any
	if err := json.Unmarshal(raw, &payload); err != nil {
		w.WriteHeader(status)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	// Already enveloped (new resources, writeAPIError): pass through.
	if m, ok := payload.(map[string]any); ok {
		if okFlag, isBool := m["ok"].(bool); isBool {
			if okFlag {
				if _, has := m["data"]; has {
					w.Header().Del("Content-Length")
					w.WriteHeader(status)
					_, _ = w.Write(rec.body.Bytes())
					return
				}
			} else if e, isMap := m["error"].(map[string]any); isMap {
				if _, hasCode := e["code"]; hasCode {
					w.Header().Del("Content-Length")
					w.WriteHeader(status)
					_, _ = w.Write(rec.body.Bytes())
					return
				}
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	if status >= 400 {
		code := map[int]string{
			http.StatusBadRequest:          "bad_request",
			http.StatusUnauthorized:        "unauthorized",
			http.StatusForbidden:           "forbidden",
			http.StatusNotFound:            "not_found",
			http.StatusMethodNotAllowed:    "method_not_allowed",
			http.StatusConflict:            "conflict",
			http.StatusTooManyRequests:     "rate_limited",
			http.StatusInternalServerError: "internal",
			http.StatusServiceUnavailable:  "unavailable",
		}[status]
		if code == "" {
			code = "error"
		}
		message := http.StatusText(status)
		if m, ok := payload.(map[string]any); ok {
			if e, ok := m["error"].(string); ok && e != "" {
				message = e
			}
			if e, ok := m["error"].(map[string]any); ok {
				if c, ok := e["code"].(string); ok && c != "" {
					code = c
				}
				if msg, ok := e["message"].(string); ok && msg != "" {
					message = msg
				}
			}
			if d, ok := m["detail"].(string); ok && d != "" {
				message = d
			}
			if st, ok := m["status"].(string); ok && st != "" {
				code = st
			}
			if t, ok := m["type"].(string); ok && t != "" {
				code = t[strings.LastIndex(t, "/")+1:]
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error": map[string]any{"code": code, "message": message},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": payload})
}

// cutSuffixAny is CutSuffix against several suffixes.
func cutSuffixAny(s string, suffixes ...string) (string, bool) {
	for _, suffix := range suffixes {
		if cut, ok := strings.CutSuffix(s, suffix); ok {
			return cut, true
		}
	}
	return s, false
}
