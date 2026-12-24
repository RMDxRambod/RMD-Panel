package web

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/publicapi"
)

// Public API (1.0.36): the full resource surface a separate bot or
// website integrates against, on both /api/v1 and /api/v2 (same
// handlers, same envelope). Legacy v1/v2 routes (clients, policies,
// status…) keep their historical shapes in internal/api and gain
// scoped keys + rate limits there; everything here answers
// {ok:true,data:…} and errors {ok:false,error:{code,message}}.
//
// Auth: Authorization: Bearer <key> (or X-API-Key). The legacy
// master key is admin; scoped keys carry scopes; a dashboard admin
// session also works (the React API page uses the panel twins under
// /api/public-api/*).

type pubIdentity struct {
	KeyID  string // "master", scoped key id, or "session"
	Scopes []string
	// Session marks a dashboard-session caller (vs a key). Minting
	// an admin-scope key from a bare session requires reauth; a
	// master/admin key already IS the full credential.
	Session  bool
	Username string
}

// readOnlyFor reports a scoped identity without the resource's
// write scope: secrets in read responses are redacted for it.
func (id *pubIdentity) readOnlyFor(writeScope string) bool {
	if id == nil || id.Session || id.KeyID == "master" {
		return false
	}
	return !publicapi.HasScope(id.Scopes, writeScope)
}

func pubOK(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func pubErr(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": false, "error": map[string]any{"code": code, "message": message},
	})
}

func pubToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return strings.TrimSpace(r.Header.Get("X-API-Key"))
}

// pubAuth authenticates a public-API request and enforces scope +
// per-key rate limit. panel=true is the dashboard twin (session
// admin only, no API-bind gate: it is a dashboard route).
func (ws *WebServer) pubAuth(w http.ResponseWriter, r *http.Request, panel bool) (*pubIdentity, bool) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, Idempotency-Key, X-RMD-Envelope")
	w.Header().Set("Access-Control-Expose-Headers", "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return nil, false
	}
	if !panel && ws.settings != nil && ws.settings.GetAPIBind() != "0.0.0.0" {
		peer := netutil.PeerIP(r)
		loop := false
		if ip := net.ParseIP(peer); ip != nil {
			loop = ip.IsLoopback()
		}
		if !loop {
			pubErr(w, http.StatusForbidden, "api_bound_localhost",
				"REST API is bound to localhost; enable Public API in Settings")
			return nil, false
		}
	}
	token := pubToken(r)
	// Dashboard admin session (React page + same-origin tooling).
	if token != "" && ws.sessions != nil {
		if id, isSession := ws.sessions.Identity(token); isSession {
			if id.Role != roleAdmin {
				pubErr(w, http.StatusForbidden, "insufficient_scope", "admin role required")
				return nil, false
			}
			// Sessions are rate-limited like keys: a hijacked or
			// runaway session must not be unlimited.
			ok, limit, remaining, reset := publicapi.Shared.Allow(
				"session:"+id.Username, publicapi.MasterRatePerMin)
			publicapi.SetRateHeaders(w, limit, remaining, reset)
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(reset).Seconds()))))
				pubErr(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded")
				return nil, false
			}
			return &pubIdentity{KeyID: "session", Scopes: []string{publicapi.ScopeAdmin},
				Session: true, Username: id.Username}, true
		}
	}
	if panel {
		pubErr(w, http.StatusUnauthorized, "unauthorized", "admin session required")
		return nil, false
	}
	var ident *pubIdentity
	rateLimit := 0
	if token != "" && ws.settings != nil {
		if master := ws.settings.GetAPIKey(); master != "" &&
			subtle.ConstantTimeCompare([]byte(token), []byte(master)) == 1 {
			ident = &pubIdentity{KeyID: "master", Scopes: []string{publicapi.ScopeAdmin}}
			rateLimit = publicapi.MasterRatePerMin
		}
	}
	if ident == nil && token != "" && ws.db != nil {
		if key := ws.db.FindPublicAPIKeyByHash(publicapi.HashKey(token)); key != nil {
			if !publicapi.Allowed(key.Scopes, r.Method, r.URL.Path) {
				pubErr(w, http.StatusForbidden, "insufficient_scope",
					"This API key does not have the "+publicapi.RequiredScope(r.Method, r.URL.Path)+" scope")
				return nil, false
			}
			ident = &pubIdentity{KeyID: key.ID, Scopes: key.Scopes}
			rateLimit = key.RatePerMin
			if time.Now().Unix()-key.LastUsedAt > 60 {
				id := key.ID
				_ = ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
					for i := range st.Keys {
						if st.Keys[i].ID == id {
							st.Keys[i].LastUsedAt = time.Now().Unix()
						}
					}
					return nil
				})
			}
		}
	}
	if ident == nil {
		if !publicapi.NoteAuthFailure(netutil.PeerIP(r)) {
			w.Header().Set("Retry-After", "60")
			pubErr(w, http.StatusTooManyRequests, "rate_limited", "Too many failed authentication attempts")
			return nil, false
		}
		pubErr(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing API key")
		return nil, false
	}
	ok, limit, remaining, reset := publicapi.Shared.Allow(ident.KeyID, rateLimit)
	publicapi.SetRateHeaders(w, limit, remaining, reset)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(reset).Seconds()))))
		pubErr(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded for this API key")
		return nil, false
	}
	return ident, true
}

// pubIdempotent runs a money operation once per Idempotency-Key:
// a retry with the same key (same API key + route) replays the
// first response instead of charging twice. No header = run plain.
// pubIdempotencyMu serialises check-execute-record so two
// concurrent retries with the same key cannot both execute.
var pubIdempotencyMu sync.Mutex

func (ws *WebServer) pubIdempotent(w http.ResponseWriter, r *http.Request, ident *pubIdentity, run func(http.ResponseWriter)) {
	header := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if header == "" || ws.db == nil {
		run(w)
		return
	}
	// Read the payload first: the record pins its hash, so the
	// same key with a different payload is a 409 instead of
	// replaying the first charge's response. The body is restored
	// for the handler.
	var payload []byte
	if r.Body != nil {
		payload, _ = io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		r.Body = io.NopCloser(bytes.NewReader(payload))
	}
	bodySum := sha256.Sum256(payload)
	bodyHash := hex.EncodeToString(bodySum[:])
	pubIdempotencyMu.Lock()
	defer pubIdempotencyMu.Unlock()
	sum := sha256.Sum256([]byte(ident.KeyID + "|" + r.Method + "|" + r.URL.Path + "|" + header))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	st := ws.db.LoadPublicAPIState()
	for _, rec := range st.Idempotency {
		if rec.Key != hash {
			continue
		}
		if rec.BodyHash != "" && rec.BodyHash != bodyHash {
			pubErr(w, http.StatusConflict, "idempotency_conflict",
				"Idempotency-Key was already used with a different payload")
			return
		}
		if rec.Pending {
			// A previous attempt reserved this key and its
			// outcome was never pinned (crash or store failure
			// after the money moved). Refusing is the only safe
			// answer: re-running could charge twice.
			pubErr(w, http.StatusConflict, "idempotency_pending",
				"a previous request with this Idempotency-Key did not finish; reconcile before retrying with a new key")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Idempotency-Replayed", "true")
		w.WriteHeader(rec.Status)
		_, _ = w.Write([]byte(rec.Body))
		return
	}
	// Capacity: unexpired records are never evicted to make room,
	// so a full store refuses BEFORE money moves.
	live := 0
	for _, rec := range st.Idempotency {
		if rec.CreatedAt >= now-database.IdempotencyRetentionSecs {
			live++
		}
	}
	if live >= database.MaxPublicIdempotency {
		pubErr(w, http.StatusServiceUnavailable, "idempotency_store_full",
			"idempotency record store is full; retry later")
		return
	}
	// Reserve BEFORE executing: if storing the outcome later
	// fails, the pending record blocks a double-executing retry.
	if err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Idempotency = append(st.Idempotency, database.PublicIdempotencyRecord{
			Key: hash, BodyHash: bodyHash, Pending: true, CreatedAt: now,
		})
		return nil
	}); err != nil {
		pubErr(w, http.StatusInternalServerError, "internal",
			"idempotency record could not be stored; operation not executed")
		return
	}
	rec := &pubRecorder{ResponseWriter: w, status: http.StatusOK}
	run(rec)
	body := rec.body.Bytes()
	if rec.status >= 400 {
		// Validation/insufficient-funds outcomes stay retryable:
		// drop the reservation so a corrected payload can run.
		// If the drop fails the pending record remains and blocks
		// retries — safe side, never a double charge.
		_ = ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			kept := st.Idempotency[:0]
			for _, existing := range st.Idempotency {
				if existing.Key != hash {
					kept = append(kept, existing)
				}
			}
			st.Idempotency = kept
			return nil
		})
	} else if err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		for i := range st.Idempotency {
			if st.Idempotency[i].Key == hash {
				st.Idempotency[i].Pending = false
				st.Idempotency[i].Status = rec.status
				st.Idempotency[i].Body = string(body)
				return nil
			}
		}
		return nil
	}); err != nil {
		// Money moved, outcome unpinned, pending record stays:
		// report the unknown outcome honestly; a retry with this
		// key gets idempotency_pending, not a second charge.
		pubErr(w, http.StatusInternalServerError, "internal",
			"operation executed but its idempotency record could not be stored; do not retry with a new key without reconciling")
		return
	}
	for k, vs := range rec.Header() {
		w.Header()[k] = vs
	}
	w.WriteHeader(rec.status)
	_, _ = w.Write(body)
}

type pubRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
	header http.Header
}

func (p *pubRecorder) Header() http.Header {
	if p.header == nil {
		p.header = http.Header{}
	}
	return p.header
}
func (p *pubRecorder) WriteHeader(status int) { p.status = status }
func (p *pubRecorder) Write(b []byte) (int, error) {
	return p.body.Write(b)
}

func pubDecode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		pubErr(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
		return false
	}
	return true
}

func pubPagination(r *http.Request) (limit, offset int) {
	limit, offset = 100, 0
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, 500)
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v > 0 {
		offset = v
	}
	return limit, offset
}

func pubPage[T any](items []T, limit, offset int) ([]T, int) {
	total := len(items)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	page := items[offset:end]
	if page == nil {
		page = []T{}
	}
	return page, total
}

// registerPublicAPI mounts the new resources on both prefixes plus
// the dashboard twins. Called from buildAdminMux.
func (ws *WebServer) registerPublicAPI(mux *http.ServeMux) {
	for _, prefix := range []string{"/api/v1", "/api/v2"} {
		for _, res := range []string{"nodes", "resellers", "wallet", "orders", "tickets", "plans", "api-keys", "webhooks"} {
			mux.HandleFunc(prefix+"/"+res, ws.handlePublicResource)
			mux.HandleFunc(prefix+"/"+res+"/", ws.handlePublicResource)
		}
		mux.HandleFunc(prefix+"/openapi.json", ws.handlePublicOpenAPI)
	}
	// Unknown /api/v1|v2 routes: plain 404 by default (historical),
	// standard error envelope on opt-in (1.0.37), so the envelope
	// really covers every API path. Registered here, not in the
	// legacy router, whose route table the docs spec mirrors.
	for _, prefix := range []string{"/api/v1/", "/api/v2/"} {
		mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
			if publicapi.EnvelopeWanted(r) {
				pubErr(w, http.StatusNotFound, "not_found", "unknown API route")
				return
			}
			http.NotFound(w, r)
		})
	}
	mux.HandleFunc("/api/v2/docs", ws.handlePublicDocs)
	// Dashboard twins for the React API page (admin session).
	for _, res := range []string{"api-keys", "webhooks"} {
		mux.HandleFunc("/api/public-api/"+res, ws.handlePanelPublicResource)
		mux.HandleFunc("/api/public-api/"+res+"/", ws.handlePanelPublicResource)
	}
}

func (ws *WebServer) handlePanelPublicResource(w http.ResponseWriter, r *http.Request) {
	ident, ok := ws.pubAuth(w, r, true)
	if !ok {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/public-api"), "/")
	ws.dispatchPublic(w, r, ident, rest)
}

func (ws *WebServer) handlePublicResource(w http.ResponseWriter, r *http.Request) {
	ident, ok := ws.pubAuth(w, r, false)
	if !ok {
		return
	}
	rest := r.URL.Path
	for _, p := range []string{"/api/v1/", "/api/v2/"} {
		rest = strings.TrimPrefix(rest, p)
	}
	ws.dispatchPublic(w, r, ident, strings.Trim(rest, "/"))
}

func (ws *WebServer) dispatchPublic(w http.ResponseWriter, r *http.Request, ident *pubIdentity, rest string) {
	parts := strings.Split(rest, "/")
	switch parts[0] {
	case "nodes":
		ws.pubNodes(w, r, parts)
	case "resellers":
		ws.pubResellers(w, r, ident, parts)
	case "wallet":
		ws.pubWallet(w, r, ident, parts)
	case "orders":
		ws.pubOrders(w, r, parts)
	case "tickets":
		ws.pubTickets(w, r, ident, parts)
	case "plans":
		ws.pubPlans(w, r, parts)
	case "api-keys":
		ws.pubAPIKeys(w, r, ident, parts)
	case "webhooks":
		ws.pubWebhooks(w, r, ident, parts)
	default:
		pubErr(w, http.StatusNotFound, "not_found", "unknown resource")
	}
}
