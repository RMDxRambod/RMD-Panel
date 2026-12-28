// API v2 (RFC-oriented contract), plus the v1 deprecation markers.
//
// v2 exists because v1's contract grew by accretion and no redesign could be
// done in place without breaking every deployed bot: create says `ip` and
// update says `allowed_ip`; the list is a bare array but the single is a bare
// object; errors are `{"error": "..."}`. The user chose the versioned
// transition, so v1 keeps its shape (with security fixes and a Deprecation
// header) while v2 is the contract new integrations are documented against.
//
// v2 rules, applied uniformly:
//   - errors are RFC 9457 application/problem+json;
//   - lists answer {items, next_cursor} with a bounded limit;
//   - one client DTO with symmetric field names (allowed_ips both ways);
//   - actions are POST /clients/{id}/actions/{action};
//   - unknown JSON fields are refused (a typo'd key must not be silently
//     dropped — v1 created lifetime accounts that way).
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/service"
	"whiteprivatedns/internal/version"
)

// v2LimitMax bounds list sizes; v2LimitDefault applies when the caller asks
// for nothing.
const (
	v2LimitMax     = 200
	v2LimitDefault = 50
)

// writeProblem answers with RFC 9457 application/problem+json. type is a
// short stable identifier (e.g. "invalid_request"); detail is the human
// sentence. Status is also in the body per the RFC, so a log reader never has
// to correlate two sources.
func writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":     "https://whiteprivatedns.dev/problems/" + typ,
		"title":    http.StatusText(status),
		"status":   status,
		"detail":   detail,
		"instance": "/api/v2",
	})
}

// decodeStrict decodes a JSON body into dst, refusing unknown fields and any
// trailing data after the first JSON value. v1's decoder ignored unknown
// fields, which is how `{"expires_days": 30}` produced a lifetime account —
// the typo fell on the floor and nothing said so; the trailing-data check
// closes the frame boundary, where `{"a":1}{"b":2}` would otherwise be
// accepted on the first object and the second silently dropped.
func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", err.Error())
		return false
	}
	if dec.More() {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "unexpected trailing data after the JSON object")
		return false
	}
	return true
}

// v2ClientDTO is the single client shape: create, read and update all speak
// it, and the field names match in both directions (v1's ip/allowed_ip split
// is the asymmetry this exists to end).
type v2ClientDTO struct {
	ID               string   `json:"id"`
	DisplayName      string   `json:"display_name"`
	Customer         string   `json:"customer,omitempty"`
	DownloadEnabled  bool     `json:"download_enabled"`
	Token            string   `json:"token"`
	AllowedIPs       []string `json:"allowed_ips"`
	ExpiresAt        string   `json:"expires_at,omitempty"` // RFC 3339 UTC; absent = lifetime
	QuotaLimitBytes  float64  `json:"quota_limit_gb"`       // 0 = unlimited (unit kept for v1 parity)
	TrafficUsedBytes uint64   `json:"traffic_used_bytes"`
	TrafficUsedGB    float64  `json:"traffic_used_gb"`
	QuotaExceeded    bool     `json:"quota_exceeded"`
	QuotaResetCycle  string   `json:"quota_reset_cycle"` // "", daily, weekly, monthly
	PolicyIDs        []string `json:"policy_ids"`
	ProfilePlan      string   `json:"profile_plan"`
	Note             string   `json:"note,omitempty"`
	Enabled          bool     `json:"enabled"`
	// Credential surface, exactly as /api/clients v1 exposes it to
	// admin/operator/master-key callers; emptied for viewer sessions by
	// redactViewForRole, and never on any public route.
	RegisterSecret string `json:"register_secret,omitempty"`
	// Delivery fields, identical names on both panels.
	SubscriptionURL string `json:"subscription_url"`
	DNSPrimary      string `json:"dns_primary"`
	DNSSecondary    string `json:"dns_secondary"`
	DNSPairStatus   string `json:"dns_pair_status"`
	IPPassword      string `json:"ip_password"`
	Username        string `json:"username"`
	ClientLimit     int    `json:"client_limit"`
	MaxClients      int    `json:"max_clients"`
}

// RegisterRoutesV2 attaches the /api/v2 endpoints.
func (a *API) RegisterRoutesV2(mux *http.ServeMux) {
	mux.HandleFunc("/api/v2/version", a.BindGate(a.handleV2Version))
	mux.HandleFunc("/api/v2/status", a.SecurityMiddleware(a.handleV2Status))
	mux.HandleFunc("/api/v2/clients", a.SecurityMiddleware(a.handleV2Clients))
	mux.HandleFunc("/api/v2/clients/", a.SecurityMiddleware(a.handleV2ClientItem))
	mux.HandleFunc("/api/v2/policies", a.SecurityMiddleware(a.handleV2Policies))
	mux.HandleFunc("/api/v2/cache/flush", a.SecurityMiddleware(a.handleV2FlushCache))
	mux.HandleFunc("/api/v2/sales-bot/config", a.SecurityMiddleware(a.handleV2SalesBotConfig))
	mux.HandleFunc("/api/v2/backup", a.SecurityMiddleware(a.handleV2Backup))
	// Stats exists on v1 and on the host panel's v1+v2; v2 was the
	// odd one out (1.0.37 parity).
	mux.HandleFunc("/api/v2/stats", a.SecurityMiddleware(a.handleStats))
}

// DeprecateV1 wraps a v1 route handler with the deprecation markers. The
// Sunset date is the earliest v1 could be removed — one minor version of
// overlap, per the transition the user chose. Both the RFC 8594 Sunset header
// and the classic Deprecation header are set (the latter predates the I-D
// and is what most clients actually look at).
func (a *API) DeprecateV1(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Deprecation", "true")
		w.Header().Set("Sunset", "Wed, 01 Jul 2026 00:00:00 GMT")
		w.Header().Set("Link", `</api/v2/version>; rel="successor-version"`)
		next(w, r)
	}
}

func (a *API) handleV2Version(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": version.Get(),
		"api":     "v2",
	})
}

func (a *API) handleV2Status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or HEAD only")
		return
	}
	stats := a.stats.GetLiveStats()
	publicIP, apiBind := a.settings.Endpoint()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    "healthy",
		"healthy":   true,
		"version":   version.Get(),
		"clients":   a.clients.Count(),
		"telemetry": stats,
		"public_ip": publicIP,
		"api_bind":  apiBind,
	})
}

// handleV2Clients: GET lists with cursor pagination, POST creates.
func (a *API) handleV2Clients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		clients, err := a.clients.ListClientViews()
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		limit := v2LimitDefault
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				writeProblem(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
				return
			}
			if n > v2LimitMax {
				writeProblem(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("limit must be at most %d", v2LimitMax))
				return
			}
			limit = n
		}
		cursor := strings.TrimSpace(r.URL.Query().Get("cursor"))
		start := 0
		if cursor != "" {
			n, err := strconv.Atoi(cursor)
			if err != nil || n < 0 {
				writeProblem(w, http.StatusBadRequest, "invalid_request", "cursor is not valid")
				return
			}
			start = n
		}
		if start > len(clients) {
			start = len(clients)
		}
		end := start + limit
		if end > len(clients) {
			end = len(clients)
		}
		page := clients[start:end]
		items := make([]v2ClientDTO, 0, len(page))
		res := a.newDeliveryResolver()
		for _, c := range page {
			items = append(items, a.v2ViewToDTOWith(r, c, res))
		}
		var next string
		if end < len(clients) {
			next = strconv.Itoa(end)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":       items,
			"next_cursor": next, // absent (empty) on the last page
		})

	case http.MethodPost:
		a.idempotentClientCreate(w, r, func(w http.ResponseWriter) {
			a.handleV2ClientsCreate(w, r)
		})

	default:
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET, HEAD or POST")
	}
}

// handleV2ClientsCreate is the POST /api/v2/clients body, run
// under the idempotency runner by handleV2Clients.
func (a *API) handleV2ClientsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName     string   `json:"display_name"`
		Username        string   `json:"username"` // host-panel alias
		Name            string   `json:"name"`     // v1 alias
		Customer        string   `json:"customer"`
		ValidityDays    int      `json:"validity_days"`
		Days            int      `json:"days"` // host-panel alias
		Months          int      `json:"months"`
		ClientLimit     int      `json:"client_limit"` // host-panel IP cap
		MaxClients      int      `json:"max_clients"`
		AllowedIPs      []string `json:"allowed_ips"`
		Enabled         *bool    `json:"enabled"`
		DownloadEnabled *bool    `json:"download_enabled"`
		NodeID          string   `json:"node_id"`
		QuotaLimitGB    float64  `json:"quota_limit_gb"`
		QuotaResetCycle string   `json:"quota_reset_cycle"`
		PolicyIDs       []string `json:"policy_ids"`
		ProfilePlan     string   `json:"profile_plan"`
		Note            string   `json:"note"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.DisplayName == "" {
		req.DisplayName = req.Username
	}
	if req.DisplayName == "" {
		req.DisplayName = req.Name
	}
	if req.ValidityDays == 0 {
		req.ValidityDays = req.Days
	}
	if req.ClientLimit == 0 {
		req.ClientLimit = req.MaxClients
	}
	if strings.TrimSpace(req.DisplayName) == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "display_name (or username) is required")
		return
	}
	client, err := a.clients.ProvisionClient(service.CreateClientRequest{
		Name:              req.DisplayName,
		Customer:          req.Customer,
		Days:              req.ValidityDays,
		Months:            req.Months,
		IPs:               req.AllowedIPs,
		Enabled:           req.Enabled,
		DownloadEnabled:   req.DownloadEnabled,
		NodeID:            req.NodeID,
		TrafficLimitGB:    req.QuotaLimitGB,
		TrafficResetCycle: req.QuotaResetCycle,
		Note:              req.Note,
		CustomPolicies:    req.PolicyIDs,
		ProfilePlan:       req.ProfilePlan,
		MaxClients:        req.ClientLimit,
	})
	if err != nil {
		writeClientErr(w, err)
		return
	}
	if err := a.bumpNode(client.NodeID); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	w.Header().Set("Location", "/api/v2/clients/"+client.ID)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(a.v2ViewToDTO(r, a.clients.ViewClient(client)))
}

// handleV2ClientItem: one client, actions under /actions/{name}.
func (a *API) handleV2ClientItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v2/clients/")
	rest = strings.TrimSpace(strings.TrimSuffix(rest, "/"))

	if clientID, action, ok := strings.Cut(rest, "/actions/"); ok {
		if r.Method != http.MethodPost {
			writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
			return
		}
		a.v2ClientAction(w, r, clientID, action)
		return
	}

	id := rest
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		client, err := a.clients.GetClient(id)
		if err != nil {
			writeProblem(w, http.StatusNotFound, "not_found", "no client with that id")
			return
		}
		_ = json.NewEncoder(w).Encode(a.v2ViewToDTO(r, a.clients.ViewClient(client)))

	case http.MethodPatch:
		var req v2PatchRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		// allowed_ips is the full list (host parity), bounded by
		// the client cap in the service layer.
		before, _ := a.clients.GetClient(id)
		if req.Enabled != nil || req.ValidityDaysAdd != nil {
			if err := a.settleClientBilling(id); err != nil {
				writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
		}
		updated, err := a.clients.UpdateClient(id, req.toService())
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if before != nil && before.NodeID != updated.NodeID {
			if err := a.bumpNode(before.NodeID); err != nil {
				writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
		}
		if err := a.bumpNode(updated.NodeID); err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(a.v2ViewToDTO(r, a.clients.ViewClient(updated)))

	case http.MethodDelete:
		// NodeID is read before the delete; the bump lands after
		// it so the gateway re-pull sees the client gone.
		before, _ := a.clients.GetClient(id)
		// Round 12: delete + segment end in ONE transaction.
		if err := a.deleteClientAtomic(id, before); err != nil {
			writeClientErr(w, err)
			return
		}
		if before != nil {
			if err := a.bumpNode(before.NodeID); err != nil {
				writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET, HEAD, PATCH or DELETE")
	}
}

// v2PatchRequest carries only the fields a PATCH may change; every pointer is
// nil-when-absent so "not sent" and "sent empty" stay distinguishable — the
// difference between leaving a note alone and clearing it.
type v2PatchRequest struct {
	DisplayName     *string   `json:"display_name"`
	Customer        *string   `json:"customer"`
	DownloadEnabled *bool     `json:"download_enabled"`
	AllowedIPs      *[]string `json:"allowed_ips"`
	QuotaLimitGB    *float64  `json:"quota_limit_gb"`
	QuotaResetCycle *string   `json:"quota_reset_cycle"`
	Note            *string   `json:"note"`
	PolicyIDs       *[]string `json:"policy_ids"`
	ProfilePlan     *string   `json:"profile_plan"`
	Enabled         *bool     `json:"enabled"`
	ValidityDaysAdd *int      `json:"validity_days_add"`
	MaxClients      *int      `json:"max_clients"`
	ClientLimit     *int      `json:"client_limit"`
}

func (p v2PatchRequest) toService() service.UpdateClientRequest {
	req := service.UpdateClientRequest{}
	if p.DisplayName != nil {
		req.Name = p.DisplayName
	}
	if p.Customer != nil {
		req.Customer = p.Customer
	}
	if p.DownloadEnabled != nil {
		req.DownloadEnabled = p.DownloadEnabled
	}
	if p.AllowedIPs != nil {
		// Full list (host parity); sent-empty clears the binding.
		req.AllowedIPs = p.AllowedIPs
	}
	if p.PolicyIDs != nil {
		req.CustomPolicies = p.PolicyIDs
	}
	if p.QuotaLimitGB != nil {
		req.TrafficLimitGB = p.QuotaLimitGB
	}
	if p.QuotaResetCycle != nil {
		req.TrafficResetCycle = p.QuotaResetCycle
	}
	if p.Note != nil {
		req.Note = p.Note
	}
	if p.ProfilePlan != nil {
		req.ProfilePlan = p.ProfilePlan
	}
	if p.Enabled != nil {
		req.Enabled = p.Enabled
	}
	if p.ValidityDaysAdd != nil {
		req.DaysToAdd = p.ValidityDaysAdd
	}
	req.MaxClients = p.MaxClients
	req.ClientLimit = p.ClientLimit
	return req
}

func (a *API) v2ClientAction(w http.ResponseWriter, r *http.Request, clientID, action string) {
	view := func() {
		client, err := a.clients.GetClient(clientID)
		if err != nil {
			writeProblem(w, http.StatusNotFound, "not_found", "no client with that id")
			return
		}
		_ = json.NewEncoder(w).Encode(a.v2ViewToDTO(r, a.clients.ViewClient(client)))
	}
	bump := func() bool {
		if err := a.bumpClientNode(clientID); err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return false
		}
		return true
	}
	switch action {
	case "reset-traffic":
		// Round 16: settle the owning panel before the counter
		// is erased (manual accumulator fold).
		if err := a.settleClientBilling(clientID); err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if err := a.clients.ResetClientTraffic(clientID); err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"reset": true})
	case "regenerate-uuid":
		newUUID, err := a.clients.RegenerateUUID(clientID)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"uuid": newUUID})
	case "regenerate-secret", "regenerate-token":
		secret, err := a.clients.RegenerateRegisterSecret(clientID)
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"register_secret": secret})
	case "renew":
		var req struct {
			Days int `json:"days"`
		}
		if !decodeStrict(w, r, &req) {
			return
		}
		if req.Days <= 0 {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "days must be a positive integer")
			return
		}
		if err := a.settleClientBilling(clientID); err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if err := a.clients.RenewClient(clientID, req.Days); err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		view()
	case "toggle":
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		// Body optional: empty toggles, {"enabled":bool} sets.
		if r.ContentLength != 0 {
			if !decodeStrict(w, r, &req) {
				return
			}
		}
		current, err := a.clients.GetClient(clientID)
		if err != nil {
			writeProblem(w, http.StatusNotFound, "not_found", "no client with that id")
			return
		}
		enabled := !current.Enabled
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if err := a.settleClientBilling(clientID); err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if _, err := a.clients.ToggleClient(clientID, enabled); err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		view()
	case "add-ip", "remove-ip", "ips/add", "ips/remove":
		var req struct {
			IP string `json:"ip"`
		}
		if !decodeStrict(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.IP) == "" {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "ip is required")
			return
		}
		var err error
		if action == "add-ip" || action == "ips/add" {
			err = a.clients.SetClientIP(clientID, req.IP)
		} else {
			err = a.clients.RemoveClientIP(clientID, req.IP)
		}
		if err != nil {
			writeClientErr(w, err)
			return
		}
		if !bump() {
			return
		}
		view()
	default:
		writeProblem(w, http.StatusNotFound, "unknown_action", "actions are reset-traffic, regenerate-uuid, regenerate-secret (alias regenerate-token), renew, toggle, add-ip (alias ips/add) and remove-ip (alias ips/remove)")
	}
}

func (a *API) handleV2Policies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		policies, err := a.db.ListPolicies()
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":   policies,
			"catalog": a.matcher.PolicyCatalog(),
		})
	default:
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or HEAD")
	}
}

func (a *API) handleV2FlushCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	if a.cache != nil {
		a.cache.Flush()
	}
	if err := a.flushGatewayCaches(); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"flushed": true})
}

// v2ViewToDTO converts the service view into the v2 wire shape. A
// viewer session gets the redacted view first, so token, note and
// register_secret arrive empty (the DTO carries no UUID at all).
func (a *API) v2ViewToDTO(r *http.Request, c service.ClientView) v2ClientDTO {
	return a.v2ViewToDTOWith(r, c, nil)
}

func (a *API) v2ViewToDTOWith(r *http.Request, c service.ClientView, res *deliveryResolver) v2ClientDTO {
	c = redactViewForRole(r, c)
	dto := v2ClientDTO{
		ID:               c.ID,
		DisplayName:      c.Name,
		Customer:         c.Customer,
		DownloadEnabled:  c.DownloadEnabled,
		Token:            c.Token,
		AllowedIPs:       c.AllowedIPs,
		QuotaLimitBytes:  c.TrafficLimitGB,
		TrafficUsedBytes: c.TrafficUsedBytes,
		TrafficUsedGB:    float64(c.TrafficUsedBytes) / (1024 * 1024 * 1024),
		QuotaExceeded:    c.QuotaExceeded,
		QuotaResetCycle:  c.TrafficResetCycle,
		PolicyIDs:        c.CustomPolicies,
		ProfilePlan:      c.ProfilePlan,
		Note:             c.Note,
		Enabled:          c.Enabled,
		RegisterSecret:   c.RegisterSecret,
	}
	if !c.ExpiresAt.IsZero() {
		dto.ExpiresAt = c.ExpiresAt.UTC().Format(timeFormatRFC3339)
	}
	dto.SubscriptionURL, dto.DNSPrimary, dto.DNSSecondary, dto.IPPassword =
		a.deliveryFieldsWith(r, &c.Client, res)
	dto.DNSPairStatus = apiPairStatus(dto.DNSPrimary, dto.DNSSecondary)
	dto.Username = c.Name
	dto.ClientLimit = c.MaxClients
	dto.MaxClients = c.MaxClients
	return dto
}

const timeFormatRFC3339 = "2006-01-02T15:04:05Z07:00"

func firstNonEmpty(ss []string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
