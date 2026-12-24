package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
)

// Node-master side of the server panel: the same contract the
// nodeagent speaks to the host panel —
//
//	POST /api/node/join       one-time join code -> provisional credential
//	POST /api/node/heartbeat  Bearer credential -> desired state + config
//
// outside the admin path, credential-gated. Join lands in
// pending_approval with no routing/user config; approval mints the
// final credential (delivered via the provisional heartbeat, kept
// until first used so a lost response cannot strand the node) and
// auto-creates the default logical node. Config is a full versioned
// snapshot per gateway: only that gateway's tenants, and inside a
// tenant only its assigned users whose owner may use that node —
// multi-tenant isolation equivalent to the host's gateway_config.

const (
	nodeJoinCodeTTLSeconds      = 30 * 60
	nodeHeartbeatIntervalSecond = 30
	nodeOnlineWindowSeconds     = 120
)

func boolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func sortGatewaysInternalFirst(gateways []database.Gateway) {
	for i := range gateways {
		if isInternalGateway(&gateways[i]) && i != 0 {
			g := gateways[i]
			copy(gateways[1:i+1], gateways[0:i])
			gateways[0] = g
			return
		}
	}
}

func nodeSecretHash(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

func newNodeSecret(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func (ws *WebServer) bumpGatewayConfig(gatewayID string, now int64) {
	if gatewayID == "" {
		return
	}
	g, err := ws.db.GetGateway(gatewayID)
	if err != nil {
		return
	}
	g.ConfigVersion++
	g.UpdatedAt = now
	_ = ws.db.SaveGateway(*g)
}

func (ws *WebServer) bumpAllGatewayConfigs(now int64) {
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return
	}
	for _, g := range gateways {
		g.ConfigVersion++
		g.UpdatedAt = now
		_ = ws.db.SaveGateway(g)
	}
}

func (ws *WebServer) bumpGatewayForNode(nodeID string, now int64) {
	if nodeID == "" {
		return
	}
	if node, err := ws.db.GetLogicalNode(nodeID); err == nil {
		ws.bumpGatewayConfig(node.GatewayID, now)
	}
}

// issueJoinCode revokes pending codes and issues a fresh one; only
// the hash is stored, the raw code is returned exactly once.
func (ws *WebServer) issueJoinCode(gatewayID string, now int64) (string, error) {
	codes, _ := ws.db.ListJoinCodes(gatewayID)
	for _, c := range codes {
		if c.UsedAt == 0 && c.RevokedAt == 0 {
			c.RevokedAt = now
			_ = ws.db.SaveJoinCode(c)
		}
	}
	raw := newNodeSecret("rmd_join_", 24)
	err := ws.db.SaveJoinCode(database.GatewayJoinCode{
		ID: sbRandomHex(16), GatewayID: gatewayID, CodeHash: nodeSecretHash(raw),
		ExpiresAt: now + nodeJoinCodeTTLSeconds, CreatedAt: now,
	})
	return raw, err
}

// ensureDefaultLogicalNode: every approved gateway gets one default
// logical node automatically; deleting it later does not resurrect.
func (ws *WebServer) ensureDefaultLogicalNode(g *database.Gateway, now int64) {
	nodes, _ := ws.db.ListLogicalNodes(g.ID)
	if len(nodes) > 0 {
		if !g.DefaultNodeDone {
			g.DefaultNodeDone = true
			_ = ws.db.SaveGateway(*g)
		}
		return
	}
	if g.DefaultNodeDone {
		return
	}
	slug := regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(g.Name), "-")
	slug = strings.Trim(slug, "-")
	if len(slug) > 40 {
		slug = slug[:40]
	}
	if slug == "" {
		slug = "node"
	}
	tenant := slug + "-" + sbRandomHex(3)
	_ = ws.db.SaveLogicalNode(database.LogicalNode{
		ID: sbRandomHex(16), GatewayID: g.ID, TenantID: tenant, Name: g.Name,
		Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	})
	g.DefaultNodeDone = true
	_ = ws.db.SaveGateway(*g)
}

// --- views ---------------------------------------------------------------------

type gatewayView struct {
	database.Gateway
	CredentialHash            string                 `json:"credential_hash,omitempty"`
	PrevCredentialHash        string                 `json:"prev_credential_hash,omitempty"`
	ProvisionalCredentialHash string                 `json:"provisional_credential_hash,omitempty"`
	ProvisionalCredential     string                 `json:"provisional_credential,omitempty"`
	PendingCredential         string                 `json:"pending_credential,omitempty"`
	Online                    bool                   `json:"online"`
	Status                    string                 `json:"status"`
	Nodes                     []database.LogicalNode `json:"nodes"`
	// Default-node extras (1.0.38): active assigned users (the
	// disable warning count), live engine counters, and the last
	// reported query batch for external nodes (admin-only).
	ActiveUsers   int              `json:"active_users,omitempty"`
	EngineRunning bool             `json:"engine_running,omitempty"`
	Stats         map[string]any   `json:"stats,omitempty"`
	RecentQueries []map[string]any `json:"recent_queries,omitempty"`
}

func (ws *WebServer) viewGateway(g *database.Gateway, now int64) gatewayView {
	v := gatewayView{Gateway: *g}
	v.CredentialHash, v.PrevCredentialHash, v.ProvisionalCredentialHash = "", "", ""
	v.ProvisionalCredential, v.PendingCredential = "", ""
	if isInternalGateway(g) {
		// The internal engine has no heartbeat: online is the real
		// listener state. With no engine wired (test harness) an
		// enabled default node reads online.
		v.EngineRunning = ws.defaultNodeRunning()
		v.Online = g.Enabled && (ws.defaultEngine == nil || v.EngineRunning)
		v.ActiveUsers = ws.defaultNodeActiveUsers(now)
		v.Stats = ws.defaultNodeStats()
	} else {
		v.Online = g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds
		if g.RecentQueriesJSON != "" {
			_ = json.Unmarshal([]byte(g.RecentQueriesJSON), &v.RecentQueries)
		}
	}
	switch {
	case !g.Enabled:
		v.Status = "disabled"
	case v.Online:
		v.Status = "online"
	case isInternalGateway(g):
		v.Status = "offline"
	case g.LastHeartbeatAt > 0:
		v.Status = "offline"
	default:
		v.Status = "pending_join"
	}
	nodes, _ := ws.db.ListLogicalNodes(g.ID)
	if nodes == nil {
		nodes = []database.LogicalNode{}
	}
	v.Nodes = nodes
	return v
}

// nodeViewsForReseller: allowed logical nodes with gateway name and
// plain online/offline state (buyer-facing copy stays jargon-free).
func (ws *WebServer) nodeViewsForReseller(reseller *database.Reseller) []map[string]any {
	now := time.Now().Unix()
	allowed := map[string]bool{}
	for _, id := range ws.allowedNodeIDsFor(reseller) {
		allowed[id] = true
	}
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	out := []map[string]any{}
	for _, n := range nodes {
		if !allowed[n.ID] {
			continue
		}
		g := byID[n.GatewayID]
		online := false
		if g != nil && isInternalGateway(g) {
			online = g.Enabled && (ws.defaultEngine == nil || ws.defaultNodeRunning())
		} else if g != nil {
			online = g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
				g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds
		}
		entry := map[string]any{
			"id": n.ID, "tenant_id": n.TenantID, "name": n.Name,
			"enabled": n.Enabled, "plan": n.Plan, "gateway_id": n.GatewayID,
			"online": online, "is_internal": isInternalNode(&n),
		}
		if g != nil {
			entry["gateway_name"] = g.Name
			entry["domain"] = g.Domain
			entry["server_ip"] = g.ServerIP
			if entry["server_ip"] == "" {
				entry["server_ip"] = g.LastReportedIP
			}
		}
		out = append(out, entry)
	}
	return out
}

// --- gateway config (heartbeat snapshot) ---------------------------------------

func (ws *WebServer) planDefinitions() map[string][]string {
	if ws.matcher != nil {
		if defs := ws.matcher.PlanDefinitions(); len(defs) > 0 {
			return defs
		}
	}
	return matcher.DefaultPlanDefinitions()
}

// gatewayConfig builds the versioned snapshot for one gateway.
// Before approval no routing/user/plan config is delivered at all.
// Suspended resellers' users are delivered disabled (data kept), so
// they drop out of service and return automatically on charge.
func (ws *WebServer) gatewayConfig(g *database.Gateway, now int64) map[string]any {
	approval := g.ApprovalStatus
	if approval == "" {
		approval = database.GatewayAwaitingJoin
	}
	approved := approval == database.GatewayApproved
	enabled := g.Enabled && approved
	nodes := []map[string]any{}
	tenants := []map[string]any{}
	allUsers := []map[string]any{}
	planDefs := map[string][]string{}
	rules := ws.loadRulesConfig()
	customBlocked, _ := rules["custom_blocked"].([]string)
	customDirect, _ := rules["custom_direct"].([]string)
	if customBlocked == nil {
		customBlocked = []string{}
	}
	if customDirect == nil {
		customDirect = []string{}
	}
	if approved {
		// Settle PAYG first so an exhausted panel drops out of this
		// very config instead of the next periodic run.
		ws.billAllResellerWallets(now)
		planDefs = ws.planDefinitions()
		resellers, _ := ws.db.ListResellers()
		wallets, _ := ws.db.ListResellerWallets()
		resellerByID := map[string]*database.Reseller{}
		for i := range resellers {
			resellerByID[resellers[i].ID] = &resellers[i]
		}
		walletByID := map[string]*database.ResellerWallet{}
		for i := range wallets {
			walletByID[wallets[i].ResellerID] = &wallets[i]
		}
		clients, _ := ws.db.ListClientsRaw()
		logical, _ := ws.db.ListLogicalNodes(g.ID)
		for _, node := range logical {
			var users []map[string]any
			var tenantClients []map[string]any
			for i := range clients {
				c := &clients[i]
				if c.NodeID != node.ID {
					continue
				}
				// Tenant isolation: a reseller gateway only ever
				// receives that reseller's own users; a master
				// gateway receives master users plus users of
				// resellers assigned this node (master mode) —
				// never another tenant's users.
				if g.OwnerResellerID != "" {
					if c.OwnerResellerID != g.OwnerResellerID {
						continue
					}
				} else if c.OwnerResellerID != "" {
					owner := resellerByID[c.OwnerResellerID]
					if owner == nil || database.NormalizeNodeMode(owner.NodeMode) != database.NodeModeMaster {
						continue
					}
					assigned := false
					for _, id := range owner.AllowedNodeIDs {
						if id == node.ID {
							assigned = true
						}
					}
					if !assigned {
						continue
					}
				}
				serviceActive := true
				if c.OwnerResellerID != "" {
					serviceActive = database.ResellerServiceActive(
						resellerByID[c.OwnerResellerID], walletByID[c.OwnerResellerID], now)
				}
				effective := enabled && node.Enabled && c.Enabled && serviceActive &&
					(c.ExpiresAt.IsZero() || c.ExpiresAt.Unix() > now)
				var expires int64
				if !c.ExpiresAt.IsZero() {
					expires = c.ExpiresAt.Unix()
				}
				users = append(users, map[string]any{
					"user_id": c.ID, "username": c.Name, "node_id": node.ID,
					"tenant_id": node.TenantID, "plan": "gaming",
					"registered_ip": strings.Join(c.AllowedIPs, ","),
					"max_clients":   c.MaxClients, "expires_at": expires,
					"enabled": c.Enabled, "effective_enabled": effective,
					"reseller_id": c.OwnerResellerID, "note": c.Note,
					"download_enabled":    true,
					"traffic_cap_bytes":   int64(c.TrafficLimitGB * 1024 * 1024 * 1024),
					"traffic_reset_cycle": c.TrafficResetCycle,
					"usage_reset_at":      c.TrafficManualResetAt,
				})
				capIPs := c.MaxClients
				ips := c.AllowedIPs
				limit := 16
				if capIPs > 0 {
					limit = capIPs
				}
				if len(ips) > limit {
					ips = ips[:limit]
				}
				if ips == nil {
					ips = []string{}
				}
				policies := c.CustomPolicies
				if policies == nil {
					policies = []string{}
				}
				tenantClients = append(tenantClients, map[string]any{
					"id": c.ID, "name": c.Name, "allowed_ips": ips,
					"profile_plan": "gaming", "custom_policies": policies,
					"download_enabled": true, "max_clients": capIPs,
					"traffic_limit_gb":   c.TrafficLimitGB,
					"traffic_used_bytes": c.TrafficUsedBytes,
					"expires_at":         expires, "enabled": effective,
					"note": c.Note, "traffic_reset_cycle": c.TrafficResetCycle,
					"traffic_reset_at": c.TrafficManualResetAt,
					"token":            c.Token, "register_secret": c.RegisterSecret,
				})
			}
			if users == nil {
				users = []map[string]any{}
			}
			if tenantClients == nil {
				tenantClients = []map[string]any{}
			}
			allUsers = append(allUsers, users...)
			sni := node.SNIDomains
			if sni == nil {
				sni = []string{}
			}
			regIPs := node.RegisteredUserIPs
			if regIPs == nil {
				regIPs = []string{}
			}
			nodes = append(nodes, map[string]any{
				"node_id": node.ID, "tenant_id": node.TenantID, "name": node.Name,
				"enabled": node.Enabled, "effective_enabled": enabled && node.Enabled,
				"plan": "gaming", "sni_domains": sni,
				"registered_user_ips": regIPs, "users": users,
			})
			domain := ""
			if len(sni) > 0 {
				domain = sni[0]
			}
			tenants = append(tenants, map[string]any{
				"tenant_id": node.TenantID, "node_id": node.ID, "name": node.Name,
				"enabled": node.Enabled, "domain": domain, "sni_domains": sni,
				"allowed_plans": []string{"gaming"}, "plan_definitions": planDefs,
				"allow_all": false, "custom_blocked": customBlocked,
				"custom_direct": customDirect, "clients": tenantClients,
			})
		}
	}
	plans := []map[string]any{}
	if approved {
		plans = append(plans, map[string]any{
			"id": "gaming", "label_en": "Gaming", "label_fa": "گیمینگ",
			"policies": planDefs["gaming"],
		})
	}
	return map[string]any{
		"config_version": g.ConfigVersion, "cache_flush_seq": g.CacheFlushSeq,
		"enabled": enabled, "service_active": enabled,
		"approval_status": approval, "gateway_id": g.ID, "name": g.Name,
		"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
		"management":                 map[string]any{"mode": "outbound_heartbeat_pull", "inbound_port_required": false},
		"service_ports":              map[string]int{"dns": 53, "https_sni": 443, "http": 80},
		"sync": map[string]any{
			"mode": "heartbeat_pull", "routing_config_included": approved,
			"assigned_users_included": approved, "plan_catalog_included": approved,
			"plan_definitions_synced": approved,
		},
		"nodes": nodes, "tenants": tenants, "plans": plans,
		"plan_definitions": planDefs, "users": allUsers,
		"transports": map[string]any{
			"doh_enabled": boolOrDefault(g.DoHEnabled, true),
			"dot_enabled": boolOrDefault(g.DoTEnabled, true),
			"acme_domain": g.ACMEDomain, "acme_email": g.ACMEEmail,
			"acme_seq": g.ACMESeq,
		},
	}
}

// --- join / heartbeat ------------------------------------------------------------

type nodeReport struct {
	JoinCode       string         `json:"join_code"`
	InstanceID     string         `json:"instance_id"`
	NodeID         string         `json:"node_id"`
	GatewayID      string         `json:"gateway_id"`
	Mode           string         `json:"mode"`
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	Arch           string         `json:"arch"`
	BindIP         string         `json:"bind_ip"`
	PublicIP       string         `json:"public_ip"`
	Domain         string         `json:"domain"`
	Hostname       string         `json:"hostname"`
	PublicKey      string         `json:"public_key"`
	KeyFingerprint string         `json:"key_fingerprint"`
	Ports          map[string]int `json:"ports"`
	State          string         `json:"state"`
	Enabled        bool           `json:"enabled"`
	Serving        bool           `json:"serving"`
	ConfigVersion  int64          `json:"config_version"`
	Health         struct {
		State         string `json:"state"`
		Serving       bool   `json:"serving"`
		ConfigVersion int64  `json:"config_version"`
		LastError     string `json:"last_error"`
		UptimeSec     int64  `json:"uptime_sec"`
	} `json:"health"`
	Usage struct {
		DNSQueries  uint64  `json:"dns_queries"`
		BytesSent   uint64  `json:"bytes_sent"`
		BytesRecv   uint64  `json:"bytes_recv"`
		CPUPercent  float64 `json:"cpu_percent"`
		MemPercent  float64 `json:"mem_percent"`
		DiskPercent float64 `json:"disk_percent"`
		DiskFreeMB  float64 `json:"disk_free_mb"`
		UptimeSec   int64   `json:"uptime_sec"`
	} `json:"usage"`
	Tenants []struct {
		TenantID    string `json:"tenant_id"`
		Clients     int    `json:"clients"`
		TrafficUsed uint64 `json:"traffic_used_bytes"`
		ClientUsage []struct {
			ID               string   `json:"id"`
			TrafficUsedBytes uint64   `json:"traffic_used_bytes"`
			AllowedIPs       []string `json:"allowed_ips"`
			MaxClients       int      `json:"max_clients"`
		} `json:"client_usage"`
	} `json:"tenants"`
	UpdateStatus string `json:"update_status"`
	// RecentQueries is the node's last query-log batch for the
	// admin live log (1.0.38). Stored verbatim (capped) on the
	// gateway; never exposed to resellers/buyers.
	RecentQueries []map[string]any `json:"recent_queries"`
	Transports    struct {
		DoHRunning bool   `json:"doh_running"`
		DoTRunning bool   `json:"dot_running"`
		Available  bool   `json:"available"`
		Error      string `json:"error"`
		CertExpiry int64  `json:"cert_not_after"`
		ACMEStatus string `json:"acme_status"`
	} `json:"transports"`
}

func (ws *WebServer) recordGatewayReport(g *database.Gateway, rep *nodeReport, now int64) {
	wasOnline := g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds
	defer func() {
		if !wasOnline && g.Enabled && g.ApprovalStatus == database.GatewayApproved {
			ws.emitPublicEvent("node.online", map[string]any{
				"gateway_id": g.ID, "name": g.Name, "owner_reseller_id": g.OwnerResellerID,
			})
		}
		ws.startNodeOfflineWatcher()
		ws.sweepNodeOffline(now)
	}()
	if rep.Version != "" {
		g.Version = rep.Version
	}
	if rep.Arch != "" {
		g.Arch = rep.Arch
	}
	if rep.Domain != "" {
		g.LastReportedDomain = rep.Domain
	}
	if rep.PublicIP != "" {
		g.LastReportedIP = rep.PublicIP
	}
	if rep.KeyFingerprint != "" {
		g.KeyFingerprint = rep.KeyFingerprint
	}
	if rep.PublicKey != "" {
		g.PublicKey = rep.PublicKey
	}
	g.LastHeartbeatAt = now
	g.LastReportedStatus = rep.State
	g.LastHealthStatus = rep.Health.State
	g.LastError = rep.Health.LastError
	if rep.Health.LastError != "" {
		g.LastErrorAt = now
	}
	g.CPUPercent, g.MemoryPercent = rep.Usage.CPUPercent, rep.Usage.MemPercent
	g.DiskPercent, g.DiskFreeMB = rep.Usage.DiskPercent, rep.Usage.DiskFreeMB
	if rep.Usage.UptimeSec > 0 {
		g.UptimeSeconds = rep.Usage.UptimeSec
	} else if rep.Health.UptimeSec > 0 {
		g.UptimeSeconds = rep.Health.UptimeSec
	}
	if rep.ConfigVersion > 0 {
		g.LastAppliedConfigVersion = rep.ConfigVersion
	} else if rep.Health.ConfigVersion > 0 {
		g.LastAppliedConfigVersion = rep.Health.ConfigVersion
	}
	if rep.UpdateStatus != "" {
		g.UpdateStatus = rep.UpdateStatus
	}
	g.DoHRunning = rep.Transports.DoHRunning
	g.DoTRunning = rep.Transports.DoTRunning
	g.TransportsAvail = rep.Transports.Available
	g.TransportsError = rep.Transports.Error
	if rep.Transports.CertExpiry > 0 {
		g.CertNotAfter = rep.Transports.CertExpiry
	}
	if rep.Transports.ACMEStatus != "" {
		g.ACMEStatus = rep.Transports.ACMEStatus
	}
	if len(rep.RecentQueries) > 0 {
		batch := rep.RecentQueries
		if len(batch) > 50 {
			batch = batch[len(batch)-50:]
		}
		if raw, err := json.Marshal(batch); err == nil {
			g.RecentQueriesJSON = string(raw)
			g.RecentQueriesAt = now
		}
	}
	stats, _ := json.Marshal(map[string]any{
		"dns_queries": rep.Usage.DNSQueries, "bytes_sent": rep.Usage.BytesSent,
		"bytes_recv": rep.Usage.BytesRecv, "state": rep.State, "serving": rep.Serving,
	})
	g.StatsJSON = string(stats)
	g.UsageBytes = int64(rep.Usage.BytesSent + rep.Usage.BytesRecv)
	var clientCount int64
	for _, t := range rep.Tenants {
		clientCount += int64(t.Clients)
	}
	g.LastClientCount = clientCount
	g.UpdatedAt = now
	_ = ws.db.SaveGateway(*g)
}

func nodeAPIError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"status": code, "error": code, "code": code})
}

func (ws *WebServer) handleNodeJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var rep nodeReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&rep); err != nil ||
		strings.TrimSpace(rep.JoinCode) == "" || strings.TrimSpace(rep.InstanceID) == "" {
		nodeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	now := time.Now().Unix()
	code, err := ws.db.GetJoinCodeByHash(nodeSecretHash(rep.JoinCode))
	if err != nil || code.RevokedAt != 0 {
		nodeAPIError(w, http.StatusForbidden, "invalid_join_code")
		return
	}
	gateway, err := ws.db.GetGateway(code.GatewayID)
	if err != nil {
		nodeAPIError(w, http.StatusForbidden, "invalid_join_code")
		return
	}
	if code.UsedAt != 0 {
		// Idempotent retry: same code + same instance returns the
		// same provisional (or undelivered final) credential.
		if gateway.InstanceID == rep.InstanceID {
			approval := gateway.ApprovalStatus
			credential, status := "", ""
			if approval == database.GatewayPendingApproval && gateway.ProvisionalCredential != "" {
				credential, status = gateway.ProvisionalCredential, "pending_approval"
			} else if approval == database.GatewayApproved && gateway.PendingCredential != "" {
				credential, status = gateway.PendingCredential, "approved"
			}
			if credential != "" {
				ws.recordGatewayReport(gateway, &rep, now)
				gateway, _ = ws.db.GetGateway(gateway.ID)
				config := ws.gatewayConfig(gateway, now)
				enabled := status == "approved" && gateway.Enabled
				writeJSON(w, http.StatusOK, map[string]any{
					"status": status, "code": status, "gateway_id": gateway.ID,
					"node_id": gateway.ID, "name": gateway.Name,
					"approval_status": approval, "enabled": enabled,
					"service_active": enabled, "credential": credential,
					"credential_type": "bearer",
					"public_ip":       gateway.ServerIP, "domain": gateway.Domain,
					"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
					"heartbeat_interval_sec":     nodeHeartbeatIntervalSecond,
					"config_version":             config["config_version"], "config": config,
					"server_time": now,
				})
				return
			}
		}
		nodeAPIError(w, http.StatusConflict, "join_code_used")
		return
	}
	if code.ExpiresAt <= now {
		nodeAPIError(w, http.StatusForbidden, "join_code_expired")
		return
	}
	if !gateway.Enabled {
		// Do not consume the code; it works after re-enabling.
		writeJSON(w, http.StatusForbidden, map[string]any{
			"status": "gateway_disabled", "error": "gateway_disabled",
			"gateway_id": gateway.ID, "enabled": false,
		})
		return
	}
	code.UsedAt = now
	_ = ws.db.SaveJoinCode(*code)
	provisional := newNodeSecret("rmd_node_", 32)
	gateway.ProvisionalCredentialHash = nodeSecretHash(provisional)
	gateway.ProvisionalCredential = provisional
	gateway.PendingCredential = ""
	gateway.ApprovalStatus = database.GatewayPendingApproval
	gateway.JoinRequestedAt = now
	gateway.ApprovedAt, gateway.RejectedAt = 0, 0
	gateway.InstanceID = rep.InstanceID
	if gateway.JoinedAt == 0 {
		gateway.JoinedAt = now
	}
	gateway.ConfigVersion++
	_ = ws.db.SaveGateway(*gateway)
	ws.recordGatewayReport(gateway, &rep, now)
	gateway, _ = ws.db.GetGateway(gateway.ID)
	config := ws.gatewayConfig(gateway, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "pending_approval", "code": "pending_approval",
		"gateway_id": gateway.ID, "node_id": gateway.ID, "name": gateway.Name,
		"approval_status": "pending_approval", "enabled": false,
		"service_active": false, "credential": provisional,
		"credential_type": "bearer", "credential_state": "provisional",
		"public_ip": gateway.ServerIP, "domain": gateway.Domain,
		"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
		"heartbeat_interval_sec":     nodeHeartbeatIntervalSecond,
		"config_version":             config["config_version"], "config": config,
		"server_time": now,
	})
}

func (ws *WebServer) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	credential := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if credential == r.Header.Get("Authorization") {
		credential = ""
	}
	var gateway *database.Gateway
	kind := ""
	if credential != "" {
		digest := nodeSecretHash(credential)
		gateways, _ := ws.db.ListGateways()
		for i := range gateways {
			g := &gateways[i]
			switch {
			case g.CredentialHash != "" && g.CredentialHash == digest:
				gateway, kind = g, "final"
			case g.PrevCredentialHash != "" && g.PrevCredentialHash == digest:
				gateway, kind = g, "previous"
			case g.ProvisionalCredentialHash != "" && g.ProvisionalCredentialHash == digest:
				gateway, kind = g, "provisional"
			}
			if gateway != nil {
				break
			}
		}
	}
	if gateway == nil {
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	var rep nodeReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rep); err != nil {
		nodeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	reportedID := rep.GatewayID
	if reportedID == "" {
		reportedID = rep.NodeID
	}
	if reportedID != "" && reportedID != gateway.ID {
		nodeAPIError(w, http.StatusForbidden, "gateway_mismatch")
		return
	}
	if rep.InstanceID != "" && gateway.InstanceID != "" && rep.InstanceID != gateway.InstanceID {
		nodeAPIError(w, http.StatusForbidden, "instance_mismatch")
		return
	}
	now := time.Now().Unix()
	approval := gateway.ApprovalStatus
	ws.recordGatewayReport(gateway, &rep, now)
	gateway, _ = ws.db.GetGateway(gateway.ID)
	if approval != database.GatewayApproved {
		config := ws.gatewayConfig(gateway, now)
		status := "pending_approval"
		if approval == database.GatewayRejected {
			status = "rejected"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": status, "code": status, "gateway_id": gateway.ID,
			"node_id": gateway.ID, "approval_status": approval,
			"enabled": false, "service_active": false,
			"credential_state": kind, "public_ip": gateway.ServerIP,
			"domain":                     gateway.Domain,
			"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
			"heartbeat_interval_sec":     nodeHeartbeatIntervalSecond,
			"config_version":             config["config_version"], "config": config,
			"server_time": now,
		})
		return
	}
	delivered := ""
	switch kind {
	case "previous", "provisional":
		delivered = gateway.PendingCredential
		if delivered == "" {
			nodeAPIError(w, http.StatusInternalServerError, "credential_delivery_failed")
			return
		}
	case "final":
		if gateway.ProvisionalCredentialHash != "" || gateway.PrevCredentialHash != "" {
			gateway.ProvisionalCredentialHash, gateway.ProvisionalCredential = "", ""
			gateway.PrevCredentialHash, gateway.PendingCredential = "", ""
			_ = ws.db.SaveGateway(*gateway)
		}
	}
	// Usage bookkeeping: unknown/foreign tenant ids are ignored,
	// never created from a heartbeat. Reported IPs persist only
	// from a node that applied the current config version.
	logical, _ := ws.db.ListLogicalNodes(gateway.ID)
	byTenant := map[string]*database.LogicalNode{}
	for i := range logical {
		byTenant[logical[i].TenantID] = &logical[i]
		byTenant[logical[i].ID] = &logical[i]
	}
	stale := rep.ConfigVersion > 0 && rep.ConfigVersion < gateway.ConfigVersion
	for _, t := range rep.Tenants {
		node := byTenant[t.TenantID]
		if node == nil {
			continue
		}
		node.LastClientCount = int64(t.Clients)
		node.UsageBytes = int64(t.TrafficUsed)
		node.UpdatedAt = now
		_ = ws.db.SaveLogicalNode(*node)
		for _, cu := range t.ClientUsage {
			client, err := ws.db.GetClientRaw(cu.ID)
			if err != nil || client.NodeID != node.ID {
				continue
			}
			changed := false
			if cu.TrafficUsedBytes > client.TrafficUsedBytes {
				client.TrafficUsedBytes = cu.TrafficUsedBytes
				changed = true
			}
			if !stale && cu.AllowedIPs != nil {
				capIPs := client.MaxClients
				ips := cu.AllowedIPs
				if capIPs > 1 {
					if len(ips) > capIPs {
						ips = ips[:capIPs]
					}
				} else if len(ips) > 1 {
					ips = ips[:1]
				}
				if strings.Join(ips, ",") != strings.Join(client.AllowedIPs, ",") {
					client.AllowedIPs = ips
					changed = true
				}
			}
			if changed {
				_ = ws.db.SaveClient(*client)
			}
		}
	}
	// Stale-panel guard: an applied version from the future (panel
	// restored from an older backup) rebases the panel version past
	// it, or the agent would ignore every snapshot as stale.
	if rep.ConfigVersion > gateway.ConfigVersion {
		gateway.ConfigVersion = rep.ConfigVersion + 1
		_ = ws.db.SaveGateway(*gateway)
	}
	gateway, _ = ws.db.GetGateway(gateway.ID)
	config := ws.gatewayConfig(gateway, now)
	enabled := gateway.Enabled
	body := map[string]any{
		"status": "ok", "code": "ok", "gateway_id": gateway.ID,
		"node_id": gateway.ID, "approval_status": "approved",
		"enabled": enabled, "service_active": enabled,
		"credential_state": "final", "public_ip": gateway.ServerIP,
		"domain":                     gateway.Domain,
		"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
		"heartbeat_interval_sec":     nodeHeartbeatIntervalSecond,
		"config_version":             config["config_version"], "config": config,
		"server_time": now,
	}
	if !enabled {
		body["status"], body["code"] = "disabled", "disabled"
	}
	if gateway.UpdateVersion != "" && gateway.UpdateURL != "" && gateway.UpdateSHA256 != "" {
		body["update"] = map[string]any{
			"version": gateway.UpdateVersion, "url": gateway.UpdateURL,
			"sha256": gateway.UpdateSHA256,
		}
	}
	if delivered != "" {
		body["credential"] = delivered
		body["credential_type"] = "bearer"
		body["status"], body["code"] = "approved", "approved"
	}
	writeJSON(w, http.StatusOK, body)
}

// --- gateway / logical-node management -------------------------------------------

type gatewayInput struct {
	Confirm         bool   `json:"confirm"`
	Name            string `json:"name"`
	OwnerResellerID string `json:"owner_reseller_id"`
	Enabled         *bool  `json:"enabled"`
	Domain          string `json:"domain"`
	ServerIP        string `json:"server_ip"`
	GuidePrimary    string `json:"guide_primary"`
	GuideSecondary  string `json:"guide_secondary"`
	GuideDoHURL     string `json:"guide_doh_url"`
	GuidePublicIP   string `json:"guide_public_ip"`
}

func (ws *WebServer) createGateway(in gatewayInput, owner string, now int64) (*database.Gateway, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 80 {
		return nil, "", fmt.Errorf("نام نود لازم است")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	g := &database.Gateway{
		ID: sbRandomHex(16), Name: name, OwnerResellerID: owner, Enabled: enabled,
		Domain:        strings.ToLower(strings.TrimSpace(in.Domain)),
		ServerIP:      strings.TrimSpace(in.ServerIP),
		ConfigVersion: 1, ApprovalStatus: database.GatewayAwaitingJoin,
		GuidePrimary: in.GuidePrimary, GuideSecondary: in.GuideSecondary,
		GuideDoHURL: in.GuideDoHURL, GuidePublicIP: in.GuidePublicIP,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveGateway(*g); err != nil {
		return nil, "", err
	}
	raw, err := ws.issueJoinCode(g.ID, now)
	return g, raw, err
}

// gatewayAction performs approve/reject/rotate/etc. Caller has
// already authorized ownership (admin, or the owning reseller).
func (ws *WebServer) gatewayAction(g *database.Gateway, action string, in map[string]any, now int64) (map[string]any, error) {
	if isInternalGateway(g) {
		switch action {
		case "enable", "disable":
			confirm, _ := in["confirm"].(bool)
			if err := ws.setDefaultNodeEnabled(action == "enable", confirm, now); err != nil {
				return nil, err
			}
			fresh, _ := ws.db.GetGateway(g.ID)
			return map[string]any{"gateway": ws.viewGateway(fresh, now)}, nil
		case "cache-flush":
			if ws.cache != nil {
				ws.cache.Flush()
			}
			return map[string]any{"gateway": ws.viewGateway(g, now)}, nil
		default:
			return nil, fmt.Errorf("نود پیش‌فرض داخلی کد اتصال و کلید ندارد؛ فقط فعال/غیرفعال و پاک‌کردن کش روی آن انجام می‌شود")
		}
	}
	switch action {
	case "doh-enable", "doh-disable", "dot-enable", "dot-disable":
		enabled := strings.HasSuffix(action, "enable")
		if strings.HasPrefix(action, "doh") {
			g.DoHEnabled = &enabled
		} else {
			g.DoTEnabled = &enabled
		}
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "acme-set":
		domain, _ := in["acme_domain"].(string)
		email, _ := in["acme_email"].(string)
		g.ACMEDomain = strings.ToLower(strings.TrimSpace(domain))
		g.ACMEEmail = strings.TrimSpace(email)
		g.ACMESeq++
		g.ACMEStatus = "requested"
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "join-code":
		raw, err := ws.issueJoinCode(g.ID, now)
		if err != nil {
			return nil, err
		}
		return map[string]any{"join_code": raw, "expires_at": now + nodeJoinCodeTTLSeconds}, nil
	case "revoke-join-code":
		codes, _ := ws.db.ListJoinCodes(g.ID)
		for _, c := range codes {
			if c.UsedAt == 0 && c.RevokedAt == 0 {
				c.RevokedAt = now
				_ = ws.db.SaveJoinCode(c)
			}
		}
	case "approve":
		if g.ApprovalStatus != database.GatewayPendingApproval {
			return nil, fmt.Errorf("این سرور نود در انتظار تأیید نیست")
		}
		final := newNodeSecret("rmd_node_", 32)
		g.ApprovalStatus = database.GatewayApproved
		g.ApprovedAt, g.RejectedAt = now, 0
		g.CredentialHash = nodeSecretHash(final)
		g.PendingCredential = final
		_ = ws.db.SaveGateway(*g)
		ws.ensureDefaultLogicalNode(g, now)
		ws.bumpGatewayConfig(g.ID, now)
	case "reject":
		if g.ApprovalStatus != database.GatewayPendingApproval {
			return nil, fmt.Errorf("این سرور نود در انتظار تأیید نیست")
		}
		g.ApprovalStatus = database.GatewayRejected
		g.RejectedAt = now
		g.PendingCredential, g.ProvisionalCredential = "", ""
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "rotate-credential":
		if g.ApprovalStatus != database.GatewayApproved || g.CredentialHash == "" {
			return nil, fmt.Errorf("فقط کلید اتصال سرور نود تأییدشده قابل چرخش است")
		}
		next := newNodeSecret("rmd_node_", 32)
		g.PrevCredentialHash = g.CredentialHash
		g.CredentialHash = nodeSecretHash(next)
		g.PendingCredential = next
		g.CredentialRotatedAt = now
		_ = ws.db.SaveGateway(*g)
	case "revoke-credential":
		g.CredentialHash, g.PrevCredentialHash = "", ""
		g.ProvisionalCredentialHash, g.ProvisionalCredential, g.PendingCredential = "", "", ""
		g.ApprovalStatus = database.GatewayAwaitingJoin
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "enable", "disable":
		g.Enabled = action == "enable"
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "cache-flush":
		g.CacheFlushSeq++
		_ = ws.db.SaveGateway(*g)
		ws.bumpGatewayConfig(g.ID, now)
	case "update-directive":
		version, _ := in["update_version"].(string)
		url, _ := in["update_url"].(string)
		sha, _ := in["update_sha256"].(string)
		sha = strings.ToLower(strings.TrimSpace(sha))
		if version != "" || url != "" || sha != "" {
			if version == "" || !strings.HasPrefix(url, "https://") ||
				!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sha) {
				return nil, fmt.Errorf("آپدیت به نسخه، آدرس HTTPS و SHA-256 نیاز دارد")
			}
		}
		g.UpdateVersion, g.UpdateURL, g.UpdateSHA256, g.UpdateStatus = version, url, sha, ""
		_ = ws.db.SaveGateway(*g)
	default:
		return nil, fmt.Errorf("عملیات نامعتبر است")
	}
	fresh, _ := ws.db.GetGateway(g.ID)
	return map[string]any{"gateway": ws.viewGateway(fresh, now)}, nil
}

func (ws *WebServer) deleteGatewayCascade(g *database.Gateway, now int64) {
	if isInternalGateway(g) {
		return // the default node can be disabled, never deleted
	}
	nodes, _ := ws.db.ListLogicalNodes(g.ID)
	nodeIDs := map[string]bool{}
	for _, n := range nodes {
		nodeIDs[n.ID] = true
		_ = ws.db.DeleteLogicalNode(n.ID)
	}
	clients, _ := ws.db.ListClientsRaw()
	for _, c := range clients {
		if nodeIDs[c.NodeID] {
			ws.endResellerUserBilling(c.ID, now)
			_ = ws.db.DeleteClient(c.ID)
			_ = ws.db.DeleteResellerUserBilling(c.ID)
		}
	}
	codes, _ := ws.db.ListJoinCodes(g.ID)
	for _, code := range codes {
		_ = ws.db.DeleteJoinCode(code.ID)
	}
	_ = ws.db.DeleteGateway(g.ID)
	if ws.clients != nil {
		ws.clients.Reload()
	}
}

// Admin routes: /api/nodes/gateways[/<id>[/action]], /api/nodes/logical[/<id>]
func (ws *WebServer) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/nodes"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	if len(parts) == 0 || parts[0] == "gateways" {
		if len(parts) <= 1 {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				ws.ensureDefaultNode(now)
				gateways, _ := ws.db.ListGateways()
				sortGatewaysInternalFirst(gateways)
				views := make([]gatewayView, 0, len(gateways))
				for i := range gateways {
					views = append(views, ws.viewGateway(&gateways[i], now))
				}
				writeJSON(w, http.StatusOK, map[string]any{"gateways": views})
			case http.MethodPost:
				var in gatewayInput
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
					httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
					return
				}
				owner := in.OwnerResellerID
				if owner != "" {
					if _, err := ws.db.GetReseller(owner); err != nil {
						httpx.WriteJSONError(w, http.StatusBadRequest, "نماینده پیدا نشد")
						return
					}
				}
				g, raw, err := ws.createGateway(in, owner, now)
				if err != nil {
					httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"gateway": ws.viewGateway(g, now), "join_code": raw,
					"join_code_expires_at": now + nodeJoinCodeTTLSeconds,
				})
			default:
				httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
			}
			return
		}
		g, err := ws.db.GetGateway(parts[1])
		if err != nil {
			httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
			return
		}
		ws.handleGatewayItem(w, r, g, now)
		return
	}
	if parts[0] == "logical" {
		ws.handleLogicalNodes(w, r, parts[1:], "", now)
		return
	}
	httpx.WriteJSONError(w, http.StatusNotFound, "not found")
}

func (ws *WebServer) handleGatewayItem(w http.ResponseWriter, r *http.Request, g *database.Gateway, now int64) {
	rest := strings.Trim(r.URL.Path, "/")
	if strings.HasSuffix(rest, "/action") {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		var in map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		action, _ := in["action"].(string)
		out, err := ws.gatewayAction(g, action, in, now)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, ws.viewGateway(g, now))
	case http.MethodPut, http.MethodPost:
		var in gatewayInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if in.Name != "" {
			g.Name = in.Name
		}
		if isInternalGateway(g) {
			// Domain/IP mirror the panel itself; only the name, guide
			// fields and the enable switch are editable here.
			if in.Enabled != nil && *in.Enabled != g.Enabled {
				if err := ws.setDefaultNodeEnabled(*in.Enabled, in.Confirm, now); err != nil {
					httpx.WriteJSONError(w, http.StatusConflict, err.Error())
					return
				}
				g, _ = ws.db.GetGateway(g.ID)
			}
			g.GuidePrimary, g.GuideSecondary = in.GuidePrimary, in.GuideSecondary
			g.GuideDoHURL, g.GuidePublicIP = in.GuideDoHURL, in.GuidePublicIP
			g.UpdatedAt = now
			_ = ws.db.SaveGateway(*g)
			writeJSON(w, http.StatusOK, ws.viewGateway(g, now))
			return
		}
		if in.Enabled != nil {
			g.Enabled = *in.Enabled
		}
		g.Domain = strings.ToLower(strings.TrimSpace(in.Domain))
		g.ServerIP = strings.TrimSpace(in.ServerIP)
		g.GuidePrimary, g.GuideSecondary = in.GuidePrimary, in.GuideSecondary
		g.GuideDoHURL, g.GuidePublicIP = in.GuideDoHURL, in.GuidePublicIP
		g.UpdatedAt = now
		if err := ws.db.SaveGateway(*g); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		ws.bumpGatewayConfig(g.ID, now)
		fresh, _ := ws.db.GetGateway(g.ID)
		writeJSON(w, http.StatusOK, ws.viewGateway(fresh, now))
	case http.MethodDelete:
		if isInternalGateway(g) {
			httpx.WriteJSONError(w, http.StatusForbidden, defaultNodeDeleteError)
			return
		}
		ws.deleteGatewayCascade(g, now)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

type logicalNodeInput struct {
	Confirm           bool     `json:"confirm"`
	GatewayID         string   `json:"gateway_id"`
	TenantID          string   `json:"tenant_id"`
	Name              string   `json:"name"`
	Enabled           *bool    `json:"enabled"`
	Plan              string   `json:"plan"`
	SNIDomains        []string `json:"sni_domains"`
	RegisteredUserIPs []string `json:"registered_user_ips"`
}

var tenantIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// handleLogicalNodes: owner "" = admin (any gateway); otherwise the
// reseller may only touch logical nodes on its own gateways.
func (ws *WebServer) handleLogicalNodes(w http.ResponseWriter, r *http.Request, parts []string, owner string, now int64) {
	ownGateway := func(gatewayID string) (*database.Gateway, bool) {
		g, err := ws.db.GetGateway(gatewayID)
		if err != nil {
			return nil, false
		}
		if owner != "" && g.OwnerResellerID != owner {
			return nil, false
		}
		return g, true
	}
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			nodes, _ := ws.db.ListLogicalNodes(r.URL.Query().Get("gateway_id"))
			out := []database.LogicalNode{}
			for _, n := range nodes {
				if _, ok := ownGateway(n.GatewayID); ok {
					out = append(out, n)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
		case http.MethodPost:
			var in logicalNodeInput
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
				return
			}
			gw, ok := ownGateway(in.GatewayID)
			if !ok {
				httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
				return
			}
			if isInternalGateway(gw) {
				httpx.WriteJSONError(w, http.StatusForbidden, "نود پیش‌فرض داخلی فقط یک نود دارد و نود منطقی تازه روی آن ساخته نمی‌شود")
				return
			}
			tenant := strings.ToLower(strings.TrimSpace(in.TenantID))
			if tenant == "" {
				tenant = "node-" + sbRandomHex(3)
			}
			if !tenantIDRe.MatchString(tenant) || strings.TrimSpace(in.Name) == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "نام یا شناسهٔ نود نامعتبر است")
				return
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			node := database.LogicalNode{
				ID: sbRandomHex(16), GatewayID: in.GatewayID, TenantID: tenant,
				Name: strings.TrimSpace(in.Name), Enabled: enabled, Plan: "gaming",
				SNIDomains: in.SNIDomains, RegisteredUserIPs: in.RegisteredUserIPs,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := ws.db.SaveLogicalNode(node); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			ws.bumpGatewayConfig(in.GatewayID, now)
			writeJSON(w, http.StatusOK, node)
		default:
			httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	node, err := ws.db.GetLogicalNode(parts[0])
	if err != nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "نود پیدا نشد")
		return
	}
	if _, ok := ownGateway(node.GatewayID); !ok {
		httpx.WriteJSONError(w, http.StatusNotFound, "نود پیدا نشد")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, node)
	case http.MethodPut, http.MethodPost:
		var in logicalNodeInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if in.Name != "" {
			node.Name = in.Name
		}
		if isInternalNode(node) && in.Enabled != nil && *in.Enabled != node.Enabled {
			if err := ws.setDefaultNodeEnabled(*in.Enabled, in.Confirm, now); err != nil {
				httpx.WriteJSONError(w, http.StatusConflict, err.Error())
				return
			}
			fresh, _ := ws.db.GetLogicalNode(node.ID)
			writeJSON(w, http.StatusOK, fresh)
			return
		}
		if in.Enabled != nil {
			node.Enabled = *in.Enabled
		}
		if in.SNIDomains != nil {
			node.SNIDomains = in.SNIDomains
		}
		if in.RegisteredUserIPs != nil {
			node.RegisteredUserIPs = in.RegisteredUserIPs
		}
		node.UpdatedAt = now
		if err := ws.db.SaveLogicalNode(*node); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		ws.bumpGatewayConfig(node.GatewayID, now)
		writeJSON(w, http.StatusOK, node)
	case http.MethodDelete:
		if isInternalNode(node) {
			httpx.WriteJSONError(w, http.StatusForbidden, defaultNodeDeleteError)
			return
		}
		clients, _ := ws.db.ListClientsRaw()
		for _, c := range clients {
			if c.NodeID == node.ID {
				ws.endResellerUserBilling(c.ID, now)
				_ = ws.db.DeleteClient(c.ID)
				_ = ws.db.DeleteResellerUserBilling(c.ID)
			}
		}
		_ = ws.db.DeleteLogicalNode(node.ID)
		ws.bumpGatewayConfig(node.GatewayID, now)
		if ws.clients != nil {
			ws.clients.Reload()
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

// Reseller node routes: allowed nodes list; own-mode gateway
// management (create/action/logical) limited to its own gateways.
func (ws *WebServer) handleResellerNodes(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	now := time.Now().Unix()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/reseller/nodes"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	if len(parts) == 0 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		ws.ensureDefaultNode(now)
		gateways, _ := ws.db.ListGateways()
		own := []gatewayView{}
		for i := range gateways {
			if gateways[i].OwnerResellerID == reseller.ID {
				own = append(own, ws.viewGateway(&gateways[i], now))
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node_mode": database.NormalizeNodeMode(reseller.NodeMode),
			"nodes":     ws.nodeViewsForReseller(reseller),
			"gateways":  own,
		})
		return
	}
	if database.NormalizeNodeMode(reseller.NodeMode) != database.NodeModeOwn {
		httpx.WriteJSONError(w, http.StatusForbidden, "در حالت نود مستر، مدیریت نود با مدیر مستر است")
		return
	}
	if parts[0] == "gateways" {
		if len(parts) == 1 {
			if r.Method != http.MethodPost {
				httpx.WriteMethodNotAllowed(w, "POST")
				return
			}
			var in gatewayInput
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
				return
			}
			g, raw, err := ws.createGateway(in, reseller.ID, now)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"gateway": ws.viewGateway(g, now), "join_code": raw,
				"join_code_expires_at": now + nodeJoinCodeTTLSeconds,
			})
			return
		}
		g, err := ws.db.GetGateway(parts[1])
		if err != nil || g.OwnerResellerID != reseller.ID {
			httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
			return
		}
		ws.handleGatewayItem(w, r, g, now)
		return
	}
	if parts[0] == "logical" {
		ws.handleLogicalNodes(w, r, parts[1:], reseller.ID, now)
		return
	}
	httpx.WriteJSONError(w, http.StatusNotFound, "not found")
}

var _ = netutil.ClientIP
