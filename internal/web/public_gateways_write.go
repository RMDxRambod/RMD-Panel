package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
)

// Gateway / logical-node WRITE surface of the public API (round 35
// parity remainder). Reads live in public_resources.go; writes run
// under the nodes:write scope (enforced in pubAuth) and reuse the
// exact panel cores — createGateway, gatewayAction,
// deleteGatewayCascade, the logical-node normalisers and billing
// settlement — so an API write can never do something the panel
// write would refuse, or skip a settlement the panel performs.
//
// Deliberately NOT exposed to a scoped key: reinstall,
// update-latest, update-directive and benchmark. Those push code
// or directives onto a node server; they stay panel-admin
// operations. A nodes:write key manages topology, it does not
// become a software-supply channel.

var pubGatewayActions = map[string]bool{
	"enable": true, "disable": true,
	"approve": true, "reject": true,
	"join-code": true, "revoke-join-code": true,
	"rotate-credential": true, "revoke-credential": true,
	"cache-flush": true,
	"doh-enable":  true, "doh-disable": true,
	"dot-enable": true, "dot-disable": true,
	"acme-set": true,
}

func pubGatewayView(ws *WebServer, g *database.Gateway, now int64, nodeCount int) map[string]any {
	online := false
	if isInternalGateway(g) {
		online = g.Enabled && (ws.defaultEngine == nil || ws.defaultNodeRunning())
	} else {
		online = g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
			g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds
	}
	serverIP := g.ServerIP
	if serverIP == "" {
		serverIP = g.LastReportedIP
	}
	return map[string]any{
		"id": g.ID, "name": g.Name, "kind": "gateway",
		"owner_reseller_id": g.OwnerResellerID, "enabled": g.Enabled,
		"online": online,
		"status": map[bool]string{true: "online", false: "offline"}[online],
		"domain": g.Domain, "server_ip": serverIP, "version": g.Version,
		"approval_status":   g.ApprovalStatus,
		"last_heartbeat_at": g.LastHeartbeatAt,
		"clients":           g.LastClientCount, "usage_bytes": g.UsageBytes,
		"nodes": nodeCount, "is_internal": isInternalGateway(g),
		"guide_primary": g.GuidePrimary, "guide_secondary": "", // Round 55: single DNS, never echo a stored legacy secondary
		"guide_doh_url": g.GuideDoHURL, "guide_public_ip": g.GuidePublicIP,
		"created_at": g.CreatedAt, "updated_at": g.UpdatedAt,
	}
}

func (ws *WebServer) pubGatewayNodeCount(gatewayID string) int {
	nodes, _ := ws.db.ListLogicalNodes(gatewayID)
	return len(nodes)
}

func pubOpErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errInternalOp) {
		pubErr(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
}

// pubGatewaysWrite handles POST /gateways, PUT|PATCH|DELETE
// /gateways/{id} and POST /gateways/{id}/action. GET stays in
// pubGateways.
func (ws *WebServer) pubGatewaysWrite(w http.ResponseWriter, r *http.Request, parts []string) {
	if ws.db == nil {
		pubErr(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
		return
	}
	now := time.Now().Unix()
	ws.ensureDefaultNode(now)
	if len(parts) == 1 {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "GET, HEAD, POST")
			return
		}
		var in gatewayInput
		if !pubDecode(w, r, &in) {
			return
		}
		owner := strings.TrimSpace(in.OwnerResellerID)
		if owner != "" {
			if _, err := ws.db.GetReseller(owner); err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", "reseller not found")
				return
			}
		}
		g, raw, err := ws.createGateway(in, owner, now)
		if err != nil {
			pubOpErr(w, err)
			return
		}
		// The join code is shown exactly once, in this response.
		// No idempotency replay is stored for it: a replayed
		// response would keep the one-time code at rest.
		pubOK(w, http.StatusCreated, map[string]any{
			"gateway":              pubGatewayView(ws, g, now, 0),
			"join_code":            raw,
			"join_code_expires_at": now + nodeJoinCodeTTLSeconds,
		})
		return
	}
	g, err := ws.db.GetGateway(parts[1])
	if err != nil || g == nil {
		pubErr(w, http.StatusNotFound, "not_found", "gateway not found")
		return
	}
	if len(parts) == 3 {
		if parts[2] != "action" {
			pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var in map[string]any
		if !pubDecode(w, r, &in) {
			return
		}
		action, _ := in["action"].(string)
		if !pubGatewayActions[action] {
			pubErr(w, http.StatusForbidden, "forbidden",
				"action is not available through the API; use the panel")
			return
		}
		out, err := ws.gatewayAction(g, action, in, now)
		if err != nil {
			pubOpErr(w, err)
			return
		}
		// gatewayAction answers with the panel view; re-wrap the
		// gateway in the public shape, keep join-code fields.
		resp := map[string]any{}
		for k, v := range out {
			if k != "gateway" {
				resp[k] = v
			}
		}
		if fresh, err := ws.db.GetGateway(g.ID); err == nil && fresh != nil {
			resp["gateway"] = pubGatewayView(ws, fresh, now, ws.pubGatewayNodeCount(g.ID))
		}
		pubOK(w, http.StatusOK, resp)
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPatch:
		var in struct {
			Name           *string `json:"name"`
			Enabled        *bool   `json:"enabled"`
			Domain         *string `json:"domain"`
			ServerIP       *string `json:"server_ip"`
			GuidePrimary   *string `json:"guide_primary"`
			GuideSecondary *string `json:"guide_secondary"`
			GuideDoHURL    *string `json:"guide_doh_url"`
			GuidePublicIP  *string `json:"guide_public_ip"`
			Confirm        bool    `json:"confirm"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		// Settle before a possible enable toggle, exactly like
		// the panel item handler; a failed settle blocks it.
		if err := ws.settleBillingForGateway(g.ID, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		fresh, err := ws.db.GetGateway(g.ID)
		if err != nil || fresh == nil {
			pubErr(w, http.StatusNotFound, "not_found", "gateway not found")
			return
		}
		g = fresh
		if in.Name != nil {
			name := strings.TrimSpace(*in.Name)
			if name == "" || len([]rune(name)) > 80 {
				pubErr(w, http.StatusBadRequest, "invalid_request", "name is required (max 80 characters)")
				return
			}
			g.Name = name
		}
		if isInternalGateway(g) {
			if in.Enabled != nil && *in.Enabled != g.Enabled {
				if err := ws.setDefaultNodeEnabled(*in.Enabled, in.Confirm, now); err != nil {
					pubErr(w, http.StatusConflict, "conflict", err.Error())
					return
				}
				if reloaded, err := ws.db.GetGateway(g.ID); err == nil && reloaded != nil {
					name := g.Name
					g = reloaded
					g.Name = name
				}
			}
		} else {
			if in.Enabled != nil {
				g.Enabled = *in.Enabled
			}
			if in.Domain != nil {
				g.Domain = strings.ToLower(strings.TrimSpace(*in.Domain))
			}
			if in.ServerIP != nil {
				ip := strings.TrimSpace(*in.ServerIP)
				if ip != "" && usableNodeIP(ip) == "" {
					pubErr(w, http.StatusBadRequest, "invalid_request", "server_ip is not a valid public IP address")
					return
				}
				g.ServerIP = usableNodeIP(ip)
			}
		}
		if in.GuidePrimary != nil {
			g.GuidePrimary = *in.GuidePrimary
		}
		if in.GuideSecondary != nil {
			g.GuideSecondary = *in.GuideSecondary
		}
		if in.GuideDoHURL != nil {
			g.GuideDoHURL = *in.GuideDoHURL
		}
		if in.GuidePublicIP != nil {
			g.GuidePublicIP = *in.GuidePublicIP
		}
		ws.sanitizeGuideDNS(g)
		if err := ws.saveGatewayBump(g, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"gateway": pubGatewayView(ws, g, now, ws.pubGatewayNodeCount(g.ID))})
	case http.MethodDelete:
		if isInternalGateway(g) {
			pubErr(w, http.StatusForbidden, "forbidden", defaultNodeDeleteError)
			return
		}
		if err := ws.settleBillingForGateway(g.ID, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		gatewayMu.Lock()
		err := ws.deleteGatewayCascade(g, now)
		gatewayMu.Unlock()
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"deleted": true, "id": g.ID})
	default:
		methodNotAllowed(w, "GET, HEAD, PUT, PATCH, DELETE")
	}
}

// pubNodesWrite handles POST /nodes, PUT|PATCH|DELETE /nodes/{id}
// and POST /nodes/{id}/action (enable|disable). GET stays in
// pubNodes.
func (ws *WebServer) pubNodesWrite(w http.ResponseWriter, r *http.Request, parts []string) {
	if ws.db == nil {
		pubErr(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
		return
	}
	now := time.Now().Unix()
	ws.ensureDefaultNode(now)
	if len(parts) == 1 {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "GET, HEAD, POST")
			return
		}
		var in logicalNodeInput
		if !pubDecode(w, r, &in) {
			return
		}
		gw, err := ws.db.GetGateway(in.GatewayID)
		if err != nil || gw == nil {
			pubErr(w, http.StatusNotFound, "not_found", "gateway not found")
			return
		}
		if isInternalGateway(gw) {
			pubErr(w, http.StatusForbidden, "forbidden",
				"the built-in default gateway has exactly one logical node")
			return
		}
		tenant := strings.ToLower(strings.TrimSpace(in.TenantID))
		if tenant == "" {
			tenant = "node-" + sbRandomHex(3)
		}
		if !tenantIDRe.MatchString(tenant) || strings.TrimSpace(in.Name) == "" ||
			len([]rune(strings.TrimSpace(in.Name))) > 80 {
			pubErr(w, http.StatusBadRequest, "invalid_request", "name or tenant_id is invalid")
			return
		}
		sniDomains, err := normalizeLogicalSNIDomains(in.SNIDomains)
		if err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		registeredIPs, err := normalizeLogicalRegisteredIPs(in.RegisteredUserIPs)
		if err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		node := database.LogicalNode{
			ID: sbRandomHex(16), GatewayID: in.GatewayID, TenantID: tenant,
			Name: strings.TrimSpace(in.Name), Enabled: enabled, Plan: "gaming",
			SNIDomains: sniDomains, RegisteredUserIPs: registeredIPs,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := ws.db.SaveLogicalNode(node); err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err := ws.bumpGatewayConfigErr(in.GatewayID, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		pubOK(w, http.StatusCreated, map[string]any{"node": ws.nodeView(node, gw, now)})
		return
	}
	node, err := ws.db.GetLogicalNode(parts[1])
	if err != nil || node == nil {
		pubErr(w, http.StatusNotFound, "not_found", "node not found")
		return
	}
	gw, _ := ws.db.GetGateway(node.GatewayID)
	if len(parts) == 3 {
		if parts[2] != "action" {
			pubErr(w, http.StatusNotFound, "not_found", "unknown sub-resource")
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var in struct {
			Action  string `json:"action"`
			Confirm bool   `json:"confirm"`
		}
		if !pubDecode(w, r, &in) {
			return
		}
		if in.Action != "enable" && in.Action != "disable" {
			pubErr(w, http.StatusForbidden, "forbidden",
				"action is not available through the API; use the panel")
			return
		}
		enabled := in.Action == "enable"
		updated, err := ws.pubSetNodeEnabled(node, enabled, in.Confirm, now)
		if err != nil {
			pubOpErr(w, err)
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"node": ws.nodeView(*updated, gw, now)})
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPatch:
		var in logicalNodeInput
		if !pubDecode(w, r, &in) {
			return
		}
		if in.SNIDomains != nil {
			sniDomains, err := normalizeLogicalSNIDomains(in.SNIDomains)
			if err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			in.SNIDomains = sniDomains
		}
		if in.RegisteredUserIPs != nil {
			registeredIPs, err := normalizeLogicalRegisteredIPs(in.RegisteredUserIPs)
			if err != nil {
				pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			in.RegisteredUserIPs = registeredIPs
		}
		if in.Enabled != nil && *in.Enabled != node.Enabled {
			if _, err := ws.pubSetNodeEnabled(node, *in.Enabled, in.Confirm, now); err != nil {
				pubOpErr(w, err)
				return
			}
			if fresh, err := ws.db.GetLogicalNode(node.ID); err == nil && fresh != nil {
				node = fresh
			}
		}
		var updated *database.LogicalNode
		moved := false
		found, err := ws.db.MutateLogicalNode(node.ID, func(fresh *database.LogicalNode) bool {
			if fresh.GatewayID != node.GatewayID {
				moved = true
				return false
			}
			if strings.TrimSpace(in.Name) != "" {
				fresh.Name = strings.TrimSpace(in.Name)
			}
			if in.SNIDomains != nil {
				fresh.SNIDomains = in.SNIDomains
			}
			if in.RegisteredUserIPs != nil {
				fresh.RegisteredUserIPs = in.RegisteredUserIPs
			}
			fresh.UpdatedAt = now
			cp := *fresh
			updated = &cp
			return true
		})
		if err != nil {
			pubErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if !found || moved || updated == nil {
			pubErr(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		if err := ws.bumpGatewayConfigErr(updated.GatewayID, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"node": ws.nodeView(*updated, gw, now)})
	case http.MethodDelete:
		if isInternalNode(node) {
			pubErr(w, http.StatusForbidden, "forbidden", defaultNodeDeleteError)
			return
		}
		if err := ws.settleBillingForNodeIDs(map[string]bool{node.ID: true}, false, now); err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		clients, err := ws.db.ListClientsRaw()
		if err != nil {
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		var clientIDs []string
		for _, c := range clients {
			if c.NodeID == node.ID {
				clientIDs = append(clientIDs, c.ID)
			}
		}
		if err := ws.db.DeleteClientsAndEndBilling(clientIDs, now, false); err != nil {
			if ws.clients != nil {
				ws.clients.Reload()
			}
			pubErr(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		var first error
		if err := ws.db.DeleteLogicalNode(node.ID); err != nil {
			first = err
		}
		if err := ws.pruneResellerAllowedNodeIDs(map[string]bool{node.ID: true}); err != nil && first == nil {
			first = err
		}
		if first == nil {
			first = ws.bumpGatewayConfigErr(node.GatewayID, now)
		}
		if ws.clients != nil {
			ws.clients.Reload()
		}
		if first != nil {
			pubErr(w, http.StatusInternalServerError, "internal", first.Error())
			return
		}
		pubOK(w, http.StatusOK, map[string]any{"deleted": true, "id": node.ID})
	default:
		methodNotAllowed(w, "GET, HEAD, PUT, PATCH, DELETE")
	}
}

func (ws *WebServer) pubSetNodeEnabled(node *database.LogicalNode, enabled bool, confirm bool, now int64) (*database.LogicalNode, error) {
	if enabled == node.Enabled {
		return node, nil
	}
	if err := ws.settleBillingForNodeIDs(map[string]bool{node.ID: true}, isInternalNode(node), now); err != nil {
		return nil, internalOpErr(err)
	}
	if isInternalNode(node) {
		if err := ws.setDefaultNodeEnabled(enabled, confirm, now); err != nil {
			return nil, err
		}
		fresh, err := ws.db.GetLogicalNode(node.ID)
		if err != nil || fresh == nil {
			return nil, internalOpErr(err)
		}
		return fresh, nil
	}
	var updated *database.LogicalNode
	found, err := ws.db.MutateLogicalNode(node.ID, func(fresh *database.LogicalNode) bool {
		fresh.Enabled = enabled
		fresh.UpdatedAt = now
		cp := *fresh
		updated = &cp
		return true
	})
	if err != nil {
		return nil, err
	}
	if !found || updated == nil {
		return nil, errors.New("node not found")
	}
	if err := ws.bumpGatewayConfigErr(updated.GatewayID, now); err != nil {
		return nil, internalOpErr(err)
	}
	return updated, nil
}
