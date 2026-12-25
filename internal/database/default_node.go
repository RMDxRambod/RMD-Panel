package database

import (
	"errors"
	"fmt"
	"strings"
)

// EnsureDefaultInternalNode creates (or repairs) the server panel's
// built-in default node: one internal gateway + one internal logical
// node with fixed ids, so the in-process DNS engine appears in the
// Nodes list from the first install and after upgrading an existing
// install (migration). It is idempotent and never resurrects a
// deleted external node; the internal pair itself cannot be deleted
// through any API, so "missing" only ever means "not yet migrated".
//
// initialEnabled seeds a freshly created pair (from the effective
// dns/sniproxy settings at boot); an existing pair keeps its stored
// Enabled flag, which is how a disabled default node stays disabled
// across restarts and updates. publicIP/domain/version refresh the
// display fields on every call.
//
// Clients with no node assignment were always served by the internal
// engine, so they are assigned to the default logical node here —
// that makes the assignment explicit and selectable in the user form
// instead of an invisible empty string. Clients already assigned to
// an external node are untouched.
func (db *DB) EnsureDefaultInternalNode(now int64, initialEnabled bool, publicIP, domain, version string) (*Gateway, error) {
	g, err := db.GetGateway(DefaultInternalGatewayID)
	if err != nil && !errors.Is(err, ErrGatewayNotFound) {
		// A corrupt/undecryptable internal gateway is NOT "absent":
		// recreating it here would silently re-enable a node the
		// operator disabled and wipe its stored state (fail-open).
		return nil, fmt.Errorf("read default internal gateway: %w", err)
	}
	if err != nil {
		g = &Gateway{
			ID:             DefaultInternalGatewayID,
			Name:           "نود پیش‌فرض (داخلی پنل)",
			Enabled:        initialEnabled,
			IsInternal:     true,
			ApprovalStatus: GatewayApproved,
			ConfigVersion:  1,
			CreatedAt:      now,
		}
	}
	g.IsInternal = true
	g.OwnerResellerID = ""
	g.ApprovalStatus = GatewayApproved
	g.DefaultNodeDone = true
	if strings.TrimSpace(g.Name) == "" {
		g.Name = "نود پیش‌فرض (داخلی پنل)"
	}
	if publicIP != "" {
		g.ServerIP = publicIP
		g.LastReportedIP = publicIP
	}
	if domain != "" {
		g.Domain = domain
		g.LastReportedDomain = domain
	}
	if version != "" {
		g.Version = version
	}
	g.UpdatedAt = now
	if err := db.SaveGateway(*g); err != nil {
		return nil, err
	}

	node, err := db.GetLogicalNode(DefaultInternalNodeID)
	if err != nil && !errors.Is(err, ErrLogicalNodeNotFound) {
		return g, fmt.Errorf("read default internal node: %w", err)
	}
	if err != nil {
		node = &LogicalNode{
			ID:        DefaultInternalNodeID,
			GatewayID: DefaultInternalGatewayID,
			TenantID:  DefaultInternalTenantID,
			Name:      g.Name,
			Plan:      "gaming",
			CreatedAt: now,
		}
	}
	node.GatewayID = DefaultInternalGatewayID
	node.TenantID = DefaultInternalTenantID
	node.IsInternal = true
	node.Plan = "gaming"
	// The logical node's enabled flag mirrors the gateway/engine
	// switch; there is no separate tenant to disable inside the
	// single-tenant internal engine.
	node.Enabled = g.Enabled
	if strings.TrimSpace(node.Name) == "" {
		node.Name = g.Name
	}
	node.UpdatedAt = now
	if err := db.SaveLogicalNode(*node); err != nil {
		return g, err
	}

	clients, err := db.ListClientsRaw()
	if err != nil {
		return g, fmt.Errorf("list clients for default-node assignment: %w", err)
	}
	for i := range clients {
		if clients[i].NodeID == "" {
			clients[i].NodeID = DefaultInternalNodeID
			if err := db.SaveClient(clients[i]); err != nil {
				// The gateway itself is valid (callers may still
				// honour its Enabled switch), but the assignment
				// failure must surface instead of a false success.
				return g, fmt.Errorf("assign client %q to default node: %w", clients[i].ID, err)
			}
		}
	}
	return g, nil
}

// IsDefaultInternalGateway reports whether id names the built-in
// default node gateway (by fixed id, so even a hand-edited record
// without the flag is still protected from deletion).
func IsDefaultInternalGateway(id string) bool { return id == DefaultInternalGatewayID }

// IsDefaultInternalNode reports whether id names the built-in
// default logical node.
func IsDefaultInternalNode(id string) bool { return id == DefaultInternalNodeID }
