package web

import (
	"fmt"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/version"
)

// The server panel's built-in default node (1.0.38): the panel
// process itself is the DNS engine + SNI relay, and that engine now
// appears in the Nodes list as a first-class, clearly labelled
// internal node. It can be disabled — stopping the engine and
// freeing 53/80/443 (plus 853/8443) so a separate node can own them
// while the web panel stays up — but it can never be deleted.

// DefaultNodeEngine is the live in-process engine the toggle drives.
// main wires the real DNS+SNI servers; tests wire fakes. Start must
// fail (leaving nothing bound) when a node port is occupied.
type DefaultNodeEngine interface {
	Start() error
	Stop()
	Running() bool
}

// SetDefaultNodeEngine wires the live engine (main, before Start).
func (ws *WebServer) SetDefaultNodeEngine(e DefaultNodeEngine) {
	ws.defaultEngine = e
}

func (ws *WebServer) defaultNodeRunning() bool {
	return ws.defaultEngine != nil && ws.defaultEngine.Running()
}

// ensureDefaultNode migrates/repairs the internal pair. Safe to call
// on every nodes-list read: it is a no-op write-wise once present,
// apart from refreshing display fields and assigning any client
// that still has no node to the default node it was always served by.
func (ws *WebServer) ensureDefaultNode(now int64) *database.Gateway {
	if ws.db == nil {
		return nil
	}
	initial := true
	if ws.dnsCfg != nil {
		initial = ws.dnsCfg.Enabled
	}
	publicIP, domain := "", ""
	if ws.settings != nil {
		publicIP = ws.settings.GetPublicIP()
	}
	if ws.tlsSettings != nil {
		domain = ws.tlsSettings.GetDomain()
	}
	g, err := ws.db.EnsureDefaultInternalNode(now, initial, publicIP, domain, version.Display())
	if err != nil {
		return nil
	}
	return g
}

// defaultNodeActiveUsers counts enabled, unexpired accounts assigned
// to the default node — the number the disable warning must name.
func (ws *WebServer) defaultNodeActiveUsers(now int64) int {
	clients, err := ws.db.ListClientsRaw()
	if err != nil {
		return 0
	}
	n := 0
	for _, c := range clients {
		if c.NodeID != database.DefaultInternalNodeID && c.NodeID != "" {
			continue
		}
		if !c.Enabled {
			continue
		}
		if !c.ExpiresAt.IsZero() && c.ExpiresAt.Unix() <= now {
			continue
		}
		n++
	}
	return n
}

var errDefaultNodeConfirm = fmt.Errorf("confirm_required")

// setDefaultNodeEnabled is the one path that flips the internal
// engine. Disabling with active users requires confirm=true (the UI
// shows the count first). The desired state persists in the gateway
// record AND the dns/sniproxy settings records, so a restart or an
// update never resurrects a disabled default node. Enabling binds
// the real listeners first; a busy port returns a clear Persian
// error and the node stays disabled.
func (ws *WebServer) setDefaultNodeEnabled(enabled, confirm bool, now int64) error {
	g := ws.ensureDefaultNode(now)
	if g == nil {
		return fmt.Errorf("نود پیش‌فرض پیدا نشد")
	}
	if g.Enabled == enabled && (enabled == ws.defaultNodeRunning() || ws.defaultEngine == nil) {
		// Already in the desired state (and the engine agrees).
		return nil
	}
	if !enabled && !confirm {
		if active := ws.defaultNodeActiveUsers(now); active > 0 {
			return fmt.Errorf("%w:%d", errDefaultNodeConfirm, active)
		}
	}
	if enabled && ws.defaultEngine != nil {
		if err := ws.defaultEngine.Start(); err != nil {
			return fmt.Errorf("نود پیش‌فرض فعال نشد؛ یکی از پورت‌های نود (53/80/443) اشغال است. اول سرویس یا نود دیگری که این پورت‌ها را گرفته متوقف کنید، بعد دوباره فعال کنید. جزئیات: %v", err)
		}
	}
	if !enabled && ws.defaultEngine != nil {
		ws.defaultEngine.Stop()
	}
	// Persist: gateway + logical mirror + dns/sniproxy settings.
	g.Enabled = enabled
	g.UpdatedAt = now
	if enabled {
		g.LastError = ""
	}
	if err := ws.db.SaveGateway(*g); err != nil {
		ws.rollbackDefaultEngine(enabled)
		return err
	}
	if node, err := ws.db.GetLogicalNode(database.DefaultInternalNodeID); err == nil {
		node.Enabled = enabled
		node.UpdatedAt = now
		_ = ws.db.SaveLogicalNode(*node)
	}
	if ws.dnsCfg != nil {
		ws.dnsMu.Lock()
		ws.dnsCfg.Enabled = enabled
		cfg := *ws.dnsCfg
		ws.dnsMu.Unlock()
		_ = ws.db.SetSetting("dns", &cfg)
	}
	if ws.sniCfg != nil {
		ws.sniCfg.Enabled = enabled
		_ = ws.db.SetSetting("sniproxy", ws.sniCfg)
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
}

func (ws *WebServer) rollbackDefaultEngine(wasEnabling bool) {
	if ws.defaultEngine == nil {
		return
	}
	if wasEnabling {
		ws.defaultEngine.Stop()
	} else {
		_ = ws.defaultEngine.Start()
	}
}

const defaultNodeDeleteError = "نود پیش‌فرض داخلی پنل قابل حذف نیست؛ اگر می‌خواهید فقط پنل روی این سرور باشد و نود را جدا نصب کنید، نود پیش‌فرض را غیرفعال کنید تا پورت‌های 53/80/443 آزاد شوند."

func isInternalGateway(g *database.Gateway) bool {
	return g != nil && (g.IsInternal || database.IsDefaultInternalGateway(g.ID))
}

func isInternalNode(n *database.LogicalNode) bool {
	return n != nil && (n.IsInternal || database.IsDefaultInternalNode(n.ID))
}

// defaultNodeStats is the internal engine's real counters for the
// nodes list (same source as the dashboard).
func (ws *WebServer) defaultNodeStats() map[string]any {
	out := map[string]any{"engine_running": ws.defaultNodeRunning()}
	if ws.stats != nil {
		live := ws.stats.GetLiveStats()
		out["dns_queries"] = live.TotalQueries
		out["qps"] = live.QPS
		out["active_relays"] = live.ActiveRelays
		out["total_relays"] = live.TotalRelays
		out["bytes_sent"] = live.BytesSent
		out["bytes_recv"] = live.BytesRecv
		out["cache_items"] = live.CacheItems
		out["cache_hits"] = live.CacheHits
		out["cache_misses"] = live.CacheMisses
		out["access_denied"] = live.AccessDenied
		out["uptime_sec"] = live.UptimeSec
	}
	return out
}

// bumpNodeGateway pushes a config refresh to the external gateway
// owning nodeID (no-op for the internal node, which reads the DB
// directly).
func (ws *WebServer) bumpNodeGateway(nodeID string) {
	if nodeID == "" || database.IsDefaultInternalNode(nodeID) || ws.db == nil {
		return
	}
	if node, err := ws.db.GetLogicalNode(nodeID); err == nil {
		ws.bumpGatewayConfig(node.GatewayID, time.Now().Unix())
	}
}

var _ = strings.TrimSpace
var _ = time.Now
