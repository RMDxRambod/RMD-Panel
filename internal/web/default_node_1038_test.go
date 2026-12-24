package web

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// 1.0.38: built-in default node — listed first with the internal
// label, undeletable via API, disable needs confirmation naming the
// active-user count, disabling really frees the engine ports, the
// disabled state persists, and re-enabling on a busy port fails
// with a clear Persian error while staying disabled.

type fakeEngine struct {
	ln      net.Listener
	running bool
}

func (e *fakeEngine) Start() error {
	if e.running {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	e.ln = ln
	e.running = true
	return nil
}
func (e *fakeEngine) Stop() {
	if e.ln != nil {
		_ = e.ln.Close()
		e.ln = nil
	}
	e.running = false
}
func (e *fakeEngine) Running() bool { return e.running }

func TestDefaultNodeLifecycle1038(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	engine := &fakeEngine{}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	ws.SetDefaultNodeEngine(engine)
	ws.SetSNISettings(&database.SNIProxySettings{Enabled: true})
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	// Listed first, internal, online, with stats.
	w := mtReq(t, h, http.MethodGet, "/api/nodes/gateways", "", admin)
	if w.Code != http.StatusOK {
		t.Fatalf("list gateways: %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Gateways []gatewayView `json:"gateways"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Gateways) == 0 || !list.Gateways[0].IsInternal ||
		list.Gateways[0].ID != database.DefaultInternalGatewayID {
		t.Fatalf("default node not first/internal: %+v", list.Gateways)
	}
	if !list.Gateways[0].Online || list.Gateways[0].Stats == nil {
		t.Fatalf("default node not online/with stats: %+v", list.Gateways[0])
	}

	// Undeletable: gateway and logical node.
	for _, path := range []string{
		"/api/nodes/gateways/" + database.DefaultInternalGatewayID,
		"/api/nodes/logical/" + database.DefaultInternalNodeID,
	} {
		w = mtReq(t, h, http.MethodDelete, path, "", admin)
		if w.Code != http.StatusForbidden ||
			!strings.Contains(w.Body.String(), "قابل حذف نیست") {
			t.Fatalf("DELETE %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	// No join code / credential rotation on the internal node.
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+database.DefaultInternalGatewayID+"/action",
		`{"action":"join-code"}`, admin)
	if w.Code == http.StatusOK {
		t.Fatalf("join-code on internal node succeeded: %s", w.Body.String())
	}

	// Active user on the default node: disable without confirm is
	// refused naming the count.
	mtClient(t, ws, "", database.DefaultInternalNodeID, true)
	ws.clients.Reload()
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+database.DefaultInternalGatewayID+"/action",
		`{"action":"disable"}`, admin)
	if w.Code == http.StatusOK ||
		!strings.Contains(w.Body.String(), "confirm_required:1") {
		t.Fatalf("disable without confirm: %d %s", w.Code, w.Body.String())
	}
	if !engine.Running() {
		t.Fatal("engine stopped despite refused disable")
	}

	// Confirmed disable: engine stops, its port is really free,
	// state persists in DB + dns/sniproxy settings.
	addr := engine.ln.Addr().String()
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+database.DefaultInternalGatewayID+"/action",
		`{"action":"disable","confirm":true}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed disable: %d %s", w.Code, w.Body.String())
	}
	if engine.Running() {
		t.Fatal("engine still running after disable")
	}
	probe, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("engine port not freed: %v", err)
	}
	g, err := ws.db.GetGateway(database.DefaultInternalGatewayID)
	if err != nil || g.Enabled {
		t.Fatalf("gateway enabled state not persisted: %+v %v", g, err)
	}
	var dnsCfg database.DNSSettings
	if err := ws.db.GetSetting("dns", &dnsCfg); err != nil || dnsCfg.Enabled {
		t.Fatalf("dns.enabled not persisted false: %+v %v", dnsCfg, err)
	}
	var sniCfg database.SNIProxySettings
	if err := ws.db.GetSetting("sniproxy", &sniCfg); err != nil || sniCfg.Enabled {
		t.Fatalf("sniproxy.enabled not persisted false: %+v %v", sniCfg, err)
	}
	// Persist across a fresh ensure (restart/update simulation):
	// ensure must not resurrect the disabled node.
	if g2 := ws.ensureDefaultNode(time.Now().Unix()); g2 == nil || g2.Enabled {
		t.Fatalf("ensure resurrected disabled default node: %+v", g2)
	}

	// Enable while the port is busy: clear Persian error, stays
	// disabled. (Occupy the fake engine's next bind by pointing it
	// at the probe address.)
	_ = probe.Close()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyEngine := &busyFakeEngine{addr: busy.Addr().String()}
	ws.SetDefaultNodeEngine(busyEngine)
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+database.DefaultInternalGatewayID+"/action",
		`{"action":"enable"}`, admin)
	if w.Code == http.StatusOK ||
		!strings.Contains(w.Body.String(), "اشغال است") {
		t.Fatalf("enable on busy port: %d %s", w.Code, w.Body.String())
	}
	g, _ = ws.db.GetGateway(database.DefaultInternalGatewayID)
	if g.Enabled {
		t.Fatal("node marked enabled after busy-port failure")
	}

	// Free port again: enable works and persists.
	ws.SetDefaultNodeEngine(engine)
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+database.DefaultInternalGatewayID+"/action",
		`{"action":"enable"}`, admin)
	if w.Code != http.StatusOK || !engine.Running() {
		t.Fatalf("re-enable: %d %s running=%v", w.Code, w.Body.String(), engine.Running())
	}
	engine.Stop()
}

type busyFakeEngine struct{ addr string }

func (e *busyFakeEngine) Start() error {
	ln, err := net.Listen("tcp", e.addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", e.addr, err)
	}
	_ = ln.Close()
	return nil
}
func (e *busyFakeEngine) Stop()         {}
func (e *busyFakeEngine) Running() bool { return false }

func TestDefaultNodeClientAssignment1038(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	// Create without node_id lands explicitly on the default node.
	w := mtReq(t, h, http.MethodPost, "/api/clients/add",
		`{"name":"default-user","expires_days":30}`, admin)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create client: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID     string `json:"id"`
		NodeID string `json:"node_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.NodeID != database.DefaultInternalNodeID {
		// The view may nest; fall back to the DB record.
		clients, _ := ws.db.ListClientsRaw()
		found := false
		for _, c := range clients {
			if c.Name == "default-user" && c.NodeID == database.DefaultInternalNodeID {
				found = true
				created.ID = c.ID
			}
		}
		if !found {
			t.Fatalf("client not assigned to default node: %+v", clients)
		}
	}
	// Invalid node_id is refused.
	w = mtReq(t, h, http.MethodPost, "/api/clients/add",
		`{"name":"bad-node","node_id":"nope"}`, admin)
	if w.Code == http.StatusOK || w.Code == http.StatusCreated {
		t.Fatalf("invalid node_id accepted: %d %s", w.Code, w.Body.String())
	}
}

func TestDefaultNodeMigrationAssignsLegacyClients1038(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	legacy := mtClient(t, ws, "", "", true)
	ws.ensureDefaultNode(time.Now().Unix())
	got, err := ws.db.GetClient(legacy.ID)
	if err != nil || got.NodeID != database.DefaultInternalNodeID {
		t.Fatalf("legacy client not migrated: %+v %v", got, err)
	}
}
