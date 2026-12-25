package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Panel-requested upstream benchmark, server side (host parity):
// only the admin or the owning reseller may ask, an offline or
// disabled node is refused honestly with nothing queued, the
// directive rides that node's heartbeat in the exact contract
// shape, the node's running/terminal reports are stored and
// shown with its own upstream rows, a duplicate in flight is
// refused, an unreported request reads expired/unknown instead
// of inventing latencies, and the internal default node has no
// button and no action.

func benchmarkViewOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	gw, _ := body["gateway"].(map[string]any)
	if gw == nil {
		t.Fatalf("no gateway in response: %v", body)
	}
	view, _ := gw["benchmark"].(map[string]any)
	return view
}

func TestPanelBenchmarkOwnerDirectiveAndReport(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	owner := mtCreateReseller(t, ws, "bench-owner", database.NodeModeOwn, database.BillingLegacy, 0)
	_ = mtCreateReseller(t, ws, "bench-foreign", database.NodeModeOwn, database.BillingLegacy, 0)
	gw, cred := reinstallApprovedGateway(t, ws, h, pub, admin, owner.ID, "benchgw")
	tokOwner := mtResellerToken(t, h, "bench-owner")
	tokForeign := mtResellerToken(t, h, "bench-foreign")

	// A foreign reseller cannot even see the gateway.
	w := mtReq(t, h, http.MethodPost,
		"/api/reseller/nodes/gateways/"+gw.ID+"/action",
		`{"action":"benchmark"}`, tokForeign)
	if w.Code != http.StatusNotFound {
		t.Fatalf("foreign reseller benchmark: %d %s", w.Code, w.Body.String())
	}
	// The owning reseller can.
	w = mtReq(t, h, http.MethodPost,
		"/api/reseller/nodes/gateways/"+gw.ID+"/action",
		`{"action":"benchmark"}`, tokOwner)
	if w.Code != http.StatusOK {
		t.Fatalf("owner benchmark: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	gwView, _ := body["gateway"].(map[string]any)
	if gwView["can_benchmark"] != true {
		t.Fatalf("can_benchmark not true for owner node: %s", w.Body.String())
	}
	view := benchmarkViewOf(t, body)
	if view == nil || view["state"] != "pending" {
		t.Fatalf("benchmark view after request: %v", view)
	}
	id, _ := view["id"].(string)
	if len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Fatalf("benchmark id is not a uuid: %q", id)
	}
	if view["expires_at"].(float64)-view["requested_at"].(float64) != 600 {
		t.Fatalf("benchmark pending window is not ten minutes: %v", view)
	}
	if ups, _ := view["upstreams"].([]any); len(ups) != 0 {
		t.Fatalf("pending benchmark already shows latencies: %v", view)
	}
	if strings.Contains(w.Body.String(), cred) {
		t.Fatal("credential leaked in benchmark response")
	}

	// Duplicate while pending: refused honestly, same request kept.
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"benchmark"}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "در حال انجام") {
		t.Fatalf("duplicate benchmark: %d %s", w.Code, w.Body.String())
	}

	// The directive rides this node's heartbeat, exact contract.
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, cred)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	directive, _ := decodeBody(t, w)["benchmark"].(map[string]any)
	if directive == nil || directive["id"] != id ||
		directive["requested_at"].(float64) != view["requested_at"].(float64) ||
		directive["expires_at"].(float64) != view["expires_at"].(float64) ||
		len(directive) != 3 {
		t.Fatalf("heartbeat benchmark directive: %v", directive)
	}

	// Node reports running: stored, shown, directive re-delivered
	// (the node dedupes by id).
	now := time.Now().Unix()
	report := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw","benchmark_result":{"id":%q,"state":"running","message":"بنچمارک آپ‌استریم‌ها روی نود در حال انجام است.","updated_at":%d,"upstreams":[]}}`,
		gw.ID, id, now)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", report, cred)
	if w.Code != http.StatusOK {
		t.Fatalf("running report heartbeat: %d %s", w.Code, w.Body.String())
	}
	if decodeBody(t, w)["benchmark"] == nil {
		t.Fatal("directive not re-delivered while running")
	}
	stored, _ := ws.db.GetGateway(gw.ID)
	if stored.BenchmarkState != "running" {
		t.Fatalf("stored benchmark state = %q", stored.BenchmarkState)
	}

	// A report for another id, and a malformed one, change nothing.
	wrong := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw","benchmark_result":{"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","state":"succeeded","message":"x","updated_at":%d,"upstreams":[{"address":"1.1.1.1","latency_ms":1,"hits":3,"errors":0}]}}`,
		gw.ID, now)
	_ = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", wrong, cred)
	malformed := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw","benchmark_result":{"id":%q,"state":"succeeded","message":"x","updated_at":%d,"upstreams":[{"address":"1.1.1.1","latency_ms":-5,"hits":3,"errors":0}]}}`,
		gw.ID, id, now)
	_ = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", malformed, cred)
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.BenchmarkState != "running" || stored.BenchmarkResultJSON != "[]" {
		t.Fatalf("wrong/malformed report landed: %+v", stored)
	}

	// Terminal report with the node's own rows.
	final := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw","benchmark_result":{"id":%q,"state":"succeeded","message":"بنچمارک آپ‌استریم‌ها انجام شد؛ تأخیر هر آپ‌استریم میانهٔ نمونه‌های موفق آن است.","updated_at":%d,"upstreams":[{"address":"1.1.1.1","latency_ms":12.5,"hits":3,"errors":0},{"address":"8.8.8.8","latency_ms":0,"hits":0,"errors":3}]}}`,
		gw.ID, id, now)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", final, cred)
	if w.Code != http.StatusOK {
		t.Fatalf("final report heartbeat: %d %s", w.Code, w.Body.String())
	}
	if decodeBody(t, w)["benchmark"] != nil {
		t.Fatal("terminal benchmark directive re-delivered")
	}
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways/"+gw.ID, "", admin)
	body = decodeBody(t, w)
	// Item GET returns the view directly, not wrapped.
	view, _ = body["benchmark"].(map[string]any)
	if view == nil || view["state"] != "succeeded" {
		t.Fatalf("benchmark view after report: %v", body["benchmark"])
	}
	ups, _ := view["upstreams"].([]any)
	if len(ups) != 2 {
		t.Fatalf("benchmark upstreams = %v", view["upstreams"])
	}
	row, _ := ups[0].(map[string]any)
	if row["address"] != "1.1.1.1" || row["latency_ms"] != 12.5 ||
		row["hits"] != float64(3) || row["errors"] != float64(0) {
		t.Fatalf("benchmark upstream row = %v", row)
	}
	if body["benchmark_state"] != "succeeded" {
		t.Fatalf("flat benchmark_state = %v", body["benchmark_state"])
	}

	// First terminal wins: a later failed report cannot rewrite it.
	regress := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw","benchmark_result":{"id":%q,"state":"failed","message":"x","updated_at":%d,"upstreams":[]}}`,
		gw.ID, id, now)
	_ = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", regress, cred)
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.BenchmarkState != "succeeded" {
		t.Fatalf("terminal benchmark regressed to %q", stored.BenchmarkState)
	}
}

func TestPanelBenchmarkOfflineDisabledExpiredAndInternal(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	gw, cred := reinstallApprovedGateway(t, ws, h, pub, admin, "", "benchgw2")
	now := time.Now().Unix()

	// Offline node: honest refusal, no fake pending queued.
	stored, _ := ws.db.GetGateway(gw.ID)
	stored.LastHeartbeatAt = now - nodeOnlineWindowSeconds - 60
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	w := mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action", `{"action":"benchmark"}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "آفلاین") {
		t.Fatalf("offline benchmark: %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.BenchmarkID != "" {
		t.Fatalf("offline benchmark queued a request: %+v", stored)
	}

	// Back online, request lands; then the pending window passes
	// with no report (old node build): expired, honest message,
	// directive no longer delivered, a fresh request may be made.
	stored.LastHeartbeatAt = now
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action", `{"action":"benchmark"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("benchmark request: %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.db.GetGateway(gw.ID)
	stored.BenchmarkExpiresAt = now - 1
	stored.LastHeartbeatAt = now
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways/"+gw.ID, "", admin)
	view, _ := decodeBody(t, w)["benchmark"].(map[string]any)
	if view == nil || view["state"] != "expired" ||
		!strings.Contains(view["message"].(string), "آپدیت نود") {
		t.Fatalf("expired benchmark view: %v", view)
	}
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw2"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, cred)
	if decodeBody(t, w)["benchmark"] != nil {
		t.Fatal("expired benchmark directive delivered")
	}
	// A late report for the expired request is not believed.
	late := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-benchgw2","benchmark_result":{"id":%q,"state":"succeeded","message":"x","updated_at":%d,"upstreams":[{"address":"1.1.1.1","latency_ms":1,"hits":3,"errors":0}]}}`,
		gw.ID, stored.BenchmarkID, now)
	_ = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", late, cred)
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.BenchmarkState != "pending" {
		t.Fatalf("late report for expired request landed: %q", stored.BenchmarkState)
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action", `{"action":"benchmark"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("fresh benchmark after expiry: %d %s", w.Code, w.Body.String())
	}

	// Running with a stale report reads unknown.
	stored, _ = ws.db.GetGateway(gw.ID)
	stored.BenchmarkState = "running"
	stored.BenchmarkUpdatedAt = now - benchmarkRunningDeadlineSeconds - 60
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways/"+gw.ID, "", admin)
	view, _ = decodeBody(t, w)["benchmark"].(map[string]any)
	if view == nil || view["state"] != "unknown" {
		t.Fatalf("stale running benchmark view: %v", view)
	}

	// Disabled node: refused, can_benchmark false, no directive.
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action", `{"action":"disable"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action", `{"action":"benchmark"}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "غیرفعال") {
		t.Fatalf("disabled benchmark: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways/"+gw.ID, "", admin)
	if decodeBody(t, w)["can_benchmark"] != false {
		t.Fatalf("can_benchmark true for disabled node: %s", w.Body.String())
	}

	// Internal default node: no button, no action.
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways", "", admin)
	gateways, _ := decodeBody(t, w)["gateways"].([]any)
	var internalID string
	for _, item := range gateways {
		entry, _ := item.(map[string]any)
		if entry["is_internal"] == true {
			internalID, _ = entry["id"].(string)
			if entry["can_benchmark"] != false || entry["benchmark"] != nil {
				t.Fatalf("internal node benchmark view: %v", entry)
			}
		}
	}
	if internalID == "" {
		t.Fatal("internal gateway not listed")
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+internalID+"/action", `{"action":"benchmark"}`, admin)
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "بنچمارک") {
		t.Fatalf("internal benchmark action: %d %s", w.Code, w.Body.String())
	}
}
