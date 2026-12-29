package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Panel-requested reinstall (نصب مجدد نود از داخل پنل), server
// side: only the admin or the owning reseller may ask, the
// directive rides that node's heartbeat, the node's report is
// stored and shown honestly (pending/running until the node
// itself reports), a duplicate in flight is refused, an expired
// or unreported request reads expired/unknown, and the internal
// default node has no button and no action.

func reinstallApprovedGateway(t *testing.T, ws *WebServer, h, pub http.Handler, admin, ownerID, name string) (database.Gateway, string) {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"owner_reseller_id":%q}`, name, ownerID)
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", body, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	joinCode, _ := decodeBody(t, w)["join_code"].(string)
	gateways, _ := ws.db.ListGateways()
	var gw database.Gateway
	for _, g := range gateways {
		if g.Name == name {
			gw = g
		}
	}
	if gw.ID == "" || joinCode == "" {
		t.Fatalf("gateway %q not created", name)
	}
	inst := "inst-" + name
	joinBody := fmt.Sprintf(`{"join_code":%q,"instance_id":%q,"name":%q,"version":"v1.0.57"}`, joinCode, inst, name)
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gw.ID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":%q}`, gw.ID, inst)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	final, _ := decodeBody(t, w)["credential"].(string)
	if final == "" {
		t.Fatalf("no final credential: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, final)
	if w.Code != http.StatusOK {
		t.Fatalf("final heartbeat: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"reinstall"`) {
		t.Fatalf("directive delivered before any request: %s", w.Body.String())
	}
	got, err := ws.db.GetGateway(gw.ID)
	if err != nil || got == nil {
		t.Fatalf("reload gateway: %v", err)
	}
	return *got, final
}

func reinstallViewOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	gw, _ := body["gateway"].(map[string]any)
	if gw == nil {
		t.Fatalf("no gateway in response: %v", body)
	}
	view, _ := gw["reinstall"].(map[string]any)
	return view
}

func TestPanelReinstallOwnerDirectiveAndReport(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	owner := mtCreateReseller(t, ws, "reinstall-owner", database.NodeModeOwn, database.BillingLegacy, 0)
	foreign := mtCreateReseller(t, ws, "reinstall-foreign", database.NodeModeOwn, database.BillingLegacy, 0)
	_ = foreign
	gw, cred := reinstallApprovedGateway(t, ws, h, pub, admin, owner.ID, "turkey")
	tokOwner := mtResellerToken(t, h, "reinstall-owner")
	tokForeign := mtResellerToken(t, h, "reinstall-foreign")

	// A foreign reseller cannot even see the gateway to reinstall.
	w := mtReq(t, h, http.MethodPost,
		"/api/reseller/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":false}`, tokForeign)
	if w.Code != http.StatusNotFound {
		t.Fatalf("foreign reseller reinstall: %d %s", w.Code, w.Body.String())
	}
	// The owning reseller can, with the current token.
	w = mtReq(t, h, http.MethodPost,
		"/api/reseller/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":false}`, tokOwner)
	if w.Code != http.StatusOK {
		t.Fatalf("owner reinstall: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	gwView, _ := body["gateway"].(map[string]any)
	if gwView["can_reinstall"] != true {
		t.Fatalf("can_reinstall not true for owner node: %s", w.Body.String())
	}
	view := reinstallViewOf(t, body)
	if view == nil || view["state"] != "pending" || view["new_token"] != false {
		t.Fatalf("reinstall view after request: %v", view)
	}
	id, _ := view["id"].(string)
	if len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Fatalf("reinstall id is not a uuid: %q", id)
	}
	if view["requested_at"].(float64) <= 0 ||
		view["expires_at"].(float64) <= view["requested_at"].(float64) {
		t.Fatalf("reinstall times wrong: %v", view)
	}
	// No token material anywhere in the response.
	if strings.Contains(w.Body.String(), cred) {
		t.Fatal("credential leaked in reinstall response")
	}

	// Duplicate while pending: refused honestly, same request kept.
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":true}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "در حال انجام") {
		t.Fatalf("duplicate reinstall: %d %s", w.Code, w.Body.String())
	}

	// The directive rides this node's heartbeat, exact contract.
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-turkey"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, cred)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	directive, _ := decodeBody(t, w)["reinstall"].(map[string]any)
	// Round 48: view expiry is the 24h queue deadline; the
	// directive expiry is the execution window from delivery.
	if directive == nil || directive["id"] != id ||
		directive["new_token"] != false ||
		directive["requested_at"].(float64) != view["requested_at"].(float64) ||
		directive["expires_at"].(float64) >= view["expires_at"].(float64) ||
		directive["expires_at"].(float64) < float64(time.Now().Unix()+reinstallRequestTTLSeconds-5) {
		t.Fatalf("heartbeat directive: %v view: %v", directive, view)
	}

	// Node reports running: stored, shown, still no fake success,
	// directive re-delivered (node dedupes by id).
	report := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-turkey","reinstall_status":{"id":%q,"state":"running","message":"نصب مجدد روی سرور نود در حال انجام است.","updated_at":%d}}`,
		gw.ID, id, time.Now().Unix())
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", report, cred)
	if w.Code != http.StatusOK {
		t.Fatalf("running report heartbeat: %d %s", w.Code, w.Body.String())
	}
	if decodeBody(t, w)["reinstall"] == nil {
		t.Fatalf("directive must re-deliver until terminal: %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodGet, "/api/reseller/nodes", "", tokOwner)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"running"`) {
		t.Fatalf("owner list must show running: %d %s", w.Code, w.Body.String())
	}
	// A report for a foreign id is ignored.
	bogus := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-turkey","reinstall_status":{"id":"00000000-0000-4000-8000-000000000000","state":"succeeded","message":"x","updated_at":%d}}`,
		gw.ID, time.Now().Unix())
	mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", bogus, cred)
	stored, _ := ws.db.GetGateway(gw.ID)
	if stored.ReinstallState != "running" {
		t.Fatalf("foreign report changed state to %q", stored.ReinstallState)
	}

	// Terminal report: succeeded, directive stops, a fresh request
	// with a new token is allowed again.
	report = fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-turkey","reinstall_status":{"id":%q,"state":"succeeded","message":"نصب مجدد نود با موفقیت تمام شد.","updated_at":%d}}`,
		gw.ID, id, time.Now().Unix())
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", report, cred)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"reinstall":`) {
		t.Fatalf("terminal heartbeat must not re-deliver: %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.ReinstallState != "succeeded" {
		t.Fatalf("stored state %q, want succeeded", stored.ReinstallState)
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":true}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("admin reinstall new_token after success: %d %s", w.Code, w.Body.String())
	}
	view = reinstallViewOf(t, decodeBody(t, w))
	if view["new_token"] != true || view["state"] != "pending" || view["id"] == id {
		t.Fatalf("new-token request view: %v", view)
	}
	// Rolled-back report is stored as-is.
	report = fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-turkey","reinstall_status":{"id":%q,"state":"rolled_back","message":"نصب مجدد کامل نشد و نود به وضعیت قبلی برگشت.","updated_at":%d}}`,
		gw.ID, view["id"].(string), time.Now().Unix())
	mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", report, cred)
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.ReinstallState != "rolled_back" {
		t.Fatalf("stored state %q, want rolled_back", stored.ReinstallState)
	}
}

func TestPanelReinstallExpiredUnknownAndInternal(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	gw, _ := reinstallApprovedGateway(t, ws, h, pub, admin, "", "master-node")

	w := mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":false}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("reinstall: %d %s", w.Code, w.Body.String())
	}
	// Pending past expiry reads expired and may be replaced.
	stored, _ := ws.db.GetGateway(gw.ID)
	stored.ReinstallExpiresAt = time.Now().Unix() - 60
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	if got := reinstallDerivedState(stored, time.Now().Unix()); got != "expired" {
		t.Fatalf("derived state %q, want expired", got)
	}
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways/"+gw.ID, "", admin)
	var item map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	if view, _ := item["reinstall"].(map[string]any); view == nil || view["state"] != "expired" {
		t.Fatalf("expired view: %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":false}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("reinstall after expiry must be allowed: %d %s", w.Code, w.Body.String())
	}
	// Running with no report past the deadline reads unknown.
	stored, _ = ws.db.GetGateway(gw.ID)
	stored.ReinstallState = "running"
	stored.ReinstallUpdatedAt = time.Now().Unix() - reinstallRunningDeadlineSeconds - 60
	if err := ws.db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	if got := reinstallDerivedState(stored, time.Now().Unix()); got != "unknown" {
		t.Fatalf("derived state %q, want unknown", got)
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":true}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("reinstall after unknown must be allowed: %d %s", w.Code, w.Body.String())
	}

	// Internal default node: no button, no action, clear Persian.
	w = mtReq(t, h, http.MethodGet, "/api/nodes/gateways", "", admin)
	if w.Code != http.StatusOK {
		t.Fatalf("list gateways: %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Gateways []map[string]any `json:"gateways"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var internal map[string]any
	for _, g := range list.Gateways {
		if g["is_internal"] == true {
			internal = g
		}
	}
	if internal == nil {
		t.Fatalf("internal gateway missing from list: %s", w.Body.String())
	}
	if internal["can_reinstall"] != false || internal["reinstall"] != nil {
		t.Fatalf("internal node must have no reinstall button/state: %v", internal)
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+internal["id"].(string)+"/action",
		`{"action":"reinstall","new_token":false}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "نود پیش‌فرض داخلی") {
		t.Fatalf("internal reinstall action: %d %s", w.Code, w.Body.String())
	}
}

func TestPanelReinstallUnapprovedRefused(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"pending-node"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	gateways, _ := ws.db.ListGateways()
	var gw database.Gateway
	for _, g := range gateways {
		if g.Name == "pending-node" {
			gw = g
		}
	}
	w = mtReq(t, h, http.MethodPost,
		"/api/nodes/gateways/"+gw.ID+"/action",
		`{"action":"reinstall","new_token":false}`, admin)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "تأیید نشده") {
		t.Fatalf("unapproved reinstall: %d %s", w.Code, w.Body.String())
	}
	if view := ws.viewGateway(&gw, time.Now().Unix()); view.CanReinstall {
		t.Fatal("unapproved node must not show the reinstall button")
	}
}
