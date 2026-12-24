package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// 1.0.41: a node that already joined and sits in pending_approval
// must be approvable after a panel-only update — no node reinstall
// and no fresh join code. The pending state and provisional
// credential live in the panel DB; approve + the node's normal
// heartbeat deliver the final credential.
func TestPendingNodeApprovableWithoutReinstallOrNewJoinCode(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"turkey"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	joinCode, _ := created["join_code"].(string)
	gateways, _ := ws.db.ListGateways()
	if len(gateways) != 1 || joinCode == "" {
		t.Fatalf("gateways=%d joinCode empty=%v", len(gateways), joinCode == "")
	}
	gw := gateways[0]

	// Node joins once and waits for approval (customer's current state).
	joinBody := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-pending","name":"turkey","version":"v1.0.40"}`, joinCode)
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "pending_approval") {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatalf("no provisional credential: %s", w.Body.String())
	}
	codesBefore, _ := ws.db.ListJoinCodes(gw.ID)

	// Panel updated (UI-only fix): admin approves the same pending
	// gateway. No reinstall, no new join code issued.
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gw.ID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve pending without reinstall: %d %s", w.Code, w.Body.String())
	}
	codesAfter, _ := ws.db.ListJoinCodes(gw.ID)
	if len(codesAfter) != len(codesBefore) {
		t.Fatalf("approve issued a new join code: %d -> %d", len(codesBefore), len(codesAfter))
	}

	// The already-installed node picks up approval on its normal
	// heartbeat with the provisional credential.
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-pending"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "approved") {
		t.Fatalf("heartbeat after approve: %d %s", w.Code, w.Body.String())
	}
}
