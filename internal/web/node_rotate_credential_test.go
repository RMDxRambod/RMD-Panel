package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Reinstall --new-token (server panel): the node itself rotates its
// credential for the SAME gateway. Identity, users, IPs, usage,
// quota and expiry must not move, no re-approval may be needed, the
// old credential must die at commit, and an aborted rotation must
// leave the old credential fully valid (rollback).
func TestNodeRotateCredentialReinstallNewToken(t *testing.T) {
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

	joinBody := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-rotate","name":"turkey","version":"v1.0.57"}`, joinCode)
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatalf("no provisional credential: %s", w.Body.String())
	}

	// Pending approval: no final token exists to rotate.
	rotateBody := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-rotate"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", rotateBody, prov)
	if w.Code != http.StatusConflict {
		t.Fatalf("rotate while pending: %d %s", w.Code, w.Body.String())
	}

	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gw.ID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-rotate"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat after approve: %d %s", w.Code, w.Body.String())
	}
	oldCred, _ := decodeBody(t, w)["credential"].(string)
	if oldCred == "" || oldCred == prov {
		t.Fatalf("no final credential delivered: %s", w.Body.String())
	}
	// First final heartbeat: provisional dies, oldCred is the token.
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, oldCred)
	if w.Code != http.StatusOK {
		t.Fatalf("final heartbeat: %d %s", w.Code, w.Body.String())
	}

	// Buyer state that rotation must preserve exactly.
	nodes, err := ws.db.ListLogicalNodes(gw.ID)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("logical nodes=%d err=%v", len(nodes), err)
	}
	expiry := time.Now().Add(17 * 24 * time.Hour).UTC().Truncate(time.Second)
	client := database.Client{
		ID: sbRandomHex(8), Name: "buyer", Token: "tok-" + sbRandomHex(8),
		Enabled: true, NodeID: nodes[0].ID, ProfilePlan: "gaming",
		AllowedIPs: []string{"203.0.113.77"}, MaxClients: 2,
		TrafficLimitGB: 50, TrafficUsedBytes: 123456789,
		ExpiresAt: expiry, CreatedAt: time.Now().UTC(),
	}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	before, err := ws.db.GetGateway(gw.ID)
	if err != nil || before == nil {
		t.Fatalf("gateway before: %v", err)
	}

	// Wrong instance cannot rotate even with the real token+key.
	wrongBody := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-other"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", wrongBody, oldCred)
	if w.Code != http.StatusForbidden {
		t.Fatalf("rotate wrong instance: %d %s", w.Code, w.Body.String())
	}

	// Prepare: fresh credential, same gateway, idempotent retry.
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", rotateBody, oldCred)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate prepare: %d %s", w.Code, w.Body.String())
	}
	newCred, _ := decodeBody(t, w)["credential"].(string)
	if newCred == "" || newCred == oldCred {
		t.Fatalf("prepare did not mint a fresh credential: %s", w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", rotateBody, oldCred)
	if got, _ := decodeBody(t, w)["credential"].(string); w.Code != http.StatusOK || got != newCred {
		t.Fatalf("prepare retry not idempotent: %d %s", w.Code, w.Body.String())
	}

	// Abort (rotation failure rollback): old token fully valid,
	// the prepared new token dead.
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential/abort", rotateBody, oldCred)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate abort: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, newCred)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("aborted credential must be dead: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, oldCred)
	if w.Code != http.StatusOK {
		t.Fatalf("old credential after abort: %d %s", w.Code, w.Body.String())
	}

	// Prepare again and commit with the new credential: old dies.
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", rotateBody, oldCred)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate prepare 2: %d %s", w.Code, w.Body.String())
	}
	newCred, _ = decodeBody(t, w)["credential"].(string)
	if newCred == "" || newCred == oldCred {
		t.Fatalf("prepare 2 did not mint a fresh credential: %s", w.Body.String())
	}
	// Commit must present the NEW credential, not the old one.
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential/commit", rotateBody, oldCred)
	if w.Code != http.StatusConflict {
		t.Fatalf("commit with old credential: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential/commit", rotateBody, newCred)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate commit: %d %s", w.Code, w.Body.String())
	}
	// Commit is idempotent; abort after commit is refused.
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential/commit", rotateBody, newCred)
	if w.Code != http.StatusOK {
		t.Fatalf("commit retry: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential/abort", rotateBody, newCred)
	if w.Code != http.StatusConflict {
		t.Fatalf("abort after commit: %d %s", w.Code, w.Body.String())
	}
	// Old token dead everywhere, new token heartbeats with no
	// re-approval (approved + service config in the answer).
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, oldCred)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old credential after commit must be dead: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/rotate-credential", rotateBody, oldCred)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old credential must not rotate again: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, newCred)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat with new credential: %d %s", w.Code, w.Body.String())
	}
	if st, _ := decodeBody(t, w)["approval_status"].(string); st != "approved" {
		t.Fatalf("new credential not approved without re-approval: %s", w.Body.String())
	}

	// Identity and buyer state preserved exactly.
	after, err := ws.db.GetGateway(gw.ID)
	if err != nil || after == nil {
		t.Fatalf("gateway after: %v", err)
	}
	if after.InstanceID != before.InstanceID || after.Name != before.Name ||
		after.ApprovalStatus != database.GatewayApproved ||
		after.ApprovedAt != before.ApprovedAt || after.JoinedAt != before.JoinedAt ||
		after.PublicKey != before.PublicKey || after.OwnerResellerID != before.OwnerResellerID {
		t.Fatalf("gateway identity moved: before=%+v after=%+v", before, after)
	}
	if after.PrevCredentialHash != "" || after.PendingCredential != "" {
		t.Fatalf("stale rotation state left behind: prev=%q pending set=%v",
			after.PrevCredentialHash, after.PendingCredential != "")
	}
	nodesAfter, err := ws.db.ListLogicalNodes(gw.ID)
	if err != nil || len(nodesAfter) != 1 || nodesAfter[0].ID != nodes[0].ID {
		t.Fatalf("logical nodes moved: %+v err=%v", nodesAfter, err)
	}
	gotClient, err := ws.db.GetClientRaw(client.ID)
	if err != nil || gotClient == nil {
		t.Fatalf("client after: %v", err)
	}
	if gotClient.TrafficUsedBytes != client.TrafficUsedBytes ||
		gotClient.TrafficLimitGB != client.TrafficLimitGB ||
		!gotClient.ExpiresAt.Equal(expiry) ||
		len(gotClient.AllowedIPs) != 1 || gotClient.AllowedIPs[0] != "203.0.113.77" ||
		gotClient.NodeID != client.NodeID || !gotClient.Enabled {
		t.Fatalf("buyer state moved: %+v", gotClient)
	}
}
