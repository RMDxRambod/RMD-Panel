package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Public-API mutations must bump the owning external gateway (and
// every gateway for a policy change); before the callback existed
// the node kept serving the pre-mutation snapshot.
func TestPublicAPIMutationsBumpGateway(t *testing.T) {
	apiInst, _, _, cleanup := setupTestAPI(t)
	defer cleanup()
	var bumped []string
	all := 0
	apiInst.SetGatewayBumpers(
		func(nodeID string) error { bumped = append(bumped, nodeID); return nil },
		func() error { all++; return nil },
	)
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)

	// v1 create.
	w := serveBump(mux, authedRequest(http.MethodPost, "/api/v1/clients",
		[]byte(`{"name":"bump-v1","days":30}`)))
	if w.Code != http.StatusCreated {
		t.Fatalf("v1 create = %d %s", w.Code, w.Body.String())
	}
	if len(bumped) != 1 {
		t.Fatalf("v1 create bumps = %v, want 1", bumped)
	}
	clients, err := apiInst.clients.ListClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients = %v %v", clients, err)
	}
	id := clients[0].ID

	// v1 toggle + policy.
	w = serveBump(mux, authedRequest(http.MethodPost, "/api/v1/clients/"+id+"/toggle",
		[]byte(`{"enabled":false}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("v1 toggle = %d %s", w.Code, w.Body.String())
	}
	if len(bumped) != 2 {
		t.Fatalf("v1 toggle bumps = %v, want 2 total", bumped)
	}
	w = serveBump(mux, authedRequest(http.MethodPost, "/api/v1/policies",
		[]byte(`{"key":"enable_riot","enabled":true}`)))
	if w.Code != http.StatusOK || all != 1 {
		t.Fatalf("v1 policy = %d all=%d %s", w.Code, all, w.Body.String())
	}

	// v2 create + action + delete (NodeID read before the delete).
	w = serveBump(mux, authedRequest(http.MethodPost, "/api/v2/clients",
		[]byte(`{"display_name":"bump-v2","validity_days":30}`)))
	if w.Code != http.StatusCreated {
		t.Fatalf("v2 create = %d %s", w.Code, w.Body.String())
	}
	clients, _ = apiInst.clients.ListClients()
	var id2 string
	for _, c := range clients {
		if c.ID != id {
			id2 = c.ID
		}
	}
	if id2 == "" {
		t.Fatal("v2 client not stored")
	}
	before := len(bumped)
	w = serveBump(mux, authedRequest(http.MethodPost, "/api/v2/clients/"+id2+"/actions/reset-traffic", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("v2 reset = %d %s", w.Code, w.Body.String())
	}
	w = serveBump(mux, authedRequest(http.MethodDelete, "/api/v2/clients/"+id2, nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("v2 delete = %d %s", w.Code, w.Body.String())
	}
	if len(bumped) != before+2 {
		t.Fatalf("v2 action+delete bumps = %v, want +2", bumped)
	}

	// v1 delete bumps after the row is gone.
	before = len(bumped)
	w = serveBump(mux, authedRequest(http.MethodDelete, "/api/v1/clients/"+id, nil))
	if w.Code != http.StatusOK || len(bumped) != before+1 {
		t.Fatalf("v1 delete = %d bumps=%v %s", w.Code, bumped, w.Body.String())
	}
}

func TestPublicAPIBumpFailureIs500(t *testing.T) {
	apiInst, _, _, cleanup := setupTestAPI(t)
	defer cleanup()
	apiInst.SetGatewayBumpers(
		func(string) error { return errors.New("gateway save failed") },
		func() error { return errors.New("gateway save failed") },
	)
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	w := serveBump(mux, authedRequest(http.MethodPost, "/api/v1/clients",
		[]byte(`{"name":"bump-fail","days":30}`)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("create with failing bump = %d, want 500 — %s", w.Code, w.Body.String())
	}
	w = serveBump(mux, authedRequest(http.MethodPost, "/api/v1/policies",
		[]byte(`{"key":"enable_riot","enabled":true}`)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("policy with failing bump = %d, want 500 — %s", w.Code, w.Body.String())
	}
}

func serveBump(mux *http.ServeMux, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}
