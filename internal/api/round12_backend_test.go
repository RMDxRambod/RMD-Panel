package api

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 12 bugs 8+9: a failing PAYG settle blocks the API toggle
// (v1 and v2) and the client state does not move.
func TestRound12APISettleErrorBlocksToggle(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	client := database.Client{ID: "api12", Name: "u", Token: "tok-api12",
		Enabled: true, OwnerResellerID: "r12", CreatedAt: time.Now()}
	if err := db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	apiInst.clients.Reload()
	settled := 0
	apiInst.SetClientBillingSettler(func(clientID string) error {
		settled++
		if clientID != "api12" {
			t.Errorf("settler client = %q", clientID)
		}
		return errors.New("settle failed")
	})
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	for _, path := range []string{
		"/api/v1/clients/api12/toggle",
		"/api/v2/clients/api12/actions/toggle",
	} {
		w := serveBump(mux, authedRequest(http.MethodPost, path,
			[]byte(`{"enabled":false}`)))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s = %d %s, want 500", path, w.Code, w.Body.String())
		}
		raw, err := db.GetClientRaw("api12")
		if err != nil || !raw.Enabled {
			t.Fatalf("client moved despite failed settle: %+v %v", raw, err)
		}
	}
	if settled != 2 {
		t.Fatalf("settler calls = %d, want 2", settled)
	}
	// Settler succeeds: toggle lands.
	apiInst.SetClientBillingSettler(func(string) error { return nil })
	w := serveBump(mux, authedRequest(http.MethodPost,
		"/api/v1/clients/api12/toggle", []byte(`{"enabled":false}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("toggle after settle = %d %s", w.Code, w.Body.String())
	}
	raw, _ := db.GetClientRaw("api12")
	if raw.Enabled {
		t.Fatal("client still enabled after settled toggle")
	}
}

// Round 12 bug 9: API delete ends the PAYG segment atomically
// with the client delete (kept, ended — debt preserved).
func TestRound12APIDeleteEndsSegment(t *testing.T) {
	apiInst, db, _, cleanup := setupTestAPI(t)
	defer cleanup()
	now := time.Now().Unix()
	client := database.Client{ID: "api12del", Name: "u", Token: "tok-api12del",
		Enabled: true, OwnerResellerID: "r12", CreatedAt: time.Unix(now-3600, 0)}
	if err := db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: "r12", StartedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	apiInst.clients.Reload()
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)
	w := serveBump(mux, authedRequest(http.MethodDelete, "/api/v1/clients/api12del", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, err := db.GetClientRaw("api12del"); err == nil {
		t.Fatal("client not deleted")
	}
	seg, err := db.GetResellerUserBilling("api12del")
	if err != nil || seg.EndedAt == 0 {
		t.Fatalf("segment = %+v %v, want kept and ended", seg, err)
	}
}
