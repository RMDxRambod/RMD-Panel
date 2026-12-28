package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 22: a reseller registering the buyer's public IP manually
// at user creation (host parity). The portal create form carries
// the field, allowed_ips is saved at creation, a private router
// address is refused with a clear Persian error and creates
// nothing, the device cap bounds the list, and another tenant can
// neither see the user nor claim its address.
func TestRound22ResellerManualIPAtCreate(t *testing.T) {
	for _, want := range []string{
		`id="c-ips"`, "allowed_ips:val('c-ips')", "regIpsCreate",
	} {
		if !strings.Contains(resellerPortalPage, want) {
			t.Fatalf("portal create form lost %q", want)
		}
	}

	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	r1 := mtCreateReseller(t, ws, "r22-ip-a", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-r22-a", r1.ID, "n-r22-a")
	tok1 := mtResellerToken(t, h, "r22-ip-a")
	r2 := mtCreateReseller(t, ws, "r22-ip-b", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-r22-b", r2.ID, "n-r22-b")
	tok2 := mtResellerToken(t, h, "r22-ip-b")

	count := func() int {
		clients, err := ws.db.ListClientsRaw()
		if err != nil {
			t.Fatal(err)
		}
		return len(clients)
	}

	// Private router IP: clear Persian refusal, nothing created.
	for _, bad := range []string{"192.168.1.5", "10.0.0.5", "172.16.0.5", "100.64.0.5", "۱۹۲.۱۶۸.۱.۵"} {
		w := mtReq(t, h, http.MethodPost, "/api/reseller/clients",
			`{"name":"bad","days":30,"max_clients":2,"allowed_ips":["`+bad+`"]}`, tok1)
		if w.Code != http.StatusBadRequest ||
			!strings.Contains(w.Body.String(), "IP عمومی اینترنت") ||
			!strings.Contains(w.Body.String(), "192.168") {
			t.Fatalf("private %s = %d %s", bad, w.Code, w.Body.String())
		}
	}
	if count() != 0 {
		t.Fatalf("private-IP creates left %d clients", count())
	}

	// Over the device cap: refused whole, nothing created.
	w := mtReq(t, h, http.MethodPost, "/api/reseller/clients",
		`{"name":"over","days":30,"max_clients":1,"allowed_ips":["45.33.10.1","45.33.10.2"]}`, tok1)
	if w.Code != http.StatusBadRequest || count() != 0 {
		t.Fatalf("over-cap create = %d %s (clients %d)", w.Code, w.Body.String(), count())
	}

	// Public IPs (one typed with Persian digits) save at creation.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients",
		`{"name":"first-buyer-secret-name","days":30,"max_clients":2,"allowed_ips":["45.33.10.1","۴۵.۳۳.۱۰.۲"]}`, tok1)
	if w.Code != http.StatusOK {
		t.Fatalf("create with manual IPs = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID         string   `json:"id"`
		AllowedIPs []string `json:"allowed_ips"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if len(created.AllowedIPs) != 2 || created.AllowedIPs[0] != "45.33.10.1" ||
		created.AllowedIPs[1] != "45.33.10.2" {
		t.Fatalf("created allowed_ips = %v", created.AllowedIPs)
	}
	stored, err := ws.db.GetClientRaw(created.ID)
	if err != nil || stored == nil || stored.OwnerResellerID != r1.ID ||
		len(stored.AllowedIPs) != 2 || stored.MaxClients != 2 {
		t.Fatalf("stored client = %+v, %v", stored, err)
	}

	// Isolation: the other tenant cannot see or edit this user.
	w = mtReq(t, h, http.MethodGet, "/api/reseller/clients/"+created.ID, "", tok2)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET = %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPut, "/api/reseller/clients/"+created.ID,
		`{"allowed_ips":["45.33.10.3"]}`, tok2)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant edit = %d %s", w.Code, w.Body.String())
	}

	// Nor claim its address at creation (and the refusal must not
	// leak the owning user's name).
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients",
		`{"name":"thief","days":30,"max_clients":1,"allowed_ips":["45.33.10.1"]}`, tok2)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "قبلاً برای اشتراک دیگری") ||
		strings.Contains(w.Body.String(), "first-buyer-secret-name") {
		t.Fatalf("duplicate claim = %d %s", w.Code, w.Body.String())
	}
	if count() != 1 {
		t.Fatalf("duplicate claim left %d clients", count())
	}

	// The singular ip field still works for older callers, and
	// editing onto a private or another tenant's address refuses.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients",
		`{"name":"second","days":30,"max_clients":1,"ip":"45.33.10.3"}`, tok2)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "45.33.10.3") {
		t.Fatalf("singular-ip create = %d %s", w.Code, w.Body.String())
	}
	var second struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"allowed_ips":["192.168.0.9"]}`,
		`{"allowed_ips":["45.33.10.2"]}`,
	} {
		w = mtReq(t, h, http.MethodPut, "/api/reseller/clients/"+second.ID, body, tok2)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("edit %s = %d %s", body, w.Code, w.Body.String())
		}
	}
	stored, _ = ws.db.GetClientRaw(second.ID)
	if len(stored.AllowedIPs) != 1 || stored.AllowedIPs[0] != "45.33.10.3" {
		t.Fatalf("refused edits changed stored IPs: %v", stored.AllowedIPs)
	}
}
