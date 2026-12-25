package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 12 bug 5: the reseller landing map took every stored
// SubDomain at face value — a disabled reseller, a legacy duplicate
// claim (last row silently won), a master domain, or an invalid
// legacy value could brand (or un-brand) the public root. Only an
// enabled reseller with a valid, unique, non-master domain may.
func TestRound12LandingFiltersLegacyResellerRecords(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.mydns.ir"
	save := func(r database.Reseller) {
		t.Helper()
		if err := ws.db.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
	}
	// Control: enabled, valid, unique — still neutral-branded.
	save(database.Reseller{ID: "r12-ok", Username: "r12ok", Enabled: true,
		BrandName: "OkShop", SubDomain: "ok.reseller.ir"})
	// Disabled reseller must not brand its old domain.
	save(database.Reseller{ID: "r12-off", Username: "r12off", Enabled: false,
		BrandName: "OffShop", SubDomain: "off.reseller.ir"})
	// Legacy duplicate claim by two enabled resellers: ambiguous,
	// neither brand wins.
	save(database.Reseller{ID: "r12-dup-a", Username: "r12dupa", Enabled: true,
		BrandName: "DupA", SubDomain: "dup.reseller.ir"})
	save(database.Reseller{ID: "r12-dup-b", Username: "r12dupb", Enabled: true,
		BrandName: "DupB", SubDomain: "DUP.reseller.ir."})
	// Enabled + disabled duplicate: same read-path rule as
	// validateResellerSubDomain — the claim is not unique.
	save(database.Reseller{ID: "r12-mix-a", Username: "r12mixa", Enabled: true,
		BrandName: "MixA", SubDomain: "mix.reseller.ir"})
	save(database.Reseller{ID: "r12-mix-b", Username: "r12mixb", Enabled: false,
		BrandName: "MixB", SubDomain: "mix.reseller.ir"})
	// A legacy row claiming the master domain must not strip the
	// master landing from the master host.
	save(database.Reseller{ID: "r12-master", Username: "r12master", Enabled: true,
		BrandName: "MasterThief", SubDomain: "panel.mydns.ir"})
	// Invalid legacy value (underscore label) never brands.
	save(database.Reseller{ID: "r12-bad", Username: "r12bad", Enabled: true,
		BrandName: "BadShop", SubDomain: "bad_shop.reseller.ir"})

	get := func(host string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		w := httptest.NewRecorder()
		ws.BuildHandler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET / host %s = %d", host, w.Code)
		}
		return w.Body.String()
	}

	if body := get("ok.reseller.ir"); !strings.Contains(body, "<h1>OkShop</h1>") || strings.Contains(body, "RMD") {
		t.Errorf("enabled unique reseller root not neutral-branded: %.200s", body)
	}
	for host, brand := range map[string]string{
		"off.reseller.ir":      "OffShop",
		"dup.reseller.ir":      "Dup",
		"mix.reseller.ir":      "Mix",
		"panel.mydns.ir":       "MasterThief",
		"bad_shop.reseller.ir": "BadShop",
	} {
		body := get(host)
		if strings.Contains(body, brand) {
			t.Errorf("GET / host %s branded by filtered record %q: %.200s", host, brand, body)
		}
		if !strings.Contains(body, "<h1>RMD PANEL</h1>") {
			t.Errorf("GET / host %s lost the master landing: %.200s", host, body)
		}
	}
}
