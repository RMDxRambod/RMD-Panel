package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 15 item 9: a long brand must scroll instead of clipping,
// and a Persian reseller brand in the reduced-motion fallback must
// not be disconnected by letter-spacing / break-all.
func TestRound15LandingLongPersianBrand(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r15-owner", Username: "r15owner", Enabled: true,
		BrandName: "برند خیلی بلند فروشگاه گیمینگ ما برای تست صفحه باریک",
		SubDomain: "fa.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "fa.reseller.ir"
	w := httptest.NewRecorder()
	ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "overflow: hidden") {
		t.Error("landing body still locks vertical scroll; a long brand clips")
	}
	if !strings.Contains(body, "overflow-x: hidden") || !strings.Contains(body, "margin: auto") {
		t.Error("landing lost its scroll-safe centring")
	}
	if strings.Contains(body, "letter-spacing: .2em") || strings.Contains(body, "word-break: break-all") {
		t.Error("Persian fallback still tracked/broken apart in reduced motion")
	}
	if !strings.Contains(body, `lang="fa" dir="rtl"`) {
		t.Error("Persian brand page is not fa/rtl")
	}
}

// Round 15 item 10: an unlimited plan's meter must not announce a
// numeric 0%; a limited plan keeps its real value.
func TestRound15PortalUnlimitedMeter(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	client, err := ws.clients.CreateClient("Unlimited Holder", 30, "10.0.0.15")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	get := func() string {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+client.Token, nil)
		req.RemoteAddr = "198.51.100.75:12345"
		w := httptest.NewRecorder()
		ws.buildAdminHandler().ServeHTTP(w, req)
		return w.Body.String()
	}
	body := get()
	meter := body[strings.Index(body, `id="traffic-meter"`):]
	meter = meter[:strings.Index(meter, ">")]
	if strings.Contains(meter, "aria-valuenow") {
		t.Errorf("unlimited meter carries a numeric value: %s", meter)
	}
	if !strings.Contains(meter, "aria-valuetext=") {
		t.Errorf("unlimited meter has no spoken value text: %s", meter)
	}
}

// Round 15 items 12-14: miniapp coupon rejection, dark-accent
// derivation and tab-bar padding pins on the served page constant.
func TestRound15MiniAppPins(t *testing.T) {
	for _, want := range []string{
		"A rejected re-check must not keep the previous discount",
		"--accent-line:#9d85ff",
		"outline:2px solid var(--accent-line)",
		".plan.sel{border-color:var(--accent-line)}",
		"calc(14px + var(--tabs-h))",
		"function syncTabsPad(){",
		`tabs.offsetHeight+"px"`,
	} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("miniapp page misses %q", want)
		}
	}
	if strings.Contains(miniAppHTML, "calc(84px + env(safe-area-inset-bottom))") {
		t.Error("miniapp body padding is back to the fixed 84px guess")
	}
}
