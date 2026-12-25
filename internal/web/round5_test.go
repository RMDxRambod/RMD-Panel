package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/publicapi"
)

func TestRound5JalaliTehran(t *testing.T) {
	// 2026-03-21 12:00 Tehran = 1405/01/01 (Nowruz).
	tehran := time.Date(2026, 3, 21, 12, 0, 0, 0, tehranLoc)
	if got := formatJalaliTehran(tehran.Unix()); got != "1405/01/01" {
		t.Fatalf("jalali = %s", got)
	}
	// 23:30 UTC is already next day in Tehran.
	late := time.Date(2026, 3, 20, 23, 30, 0, 0, time.UTC)
	if got := formatJalaliTehran(late.Unix()); got != "1405/01/01" {
		t.Fatalf("tehran day boundary = %s", got)
	}
	if sbFmtDate(tehran.Unix()) != "1405/01/01" {
		t.Fatal("bot date not Jalali/Tehran")
	}
}

func TestRound5ParseAmountFa(t *testing.T) {
	cases := map[string]int64{
		"۳۰۰٬۰۰۰ تومان": 300000,
		"300,000":       300000,
		"۵۰٫۵":          51,
		"1.5":           2,
		"٠٥":            5,
	}
	for in, want := range cases {
		got, ok := sbParseAmount(in)
		if !ok || got != want {
			t.Errorf("sbParseAmount(%q) = %d,%v want %d", in, got, ok, want)
		}
	}
	if _, ok := sbParseAmount("-5"); ok {
		t.Error("negative accepted")
	}
}

func TestRound5Scopes(t *testing.T) {
	for path, want := range map[string]string{
		"/api/v2/cache/flush": "cache:write",
		"/api/v2/policies":    "policies:write",
		"/api/v2/tickets":     "tickets:write",
	} {
		scope := publicapi.RequiredScope("POST", path)
		if scope != want {
			t.Errorf("RequiredScope(%s) = %s want %s", path, scope, want)
		}
	}
}

func TestRound5OpenAPIRealRoutes(t *testing.T) {
	ws := &WebServer{}
	rec := httptest.NewRecorder()
	ws.handlePublicOpenAPI(rec, httptest.NewRequest(http.MethodGet, "/api/v2/openapi.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("openapi status %d", rec.Code)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "/api/server/restart") {
		t.Fatal("dead route in spec")
	}
	if !strings.Contains(raw, "/cache/flush") {
		t.Fatal("cache/flush missing")
	}
	if !strings.Contains(raw, "ADMIN_PATH") {
		t.Fatal("admin path placeholder missing")
	}
	if !strings.Contains(raw, "Idempotency-Key") {
		t.Fatal("idempotency header missing")
	}
	for _, want := range []string{"securitySchemes", "X-API-Key", "bearer", "{id}", `"in":"path"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("spec missing %q", want)
		}
	}
}

func TestRound5BotStatePruneAndBroadcastQueue(t *testing.T) {
	now := time.Now().Unix()
	st := &salesBotState{
		Reminders: map[string]int64{"old": now - 200*86400, "new": now},
		Processed: make([]int64, 600),
	}
	pruneSalesBotState(st, now)
	if _, ok := st.Reminders["old"]; ok {
		t.Fatal("old reminder kept")
	}
	if len(st.Processed) > 500 {
		t.Fatal("processed not capped")
	}
	(&salesBotRuntime{state: st, now: now}).enqueueBroadcastRetry(42, "hello")
	if len(st.BroadcastQueue) != 1 || st.BroadcastQueue[0].NextAt <= now {
		t.Fatalf("broadcast retry not queued: %+v", st.BroadcastQueue)
	}
}

func TestRound5BytesUnit(t *testing.T) {
	if got := formatBytesUnit(1536); got != "1.50 KB" {
		t.Fatalf("unit = %s", got)
	}
	if got := formatBytesUnit(5 << 30); got != "5.00 GB" {
		t.Fatalf("unit = %s", got)
	}
}
