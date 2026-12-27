package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func round5Req(t *testing.T, mux *http.ServeMux, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "wpdns_live_testkey123")
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// The documented create example {username, days, client_limit} works
// on both versions and the response carries the delivery fields.
func TestRound5CreateUserContract(t *testing.T) {
	apiInst, _, settings, cleanup := setupTestAPI(t)
	defer cleanup()
	// Round 18: plain DNS is a usable IP or empty — the harness
	// loopback public IP advertises nothing, so configure one.
	settings.PublicIP = "203.0.113.10"
	mux := http.NewServeMux()
	apiInst.RegisterRoutes(mux)

	for _, v := range []string{"v1", "v2"} {
		code, out := round5Req(t, mux, http.MethodPost, "/api/"+v+"/clients",
			`{"username":"ali-`+v+`","days":30,"client_limit":2}`)
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("%s create = %d %v", v, code, out)
		}
		data, _ := out["data"].(map[string]any)
		if data == nil {
			data = out
		}
		// Round 22: single-address delivery: dns_secondary
		// present but empty, dns_pair_status=single.
		if data["dns_secondary"] != "" || data["dns_pair_status"] != "single" {
			t.Errorf("%s create pair = %v/%v", v, data["dns_secondary"], data["dns_pair_status"])
		}
		for _, field := range []string{"subscription_url", "dns_primary", "ip_password"} {
			if s, _ := data[field].(string); s == "" {
				t.Errorf("%s create missing %s: %v", v, field, data)
			}
		}
		if !strings.Contains(data["subscription_url"].(string), "/sub/") {
			t.Errorf("%s subscription_url = %v", v, data["subscription_url"])
		}
	}

	code, out := round5Req(t, mux, http.MethodGet, "/api/v2/status", "")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	data, _ := out["data"].(map[string]any)
	if data == nil {
		data = out
	}
	if data["status"] != "healthy" || data["healthy"] != true {
		t.Errorf("status shape = %v", data)
	}

	// v1 list pagination keeps total.
	code, out = round5Req(t, mux, http.MethodGet, "/api/v1/clients?limit=1&offset=0", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d %v", code, out)
	}
	data, _ = out["data"].(map[string]any)
	if data == nil {
		data = out
	}
	if total, _ := data["total"].(float64); total < 2 {
		t.Errorf("list total = %v", data["total"])
	}
}
