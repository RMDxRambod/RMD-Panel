package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression: a customer pasted the panel address from the browser —
// https://<domain>:88/<hidden-admin-path>/ui — and join POSTed to
// .../<hidden>/ui/api/node/join, 404'd, and the node sat in error while
// status printed the hidden admin path. The panel address is an origin.
func TestNormalizePanelOrigin(t *testing.T) {
	cases := map[string]string{
		"https://panel.example.com:88/hiddenpath/ui": "https://panel.example.com:88",
		"https://panel.example.com/hiddenpath/ui/":   "https://panel.example.com",
		"https://panel.example.com:8443/":            "https://panel.example.com:8443",
		"https://panel.example.com":                  "https://panel.example.com",
		" https://panel.example.com/x?y=1#z ":        "https://panel.example.com",
		"https://203.0.113.9:8080/abc/ui":            "https://203.0.113.9:8080",
		"http://127.0.0.1:18080/abc/ui":              "http://127.0.0.1:18080",
	}
	for in, want := range cases {
		if got := NormalizePanelOrigin(in); got != want {
			t.Errorf("NormalizePanelOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

// An already-broken stored config self-heals at load: panels[] and the
// top-level panel_url both come back as origins, so status/check output
// never carries the hidden admin path and join hits the panel root.
func TestLoadConfigNormalizesPanelURLToOrigin(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "node.json")
	raw := map[string]any{
		"mode":      "gateway",
		"bind_ip":   "203.0.113.9",
		"data_dir":  filepath.Join(dir, "data"),
		"panel_url": "https://panel.example.com:88/hiddenpath/ui",
		"panels": []map[string]any{{
			"name":      "cust1",
			"panel_url": "https://panel.example.com:88/hiddenpath/ui",
			"data_dir":  filepath.Join(dir, "data", "panels", "cust1"),
		}},
	}
	data, _ := json.Marshal(raw)
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadInstanceConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PanelURL != "https://panel.example.com:88" {
		t.Fatalf("top-level panel_url = %q", cfg.PanelURL)
	}
	if len(cfg.Panels) != 1 || cfg.Panels[0].PanelURL != "https://panel.example.com:88" {
		t.Fatalf("panels panel_url = %+v", cfg.Panels)
	}
	if strings.Contains(cfg.PanelURL+cfg.Panels[0].PanelURL, "hiddenpath") {
		t.Fatal("hidden admin path survived normalization")
	}
}

// Join goes to <origin>/api/node/join even when constructed from the
// full browser URL.
func TestJoinPostsToPanelRootFromBrowserURL(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		// The real panel's UI handler answers POSTs under the hidden
		// admin path with 405 Method Not Allowed — the exact error in
		// the customer's node log. Only the root endpoint accepts join.
		if r.URL.Path != "/api/node/join" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("Method not allowed"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"pending_approval","node_id":"n1","credential":"c1"}`))
	}))
	defer srv.Close()
	client := newCentralClient(srv.URL + "/hiddenpath/ui")
	if _, err := client.Join(context.Background(), JoinRequest{JoinCode: "code123"}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/node/join" {
		t.Fatalf("join path = %q, want /api/node/join", gotPath)
	}
}

// An expired code (the stored code outlived its 30 minutes while join
// was 404ing) must tell the operator in Persian to issue a fresh code.
func TestJoinExpiredCodePersianMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"status":"error","error":"join_code_expired"}`))
	}))
	defer srv.Close()
	client := newCentralClient(srv.URL)
	_, err := client.Join(context.Background(), JoinRequest{JoinCode: "oldcode"})
	if err == nil || !strings.Contains(err.Error(), "منقضی") || !strings.Contains(err.Error(), "کد اتصال تازه") {
		t.Fatalf("expired join error = %v", err)
	}
}
