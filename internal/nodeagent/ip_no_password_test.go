package nodeagent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The master's no-password opt-in arrives per tenant in the
// heartbeat snapshot: that tenant's node portal shows no secret
// field/text and registers token-only, while another tenant on
// the same gateway still requires its secret.
func TestNodePortalIPRegisterNoPasswordPerTenant(t *testing.T) {
	// Legacy shape carries the flag into the synthesized tenant.
	legacy := &RemoteConfig{ConfigVersion: 1, IPRegisterNoPassword: true}
	norm, err := legacy.normalize("solo", ModeDedicated)
	if err != nil {
		t.Fatal(err)
	}
	if len(norm.tenants) != 1 || !norm.tenants[0].IPRegisterNoPassword {
		t.Fatalf("legacy normalize lost the flag: %+v", norm.tenants)
	}

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "gw-1", Credential: "final", Approved: true}
	conf := &RemoteConfig{ConfigVersion: 1, Enabled: boolPtr(true), Tenants: []RemoteTenant{
		{
			TenantID: "open", Enabled: boolPtr(true), AllowedPlans: []string{"gaming"},
			IPRegisterNoPassword: true,
			Clients: []RemoteClient{{
				ID: "c-open", Name: "Open", ProfilePlan: "gaming",
				Token: "open-token", RegisterSecret: "open-secret", Enabled: boolPtr(true),
			}},
		},
		{
			TenantID: "locked", Enabled: boolPtr(true), AllowedPlans: []string{"gaming"},
			Clients: []RemoteClient{{
				ID: "c-locked", Name: "Locked", ProfilePlan: "gaming",
				Token: "locked-token", RegisterSecret: "locked-secret", Enabled: boolPtr(true),
			}},
		},
	}}
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, remote string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.RemoteAddr = remote
		w := httptest.NewRecorder()
		agent.portal().ServeHTTP(w, req)
		return w
	}

	// Open tenant page: register form, no secret anything.
	w := call(http.MethodGet, "/sub/open-token", "", "198.51.100.10:1")
	if w.Code != 200 {
		t.Fatalf("open page: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, banned := range []string{"register-secret", "رمز", "secret", "open-secret"} {
		if strings.Contains(body, banned) {
			t.Fatalf("open tenant page contains %q", banned)
		}
	}
	if !strings.Contains(body, `id="manual-ip"`) || !strings.Contains(body, "ثبت آی‌پی من") {
		t.Fatal("open tenant page lost the register form")
	}
	// Locked tenant page still asks for the secret.
	w = call(http.MethodGet, "/sub/locked-token", "", "198.51.100.11:1")
	if !strings.Contains(w.Body.String(), `id="register-secret"`) {
		t.Fatal("locked tenant page lost the secret field")
	}
	// JSON view carries the flag per tenant.
	w = call(http.MethodGet, "/api/sub/open-token", "", "198.51.100.12:1")
	if !strings.Contains(w.Body.String(), `"ip_register_no_password":true`) {
		t.Fatalf("open JSON flag missing: %s", w.Body.String())
	}

	// Open tenant: empty body registers own IP; wrong secret
	// field ignored for a manual IP.
	if w := call(http.MethodPost, "/ip/open-token", "", "198.51.100.20:1"); w.Code != 200 {
		t.Fatalf("open empty-body register: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/ip/open-token", `{"secret":"wrong","ip":"203.0.113.60"}`, "198.51.100.21:1"); w.Code != 200 {
		t.Fatalf("open manual register: %d %s", w.Code, w.Body.String())
	}
	// Locked tenant: no secret and wrong secret both refused,
	// the right secret still works.
	if w := call(http.MethodPost, "/ip/locked-token", `{"ip":"203.0.113.61"}`, "198.51.100.22:1"); w.Code == 200 {
		t.Fatal("locked tenant registered without secret")
	}
	if w := call(http.MethodPost, "/ip/locked-token", `{"secret":"wrong","ip":"203.0.113.61"}`, "198.51.100.23:1"); w.Code == 200 {
		t.Fatal("locked tenant registered with wrong secret")
	}
	if w := call(http.MethodPost, "/ip/locked-token", `{"secret":"locked-secret","ip":"203.0.113.61"}`, "198.51.100.24:1"); w.Code != 200 {
		t.Fatalf("locked tenant right-secret register: %d %s", w.Code, w.Body.String())
	}
}
