package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Heartbeat classification: unknown status and 401/403/404 fail
// closed; network failure, 5xx and 429 stay transport (cached config
// keeps serving, grace unchanged).
func TestHeartbeatClassificationFailClosedVsTransport(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int
		body       string
		wantClosed string // blockedState, "" = not fail-closed
		wantResp   bool
	}{
		{"ok", 200, `{"status":"ok","enabled":true}`, "", true},
		{"unknown status", 200, `{"status":"maintenance_xyz","enabled":true}`, "unknown_status", false},
		{"empty status", 200, `{"enabled":true}`, "unknown_status", false},
		{"401 json no status", 401, `{"error":"nope"}`, "credential_invalid", false},
		{"403 plain text", 403, `forbidden`, "credential_invalid", false},
		{"404 plain text", 404, `not found`, "unknown_node", false},
		{"404 approved body", 404, `{"status":"approved","enabled":true}`, "unknown_node", false},
		{"401 approved body", 401, `{"status":"ok","enabled":true}`, "credential_invalid", false},
		{"403 known decision", 403, `{"status":"gateway_mismatch"}`, "", true},
		{"403 invalid_node_signature", 403, `{"status":"invalid_node_signature"}`, "", true},
		{"403 pending", 403, `{"status":"pending_approval"}`, "", true},
		{"500 revoked body is transport", 500, `{"status":"revoked"}`, "", false},
		{"429 invalid body is transport", 429, `{"status":"invalid_credential"}`, "", false},
		{"503 plain is transport", 503, `unavailable`, "", false},
		{"400 unknown status", 400, `{"status":"weird"}`, "unknown_status", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			client := &centralClient{baseURL: srv.URL, http: srv.Client()}
			resp, err := client.Heartbeat(context.Background(),
				&Credential{NodeID: "gw-1", Credential: "secret"},
				HeartbeatRequest{NodeID: "gw-1", InstanceID: "inst-1"})
			var fc *heartbeatFailClosedError
			isClosed := errors.As(err, &fc)
			if tc.wantClosed != "" {
				if !isClosed || fc.blockedState() != tc.wantClosed {
					t.Fatalf("err = %v, want fail-closed %q", err, tc.wantClosed)
				}
				if resp != nil {
					t.Fatalf("resp = %+v, want nil on fail-closed", resp)
				}
				return
			}
			if isClosed {
				t.Fatalf("err = %v, must not fail closed", err)
			}
			if tc.wantResp && (err != nil || resp == nil) {
				t.Fatalf("resp = %+v err = %v, want a response", resp, err)
			}
			if !tc.wantResp && err == nil {
				t.Fatalf("resp = %+v, want a transport error", resp)
			}
		})
	}

	// Network unreachable is transport, never fail-closed.
	client := &centralClient{baseURL: "http://127.0.0.1:1"}
	_, err := client.Heartbeat(context.Background(),
		&Credential{NodeID: "gw-1", Credential: "secret"},
		HeartbeatRequest{NodeID: "gw-1", InstanceID: "inst-1"})
	var fc *heartbeatFailClosedError
	if err == nil || errors.As(err, &fc) {
		t.Fatalf("dead central err = %v, want transport error", err)
	}
}

// switchableCentral is a join endpoint plus a heartbeat whose HTTP
// code/body the test flips between calls.
type switchableCentral struct {
	mu   sync.Mutex
	code int
	body string
}

func (c *switchableCentral) set(code int, body string) {
	c.mu.Lock()
	c.code, c.body = code, body
	c.mu.Unlock()
}

func (c *switchableCentral) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/node/join":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "joined", "node_id": "gw-1", "credential": "final-secret",
				"config": gatewayConfigV1(),
			})
		case "/api/node/heartbeat":
			c.mu.Lock()
			code, body := c.code, c.body
			c.mu.Unlock()
			if code == 0 {
				code, body = 200, `{"status":"ok","enabled":true}`
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	})
}

func TestHeartbeatFailClosedClosesAndTransportKeepsServing(t *testing.T) {
	central := &switchableCentral{}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("node not serving after join")
	}

	state := func() (bool, string) {
		agent.mu.Lock()
		defer agent.mu.Unlock()
		return agent.serving, agent.state
	}
	recoverOK := func(after string) {
		t.Helper()
		central.set(200, `{"status":"approved","enabled":true,"config_version":1}`)
		if err := agent.heartbeatOnce(context.Background()); err != nil {
			t.Fatalf("recovery after %s: %v", after, err)
		}
		if serving, _ := state(); !serving {
			t.Fatalf("node did not recover after %s", after)
		}
	}

	// Unknown status carrying a credential rotation + newer config:
	// round 31 grace -- the first two consecutive unknown answers
	// keep the cached config serving and apply nothing; the third
	// consecutive unknown answer fails closed.
	central.set(200, `{"status":"maintenance_xyz","enabled":true,"credential":"attacker-secret","config_version":99}`)
	for i := 1; i <= 2; i++ {
		if err := agent.heartbeatOnce(context.Background()); err == nil {
			t.Fatalf("unknown-status heartbeat %d: want grace error", i)
		}
		if serving, st := state(); !serving || st != "serving" {
			t.Fatalf("unknown status grace %d: serving=%v state=%q, want serving/serving", i, serving, st)
		}
	}
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatalf("unknown-status heartbeat: %v", err)
	}
	if serving, st := state(); serving || st != "unknown_status" {
		t.Fatalf("unknown status: serving=%v state=%q, want closed/unknown_status", serving, st)
	}
	if cred, _ := loadCredential(cfg.CredentialFile); cred.Credential != "final-secret" {
		t.Fatalf("unknown-status heartbeat rotated credential: %+v", cred)
	}
	if agent.currentConfigVersion() != 1 {
		t.Fatalf("unknown-status heartbeat moved config version to %d", agent.currentConfigVersion())
	}
	recoverOK("unknown status")

	// 404 (node deleted / wrong panel): closed as unknown_node.
	central.set(404, `not found`)
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatalf("404 heartbeat: %v", err)
	}
	if serving, st := state(); serving || st != "unknown_node" {
		t.Fatalf("404: serving=%v state=%q, want closed/unknown_node", serving, st)
	}
	recoverOK("404")

	// 401: closed as credential_invalid.
	central.set(401, `{"error":"bad credential"}`)
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatalf("401 heartbeat: %v", err)
	}
	if serving, st := state(); serving || st != "credential_invalid" {
		t.Fatalf("401: serving=%v state=%q, want closed/credential_invalid", serving, st)
	}
	recoverOK("401")

	// 5xx / 429 / network: transport — error, but the cached config
	// keeps serving (grace behaviour unchanged).
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"500", 500, `{"status":"revoked"}`},
		{"429", 429, `{"status":"invalid_credential"}`},
	} {
		central.set(tc.code, tc.body)
		if err := agent.heartbeatOnce(context.Background()); err == nil {
			t.Fatalf("%s heartbeat succeeded, want transport error", tc.name)
		}
		if serving, st := state(); !serving || st != "serving" {
			t.Fatalf("%s: serving=%v state=%q, want serving/serving", tc.name, serving, st)
		}
	}
	agent.client.baseURL = "http://127.0.0.1:1"
	if err := agent.heartbeatOnce(context.Background()); err == nil {
		t.Fatal("dead-central heartbeat succeeded")
	}
	if serving, _ := state(); !serving {
		t.Fatal("network failure closed the node; cached config must keep serving")
	}
	agent.client.baseURL = srv.URL
	recoverOK("transport failures")
}
