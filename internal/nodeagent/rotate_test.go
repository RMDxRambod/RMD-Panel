package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRotatePanel is one panel's rotate-credential endpoint with
// the same state machine as the server panel: prepare mints (old
// stays previous), commit kills the old, abort restores it.
type fakeRotatePanel struct {
	oldCred   string
	newCred   string
	prepared  bool
	committed bool
	aborted   bool

	failPrepare bool
	// commitMode: "" ok, "refuse" 500 without committing,
	// "silent-commit" commits but answers 500 (lost response).
	commitMode string
}

func (f *fakeRotatePanel) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		write := func(code int, body map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(body)
		}
		switch r.URL.Path {
		case "/api/node/rotate-credential":
			if f.failPrepare {
				write(500, map[string]any{"status": "internal_error", "error": "internal_error", "code": "internal_error"})
				return
			}
			if bearer != f.oldCred && !(f.prepared && bearer == f.newCred) {
				write(401, map[string]any{"status": "invalid_gateway_credential", "error": "invalid_gateway_credential", "code": "invalid_gateway_credential"})
				return
			}
			f.prepared = true
			write(200, map[string]any{"status": "rotation_pending", "credential": f.newCred, "gateway_id": "gw-1", "node_id": "gw-1"})
		case "/api/node/rotate-credential/commit":
			if bearer != f.newCred || !f.prepared {
				write(409, map[string]any{"status": "credential_rotation_not_committed", "error": "credential_rotation_not_committed", "code": "credential_rotation_not_committed"})
				return
			}
			if f.commitMode == "refuse" {
				write(500, map[string]any{"status": "internal_error", "error": "internal_error", "code": "internal_error"})
				return
			}
			f.committed = true
			f.prepared = false
			if f.commitMode == "silent-commit" {
				write(500, map[string]any{"status": "internal_error", "error": "internal_error", "code": "internal_error"})
				return
			}
			write(200, map[string]any{"status": "rotated", "gateway_id": "gw-1", "node_id": "gw-1"})
		case "/api/node/rotate-credential/abort":
			if f.committed || !f.prepared {
				write(409, map[string]any{"status": "credential_rotation_already_committed", "error": "credential_rotation_already_committed", "code": "credential_rotation_already_committed"})
				return
			}
			f.prepared = false
			f.aborted = true
			write(200, map[string]any{"status": "rotation_aborted", "gateway_id": "gw-1", "node_id": "gw-1"})
		default:
			write(404, map[string]any{"status": "not_found"})
		}
	})
}

func rotateTestConn(t *testing.T, dir, name, panelURL, cred string, approved bool) PanelConnectionConfig {
	t.Helper()
	dataDir := filepath.Join(dir, "panels", name)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	connCfg := &InstanceConfig{DataDir: dataDir, PanelURL: panelURL}
	instanceID := "inst-" + name
	identity, err := loadOrCreateNodeIdentity(connCfg, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	stored := &Credential{
		NodeID: "gw-1", Credential: cred, InstanceID: instanceID,
		JoinedAt: 1700000000, Approved: approved, Pending: !approved,
		PublicIP: "203.0.113.10", PanelURL: NormalizePanelOrigin(panelURL),
		KeyFingerprint: identity.fingerprint,
	}
	if err := storeCredential(filepath.Join(dataDir, "node-credential.json"), stored); err != nil {
		t.Fatal(err)
	}
	return PanelConnectionConfig{Name: name, PanelURL: panelURL, DataDir: dataDir}
}

func readCred(t *testing.T, dir, name string) *Credential {
	t.Helper()
	cred, err := loadCredential(filepath.Join(dir, "panels", name, "node-credential.json"))
	if err != nil || cred == nil {
		t.Fatalf("load credential %s: %v", name, err)
	}
	return cred
}

func TestRotateCredentialsSingleApproved(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a"}
	srv := httptest.NewServer(panel.handler())
	defer srv.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "node1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{rotateTestConn(t, dir, "alpha", srv.URL, "old-token-a", true)},
	}
	var out strings.Builder
	result, err := RotateCredentials(context.Background(), cfg, &out)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if len(result.Rotated) != 1 || !panel.committed {
		t.Fatalf("result=%+v committed=%v", result, panel.committed)
	}
	cred := readCred(t, dir, "alpha")
	if cred.Credential != "new-token-a" || !cred.Approved || cred.Pending {
		t.Fatalf("credential file: %+v", cred)
	}
	if cred.NodeID != "gw-1" || cred.InstanceID != "inst-alpha" || cred.JoinedAt != 1700000000 {
		t.Fatalf("identity moved: %+v", cred)
	}
	if strings.Contains(out.String(), "new-token-a") || strings.Contains(out.String(), "old-token-a") {
		t.Fatalf("raw token printed: %s", out.String())
	}
}

func TestRotateCredentialsGatewayAllOrNothingOnPrepareFailure(t *testing.T) {
	panelA := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a"}
	panelB := &fakeRotatePanel{oldCred: "old-token-b", newCred: "new-token-b", failPrepare: true}
	srvA := httptest.NewServer(panelA.handler())
	defer srvA.Close()
	srvB := httptest.NewServer(panelB.handler())
	defer srvB.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "gw1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{
			rotateTestConn(t, dir, "alpha", srvA.URL, "old-token-a", true),
			rotateTestConn(t, dir, "beta", srvB.URL, "old-token-b", true),
			rotateTestConn(t, dir, "gamma", srvA.URL, "pending-token", false),
		},
	}
	_, err := RotateCredentials(context.Background(), cfg, &strings.Builder{})
	if err == nil {
		t.Fatal("prepare failure must fail the rotation")
	}
	if errors.Is(err, ErrRotationCommittedUnverified) {
		t.Fatalf("prepare failure must be a clean rollback, got %v", err)
	}
	// Alpha was prepared, then aborted; every file keeps its old token.
	if !panelA.aborted || panelA.committed {
		t.Fatalf("alpha panel state: aborted=%v committed=%v", panelA.aborted, panelA.committed)
	}
	if got := readCred(t, dir, "alpha").Credential; got != "old-token-a" {
		t.Fatalf("alpha credential changed on rollback: %s", got)
	}
	if got := readCred(t, dir, "beta").Credential; got != "old-token-b" {
		t.Fatalf("beta credential changed on rollback: %s", got)
	}
	if got := readCred(t, dir, "gamma").Credential; got != "pending-token" {
		t.Fatalf("pending connection touched: %s", got)
	}
}

func TestRotateCredentialsGatewaySkipsPendingAndRotatesRest(t *testing.T) {
	panelA := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a"}
	panelB := &fakeRotatePanel{oldCred: "old-token-b", newCred: "new-token-b"}
	srvA := httptest.NewServer(panelA.handler())
	defer srvA.Close()
	srvB := httptest.NewServer(panelB.handler())
	defer srvB.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "gw1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{
			rotateTestConn(t, dir, "alpha", srvA.URL, "old-token-a", true),
			rotateTestConn(t, dir, "beta", srvB.URL, "old-token-b", true),
			rotateTestConn(t, dir, "gamma", srvA.URL, "pending-token", false),
		},
	}
	var out strings.Builder
	result, err := RotateCredentials(context.Background(), cfg, &out)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if len(result.Rotated) != 2 || len(result.Skipped) != 1 || result.Skipped[0] != "gamma" {
		t.Fatalf("result=%+v", result)
	}
	if readCred(t, dir, "alpha").Credential != "new-token-a" ||
		readCred(t, dir, "beta").Credential != "new-token-b" ||
		readCred(t, dir, "gamma").Credential != "pending-token" {
		t.Fatal("gateway credentials wrong after rotation")
	}
}

func TestRotateCredentialsCommitRefusedAbortsAndRestoresOld(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a", commitMode: "refuse"}
	srv := httptest.NewServer(panel.handler())
	defer srv.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "node1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{rotateTestConn(t, dir, "alpha", srv.URL, "old-token-a", true)},
	}
	_, err := RotateCredentials(context.Background(), cfg, &strings.Builder{})
	// Round 17: abort succeeded and the old file is back, so
	// nothing rotated — a plain failure (exit 1), never the
	// exit-3 "new token installed" claim.
	if err == nil || errors.Is(err, ErrRotationCommittedUnverified) ||
		errors.Is(err, ErrRotationRestoreFailed) {
		t.Fatalf("want plain rollback error, got %v", err)
	}
	if !panel.aborted || panel.committed {
		t.Fatalf("panel state: aborted=%v committed=%v", panel.aborted, panel.committed)
	}
	if got := readCred(t, dir, "alpha").Credential; got != "old-token-a" {
		t.Fatalf("old credential not restored: %s", got)
	}
}

func TestRotateCredentialsLostCommitResponseKeepsNew(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a", commitMode: "silent-commit"}
	srv := httptest.NewServer(panel.handler())
	defer srv.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "node1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{rotateTestConn(t, dir, "alpha", srv.URL, "old-token-a", true)},
	}
	result, err := RotateCredentials(context.Background(), cfg, &strings.Builder{})
	if err != nil {
		t.Fatalf("lost commit response must resolve via abort refusal: %v", err)
	}
	if len(result.Rotated) != 1 || readCred(t, dir, "alpha").Credential != "new-token-a" {
		t.Fatalf("result=%+v cred=%s", result, readCred(t, dir, "alpha").Credential)
	}
}

func TestRotateCredentialsNoApprovedConnection(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "pending-token", newCred: "new-token-a"}
	srv := httptest.NewServer(panel.handler())
	defer srv.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "node1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{rotateTestConn(t, dir, "alpha", srv.URL, "pending-token", false)},
	}
	if _, err := RotateCredentials(context.Background(), cfg, &strings.Builder{}); err == nil {
		t.Fatal("no approved connection must fail before any change")
	}
	if panel.prepared || panel.committed {
		t.Fatal("panel contacted despite no approved connection")
	}
	if got := readCred(t, dir, "alpha").Credential; got != "pending-token" {
		t.Fatalf("credential changed: %s", got)
	}
}
