package update

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 6: the standard install runs the daemon as the unprivileged
// rmd-panel user. In-panel update/rollback must go through the root
// helper request file instead of being blocked on "needs root", and
// without the helper the blocker must say exactly how to fix it.

func helperChecker(t *testing.T) *Checker {
	t.Helper()
	c := newTest(t, "v2.2.0", updaterServer("#!/bin/bash\n", ""))
	elf := make([]byte, 20)
	elf[0], elf[1], elf[2], elf[3] = 0x7f, 'E', 'L', 'F'
	elf[18] = 62 // x86-64
	if err := os.WriteFile(filepath.Join(c.dir, "rmd-panel"),
		append(elf, []byte("panel-binary")...), 0o755); err != nil {
		t.Fatal(err)
	}
	// Real blocker logic, non-root daemon, helper units present.
	c.canApply = c.applyBlocker
	c.euid = func() int { return 999 }
	c.executable = func() (string, error) { return installedBin, nil }
	unit := filepath.Join(t.TempDir(), "rmd-panel-update.path")
	if err := os.WriteFile(unit, []byte("[Path]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.helperUnit = unit
	svc := filepath.Join(t.TempDir(), "rmd-panel-update.service")
	if err := os.WriteFile(svc, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.helperSvc = svc
	script := filepath.Join(t.TempDir(), "apply-update.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.helperExec = script
	c.systemctlOut = func(args ...string) (string, error) {
		switch args[0] {
		case "is-enabled":
			return "enabled", nil
		case "is-active":
			if args[1] == "rmd-panel-update.path" {
				return "active", nil
			}
			return "inactive", nil
		}
		return "", nil
	}
	c.run = func(string, ...string) error {
		t.Fatal("non-root daemon must not run systemd-run itself")
		return nil
	}
	return c
}

func TestNonRootApplyUsesRootHelperRequest(t *testing.T) {
	c := helperChecker(t)
	if reason := c.CanApply(); reason != "" {
		t.Fatalf("non-root with helper blocked: %s", reason)
	}
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.dir, updateRequestName))
	if err != nil {
		t.Fatal(err)
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	if req["action"] != "update" || req["tag"] != "v2.2.1" {
		t.Fatalf("request = %v", req)
	}
	// Snapshot for rollback was taken before the request.
	if !c.RollbackAvailable() {
		t.Fatal("previous binary snapshot missing")
	}
	// A second apply while the request is fresh is refused
	// (round 48: by the guard alone, no in-memory window).
	if err := c.Apply(context.Background(), "v2.2.1"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("second Apply = %v, want ErrInProgress", err)
	}
}

func TestNonRootRollbackUsesRootHelperRequest(t *testing.T) {
	c := helperChecker(t)
	if err := c.SnapshotPrevious("v2.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rollback(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.dir, updateRequestName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"action":"rollback"`) {
		t.Fatalf("request = %s", raw)
	}
	if st := c.LoadState(); st.RollbackStartedAt == 0 {
		t.Fatal("rollback intent not recorded")
	}
}

func TestNonRootWithoutHelperGetsHonestBlocker(t *testing.T) {
	c := helperChecker(t)
	c.helperUnit = filepath.Join(t.TempDir(), "missing.path")
	reason := c.CanApply()
	if !strings.Contains(reason, "root update helper") ||
		!strings.Contains(reason, "install-rmd-panel.sh") {
		t.Fatalf("blocker = %q", reason)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err == nil {
		t.Fatal("apply without helper/root must be refused")
	}
}

func TestWriteUpdateRequestValidatesActionAndTag(t *testing.T) {
	c := helperChecker(t)
	if err := c.writeUpdateRequest("exec", "v1.2.3"); err == nil {
		t.Fatal("unknown action accepted")
	}
	if err := c.writeUpdateRequest("update", "v1.2.3; rm -rf /"); err == nil {
		t.Fatal("injected tag accepted")
	}
	if err := c.writeUpdateRequest("update", "../../etc/passwd"); err == nil {
		t.Fatal("path tag accepted")
	}
	if _, err := os.Stat(filepath.Join(c.dir, updateRequestName)); !os.IsNotExist(err) {
		t.Fatal("invalid request file was written")
	}
}

var _ = http.MethodGet
