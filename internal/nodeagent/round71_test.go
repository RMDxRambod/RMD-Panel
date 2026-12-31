package nodeagent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Round 71: the usage cursor moves only when the sender
// commits it after a successful heartbeat.
func TestRound71UsageCursorCommitOnly(t *testing.T) {
	a := &Agent{}
	conn := &panelConnection{usageCursor: 2000}
	a.commitUsageCursor(conn, 4000, false)
	if conn.usageCursor != 2000 {
		t.Fatalf("cursor moved without advance: %d", conn.usageCursor)
	}
	a.commitUsageCursor(conn, 4000, true)
	if conn.usageCursor != 4000 {
		t.Fatalf("cursor = %d, want 4000 after commit",
			conn.usageCursor)
	}
}

// Round 71: bind failures render as one stable degraded line.
func TestRound71FormatRelayBindErrors(t *testing.T) {
	if got := formatRelayBindErrors(nil); got != "" {
		t.Fatalf("empty bind errors = %q, want empty", got)
	}
	got := formatRelayBindErrors(map[int]string{
		8080: "address already in use",
		3478: "address already in use",
	})
	want := "tcp/3478: address already in use; " +
		"tcp/8080: address already in use"
	if got != want {
		t.Fatalf("bind errors = %q, want %q", got, want)
	}
}

// Round 71: reinstall anti-downgrade — strictly older than
// the running version or the applied floor is refused, the
// same version is allowed.
func TestRound71ReinstallAntiDowngrade(t *testing.T) {
	old := runningVersion
	runningVersion = func() string { return "1.2.21" }
	defer func() { runningVersion = old }()

	dir := t.TempDir()
	cfg := &InstanceConfig{DataDir: dir}

	if err := checkReinstallAntiDowngrade("1.2.20", cfg); !errors.Is(err, errReinstallDowngrade) {
		t.Fatalf("older installer: err = %v, want downgrade refusal", err)
	}
	if err := checkReinstallAntiDowngrade("1.2.21", cfg); err != nil {
		t.Fatalf("same-version reinstall refused: %v", err)
	}
	if err := checkReinstallAntiDowngrade("1.2.22", cfg); err != nil {
		t.Fatalf("newer installer refused: %v", err)
	}

	// Applied floor above the running version also binds.
	applied := filepath.Join(dir, "update-applied.json")
	if err := os.WriteFile(applied,
		[]byte(`{"version":"1.3.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkReinstallAntiDowngrade("1.2.25", cfg); !errors.Is(err, errReinstallDowngrade) {
		t.Fatalf("below applied floor: err = %v, want refusal", err)
	}
	if err := checkReinstallAntiDowngrade("1.3.0", cfg); err != nil {
		t.Fatalf("at applied floor refused: %v", err)
	}

	// Corrupt applied state refuses rather than guessing.
	if err := os.WriteFile(applied, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkReinstallAntiDowngrade("9.9.9", cfg); !errors.Is(err, errReinstallDowngrade) {
		t.Fatalf("corrupt applied: err = %v, want refusal", err)
	}
}

func TestRound71ParseInstallerVersion(t *testing.T) {
	v, ok := parseInstallerVersion(
		"#!/bin/bash\nINSTALLER_VERSION=\"1.2.21\"\n")
	if !ok || v != "1.2.21" {
		t.Fatalf("parse = %q, %v", v, ok)
	}
	if _, ok := parseInstallerVersion("#!/bin/bash\n"); ok {
		t.Fatal("missing INSTALLER_VERSION parsed as ok")
	}
	if _, ok := parseInstallerVersion(
		"INSTALLER_VERSION=\"latest\"\n"); ok {
		t.Fatal("non-version INSTALLER_VERSION parsed as ok")
	}
}
