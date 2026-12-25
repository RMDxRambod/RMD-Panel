//go:build !windows

package main

// Round 15 regressions (panel daemon side):
//   - tls-mode "none" marker + tls-mode.current mirror (item 10)
//   - bounded state-file reads: FIFO/oversize rejected (item 18)
//   - immediate first ACME renewal pass (item 14)

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service/acme"
)

func round15DB(t *testing.T) (*database.DB, string) {
	t.Helper()
	dir := t.TempDir()
	cipher, err := crypto.NewCipher(bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	db, err := database.Open(filepath.Join(dir, "data.db"), cipher)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dir
}

// Item 10: rollback to the real previous state needs a "none"
// (loopback-only) marker value, and the daemon mirrors the
// database record into tls-mode.current for the CLI.
func TestRound15TLSModeNoneMarkerAndCurrentMirror(t *testing.T) {
	db, dir := round15DB(t)
	persist := func(s *database.TLSSettings) error {
		return db.SetSetting("tls", s)
	}
	tls := &database.TLSSettings{
		Domain: "panel.rmd.ir", PanelHTTPS: true, AutoRenewACME: true,
	}
	if err := persist(tls); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, tlsModeMarkerName)
	if err := os.WriteFile(marker, []byte("none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err := consumeTLSModeMarker(marker, tls, persist)
	if err != nil || !applied {
		t.Fatalf("consume none marker: applied=%v err=%v", applied, err)
	}
	if tls.Domain != "" || tls.IPMode || tls.PanelHTTPS || tls.AutoRenewACME {
		t.Fatalf("TLS after none marker: %+v", tls.Snapshot())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker not removed: %v", err)
	}

	// Mirror content for each real state.
	cases := []struct {
		tls  *database.TLSSettings
		want string
	}{
		{&database.TLSSettings{Domain: "Panel.RMD.ir"}, "domain:panel.rmd.ir"},
		{&database.TLSSettings{IPMode: true}, "ip"},
		{&database.TLSSettings{}, "none"},
		{&database.TLSSettings{Domain: "dns.example.com"}, "none"},
		{&database.TLSSettings{Domain: "not a domain"}, "none"},
	}
	for _, tc := range cases {
		if got := tlsModeCurrentContent(tc.tls); got != tc.want {
			t.Errorf("tlsModeCurrentContent(%+v) = %q, want %q",
				tc.tls.Snapshot(), got, tc.want)
		}
	}
	if err := writeTLSModeCurrent(dir,
		&database.TLSSettings{Domain: "panel.rmd.ir"}); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, tlsModeCurrentName)
	raw, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "domain:panel.rmd.ir\n" {
		t.Fatalf("mirror = %q", raw)
	}
	info, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mirror mode = %o, want 600", info.Mode().Perm())
	}
}

// Item 18: an oversize or FIFO marker must be rejected with a
// clear error and KEPT (so the CLI sees it was not consumed),
// never block boot or be read unboundedly.
func TestRound15BoundedStateFileReads(t *testing.T) {
	db, dir := round15DB(t)
	persist := func(s *database.TLSSettings) error {
		return db.SetSetting("tls", s)
	}
	tls := &database.TLSSettings{IPMode: true}
	marker := filepath.Join(dir, tlsModeMarkerName)
	if err := os.WriteFile(marker,
		[]byte(strings.Repeat("x", 8192)), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err := consumeTLSModeMarker(marker, tls, persist)
	if err == nil || applied {
		t.Fatalf("oversize marker: applied=%v err=%v", applied, err)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("oversize marker must be kept: %v", statErr)
	}

	fifo := filepath.Join(dir, "state.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readStateFileBounded(fifo, 4096)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO state file accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO state file blocked the reader")
	}

	// A regular file within the bound still reads normally.
	normal := filepath.Join(dir, "state.txt")
	if err := os.WriteFile(normal, []byte("ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := readStateFileBounded(normal, 4096)
	if err != nil || string(raw) != "ip\n" {
		t.Fatalf("normal read: %q err=%v", raw, err)
	}
}

// Item 14: the first renewal pass runs at loop start, not
// after the first six-hour tick.
func TestRound15RenewalFirstPassImmediate(t *testing.T) {
	db, _ := round15DB(t)
	old := acmeRenewalInterval
	acmeRenewalInterval = time.Hour
	defer func() { acmeRenewalInterval = old }()
	ran := make(chan struct{}, 1)
	loop := startACMERenewalLoop(&acme.Manager{}, db, func() {
		select {
		case ran <- struct{}{}:
		default:
		}
	})
	defer loop.stopAndJoin(5 * time.Second)
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("first renewal pass did not run immediately")
	}
}
