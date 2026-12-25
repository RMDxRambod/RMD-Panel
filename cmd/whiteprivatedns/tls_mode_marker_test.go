package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
)

// Regression: `rmd domain` on a panel whose stored TLS record was IP
// mode used to change config.json only; the DB record won at boot, the
// CLI probed the old mode, rolled the file back and sent the operator
// into the panel. The one-shot marker must flip the stored record
// itself, in both directions.
func TestConsumeTLSModeMarkerFlipsStoredRecordBothWays(t *testing.T) {
	dir := t.TempDir()
	cipher, err := crypto.NewCipher(bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	db, err := database.Open(filepath.Join(dir, "data.db"), cipher)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()
	persist := func(s *database.TLSSettings) error { return db.SetSetting("tls", s) }
	marker := filepath.Join(dir, tlsModeMarkerName)

	stored := func() *database.TLSSettings {
		t.Helper()
		out := &database.TLSSettings{}
		if err := db.GetSetting("tls", out); err != nil {
			t.Fatalf("GetSetting(tls): %v", err)
		}
		return out
	}

	// Stored record: IP mode. Marker asks for a domain.
	tls := &database.TLSSettings{IPMode: true, PanelHTTPS: false, AutoRenewACME: true}
	if err := persist(tls); err != nil {
		t.Fatalf("seed IP mode: %v", err)
	}
	if err := os.WriteFile(marker, []byte("domain:panel.rmd.ir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err := consumeTLSModeMarker(marker, tls, persist)
	if err != nil || !applied {
		t.Fatalf("consume domain marker: applied=%v err=%v", applied, err)
	}
	if tls.Domain != "panel.rmd.ir" || tls.IPMode || !tls.PanelHTTPS || !tls.AutoRenewACME {
		t.Fatalf("in-memory TLS after domain marker: %+v", tls.Snapshot())
	}
	if got := stored(); got.Domain != "panel.rmd.ir" || got.IPMode || !got.PanelHTTPS || !got.AutoRenewACME {
		t.Fatalf("persisted TLS after domain marker: domain=%q ip_mode=%v https=%v auto=%v",
			got.Domain, got.IPMode, got.PanelHTTPS, got.AutoRenewACME)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker must be consumed, stat err=%v", err)
	}

	// Stored record: that domain. Marker asks for IP mode.
	if err := os.WriteFile(marker, []byte("ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err = consumeTLSModeMarker(marker, tls, persist)
	if err != nil || !applied {
		t.Fatalf("consume ip marker: applied=%v err=%v", applied, err)
	}
	if tls.Domain != "" || !tls.IPMode || tls.PanelHTTPS || !tls.AutoRenewACME {
		t.Fatalf("in-memory TLS after ip marker: domain=%q ip_mode=%v https=%v auto=%v",
			tls.Domain, tls.IPMode, tls.PanelHTTPS, tls.AutoRenewACME)
	}
	if got := stored(); got.Domain != "" || !got.IPMode || got.PanelHTTPS || !got.AutoRenewACME {
		t.Fatalf("persisted TLS after ip marker: domain=%q ip_mode=%v https=%v auto=%v",
			got.Domain, got.IPMode, got.PanelHTTPS, got.AutoRenewACME)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker must be consumed, stat err=%v", err)
	}

	// No marker: a plain restart changes nothing.
	applied, err = consumeTLSModeMarker(marker, tls, persist)
	if err != nil || applied {
		t.Fatalf("no marker: applied=%v err=%v", applied, err)
	}
}

func TestConsumeTLSModeMarkerInvalidIsLoggedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, tlsModeMarkerName)
	for _, content := range []string{
		"domain:example.com\n",
		"domain:localhost\n",
		"domain:no dot.example.ir\n",
		"domain:bad/slash.ir\n",
		"domain:203.0.113.8\n",
		"domain:\n",
		"whatever\n",
		"",
	} {
		tls := &database.TLSSettings{IPMode: true, AutoRenewACME: true}
		persisted := false
		if err := os.WriteFile(marker, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		applied, err := consumeTLSModeMarker(marker, tls, func(*database.TLSSettings) error {
			persisted = true
			return nil
		})
		if err != nil || applied || persisted {
			t.Fatalf("marker %q: applied=%v persisted=%v err=%v", content, applied, persisted, err)
		}
		if !tls.IPMode || tls.Domain != "" {
			t.Fatalf("marker %q mutated TLS: domain=%q ip_mode=%v", content, tls.Domain, tls.IPMode)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid marker %q must be removed so it cannot wedge boot, stat err=%v", content, err)
		}
	}
}

func TestConsumeTLSModeMarkerPersistFailureKeepsMarker(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, tlsModeMarkerName)
	if err := os.WriteFile(marker, []byte("domain:panel.rmd.ir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tls := &database.TLSSettings{IPMode: true, AutoRenewACME: true}
	applied, err := consumeTLSModeMarker(marker, tls, func(*database.TLSSettings) error {
		return errors.New("disk full")
	})
	if err == nil || applied {
		t.Fatalf("persist failure: applied=%v err=%v", applied, err)
	}
	if tls.Domain != "" || !tls.IPMode || tls.PanelHTTPS {
		t.Fatalf("persist failure must restore in-memory TLS: domain=%q ip_mode=%v https=%v",
			tls.Domain, tls.IPMode, tls.PanelHTTPS)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker must survive a persist failure for retry/CLI rollback: %v", err)
	}
}
