package main

import (
	"errors"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 14 item 4: a plain update of a legacy loopback /
// example-domain install rewrote config.json to IP mode but
// wrote no marker, so the stored DB record kept the panel
// loopback-bound and every update rolled back. The daemon
// now heals exactly those two unusable stored states.
func TestRound14HealLegacyTLSMode(t *testing.T) {
	persisted := 0
	persist := func(s *database.TLSSettings) error {
		persisted++
		return nil
	}

	// Example domain in the stored record -> IP mode.
	tls := &database.TLSSettings{Domain: "panel.example.com", PanelHTTPS: true}
	if !healLegacyTLSMode(tls, false, persist) {
		t.Fatal("example domain not healed")
	}
	if tls.Domain != "" || !tls.IPMode || tls.PanelHTTPS || !tls.AutoRenewACME {
		t.Fatalf("healed tls = %+v", tls)
	}

	// Loopback-only record + config already ip_mode -> IP mode.
	tls = &database.TLSSettings{Domain: "", IPMode: false}
	if !healLegacyTLSMode(tls, true, persist) {
		t.Fatal("loopback record not healed")
	}
	if !tls.IPMode {
		t.Fatalf("healed tls = %+v", tls)
	}

	// Deliberate loopback (config does not say ip_mode): untouched.
	tls = &database.TLSSettings{Domain: "", IPMode: false}
	if healLegacyTLSMode(tls, false, persist) {
		t.Fatal("deliberate loopback must not heal")
	}

	// Real domain set inside the panel: untouched even when
	// config.json is stale IP mode.
	tls = &database.TLSSettings{Domain: "panel.real.ir", PanelHTTPS: true}
	if healLegacyTLSMode(tls, true, persist) {
		t.Fatal("real domain must not heal")
	}
	if tls.Domain != "panel.real.ir" || tls.IPMode {
		t.Fatalf("tls changed: %+v", tls)
	}

	// Already IP mode: no-op.
	tls = &database.TLSSettings{Domain: "", IPMode: true}
	if healLegacyTLSMode(tls, true, persist) {
		t.Fatal("IP mode must not heal")
	}
	if persisted != 2 {
		t.Fatalf("persisted %d times, want 2", persisted)
	}

	// Persist failure restores the stored values.
	tls = &database.TLSSettings{Domain: "panel.example.com", PanelHTTPS: true}
	if healLegacyTLSMode(tls, false, func(s *database.TLSSettings) error {
		return errors.New("db down")
	}) {
		t.Fatal("heal must report failure when persist fails")
	}
	if tls.Domain != "panel.example.com" || tls.IPMode || !tls.PanelHTTPS {
		t.Fatalf("tls not restored: %+v", tls)
	}
}
