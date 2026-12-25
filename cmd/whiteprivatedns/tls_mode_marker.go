package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"whiteprivatedns/internal/database"
)

// tlsModeMarkerName is the one-shot desired-state marker the rmd CLI
// and the panel installer drop beside the database when the operator
// changes the panel domain / IP mode from outside the panel:
//
//	domain:<domain>   serve the panel on that domain (HTTPS + ACME)
//	ip                serve the panel on the server IP (no domain)
//
// The persisted "tls" record wins over config.json after first boot,
// so editing config.json alone silently changed nothing — the CLI
// used to detect the mismatch after restart, roll the file back and
// send the operator into the panel. The marker is the explicit
// operator instruction that outranks the stored record exactly once:
// it is consumed here, before any service is constructed, persisted
// back into the database so file and record agree, and deleted. A
// plain restart or update writes no marker, so a domain changed
// inside the panel is never overridden.
const tlsModeMarkerName = "tls-mode.desired"

// tlsModeCurrentName mirrors the DB tls record the daemon
// actually booted with (domain:<domain> | ip | none), written
// by the daemon itself after the marker/heal decision. The
// rmd CLI reads it BEFORE a domain/IP change so rollback
// restores the real previous DB state, not a guess from
// config.json (which the DB record outranks and may disagree
// with after a panel-side change).
const tlsModeCurrentName = "tls-mode.current"

// consumeTLSModeMarker applies and removes the marker at markerPath,
// mutating tls and persisting it through persist (db.SetSetting).
// It reports whether a valid marker was applied.
//
//   - No marker: (false, nil), nothing touched.
//   - Invalid marker: logged and deleted so a bad file cannot wedge
//     every later boot; tls and the database stay as they were.
//   - Persist failure: the in-memory values are restored and the
//     marker is KEPT, so the next boot retries and the caller (the
//     CLI, which checks that the marker was consumed) can roll back
//     instead of reporting a change that never landed.
//   - Marker removal failure after a successful persist: (true, err).
//     The change is in force and stored; the leftover marker would
//     only re-apply the same state on the next boot.
//
// Startup is single-threaded and no listener exists yet, so the
// guarded Domain field is assigned directly, exactly like
// applyConfigFile and the example-domain cleanup in main.
func consumeTLSModeMarker(markerPath string, tls *database.TLSSettings, persist func(*database.TLSSettings) error) (bool, error) {
	if tls == nil {
		return false, database.ErrTLSSettingsNil
	}
	raw, err := readStateFileBounded(markerPath, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		// Unreadable (permissions, I/O): keep the file. Deleting an
		// instruction we could not read would silently drop the
		// operator's change; keeping it lets the CLI see that it was
		// not consumed and roll back with a clear cause.
		return false, fmt.Errorf("reading TLS mode marker %s: %w", markerPath, err)
	}

	content := strings.TrimSpace(string(raw))
	domain := ""
	none := false
	switch {
	case content == "none":
		// Loopback-only: the rollback target when the real
		// previous DB state had neither domain nor IP mode.
		none = true
	case content == "ip":
		// domain stays empty: IP mode below.
	case strings.HasPrefix(content, "domain:"):
		domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.TrimPrefix(content, "domain:"))), ".")
		if !validMarkerDomain(domain) {
			log.Printf("[Main] Ignoring invalid TLS mode marker %q: %q is not a usable panel domain", content, domain)
			return false, removeTLSModeMarker(markerPath)
		}
	default:
		log.Printf("[Main] Ignoring unrecognised TLS mode marker %q", content)
		return false, removeTLSModeMarker(markerPath)
	}

	beforeDomain, beforeIPMode := tls.Domain, tls.IPMode
	beforeHTTPS, beforeAutoRenew := tls.PanelHTTPS, tls.AutoRenewACME
	if domain != "" {
		tls.Domain = domain
		tls.IPMode = false
		tls.PanelHTTPS = true
	} else if none {
		tls.Domain = ""
		tls.IPMode = false
		tls.PanelHTTPS = false
	} else {
		tls.Domain = ""
		tls.IPMode = true
		// Plain HTTP until the short-lived IP certificate is issued;
		// web.Start flips PanelHTTPS on only with a valid pair.
		tls.PanelHTTPS = false
	}
	// Both modes issue/renew automatically: the domain certificate
	// in domain mode, the short-lived IP certificate in IP mode.
	// Loopback-only (none) issues nothing.
	tls.AutoRenewACME = !none

	if persist != nil {
		if err := persist(tls); err != nil {
			tls.Domain, tls.IPMode = beforeDomain, beforeIPMode
			tls.PanelHTTPS, tls.AutoRenewACME = beforeHTTPS, beforeAutoRenew
			return false, fmt.Errorf("persisting TLS mode from marker: %w", err)
		}
	}
	if domain != "" {
		log.Printf("[Main] TLS mode from CLI/installer marker: domain %s (certificate issuance starts automatically; DNS A record and port 80 required)", domain)
	} else if none {
		log.Printf("[Main] TLS mode from CLI/installer marker: loopback-only (no domain, no IP mode)")
	} else {
		log.Printf("[Main] TLS mode from CLI/installer marker: IP mode (no domain)")
	}
	return true, removeTLSModeMarker(markerPath)
}

// healLegacyTLSMode rescues a stored tls record that can
// never serve the panel publicly (round 14): an example
// domain, or loopback-only (no domain, IPMode off) while
// config.json already says ip_mode=true. A plain installer
// update of such a legacy install rewrote config.json to
// IP mode but wrote no marker (only an explicit --domain/
// --ip did), the DB record kept winning, the panel stayed
// loopback/example-bound, health failed and every update
// rolled back into the same state. An example domain can
// never be an operator's real panel domain, and a config
// that says ip_mode=true is the installer's own rescue
// decision -- a deliberate loopback install's config does
// not say that. The healed record is persisted so file and
// DB agree from this boot on. Returns whether it healed.
func healLegacyTLSMode(tls *database.TLSSettings, fileIPMode bool, persist func(*database.TLSSettings) error) bool {
	if tls == nil {
		return false
	}
	example := isExampleDomain(tls.Domain)
	loopback := tls.Domain == "" && !tls.IPMode && fileIPMode
	if !example && !loopback {
		return false
	}
	beforeDomain, beforeIPMode := tls.Domain, tls.IPMode
	beforeHTTPS, beforeAutoRenew := tls.PanelHTTPS, tls.AutoRenewACME
	tls.Domain = ""
	tls.IPMode = true
	tls.PanelHTTPS = false
	tls.AutoRenewACME = true
	if persist != nil {
		if err := persist(tls); err != nil {
			tls.Domain, tls.IPMode = beforeDomain, beforeIPMode
			tls.PanelHTTPS, tls.AutoRenewACME = beforeHTTPS, beforeAutoRenew
			log.Printf("[Main] Legacy TLS mode rescue could not persist: %v; panel keeps the stored mode this boot", err)
			return false
		}
	}
	log.Printf("[Main] Legacy TLS mode rescued to IP mode (stored record was %s); panel binds the server IP and the IP certificate is issued automatically",
		map[bool]string{true: "an example domain", false: "loopback-only"}[example])
	return true
}

// tlsModeCurrentContent renders the DB tls record as the
// marker grammar: domain:<domain> | ip | none.
func tlsModeCurrentContent(tls *database.TLSSettings) string {
	if tls == nil {
		return "none"
	}
	if d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(tls.Domain)), "."); d != "" && validMarkerDomain(d) {
		return "domain:" + d
	}
	if tls.IPMode {
		return "ip"
	}
	return "none"
}

// writeTLSModeCurrent atomically mirrors the booted DB tls
// record beside the database for the rmd CLI's rollback.
// Best-effort: a failure only loses the exact rollback target
// (the CLI then falls back to probing/config and says so).
func writeTLSModeCurrent(dir string, tls *database.TLSSettings) error {
	if dir == "" {
		return nil
	}
	content := tlsModeCurrentContent(tls) + "\n"
	tmp, err := os.CreateTemp(dir, ".tls-mode-current-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, tlsModeCurrentName)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func removeTLSModeMarker(markerPath string) error {
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing TLS mode marker %s: %w", markerPath, err)
	}
	return nil
}

// validMarkerDomain is the binary-side check on a marker domain. The
// CLI and installer already validate, but the marker sits in a
// service-writable directory and its content becomes the name a
// certificate is requested for, so it is never trusted as-is.
func validMarkerDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || !strings.Contains(domain, ".") {
		return false
	}
	if strings.ContainsAny(domain, " \t\r\n/:_") || strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	if isExampleDomain(domain) || domain == "localhost" ||
		strings.HasSuffix(domain, ".localhost") || strings.HasSuffix(domain, ".local") {
		return false
	}
	numeric := true
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z':
				numeric = false
			case r >= '0' && r <= '9':
			case r == '-':
				numeric = false
			default:
				return false
			}
		}
	}
	// An IPv4 literal is not a domain; IP mode is the marker for that.
	return !numeric
}
