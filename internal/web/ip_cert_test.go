package web

// 1.0.39: IP-mode panel certificate (Let's Encrypt shortlived).
// The panel must serve HTTPS with a valid IP pair, stay on plain
// HTTP with a Persian reason when issuance cannot succeed, swap
// live to HTTPS when a pair lands, and gate Telegram surfaces
// honestly (webhook port whitelist vs miniapp origin).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service/acme"
)

// writeIPCertPair stages a CA-signed pair for ip in dir, shaped
// like a shortlived Let's Encrypt grant (~160h, IP SAN).
func writeIPCertPair(t *testing.T, dir, ip string) (string, string, time.Time) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(160 * time.Hour)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: ip},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(ip)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, ip+".crt")
	keyPath := filepath.Join(dir, ip+".key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, notAfter
}

func ipCertPanel(t *testing.T, publicIP string) (*WebServer, int, string, func()) {
	t.Helper()
	ws, _, backendCleanup := setupTestWebServer(t)
	webPort := freePort(t)
	ws.settings.WebPort = webPort
	ws.settings.BindHost = "127.0.0.1"
	ws.settings.PublicIP = publicIP
	ws.tlsSettings = &database.TLSSettings{Domain: "", IPMode: true}
	acmeDir := t.TempDir()
	// Directory URL points at a dead local port: issuance attempts
	// fail fast and never reach the real Let's Encrypt.
	ws.SetACMEManager(acme.NewManager("http://127.0.0.1:1/dir", "", acmeDir, nil))
	cleanup := func() {
		ws.Stop()
		backendCleanup()
	}
	return ws, webPort, acmeDir, cleanup
}

func TestIPModeServesHTTPSWithValidIPCert(t *testing.T) {
	ws, port, acmeDir, cleanup := ipCertPanel(t, "203.0.113.9")
	defer cleanup()
	writeIPCertPair(t, acmeDir, "203.0.113.9")
	if err := ws.Start(); err != nil {
		t.Fatalf("Start IP mode with cert: %v", err)
	}
	if !ws.panelHTTPS() {
		t.Fatal("panelHTTPS false with a valid IP pair")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test CA
	}}
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/%s/ui/", port, ws.AdminPath()))
	if err != nil {
		t.Fatalf("HTTPS panel not reachable: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HTTPS dashboard returned %d, want 200", resp.StatusCode)
	}
	st := ws.ipCertStatusView()
	if st.State != "valid" || !st.HTTPS || st.IP != "203.0.113.9" || st.NotAfter == "" {
		t.Errorf("status view = %+v, want valid https for the IP with expiry", st)
	}
}

func TestIPModeFallsBackToHTTPAndSwapsLive(t *testing.T) {
	// Private address: issuance can never succeed, panel must stay
	// up on HTTP with a Persian reason — no crash-loop.
	ws, port, acmeDir, cleanup := ipCertPanel(t, "192.168.1.10")
	defer cleanup()
	ws.prepareIPCertAtBoot()
	st := ws.ipCertStatusView()
	if st.State != "failed" || !strings.Contains(st.LastErrorFA, "عمومی نیست") {
		t.Fatalf("private IP status = %+v, want failed with Persian reason", st)
	}
	if err := ws.Start(); err != nil {
		t.Fatalf("Start IP mode fallback: %v", err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/%s/ui/", port, ws.AdminPath()))
	if err != nil {
		t.Fatalf("HTTP fallback panel not reachable: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP fallback returned %d, want 200", resp.StatusCode)
	}
	if ws.panelHTTPS() {
		t.Fatal("panelHTTPS true while serving plain HTTP")
	}

	// A pair lands (issuance finally succeeded): the same port
	// must start speaking HTTPS without a restart.
	if err := ws.settings.UpdateAndPersist(func(m *database.MutableSettings) {
		m.PublicIP = "203.0.113.9"
	}, nil); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, notAfter := writeIPCertPair(t, acmeDir, "203.0.113.9")
	ws.applyIPCertPair("203.0.113.9", certPath, keyPath, notAfter)
	if !ws.panelHTTPS() {
		t.Fatal("panelHTTPS false after live swap")
	}
	httpsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	resp, err = httpsClient.Get(fmt.Sprintf("https://127.0.0.1:%d/%s/ui/", port, ws.AdminPath()))
	if err != nil {
		t.Fatalf("HTTPS after live swap not reachable: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HTTPS after swap returned %d, want 200", resp.StatusCode)
	}
	st = ws.ipCertStatusView()
	if st.State != "valid" || st.LastErrorFA != "" {
		t.Errorf("status after swap = %+v, want valid with no error", st)
	}
	// The status file the installer / rmd status read must exist.
	if _, err := os.Stat(filepath.Join(acmeDir, ipCertStatusFile)); err != nil {
		t.Errorf("status file missing: %v", err)
	}
}

func TestIPCertRetryBackoff(t *testing.T) {
	cases := map[int]time.Duration{
		0: time.Minute, 1: time.Minute, 2: 5 * time.Minute,
		3: 15 * time.Minute, 4: time.Hour, 9: 6 * time.Hour,
	}
	for failures, want := range cases {
		if got := ipCertRetryBackoff(failures); got != want {
			t.Errorf("backoff(%d) = %v, want %v", failures, got, want)
		}
	}
}

func TestIPCertTelegramGating(t *testing.T) {
	ws, _, acmeDir, cleanup := ipCertPanel(t, "203.0.113.9")
	defer cleanup()
	writeIPCertPair(t, acmeDir, "203.0.113.9")
	ws.tlsSettings.PanelHTTPS = true
	ws.panelMu.Lock()
	ws.panelScheme = "https"
	ws.panelMu.Unlock()

	// Panel port 8080: webhook refused (Telegram whitelist) but
	// the miniapp/payment origin exists on https://IP:8080.
	ws.settings.WebPort = 8080
	if _, err := ws.salesBotWebhookURL(); err == nil {
		t.Error("webhook URL built on port 8080; Telegram would reject it")
	}
	if origin := ws.salesPublicOrigin(); origin != "https://203.0.113.9:8080" {
		t.Errorf("salesPublicOrigin = %q, want https://203.0.113.9:8080", origin)
	}
	if note := ws.ipCertTelegramNote(); !strings.Contains(note, "8443") {
		t.Errorf("telegram note does not name the port fix: %q", note)
	}

	// Panel port 8443: webhook on the IP is allowed.
	ws.settings.WebPort = 8443
	u, err := ws.salesBotWebhookURL()
	if err != nil {
		t.Fatalf("webhook URL on 8443: %v", err)
	}
	if !strings.HasPrefix(u, "https://203.0.113.9:8443/") {
		t.Errorf("webhook URL = %q, want https IP on 8443", u)
	}
}

func TestIPCertFailurePersianReasons(t *testing.T) {
	if got := ipCertFailureFA(nil); !strings.Contains(got, "پورت 80") {
		t.Errorf("generic failure reason lacks the port-80 fix: %q", got)
	}
}

// 1.0.40 audit regressions.

func TestIPCertRenewalFailureNotMaskedByValidPair(t *testing.T) {
	ws, _, acmeDir, cleanup := ipCertPanel(t, "203.0.113.9")
	defer cleanup()
	writeIPCertPair(t, acmeDir, "203.0.113.9")
	ws.tlsSettings.PanelHTTPS = true
	ws.panelMu.Lock()
	ws.panelScheme = "https"
	ws.panelMu.Unlock()
	// Dead ACME directory: the renewal attempt fails while the old
	// pair is still in date. It must record failure + backoff, not
	// claim success off the old certificate.
	if ws.attemptIPCertIssuance(10 * time.Second) {
		t.Fatal("attempt reported success although issuance failed")
	}
	st := ws.ipCertStatusView()
	if st.State != "failed" || !st.HTTPS || st.NotAfter == "" || st.LastErrorFA == "" || st.NextRetryAt == "" {
		t.Errorf("status = %+v, want failed renewal with https still on, expiry, Persian reason, next retry", st)
	}
	if st.Failures != 1 {
		t.Errorf("failures = %d, want 1 (backoff must engage)", st.Failures)
	}
}

func TestIPOriginIPv6Brackets(t *testing.T) {
	cases := map[string]string{
		ipOrigin("203.0.113.9", 443):  "https://203.0.113.9",
		ipOrigin("203.0.113.9", 8443): "https://203.0.113.9:8443",
		ipOrigin("2001:db8::1", 443):  "https://[2001:db8::1]",
		ipOrigin("2001:db8::1", 8443): "https://[2001:db8::1]:8443",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("ipOrigin = %q, want %q", got, want)
		}
	}
}

func TestPanelHandlerAnswersACMEChallengeRoute(t *testing.T) {
	ws, port, _, cleanup := ipCertPanel(t, "203.0.113.9")
	defer cleanup()
	if err := ws.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	// Unknown token: plain 404 from the challenge route, never the
	// landing page or a redirect — the validator path exists on
	// the panel listener itself (panel port 80 renewal topology).
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/.well-known/acme-challenge/nope", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("challenge route returned %d, want 404 for unknown token", resp.StatusCode)
	}
}

// Round 11: Stop must cancel and join the IP-cert issuance
// goroutine; after Stop returns nothing may write into the
// ACME dir (the TempDir RemoveAll "directory not empty"
// cleanup failure in CI).
func TestIPCertStopJoinsIssuanceGoroutine(t *testing.T) {
	ws, _, acmeDir, cleanup := ipCertPanel(t, "203.0.113.9")
	defer cleanup()
	if err := ws.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ws.Stop()
	snapshot := map[string]time.Time{}
	entries, err := os.ReadDir(acmeDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		snapshot[e.Name()] = info.ModTime()
	}
	time.Sleep(300 * time.Millisecond)
	entries, err = os.ReadDir(acmeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(snapshot) {
		t.Fatalf("ACME dir changed after Stop: %v vs %v", entries, snapshot)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(snapshot[e.Name()]) {
			t.Fatalf("%s rewritten after Stop", e.Name())
		}
	}
}
