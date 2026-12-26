package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service/acme"
)

// IP-mode panel certificate (1.0.39).
//
// Since January 2026 Let's Encrypt issues publicly trusted
// certificates for IP addresses, but only under the "shortlived"
// profile: ~160 hours of validity, HTTP-01 (port 80) or TLS-ALPN-01
// validation, no DNS-01. An IP-mode install (--ip, no domain)
// therefore no longer has to be plain HTTP forever: the panel
// requests a shortlived certificate for the server's public IP,
// serves https://<IP>:<panel-port> with it, and renews it
// automatically long before the ~6-day expiry (the renewal window
// is half the certificate lifetime, see acme.NeedsRenewal).
//
// Failure never takes the panel down: when issuance cannot succeed
// (port 80 closed, private/NAT address, CA rate limit) the panel
// stays on plain HTTP exactly as before, records a Persian reason
// the operator can act on, and keeps retrying with backoff. The
// moment a retry lands, the listener is swapped to HTTPS live.

const (
	ipCertPurpose = "panel-ip"

	// ipCertBootTimeout bounds the synchronous first attempt at
	// daemon startup. The installer polls the status file while it
	// waits, so this is also roughly how long a fresh --ip install
	// may spend proving the address before the panel answers.
	ipCertBootTimeout = 90 * time.Second

	ipCertStatusFile = "ip-cert-status.json"
)

// ipCertStatus is the operator-visible state of the IP certificate.
// It is persisted as the "ip_cert" setting and mirrored to
// <acmeDir>/ip-cert-status.json so the installer and `rmd status`
// can report it without talking to the panel.
type ipCertStatus struct {
	Enabled        bool   `json:"enabled"`
	IP             string `json:"ip"`
	State          string `json:"state"` // valid | pending | failed | disabled
	HTTPS          bool   `json:"https"`
	NotAfter       string `json:"not_after,omitempty"`
	LastAttemptAt  string `json:"last_attempt_at,omitempty"`
	LastErrorFA    string `json:"last_error_fa,omitempty"`
	NextRetryAt    string `json:"next_retry_at,omitempty"`
	TelegramNoteFA string `json:"telegram_note_fa,omitempty"`
	// failures counts consecutive issuance failures; it drives the
	// retry backoff and is not shown to the operator.
	Failures int `json:"failures,omitempty"`
}

// ipCertRetryBackoff is the delay before the next issuance attempt
// after n consecutive failures. Short at first (a firewall rule the
// operator just fixed should take effect in a minute), then hours —
// Let's Encrypt rate-limits failed validations, and hammering a
// closed port 80 helps nobody.
func ipCertRetryBackoff(failures int) time.Duration {
	switch {
	case failures <= 1:
		return time.Minute
	case failures == 2:
		return 5 * time.Minute
	case failures == 3:
		return 15 * time.Minute
	case failures == 4:
		return time.Hour
	default:
		return 6 * time.Hour
	}
}

// ipCertMode reports whether this install is the no-domain IP mode
// the IP certificate exists for. A configured domain always wins.
func (ws *WebServer) ipCertMode() bool {
	return ws.tlsSettings != nil && ws.tlsSettings.IPMode &&
		strings.TrimSpace(ws.tlsSettings.GetDomain()) == ""
}

// ipCertAddress returns the public IP a certificate can be issued
// for, or a Persian reason it cannot. Only a globally routable
// address can pass HTTP-01 from the internet; a private, loopback
// or link-local address (NAT cloud without a public address on the
// box, a LAN-only install) can never be validated, and asking the
// CA would only burn rate-limit budget.
func (ws *WebServer) ipCertAddress() (string, string) {
	raw := ""
	if ws.settings != nil {
		raw = strings.TrimSpace(ws.settings.GetPublicIP())
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", "IP عمومی سرور مشخص نیست؛ در تنظیمات پنل IP عمومی را وارد کنید تا گواهی HTTPS برای همان IP گرفته شود."
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", fmt.Sprintf("آدرس %s عمومی نیست (خصوصی/NAT/داخلی است) و Let's Encrypt برای آن گواهی نمی‌دهد؛ پنل با HTTP می‌ماند. اگر سرور IP عمومی دارد همان را در تنظیمات وارد کنید و پورت 80 را از اینترنت باز بگذارید.", raw)
	}
	return ip.String(), ""
}

func (ws *WebServer) ipCertPairPaths(ip string) (string, string) {
	return filepath.Join(ws.acmeDir(), ip+".crt"), filepath.Join(ws.acmeDir(), ip+".key")
}

// ipCertValidPair returns the on-disk pair when it currently
// validates for ip (CA-signed, in date, IP SAN), plus its expiry.
func (ws *WebServer) ipCertValidPair(ip string) (certPath, keyPath string, notAfter time.Time, ok bool) {
	certPath, keyPath = ws.ipCertPairPaths(ip)
	if err := ValidatePanelCertificate(certPath, keyPath, ip); err != nil {
		return "", "", time.Time{}, false
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "", "", time.Time{}, false
	}
	leaf := parseLeafCert(certPEM)
	if leaf == nil {
		return "", "", time.Time{}, false
	}
	return certPath, keyPath, leaf.NotAfter, true
}

func parseLeafCert(certPEM []byte) *x509.Certificate {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return leaf
}

// ipOrigin builds https://<IP>[:port] with IPv6 brackets where
// they belong; a bare "https://" + ip is an invalid URL for IPv6.
func ipOrigin(ip string, port int) string {
	if port <= 0 || port == 443 {
		if strings.Contains(ip, ":") {
			return "https://[" + ip + "]"
		}
		return "https://" + ip
	}
	return "https://" + net.JoinHostPort(ip, fmt.Sprintf("%d", port))
}

// ipCertTelegramNote is the honest Telegram limitation for an
// IP-addressed panel, shown in the UI and the installer.
func (ws *WebServer) ipCertTelegramNote() string {
	port := 0
	if ws.settings != nil {
		port = ws.settings.WebPort
	}
	switch port {
	case 443, 80, 88, 8443:
		return "وبهوک تلگرام روی همین پورت پنل قبول می‌شود؛ مینی‌اپ روی https://IP ممکن است توسط تلگرام رد شود و دامنهٔ واقعی مطمئن‌تر است."
	default:
		return fmt.Sprintf("تلگرام وبهوک را فقط روی پورت‌های 443/80/88/8443 قبول می‌کند و پورت پنل %d است؛ برای وبهوک ربات یا پورت پنل را 8443 کنید یا دامنهٔ واقعی وصل کنید. مینی‌اپ روی https://IP هم ممکن است توسط تلگرام رد شود؛ دامنه مطمئن‌تر است.", port)
	}
}

// loadIPCertStatus reads the persisted status (zero value when the
// record does not exist yet).
func (ws *WebServer) loadIPCertStatus() ipCertStatus {
	ws.ipCertMu.Lock()
	defer ws.ipCertMu.Unlock()
	if ws.ipCertLoaded {
		return ws.ipCert
	}
	ws.ipCertLoaded = true
	if ws.db != nil {
		var st ipCertStatus
		if err := ws.db.GetSetting("ip_cert", &st); err == nil {
			ws.ipCert = st
		}
	}
	return ws.ipCert
}

// saveIPCertStatus persists the status and mirrors it to the file
// the installer and `rmd status` read.
func (ws *WebServer) saveIPCertStatus(st ipCertStatus) {
	ws.ipCertMu.Lock()
	ws.ipCert = st
	ws.ipCertLoaded = true
	ws.ipCertMu.Unlock()
	if ws.db != nil {
		_ = ws.db.SetSetting("ip_cert", &st)
	}
	dir := ws.acmeDir()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := filepath.Join(dir, "."+ipCertStatusFile+".tmp")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(dir, ipCertStatusFile))
}

// ipCertStatusView is what /api/tls/acme/status reports. In domain
// mode enabled=false and the frontend shows nothing.
func (ws *WebServer) ipCertStatusView() ipCertStatus {
	if !ws.ipCertMode() {
		return ipCertStatus{Enabled: false, State: "disabled"}
	}
	st := ws.loadIPCertStatus()
	st.Enabled = true
	if ip, _ := ws.ipCertAddress(); ip != "" {
		st.IP = ip
		if _, _, notAfter, ok := ws.ipCertValidPair(ip); ok {
			// A still-valid pair does not erase a failed or
			// in-flight renewal: the operator must see "renewal
			// failed, current certificate still valid until X",
			// not a green valid that hides the failure until
			// expiry. Only a recorded success (or no record yet)
			// reads as plain valid.
			if st.State != "failed" && st.State != "pending" {
				st.State = "valid"
			}
			st.HTTPS = ws.panelHTTPS()
			st.NotAfter = notAfter.UTC().Format(time.RFC3339)
		} else {
			// No valid pair on disk: never advertise a stale expiry
			// from a previous certificate.
			st.NotAfter = ""
			st.HTTPS = false
		}
	}
	if st.State == "" {
		st.State = "pending"
	}
	st.TelegramNoteFA = ws.ipCertTelegramNote()
	return st
}

// ipCertHTTPSReady reports whether a valid IP certificate is on
// disk right now — the fact sales/miniapp origin building keys on.
func (ws *WebServer) ipCertHTTPSReady() (string, bool) {
	if !ws.ipCertMode() || !ws.panelHTTPS() {
		return "", false
	}
	ip, problem := ws.ipCertAddress()
	if problem != "" {
		return "", false
	}
	if _, _, _, ok := ws.ipCertValidPair(ip); !ok {
		return "", false
	}
	return ip, true
}

// prepareIPCertAtBoot runs before the panel listener binds (main,
// next to StartACMEIfNeeded): a valid pair already on disk turns
// the listener HTTPS immediately; a missing/expiring pair gets one
// bounded synchronous attempt so a fresh --ip install comes up on
// https://IP when port 80 is reachable. Failure is recorded, never
// fatal — Start then serves plain HTTP and the retry loop (started
// by Start) keeps trying.
func (ws *WebServer) prepareIPCertAtBoot() {
	if !ws.ipCertMode() {
		return
	}
	ip, problem := ws.ipCertAddress()
	st := ws.loadIPCertStatus()
	st.Enabled = true
	st.TelegramNoteFA = ws.ipCertTelegramNote()
	if problem != "" {
		st.State = "failed"
		st.HTTPS = false
		st.LastErrorFA = problem
		st.LastAttemptAt = time.Now().UTC().Format(time.RFC3339)
		st.NextRetryAt = time.Now().Add(ipCertRetryBackoff(st.Failures + 1)).UTC().Format(time.RFC3339)
		ws.saveIPCertStatus(st)
		log.Printf("[TLS] IP certificate unavailable: %s", problem)
		return
	}
	st.IP = ip
	if certPath, keyPath, notAfter, ok := ws.ipCertValidPair(ip); ok {
		certPEM, _ := os.ReadFile(certPath)
		if !acme.NeedsRenewal(certPEM) {
			ws.applyIPCertPair(ip, certPath, keyPath, notAfter)
			return
		}
		// Still valid but inside the renewal window: serve it now,
		// renew in the background loop.
		ws.applyIPCertPair(ip, certPath, keyPath, notAfter)
		return
	}
	st.State = "pending"
	st.HTTPS = false
	ws.saveIPCertStatus(st)
	ws.attemptIPCertIssuance(ipCertBootTimeout)
}

// attemptIPCertIssuance runs one issuance for the public IP through
// the shared single-flight gate and records the outcome. It returns
// true when a valid certificate is now applied.
func (ws *WebServer) attemptIPCertIssuance(timeout time.Duration) bool {
	parent := ws.serverCtx
	if parent == nil {
		parent = context.Background()
	}
	return ws.attemptIPCertIssuanceCtx(parent, timeout)
}

func (ws *WebServer) attemptIPCertIssuanceCtx(ctx context.Context, timeout time.Duration) bool {
	ip, problem := ws.ipCertAddress()
	st := ws.loadIPCertStatus()
	st.Enabled = true
	st.TelegramNoteFA = ws.ipCertTelegramNote()
	st.LastAttemptAt = time.Now().UTC().Format(time.RFC3339)
	if problem != "" {
		st.State = "failed"
		st.LastErrorFA = problem
		st.Failures++
		st.NextRetryAt = time.Now().Add(ipCertRetryBackoff(st.Failures)).UTC().Format(time.RFC3339)
		ws.saveIPCertStatus(st)
		return false
	}
	st.IP = ip
	if ws.acmeManager == nil {
		st.State = "failed"
		st.LastErrorFA = "کلاینت داخلی Let's Encrypt در این بیلد فعال نیست؛ پنل با HTTP می‌ماند."
		st.Failures++
		st.NextRetryAt = time.Now().Add(ipCertRetryBackoff(st.Failures)).UTC().Format(time.RFC3339)
		ws.saveIPCertStatus(st)
		return false
	}
	if !ws.acmeRunning.CompareAndSwap(false, true) {
		return false // another issuance is in flight; the loop retries
	}
	// The pair already on disk, if any: a renewal that fails must
	// not read as success just because the old certificate is
	// still valid. Success means a NEW pair landed (later expiry
	// than the one we started with) or apply recorded it.
	_, _, preNotAfter, preValid := ws.ipCertValidPair(ip)
	st.State = "pending"
	st.LastErrorFA = ""
	if preValid {
		st.HTTPS = ws.panelHTTPS()
		st.NotAfter = preNotAfter.UTC().Format(time.RFC3339)
	}
	ws.saveIPCertStatus(st)
	_, email := ws.tlsSettings.ACMEContact()
	ws.runEmbeddedACMEWithContext(ctx, ip, email, ipCertPurpose, timeout)
	if ctx.Err() != nil {
		// Shutdown cancelled the attempt: not an issuance
		// failure, and no status write after Stop.
		return false
	}
	// runEmbeddedACME applied the pair on success (applyIssuedPurpose).
	if certPath, keyPath, notAfter, ok := ws.ipCertValidPair(ip); ok {
		st = ws.loadIPCertStatus()
		if st.State == "valid" && st.NotAfter == notAfter.UTC().Format(time.RFC3339) {
			return true
		}
		if !preValid || notAfter.After(preNotAfter) {
			// Pair landed but apply did not record it (should not
			// happen); record it now rather than claim failure.
			ws.applyIPCertPair(ip, certPath, keyPath, notAfter)
			return true
		}
		// Same pair as before the attempt: the renewal failed and
		// the old certificate is merely still in date. Fall
		// through to the failure record (HTTPS stays on with the
		// old pair, backoff applies, the reason is shown).
	}
	st = ws.loadIPCertStatus()
	st.Enabled = true
	st.IP = ip
	st.State = "failed"
	if _, _, notAfter, ok := ws.ipCertValidPair(ip); ok {
		st.HTTPS = ws.panelHTTPS()
		st.NotAfter = notAfter.UTC().Format(time.RFC3339)
	} else {
		st.HTTPS = false
		st.NotAfter = ""
	}
	st.Failures++
	st.NextRetryAt = time.Now().Add(ipCertRetryBackoff(st.Failures)).UTC().Format(time.RFC3339)
	if st.LastErrorFA == "" {
		st.LastErrorFA = ipCertFailureFA(ws.acmeManager)
	}
	ws.saveIPCertStatus(st)
	log.Printf("[TLS] IP certificate issuance for %s failed (https=%v); will retry at %s", ip, st.HTTPS, st.NextRetryAt)
	return false
}

// ipCertFailureFA translates the ACME run's last error into the
// Persian cause + fix the operator sees. The raw detail stays in
// the daemon log.
func ipCertFailureFA(m *acme.Manager) string {
	detail := ""
	if m != nil {
		state := m.State()
		detail = state.Err
		if detail == "" {
			detail, _ = m.LastResult()
		}
	}
	low := strings.ToLower(detail)
	switch {
	case strings.Contains(low, "rate") || strings.Contains(low, "too many"):
		return "Let's Encrypt موقتاً درخواست‌ها را محدود کرده (rate limit)؛ پنل با HTTP می‌ماند و خودش بعداً دوباره تلاش می‌کند. کاری لازم نیست."
	case strings.Contains(low, "challenge") || strings.Contains(low, "validation") || strings.Contains(low, "port 80") || strings.Contains(low, "connection"):
		return "اعتبارسنجی Let's Encrypt روی پورت 80 نرسید؛ پورت 80 باید از اینترنت باز باشد و هیچ سرویس دیگری (وب‌سرور/نود جدا روی همین سرور) آن را نگرفته باشد. پنل با HTTP می‌ماند و خودش دوباره تلاش می‌کند."
	default:
		return "صدور گواهی IP ناموفق بود؛ پورت 80 را از اینترنت باز بگذارید و مطمئن شوید IP عمومی تنظیمات همین سرور است. پنل با HTTP می‌ماند و خودش دوباره تلاش می‌کند. جزئیات در لاگ پنل است."
	}
}

// applyIPCertPair records a valid pair as the panel certificate:
// persisted paths, PanelHTTPS on, status valid, and — when the
// listener is already up plain-HTTP — a live swap to HTTPS.
func (ws *WebServer) applyIPCertPair(ip, certPath, keyPath string, notAfter time.Time) {
	if ws.tlsSettings != nil {
		ws.tlsSettings.PanelHTTPS = true
		if err := ws.tlsSettings.SetCertPaths(certPath, keyPath, func(s *database.TLSSettings) error {
			if ws.db == nil {
				return nil
			}
			return ws.db.SetSetting("tls", s)
		}); err != nil {
			log.Printf("[TLS] IP certificate paths could not be persisted: %v", err)
		}
	}
	st := ws.loadIPCertStatus()
	st.Enabled = true
	st.IP = ip
	st.State = "valid"
	st.HTTPS = true
	st.NotAfter = notAfter.UTC().Format(time.RFC3339)
	st.LastErrorFA = ""
	st.NextRetryAt = ""
	st.Failures = 0
	st.TelegramNoteFA = ws.ipCertTelegramNote()
	ws.saveIPCertStatus(st)
	ws.swapPanelToHTTPS(certPath, keyPath)
}

// runIPCertLoop is the background retry/renewal clock for the IP
// certificate, started by Start in IP mode. It checks hourly at
// most, attempts when there is no valid pair or the pair entered
// its renewal window, and backs off after failures. A shortlived
// certificate (~160h) enters renewal at half-life (~3 days), so
// there are days of retry margin before expiry.
func (ws *WebServer) runIPCertLoop(ctx context.Context) {
	for {
		wait := time.Hour
		if ws.ipCertDue() {
			if ws.attemptIPCertIssuanceCtx(ctx, acmeIssueTimeout) {
				wait = time.Hour
			} else {
				st := ws.loadIPCertStatus()
				wait = ipCertRetryBackoff(st.Failures)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ipCertDue reports whether an issuance attempt should run now.
func (ws *WebServer) ipCertDue() bool {
	if !ws.ipCertMode() {
		return false
	}
	ip, problem := ws.ipCertAddress()
	if problem != "" {
		// Still record the reason once in a while so the UI stays
		// truthful if the operator fixes the address.
		st := ws.loadIPCertStatus()
		return st.LastErrorFA != problem
	}
	certPath, _, _, ok := ws.ipCertValidPair(ip)
	if !ok {
		return true
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return true
	}
	return acme.NeedsRenewal(certPEM)
}

// ensureChallengeListener binds a temporary plain-HTTP listener on
// port 80 that answers only ACME HTTP-01 challenges, for issuance
// runs where the SNI relay is not serving port 80 (default node
// disabled, proxy off). When the relay is running it already
// serves challenges and this is a no-op. When port 80 is held by
// something else (a separate node on this box, a web server) the
// bind fails and the caller proceeds anyway: validation will fail
// and be reported with the Persian port-80 guidance, and the retry
// loop keeps trying — never a crash, never stealing the port.
func (ws *WebServer) ensureChallengeListener() (stop func()) {
	if ws.defaultNodeRunning() || ws.acmeManager == nil {
		return func() {}
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		log.Printf("[TLS] port 80 is held by another service; ACME HTTP-01 must be answered there or issuance will fail and retry: %v", err)
		return func() {}
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const prefix = "/.well-known/acme-challenge/"
			if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, prefix) {
				http.NotFound(w, r)
				return
			}
			token := strings.TrimPrefix(r.URL.Path, prefix)
			body, ok := ws.acmeManager.ChallengeResponse(r.Host, token)
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(body))
		}),
		ReadHeaderTimeout: 10 * time.Second,
		// Round 12: same header/connection caps as every other
		// listener — this temporary public port-80 server had
		// neither, so a header flood held unbounded goroutines.
		MaxHeaderBytes: 16 << 10,
		IdleTimeout:    30 * time.Second,
	}
	go func() { _ = srv.Serve(netutil.LimitListener(ln, 128)) }()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

// swapPanelToHTTPS promotes the live panel listener from plain
// HTTP to HTTPS with the IP pair, without a daemon restart. Before
// Start (boot issuance) or when already HTTPS it only refreshes
// the hot-swap holder. The swap briefly closes the listener —
// in-flight requests drain for up to 3s, new connections land on
// the TLS listener on the same address and port.
func (ws *WebServer) swapPanelToHTTPS(certPath, keyPath string) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Printf("[TLS] IP certificate could not be loaded for the live swap: %v", err)
		return
	}
	// Publish the IP pair through the shared panel holder so
	// DoT/DoH (dot_domain empty) serve it too, validated against
	// the IP it was issued for. An invalid pair never displaces
	// the serving one.
	ip, _ := ws.ipCertAddress()
	ws.certHolderMu.Lock()
	if ws.certHolder == nil {
		ws.certHolder = newCertHolder(nil)
	}
	holder := ws.certHolder
	ws.certHolderMu.Unlock()
	if err := holder.LoadValidated(certPath, keyPath, ip); err != nil {
		// Fall back to the loaded pair only when no IP is known
		// to validate against (boot harness); with a known IP an
		// invalid pair is refused outright.
		if ip != "" {
			log.Printf("[TLS] IP certificate not published: %v", err)
			return
		}
		holder.Swap(&cert)
	}
	ws.publishTransportCert()

	ws.panelMu.Lock()
	defer ws.panelMu.Unlock()
	if ws.httpServer == nil || ws.panelAddr == "" || ws.panelScheme == "https" {
		return // boot path (Start binds HTTPS) or already promoted
	}
	old := ws.httpServer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = old.Shutdown(ctx)
	cancel()
	// Rebind with retries, and if HTTPS cannot bind, bring the
	// panel back on plain HTTP: a valid certificate must never
	// cost the operator the panel itself until a restart.
	var ln net.Listener
	for attempt := 0; attempt < 10; attempt++ {
		ln, err = net.Listen("tcp", ws.panelAddr)
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		log.Printf("[TLS] IP certificate is valid but the panel listener could not rebind %s for HTTPS: %v — restoring plain HTTP; HTTPS applies after a restart", ws.panelAddr, err)
		for attempt := 0; attempt < 10 && ln == nil; attempt++ {
			ln, err = net.Listen("tcp", ws.panelAddr)
			if err != nil {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if ln == nil {
			log.Printf("[Web] panel listener could not rebind %s at all: %v", ws.panelAddr, err)
			return
		}
		srv := &http.Server{
			Addr:              ws.panelAddr,
			Handler:           ws.panelHandler,
			ReadHeaderTimeout: 10 * time.Second,
			MaxHeaderBytes:    64 << 10,
			IdleTimeout:       60 * time.Second,
		}
		if ws.panelCtx != nil {
			baseCtx := ws.panelCtx
			srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
		}
		ws.httpServer = srv
		ws.panelScheme = "http"
		go func() {
			if err := srv.Serve(netutil.LimitListener(ln, 512)); err != nil && err != http.ErrServerClosed {
				log.Printf("[Web] Server error: %v", err)
			}
		}()
		return
	}
	srv := &http.Server{
		Addr:              ws.panelAddr,
		Handler:           ws.panelHandler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			GetCertificate: holder.GetCertificate,
			MinVersion:     tls.VersionTLS12,
		},
	}
	if ws.panelCtx != nil {
		baseCtx := ws.panelCtx
		srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
	}
	ws.httpServer = srv
	ws.panelScheme = "https"
	go func() {
		if err := srv.ServeTLS(netutil.LimitListener(ln, 512), "", ""); err != nil && err != http.ErrServerClosed {
			log.Printf("[Web] Server error: %v", err)
		}
	}()
	log.Printf("[Web] Panel listener promoted to HTTPS on %s with the Let's Encrypt IP certificate", ws.panelAddr)
}
