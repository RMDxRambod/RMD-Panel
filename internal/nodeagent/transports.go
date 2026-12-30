package nodeagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/service/acme"
)

// Panel-managed DoH/DoT + node-side ACME (1.0.38).
//
// The listeners and the certificate live on the node, so the panel
// (server or shared-host) can only send desired state and read the
// reported state back over heartbeat — which is exactly what this
// file implements. ACME issuance also runs here: the HTTP-01
// challenge must be answered from port 80 of the domain that points
// at this node, something a shared host physically cannot do for it.

func (a *Agent) acmeCertPaths() (string, string) {
	return filepath.Join(a.cfg.DataDir, "acme.crt"), filepath.Join(a.cfg.DataDir, "acme.key")
}

// transportCertStatus validates a leaf for host: in date,
// covering host (when known), and not self-signed. Only "valid"
// may be reported ready or advertised to subscribers.
func transportCertStatus(leaf *x509.Certificate, host string) string {
	if leaf == nil {
		return "missing"
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return "not_yet_valid"
	}
	if now.After(leaf.NotAfter) {
		return "expired"
	}
	if host != "" {
		if err := leaf.VerifyHostname(host); err != nil {
			return "not_covering"
		}
	}
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return "self_signed"
	}
	return "valid"
}

func certLeaf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil
	}
	if cert.Leaf != nil {
		return cert.Leaf
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

// knownTransportDomain is the name the transport certificate must
// cover: the persisted ACME domain, else the configured domain.
func (a *Agent) knownTransportDomain() string {
	if a.acmeDomain != "" {
		return a.acmeDomain
	}
	if a.cfg != nil {
		return strings.ToLower(strings.TrimSpace(a.cfg.Domain))
	}
	return ""
}

// adoptStoredACMEDomainLocked records the transport hostname a
// stored valid pair actually covers (round 35). The persisted
// ACME state can be missing/empty (older install, lost state
// file, fresh panel against an existing node) while the pair on
// disk is valid for e.g. dns.<domain>: knownTransportDomain
// then fell back to the gateway cfg.Domain, the pair read
// "not_covering", and BOTH listeners stayed deferred forever —
// plain DNS serving, certificate valid on the panel, 853/8443
// connection-refused. The leaf's own first non-wildcard SAN is
// the truth about which name this gateway serves; adopt it
// only when no panel-claimed domain exists, so an owner panel's
// hostname is never overridden by a stale pair. Round 36: the
// same adoption applies when the persisted claim's owner panel
// connection no longer exists (removed panel, stale state) --
// nobody is defending that name, and deferring both listeners
// against it forever helps no one. A claim whose owner panel
// is still connected is never overridden.
func (a *Agent) adoptStoredACMEDomain(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	staleClaim := a.acmeDomain != "" &&
		a.transportDomainOwner != "" &&
		a.connectionByName(a.transportDomainOwner) == nil
	if a.acmeDomain != "" && !staleClaim {
		return ""
	}
	for _, san := range leaf.DNSNames {
		name := strings.ToLower(strings.TrimSpace(san))
		if name == "" || strings.HasPrefix(name, "*.") {
			continue
		}
		if transportCertStatus(leaf, name) == "valid" {
			if staleClaim {
				// The removed owner panel's claim is gone
				// with it; the next panel to register a
				// hostname claims it cleanly.
				a.transportDomainOwner = ""
			}
			a.acmeDomain = name
			a.acmeStatus = "issued:" + name
			a.saveACMEStateLocked()
			return name
		}
	}
	return ""
}

// loadACMETransportCert returns the stored ACME pair only when it
// is valid for the known domain. An expired/non-covering pair
// returns (nil, notAfter) so expiry still reports honestly and
// the listeners stay deferred until renewal lands. The reason
// is recorded in a.acmeCertErr (round 35) so the panel shows
// why both listeners are down instead of a generic not-running.
func (a *Agent) loadACMETransportCert() (*tls.Config, int64) {
	crt, key := a.acmeCertPaths()
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		// Torn legacy migration fallback: the generation the
		// current symlink names is a whole pair by construction.
		genCrt := filepath.Join(a.cfg.DataDir, "acme.current", "cert.pem")
		genKey := filepath.Join(a.cfg.DataDir, "acme.current", "key.pem")
		cert, err = tls.LoadX509KeyPair(genCrt, genKey)
		if err != nil {
			// Round 20: even when the pair cannot load (torn
			// key, mismatch), report the certificate's own
			// notAfter when the cert file parses — expiry 0
			// hid an expired certificate behind "missing".
			for _, path := range []string{crt, genCrt} {
				if raw, rerr := readStateFileBounded(path, 1<<20); rerr == nil {
					if leaf := parseCertPEMLeaf(raw); leaf != nil {
						a.acmeCertErr = fmt.Sprintf("گواهی ذخیره‌شدهٔ DoH/DoT خوانده نمی‌شود (%v)؛ هر دو listener متوقف‌اند و DNS ساده ادامه دارد؛ از پنل صدور دوبارهٔ گواهی را بزنید / stored DoH/DoT certificate cannot be loaded (%v); both listeners are deferred, re-issue from the panel", err, err)
						return nil, leaf.NotAfter.Unix()
					}
				}
			}
			// No pair on disk at all is the normal pre-issuance
			// shape, not an error to report.
			a.acmeCertErr = ""
			return nil, 0
		}
	}
	leaf := certLeaf(&cert)
	var notAfter int64
	if leaf != nil {
		notAfter = leaf.NotAfter.Unix()
	}
	known := a.knownTransportDomain()
	if status := transportCertStatus(leaf, known); status != "valid" {
		// Round 35 self-heal: no panel-claimed domain, but the
		// stored pair is valid for its own SAN — that SAN is
		// this gateway's transport hostname (see
		// adoptStoredACMEDomain).
		if adopted := a.adoptStoredACMEDomain(leaf); adopted != "" &&
			transportCertStatus(leaf, adopted) == "valid" {
			a.acmeCertErr = ""
			return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, notAfter
		}
		sans := ""
		if leaf != nil && len(leaf.DNSNames) > 0 {
			sans = strings.Join(leaf.DNSNames, ", ")
		}
		a.acmeCertErr = fmt.Sprintf("گواهی ذخیره‌شده برای hostname فعلی «%s» معتبر نیست (%s؛ نام‌های گواهی: %s)؛ DoT/DoH هر دو متوقف‌اند تا گواهی برای همین hostname صادر شود؛ در پنل همان hostname را ثبت و صدور را بزنید / stored certificate is not valid for the current hostname %q (%s; certificate names: %s); both DoT/DoH listeners are deferred until a certificate for this hostname is issued", known, status, sans, known, status, sans)
		log.Printf("[Node] Stored ACME certificate is not valid (%s) — DoT/DoH deferred until renewal", status)
		return nil, notAfter
	}
	a.acmeCertErr = ""
	if a.acmeDomain == "" && known != "" {
		// The pair covers the configured domain: that is the
		// transport hostname, and the panel's issued gate
		// needs the status after a restart (round 35).
		a.acmeDomain = known
		a.saveACMEStateLocked()
	}
	if a.acmeDomain != "" && !strings.HasPrefix(a.acmeStatus, "issued:") {
		a.acmeStatus = "issued:" + a.acmeDomain
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, notAfter
}

// acmeState is the persisted ACME issuance record (round 16).
// Seq/domain/backoff used to live only in memory: every restart
// re-issued for the same seq (burning CA rate limit), and a
// domain change that arrived without a seq bump never issued at
// all because the old cert was not yet near expiry.
type acmeState struct {
	Seq    int64  `json:"seq"`
	Domain string `json:"domain"`
	// Owner is the panel connection that claimed the shared
	// hostname (round 20); only it may change the hostname.
	Owner     string `json:"owner,omitempty"`
	Failures  int    `json:"failures,omitempty"`
	NextRetry int64  `json:"next_retry_unix,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

func (a *Agent) acmeStatePath() string {
	return filepath.Join(a.cfg.DataDir, "acme-state.json")
}

// loadACMEStateLocked restores seq/domain/backoff once. Caller
// holds agent.mu. A corrupt state file is ignored (the cert on
// disk still proves coverage below), never fatal.
func (a *Agent) loadACMEStateLocked() {
	if a.acmeStateReady {
		return
	}
	a.acmeStateReady = true
	raw, err := readStateFileBounded(a.acmeStatePath(), 64<<10)
	if err != nil {
		return
	}
	var st acmeState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	if st.Seq > a.acmeSeqApplied {
		a.acmeSeqApplied = st.Seq
	}
	a.acmeDomain = strings.ToLower(strings.TrimSpace(st.Domain))
	a.transportDomainOwner = st.Owner
	gate := acmeGateFor(a)
	gate.mu.Lock()
	if st.Failures > 0 && st.Failures <= 20 {
		gate.failures = st.Failures
	}
	if st.NextRetry > 0 {
		next := time.Unix(st.NextRetry, 0)
		// Clamp a future/corrupt retry horizon to the backoff cap.
		if next.After(time.Now().Add(6 * time.Hour)) {
			next = time.Now().Add(6 * time.Hour)
		}
		gate.nextRetry = next
	}
	gate.mu.Unlock()
}

// saveACMEState persists the issuance record atomically.
func (a *Agent) saveACMEState() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saveACMEStateLocked()
}

// saveACMEStateLocked is saveACMEState for callers already
// holding mu. It writes synchronously: the old `go` shape
// raced TempDir cleanup in tests and could lose the record
// on a fast restart (round 37).
func (a *Agent) saveACMEStateLocked() {
	st := acmeState{Seq: a.acmeSeqApplied, Domain: a.acmeDomain,
		Owner: a.transportDomainOwner, UpdatedAt: time.Now().Unix()}
	gate := acmeGateFor(a)
	gate.mu.Lock()
	st.Failures = gate.failures
	if !gate.nextRetry.IsZero() {
		st.NextRetry = gate.nextRetry.Unix()
	}
	gate.mu.Unlock()
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return
	}
	if err := writeFileAtomic(a.acmeStatePath(), raw, 0o600); err != nil {
		log.Printf("[Node] ACME state could not be persisted: %v", err)
	}
}

// acmeCertCovers reports whether the stored ACME pair's leaf
// covers domain (wildcard-aware). No pair = does not cover.
func (a *Agent) acmeCertCovers(domain string) bool {
	crt, key := a.acmeCertPaths()
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		genCrt := filepath.Join(a.cfg.DataDir, "acme.current", "cert.pem")
		genKey := filepath.Join(a.cfg.DataDir, "acme.current", "key.pem")
		cert, err = tls.LoadX509KeyPair(genCrt, genKey)
		if err != nil {
			return false
		}
	}
	return transportCertStatus(certLeaf(&cert), domain) == "valid"
}

// applyTransportsLocked is applyTransportsForLocked for the
// primary connection (single-panel shape / tests).
func (a *Agent) applyTransportsLocked(t *RemoteTransports) {
	if len(a.connections) == 0 {
		return
	}
	a.applyTransportsForLocked(a.primary(), t)
}

// applyTransportsForLocked applies one panel's DoH/DoT desired
// state to the SHARED gateway listeners (round 20 multi-panel
// ownership — this replaces the old dead-end refusal):
//
//   - Enable state is a union across panels: the listeners run
//     while ANY connected panel wants them (nil = default on),
//     so one panel switching DoT off never kills another
//     panel's Private DNS. They stop only when every panel
//     has switched them off.
//   - There is ONE shared hostname + certificate for the
//     gateway. The first panel to set a hostname claims it
//     (persisted owner); the same hostname from another panel
//     is accepted (renewal/reissue), a DIFFERENT hostname from
//     a non-owner panel is refused with an actionable message
//     naming the shared hostname and the real path (register
//     the same hostname here, or change it from the owner
//     panel) — nothing is overwritten and the working DoT
//     keeps serving every panel's customers.
//   - The owner panel may change the hostname; if the owner
//     connection no longer exists, another panel may take over.
func (a *Agent) applyTransportsForLocked(conn *panelConnection, t *RemoteTransports) {
	if conn == nil {
		return
	}
	if t == nil {
		// Round 42: an empty transports directive (older panel,
		// omitted block) must not skip the firewall helper
		// request forever after a reboot.
		// Round 55: also re-persist the union desired state.
		// A stale persisted doh=false from an older setting
		// could keep 8443 closed while the listener runs
		// (nil want = on), silently. The union below is the
		// same one the non-nil path persists.
		if !a.transportsDisabled && a.cfg != nil && !a.cfg.TransportsDisabled {
			dohOn, dotOn := false, false
			for _, c := range a.connections {
				if c.dohWant == nil || *c.dohWant {
					dohOn = true
				}
				if c.dotWant == nil || *c.dotWant {
					dotOn = true
				}
			}
			a.persistTransportsDesired(dohOn, dotOn)
		}
		// Round 61: persist/firewall alone left a listener that
		// prepare() had closed (stale desired off) closed
		// forever -- 8443 refused from outside while desired
		// said on. Apply the union to the listener too.
		if a.dnsServer != nil {
			dohOn, dotOn := false, false
			for _, c := range a.connections {
				if c.dohWant == nil || *c.dohWant {
					dohOn = true
				}
				if c.dotWant == nil || *c.dotWant {
					dotOn = true
				}
			}
			if a.transportsDisabled || (a.cfg != nil && a.cfg.TransportsDisabled) {
				dohOn, dotOn = false, false
			}
			var errs []string
			if err := a.dnsServer.SetDoHEnabled(dohOn); err != nil {
				errs = append(errs, fmt.Sprintf("DoH: %v", err))
			}
			if err := a.dnsServer.SetDoTEnabled(dotOn); err != nil {
				errs = append(errs, fmt.Sprintf("DoT: %v", err))
			}
			conn.transportsErr = strings.Join(errs, "; ")
			a.transportsErr = conn.transportsErr
		}
		if time.Since(a.firewallReqAt) > 2*time.Minute && a.requestFirewallHelper() {
			a.firewallReqAt = time.Now()
		}
		return
	}
	if t.DoHEnabled != nil {
		v := *t.DoHEnabled
		conn.dohWant = &v
	}
	if t.DoTEnabled != nil {
		v := *t.DoTEnabled
		conn.dotWant = &v
	}
	if a.dnsServer != nil {
		dohOn, dotOn := false, false
		for _, c := range a.connections {
			if c.dohWant == nil || *c.dohWant {
				dohOn = true
			}
			if c.dotWant == nil || *c.dotWant {
				dotOn = true
			}
		}
		if a.transportsDisabled || (a.cfg != nil && a.cfg.TransportsDisabled) {
			// Round 31: --disable-extra-ports wins over every
			// panel directive; 853/8443 must never bind.
			dohOn, dotOn = false, false
		}
		var errs []string
		if err := a.dnsServer.SetDoHEnabled(dohOn); err != nil {
			errs = append(errs, fmt.Sprintf("DoH: %v", err))
		}
		if err := a.dnsServer.SetDoTEnabled(dotOn); err != nil {
			errs = append(errs, fmt.Sprintf("DoT: %v", err))
		}
		conn.transportsErr = strings.Join(errs, "; ")
		a.transportsErr = conn.transportsErr
		// Round 24: persist the union desired state and ask the
		// root helper to open TCP 853/8443 (the daemon itself is
		// unprivileged). Only on an actual enable transition is
		// not enough — a reboot/firewall reset needs the request
		// re-issued, and the helper side is idempotent.
		if !a.transportsDisabled && (a.cfg == nil || !a.cfg.TransportsDisabled) {
			a.persistTransportsDesired(dohOn, dotOn)
		}
	}
	domain := strings.ToLower(strings.TrimSpace(t.ACMEDomain))
	if domain == "" {
		return
	}
	a.loadACMEStateLocked()
	if a.multiPanel() && a.acmeDomain != "" && domain != a.acmeDomain &&
		a.transportDomainOwner != "" && a.transportDomainOwner != conn.name &&
		a.connectionByName(a.transportDomainOwner) != nil {
		conn.transportsErr = fmt.Sprintf("hostname مشترک این درگاه «%s» است و فقط از پنل مالک آن تغییر می‌کند؛ در این پنل همان hostname را ثبت کنید تا DoT با همان نام برای مشتری‌های این پنل هم فعال شود، یا تغییر hostname را از پنل مالک انجام دهید. چیزی تغییر نکرد و DoT فعلی همچنان فعال است.", a.acmeDomain)
		return
	}
	// Accepted: a previous shared-hostname conflict note for
	// this panel is resolved by registering the shared name.
	if strings.Contains(conn.transportsErr, "hostname مشترک") {
		conn.transportsErr = ""
	}
	// Claim (first setter, owner change, or takeover from a
	// removed owner connection).
	if a.transportDomainOwner == "" ||
		a.connectionByName(a.transportDomainOwner) == nil ||
		a.transportDomainOwner == conn.name || !a.multiPanel() {
		if a.transportDomainOwner != conn.name {
			a.transportDomainOwner = conn.name
			a.saveACMEStateLocked()
		}
	}
	if a.acmeDomain == "" {
		// First claim lands immediately, so a second panel
		// asking for a different hostname during issuance
		// already sees the conflict instead of racing it.
		a.acmeDomain = domain
		a.saveACMEStateLocked()
	}
	// Round 35 reconcile: the accepted hostname may already
	// have a valid stored pair (issued before a restart, by
	// another panel, or before this panel registered the name
	// without an issuance seq bump). The old shape claimed the
	// domain above and then returned on !explicit && !renewDue
	// without ever pointing the listeners at it: prepare had
	// deferred both listeners against the previous known name
	// (cfg.Domain / empty), so 853/8443 stayed connection-
	// refused while plain DNS served and the panel showed a
	// valid certificate. Point the transport hostname at the
	// accepted name, load the stored pair when the listeners
	// do not carry a valid one yet, and bind any deferred
	// listener now — issuance below still runs when due.
	if a.dnsServer != nil && a.acmeCertCovers(domain) &&
		(domain == a.acmeDomain ||
			a.transportDomainOwner == conn.name ||
			!a.multiPanel()) {
		if a.acmeDomain != domain {
			a.acmeDomain = domain
			a.saveACMEStateLocked()
		}
		a.dnsServer.SetTransportHostname(domain)
		if !strings.HasPrefix(a.acmeStatus, "issued:") {
			a.acmeStatus = "issued:" + domain
		}
		if a.dnsServer.TransportCertStatus() != "valid" {
			if cfg, notAfter := a.loadACMETransportCert(); cfg != nil {
				if notAfter > 0 {
					a.certNotAfter = notAfter
				}
				if err := a.dnsServer.SetTLSConfig(cfg,
					&dohHandler{gateway: a.gateway}); err != nil {
					log.Printf("[Node] stored ACME pair installed but TLS rebind failed: %v", err)
				}
			}
		}
		if err := a.dnsServer.EnsureTLSListeners(); err != nil {
			log.Printf("[Node] DoT/DoH listener bind after hostname reconcile failed: %v", err)
		}
	}
	// ACME: a new seq is an explicit issuance request; a known
	// domain with a certificate expiring inside 30 days renews
	// automatically. Single-flight with backoff: renewDue stays
	// true on every heartbeat until a renewal succeeds, so the
	// old code queued one issuance goroutine per heartbeat
	// behind acmeMu — an unbounded queue hammering the CA (and
	// burning its rate limit) whenever issuance kept failing.
	renewDue := (a.certNotAfter > 0 && a.certNotAfter-time.Now().Unix() < 30*24*3600) || !a.acmeCertCovers(domain)
	if conn.acmeSeqApplied == 0 &&
		(a.transportDomainOwner == conn.name || a.transportDomainOwner == "") {
		// Restart: the persisted seq is this owner's
		// high-water mark — seeding prevents re-issuing the
		// same explicit request after every restart.
		conn.acmeSeqApplied = a.acmeSeqApplied
	}
	explicit := t.ACMESeq > conn.acmeSeqApplied
	// Domain change without a seq bump (round 16): the stored
	// cert does not cover the new domain, so issuance is due
	// even though nothing is near expiry. The persisted domain
	// is the fast path; the leaf check covers a lost state file
	// (adopt the covered domain instead of re-issuing).
	domainMismatch := domain != a.acmeDomain
	if domainMismatch && !explicit && a.acmeCertCovers(domain) && !renewDue {
		a.acmeDomain = domain
		if a.dnsServer != nil {
			a.dnsServer.SetTransportHostname(domain)
			a.dnsServer.KickTransportProbe()
		}
		if t.ACMESeq > conn.acmeSeqApplied {
			conn.acmeSeqApplied = t.ACMESeq
		}
		if t.ACMESeq > a.acmeSeqApplied {
			a.acmeSeqApplied = t.ACMESeq
		}
		domainMismatch = false
		explicit = false
		a.saveACMEStateLocked()
	}
	if !explicit && !renewDue && !domainMismatch {
		return
	}
	if a.multiPanel() && !domainMismatch && !renewDue &&
		a.transportDomainOwner != "" && a.transportDomainOwner != conn.name {
		// A non-owner registering the shared hostname is an
		// adoption, not a re-issuance request: the valid
		// shared certificate already covers it. Burning a CA
		// order per panel would rate-limit the gateway.
		if t.ACMESeq > conn.acmeSeqApplied {
			conn.acmeSeqApplied = t.ACMESeq
		}
		return
	}
	gate := acmeGateFor(a)
	gate.mu.Lock()
	if gate.running {
		// One issuance at a time; only a genuinely new request
		// (different domain, or a newer explicit seq) is
		// remembered. The same domain+seq re-applied by every
		// heartbeat while issuance runs is the SAME request:
		// queueing it re-issued immediately after a failure,
		// bypassing the backoff (round 16).
		if domain != gate.runningDomain || t.ACMESeq > gate.runningSeq {
			gate.pendingDomain = domain
			gate.pendingEmail = strings.TrimSpace(t.ACMEEmail)
			gate.pendingSeq = t.ACMESeq
		}
		gate.mu.Unlock()
		return
	}
	if !explicit && time.Now().Before(gate.nextRetry) {
		gate.mu.Unlock()
		return // backing off after a failed issuance
	}
	gate.running = true
	gate.runningDomain = domain
	gate.runningSeq = t.ACMESeq
	gate.mu.Unlock()
	if explicit {
		conn.acmeSeqApplied = t.ACMESeq
		if t.ACMESeq > a.acmeSeqApplied {
			a.acmeSeqApplied = t.ACMESeq
		}
		// Persist the accepted seq BEFORE issuance starts
		// (round 48 CI failure): the seq used to reach disk
		// only inside issueACME after the pair was written,
		// so a restart landing in that window re-read the
		// pre-request state (seq 0), treated the same seq as
		// a brand-new explicit request, and re-issued for a
		// domain whose valid pair was already on disk. A
		// restart after acceptance now sees the seq consumed;
		// if the pair never landed, renewDue (not covering /
		// expiring) or the domain mismatch still re-drives
		// issuance, and a failed attempt already consumed the
		// seq via finishACME's backoff record.
		a.saveACMEStateLocked()
	}
	go a.issueACME(domain, strings.TrimSpace(t.ACMEEmail), t.ACMESeq)
}

// acmeGate is the per-agent ACME single-flight/backoff state.
// It lives outside Agent (whose layout is shared with the
// heartbeat code) keyed by agent pointer.
type acmeGate struct {
	mu            sync.Mutex
	running       bool
	runningDomain string
	runningSeq    int64
	failures      int
	nextRetry     time.Time
	pendingDomain string
	pendingEmail  string
	pendingSeq    int64
}

var acmeGates sync.Map // *Agent -> *acmeGate

func acmeGateFor(a *Agent) *acmeGate {
	gate, _ := acmeGates.LoadOrStore(a, &acmeGate{})
	return gate.(*acmeGate)
}

// acmeBackoff is the renewal retry delay after n consecutive
// failures: 5m doubling to a 6h cap. Explicit panel requests
// (new seq) always run immediately.
func acmeBackoff(failures int) time.Duration {
	delay := 5 * time.Minute
	for i := 1; i < failures && delay < 6*time.Hour; i++ {
		delay *= 2
	}
	if delay > 6*time.Hour {
		delay = 6 * time.Hour
	}
	return delay
}

// finishACME records the issuance outcome in the gate and
// launches a remembered explicit request, if any.
func (a *Agent) finishACME(success bool, issuedDomain string, issuedSeq int64) {
	gate := acmeGateFor(a)
	gate.mu.Lock()
	gate.running = false
	if success {
		gate.failures = 0
		gate.nextRetry = time.Time{}
	} else {
		gate.failures++
		gate.nextRetry = time.Now().Add(acmeBackoff(gate.failures))
	}
	domain, email, seq := gate.pendingDomain, gate.pendingEmail, gate.pendingSeq
	gate.pendingDomain, gate.pendingEmail, gate.pendingSeq = "", "", 0
	if domain != "" {
		gate.running = true
		gate.runningDomain = domain
		gate.runningSeq = seq
	} else {
		gate.runningDomain = ""
		gate.runningSeq = 0
	}
	gate.mu.Unlock()
	// Persist seq/domain/backoff either way (round 16): a restart
	// must neither re-issue the same seq nor hammer the CA
	// through a lost backoff. On success the domain is proven;
	// on failure the attempted domain is recorded with the
	// backoff so the mismatch retry waits its turn.
	a.mu.Lock()
	if issuedSeq > a.acmeSeqApplied {
		a.acmeSeqApplied = issuedSeq
	}
	if domain != "" && seq > a.acmeSeqApplied {
		// The remembered explicit request is accepted now;
		// its seq must be in the state saved below, before
		// its issuance starts, or a restart in between
		// re-reads the old seq and re-issues the same
		// request (round 48, same window as the direct
		// explicit path in applyTransportsForLocked).
		a.acmeSeqApplied = seq
	}
	if success {
		a.acmeDomain = issuedDomain
	}
	a.mu.Unlock()
	a.saveACMEState()
	if domain != "" {
		go a.issueACME(domain, email, seq)
	}
}

func (a *Agent) issueACME(domain, email string, seq int64) {
	a.acmeMu.Lock()
	defer a.acmeMu.Unlock()
	success := false
	defer func() { a.finishACME(success, domain, seq) }()
	a.mu.Lock()
	a.acmeStatus = "issuing:" + domain
	a.mu.Unlock()
	issue := a.acmeIssue
	if issue == nil {
		issue = a.issueACMEReal
	}
	certPEM, keyPEM, err := issue(domain, email)
	if err != nil {
		a.mu.Lock()
		a.acmeStatus = "error:" + err.Error()
		a.mu.Unlock()
		log.Printf("[Node] ACME issuance for %s failed: %v", domain, err)
		return
	}
	// Validate before overwriting the stored pair: a mis-issued
	// or non-covering certificate must never displace a working
	// one or be reported ready.
	if leaf := parseCertPEMLeaf(certPEM); transportCertStatus(leaf, domain) != "valid" {
		a.setACMEError(fmt.Errorf("issued certificate is not valid for %s (%s)", domain, transportCertStatus(leaf, domain)))
		return
	}
	// Atomic pair: generation directory + one symlink switch,
	// so a crash never leaves a new cert beside the old key
	// (the old two WriteFiles could tear exactly there).
	if err := a.writeACMEpair(certPEM, keyPEM); err != nil {
		a.setACMEError(err)
		return
	}
	// The issued domain is the coverage target now; validating
	// the fresh pair against the previous domain would refuse
	// every domain change.
	a.mu.Lock()
	a.acmeDomain = domain
	// loadACMETransportCert writes acmeDomain/acmeStatus/
	// acmeCertErr; every other caller holds mu, and the
	// race detector caught this one writing unlocked
	// against heartbeat/test reads (round 37).
	cfg, notAfter := a.loadACMETransportCert()
	// loadACMETransportCert also publishes "issued:<domain>"
	// (round 35: a stored pair found at prepare must report
	// issued). Here that would break the persist-before-
	// issued invariant below: status read as issued while
	// the seq state was still only in memory, so a restart
	// in that window re-issued the same seq (round 48 CI
	// failure). Stay "issuing:" until the state is saved;
	// the error path overwrites this either way.
	a.acmeStatus = "issuing:" + domain
	a.mu.Unlock()
	if cfg == nil {
		a.setACMEError(fmt.Errorf("issued pair did not load"))
		return
	}
	a.mu.Lock()
	a.certNotAfter = notAfter
	a.acmeDomain = domain
	if seq > a.acmeSeqApplied {
		a.acmeSeqApplied = seq
	}
	dnsServer := a.dnsServer
	a.mu.Unlock()
	// Persist BEFORE reporting issued: a restart in between must
	// not re-issue the same seq (round 16).
	a.saveACMEState()
	a.mu.Lock()
	a.acmeStatus = "issued:" + domain
	a.mu.Unlock()
	if dnsServer != nil {
		dnsServer.SetTransportHostname(domain)
		if err := dnsServer.SetTLSConfig(cfg, &dohHandler{gateway: a.gateway}); err != nil {
			log.Printf("[Node] ACME pair installed but TLS rebind failed: %v", err)
		}
	}
	success = true
	log.Printf("[Node] ACME certificate issued for %s (DoH/DoT)", domain)
}

// writeACMEpair stores the pair in a versioned generation
// directory (acme.gen-<id>/cert.pem+key.pem, fsynced) and
// switches both canonical paths at once via the acme.current
// symlink. The previous generation is kept, older pruned.
func (a *Agent) writeACMEpair(certPEM, keyPEM []byte) error {
	dir := a.cfg.DataDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	crt, key := a.acmeCertPaths()
	currentPath := filepath.Join(dir, "acme.current")
	writeGen := func(cert, key []byte) (string, error) {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		genName := "acme.gen-" + hex.EncodeToString(rnd[:])
		genDir := filepath.Join(dir, genName)
		if err := os.Mkdir(genDir, 0o700); err != nil {
			return "", err
		}
		if err := writeFileAtomic(filepath.Join(genDir, "cert.pem"), cert, 0o644); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		if err := writeFileAtomic(filepath.Join(genDir, "key.pem"), key, 0o600); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		if err := syncDir(genDir); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		return genName, syncDir(dir)
	}
	swapLink := func(path, target string) error {
		tmp, err := os.CreateTemp(dir, ".acme-link-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		defer func() { _ = os.Remove(tmpName) }()
		if err := os.Symlink(target, tmpName); err != nil {
			return err
		}
		if err := os.Rename(tmpName, path); err != nil {
			return err
		}
		return syncDir(dir)
	}
	genName, err := writeGen(certPEM, keyPEM)
	if err != nil {
		return err
	}
	prevGen := ""
	if target, err := os.Readlink(currentPath); err == nil {
		prevGen = filepath.Base(target)
	} else {
		// Migrate a legacy regular-file pair into a generation
		// first so canonical symlink installation never resolves
		// to a torn pair.
		if oldCert, cerr := readStateFileBounded(crt, 1<<20); cerr == nil {
			if oldKey, kerr := readStateFileBounded(key, 1<<20); kerr == nil {
				if oldGen, gerr := writeGen(oldCert, oldKey); gerr == nil {
					prevGen = oldGen
					if err := swapLink(currentPath, oldGen); err != nil {
						return err
					}
				}
			}
		}
		if prevGen == "" {
			if err := swapLink(currentPath, genName); err != nil {
				return err
			}
			prevGen = genName
		}
	}
	for _, link := range []struct{ path, target string }{
		{crt, "acme.current/cert.pem"},
		{key, "acme.current/key.pem"},
	} {
		if target, err := os.Readlink(link.path); err != nil ||
			target != link.target {
			if err := swapLink(link.path, link.target); err != nil {
				return err
			}
		}
	}
	if prevGen != genName {
		if err := swapLink(currentPath, genName); err != nil {
			return err
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "acme.gen-") &&
				e.Name() != genName && e.Name() != prevGen {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
		_ = syncDir(dir)
	}
	return nil
}

func (a *Agent) setACMEError(err error) {
	a.mu.Lock()
	a.acmeStatus = "error:" + err.Error()
	a.mu.Unlock()
}

// ensureACMEAccountKey returns the persisted account key,
// generating AND durably storing a fresh one before any ACME
// registration when none exists (round 9). The old flow let the
// manager generate the key inside Issue and wrote it only after
// issuance succeeded: a crash/power cut after the CA registered
// the account (or a failed order) lost the key, so every retry
// registered a brand-new account until Let's Encrypt rate-
// limited the node. A store failure aborts issuance instead of
// registering an account whose key cannot survive a restart.
func ensureACMEAccountKey(accountPath string) ([]byte, error) {
	if info, err := os.Lstat(accountPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("ACME account key %s is a symlink; refusing to follow it", accountPath)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("ACME account key %s is not a regular file; refusing to read or replace it", accountPath)
		}
		raw, err := readStateFileBounded(accountPath, 64<<10)
		if err != nil {
			// Never generate a replacement over an existing
			// but unreadable/oversized key: that orphans the
			// registered ACME account.
			return nil, fmt.Errorf("read ACME account key: %w", err)
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			return raw, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat ACME account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(accountPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("persist ACME account key before registration: %w", err)
	}
	return pemBytes, nil
}

func (a *Agent) issueACMEReal(domain, email string) ([]byte, []byte, error) {
	accountPath := filepath.Join(a.cfg.DataDir, "acme-account.key")
	accountKey, err := ensureACMEAccountKey(accountPath)
	if err != nil {
		return nil, nil, err
	}
	mgr := acme.NewManager("", email, filepath.Join(a.cfg.DataDir, "acme"), accountKey)
	if a.proxyServer != nil {
		// HTTP-01 is answered from this node's own port 80.
		a.proxyServer.SetChallengeResponder(mgr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := mgr.Issue(ctx, domain, "node-doh-dot")
	// The key was persisted before registration; keep the file
	// in sync if the manager surfaced a different one, on the
	// failure path too — a registered account must never be
	// orphaned by a failed order.
	if len(mgr.AccountKeyPEM) > 0 &&
		string(mgr.AccountKeyPEM) != string(accountKey) {
		if werr := writeFileAtomic(accountPath, mgr.AccountKeyPEM, 0o600); werr != nil {
			log.Printf("[Node] ACME account key could not be persisted: %v", werr)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return res.CertPEM, res.KeyPEM, nil
}

// transportReportLocked snapshots the real listener state for
// the primary connection.
func (a *Agent) transportReportLocked() TransportReport {
	if len(a.connections) == 0 {
		return a.transportReportForLocked(nil)
	}
	return a.transportReportForLocked(a.primary())
}

// transportReportForLocked snapshots the real shared listener
// state for one panel: the shared hostname and certificate
// status are the same truth in every panel; only the error
// note is per panel (round 20).
func (a *Agent) transportReportForLocked(conn *panelConnection) TransportReport {
	// Round 42: every current failure is reported at the same
	// time. The old priority chain let whichever of
	// transportsErr / TLSCertError / acmeCertErr was non-empty
	// mask the listener bind/defer cause (and the probe and
	// firewall errors behind it), so the panel named the wrong
	// root reason. Parts are deduped (acmeCertErr often equals
	// transportsErr verbatim) and joined; the structured
	// Listeners field carries each cause separately regardless
	// of the summary cap on the panel.
	var parts []string
	addPart := func(part string) {
		part = strings.TrimSpace(part)
		if part == "" {
			return
		}
		for _, seen := range parts {
			if seen == part || strings.Contains(seen, part) {
				return
			}
		}
		parts = append(parts, part)
	}
	rep := TransportReport{CertExpiry: a.certNotAfter,
		ACMEStatus: a.acmeStatus, Hostname: a.acmeDomain, Shared: a.multiPanel()}
	// Desired union across panels; before the first panel
	// directive the default is on (round 29 health gate).
	rep.DoHEnabled, rep.DoTEnabled = true, true
	if a.transportsKnown {
		rep.DoHEnabled, rep.DoTEnabled = a.transportsDoH, a.transportsDoT
	}
	disabled := a.transportsDisabled || (a.cfg != nil && a.cfg.TransportsDisabled)
	if disabled {
		rep.DoHEnabled, rep.DoTEnabled = false, false
	}
	if a.dnsServer != nil {
		rep.DoHRunning, rep.DoTRunning, rep.Available = a.dnsServer.TransportsState()
		for _, st := range a.dnsServer.TransportListenerStatuses() {
			rep.Listeners = append(rep.Listeners, TransportListenerReport{
				Transport: st.Transport, Wanted: st.Wanted,
				Serving: st.Serving, State: st.State, Port: st.Port,
				BindAddress: st.BindAddress, BindAddresses: st.BindAddresses,
				IntendedAddress: st.IntendedAddress,
				CertHostname:    st.CertHostname, CertStatus: st.CertStatus,
				DeferReason: st.DeferReason, BindError: st.BindError,
				ExtraBindErrors: st.ExtraBindErrors,
			})
			if !disabled {
				addPart(st.BindError)
				addPart(st.DeferReason)
				for _, extraErr := range st.ExtraBindErrors {
					addPart(extraErr)
				}
			}
		}
		probe := a.dnsServer.TransportProbeState()
		rep.DoHProbeOK, rep.DoTProbeOK = probe.DoHOK, probe.DoTOK
		rep.ProbeCheckedAt, rep.ProbeError = probe.CheckedAt, probe.Error
	} else if !disabled {
		// No DNS server yet: the listeners are deferred, and
		// that is reported structured, never silent.
		for _, l := range []struct {
			name string
			port int
		}{{"DoT", StandardDoTPort}, {"DoH", StandardDoHPort}} {
			reason := l.name + " listener deferred: the node DNS server has not started yet"
			rep.Listeners = append(rep.Listeners, TransportListenerReport{
				Transport: l.name, Wanted: true, State: "deferred",
				Port: l.port, CertHostname: a.knownTransportDomain(),
				DeferReason: reason,
			})
			addPart(reason)
		}
	}
	// Certificate causes ride beside the bind/defer causes,
	// never instead of them (round 42). The manual-pair reason
	// (round 31) and the stored-pair reason (round 35) survive
	// the per-heartbeat transportsErr clearing in
	// applyTransports until a valid pair actually loads.
	addPart(a.acmeCertErr)
	if a.cfg != nil && a.certNotAfter <= time.Now().Unix() {
		addPart(a.cfg.TLSCertError)
	}
	if conn != nil {
		addPart(conn.transportsErr)
	}
	addPart(a.transportsErr)
	if disabled {
		// Round 35: name the real reason both listeners are
		// unbound; a panel toggle cannot override the node's
		// --disable-extra-ports install shape.
		parts = []string{"DoT/DoH روی این نود با --disable-extra-ports خاموش است و پورت‌های 853/8443 اصلاً bind نمی‌شوند؛ برای فعال‌شدن، نود را بدون این گزینه نصب/نصب مجدد کنید / DoT/DoH are disabled on this node by --disable-extra-ports and TCP 853/8443 are not bound at all; reinstall the node without that flag to enable them"}
	} else if (rep.DoTEnabled && !rep.DoTProbeOK) ||
		(rep.DoHEnabled && !rep.DoHProbeOK) {
		// A probe note on a fully probe-healthy node is not an
		// error summary; a failing wanted transport's probe
		// diagnosis rides beside the other causes.
		addPart(rep.ProbeError)
	}
	if a.cfg != nil {
		fw := a.cfg.loadFirewallStatus()
		rep.FirewallOK = fw.OK
		rep.FirewallError = fw.Error
		// Round 47: warning keeps its own field/severity;
		// stuffing it into firewall_error made panels show a
		// working node (iptables opened the ports, ufw merely
		// inactive) as a hard firewall error.
		rep.FirewallWarning = fw.Warning
		// Round 53: the helper's own port/rule/backend/time
		// record rides along (see TransportReport). A stale
		// status keeps its original ports/checked_at, so the
		// panel shows how old the claim is instead of a bare
		// not-ok.
		rep.FirewallPorts = fw.Ports
		rep.FirewallRules = fw.Rules
		rep.FirewallBackends = fw.Backends
		rep.FirewallCheckedAt = fw.CheckedAt
		if fw.OK && fw.CheckedAt > a.firewallSeenAt {
			a.firewallSeenAt = fw.CheckedAt
			if a.dnsServer != nil {
				a.dnsServer.KickTransportProbe()
			}
		}
		// The plain path is wanted even with DoH/DoT disabled,
		// so its firewall failure is always reported and the
		// helper always re-asked (throttled).
		addPart(fw.Error)
		// Round 42: a stale/failed firewall status
		// re-asks the root helper (throttled), even when
		// no transports directive arrives to do it.
		if !fw.OK &&
			time.Since(a.firewallReqAt) > 2*time.Minute &&
			a.requestFirewallHelper() {
			a.firewallReqAt = time.Now()
		}
		rep.PlainDNS = a.plainDNSReportLocked(conn, fw)
	}
	rep.Error = strings.Join(parts, "; ")
	// Ready only with a valid, unexpired certificate: an expired
	// pair still bound to a socket is not ready.
	if a.certNotAfter <= time.Now().Unix() {
		rep.DoHRunning, rep.DoTRunning, rep.Available = false, false, false
		rep.DoHProbeOK, rep.DoTProbeOK = false, false
	}
	return rep
}

// plainDNSReportLocked snapshots the plain UDP/TCP path for
// one panel: real listener state, plain firewall verdict,
// and the unsampled last-query/last-REFUSED activity. On a
// multi-panel gateway only this connection's tenants'
// activity is reported (scope "tenant") so one buyer's
// source IP never reaches another panel; single-panel nodes
// report the gateway record (scope "gateway"), which is the
// only place an unregistered source refused at routing is
// visible. Caller holds agent.mu (tenant map).
func (a *Agent) plainDNSReportLocked(conn *panelConnection, fw firewallStatus) *PlainDNSReport {
	rep := &PlainDNSReport{
		Port:          a.cfg.plainDNSPort(),
		FirewallOK:    fw.PlainOK,
		FirewallError: fw.PlainError,
	}
	if rep.FirewallError == "" && !fw.PlainOK {
		rep.FirewallError = fw.Error
	}
	if a.dnsServer != nil {
		st := a.dnsServer.PlainListenerStatus()
		rep.UDPListening = st.UDPListening
		rep.TCPListening = st.TCPListening
		rep.Port = st.Port
		rep.BindAddress = st.BindAddress
		rep.BindError = st.BindError
	}
	var act dns.PlainDNSActivity
	if a.multiPanel() && conn != nil {
		rep.Scope = "tenant"
		var parts []dns.PlainDNSActivity
		for _, key := range conn.tenantKeys {
			if tenant, ok := a.tenants[key]; ok {
				parts = append(parts, tenant.plainActivity.Snapshot())
			}
		}
		act = dns.MergePlainActivity(parts...)
	} else {
		rep.Scope = "gateway"
		act = a.plainActivity.Snapshot()
		// Tenant-handler refusals (default/allow-all routing
		// then access denied) are in the tenant records;
		// merge this connection's so nothing is hidden.
		if conn != nil {
			var parts []dns.PlainDNSActivity
			for _, key := range conn.tenantKeys {
				if tenant, ok := a.tenants[key]; ok {
					parts = append(parts, tenant.plainActivity.Snapshot())
				}
			}
			merged := dns.MergePlainActivity(parts...)
			// Refused counts would double-count a refusal
			// recorded at both layers; the gateway count is
			// authoritative for routed refusals, so keep the
			// larger count and the newest last-refused.
			if merged.RefusedCount > act.RefusedCount {
				act.RefusedCount = merged.RefusedCount
			}
			if merged.LastRefusedAt > act.LastRefusedAt {
				act.LastRefusedAt = merged.LastRefusedAt
				act.LastRefusedIP = merged.LastRefusedIP
				act.LastRefusedProtocol = merged.LastRefusedProtocol
			}
			if merged.LastQueryAt > act.LastQueryAt {
				act.LastQueryAt = merged.LastQueryAt
				act.LastQueryIP = merged.LastQueryIP
				act.LastQueryProtocol = merged.LastQueryProtocol
			}
		}
	}
	rep.LastQueryAt = act.LastQueryAt
	rep.LastQueryIP = act.LastQueryIP
	rep.LastQueryProtocol = act.LastQueryProtocol
	rep.RefusedCount = act.RefusedCount
	rep.LastRefusedAt = act.LastRefusedAt
	rep.LastRefusedIP = act.LastRefusedIP
	rep.LastRefusedProtocol = act.LastRefusedProtocol
	return rep
}

func parseCertPEMLeaf(certPEM []byte) *x509.Certificate {
	for len(certPEM) > 0 {
		var block *pem.Block
		block, certPEM = pem.Decode(certPEM)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil
			}
			return leaf
		}
	}
	return nil
}

// recentQueriesLocked collects the last queries of this connection's
// tenants only (multi-panel isolation), newest last, capped at 50.
func (a *Agent) recentQueriesLocked(conn *panelConnection) []RecentQuery {
	var out []RecentQuery
	for _, key := range conn.tenantKeys {
		tenant, ok := a.tenants[key]
		if !ok || tenant.stats == nil {
			continue
		}
		for _, q := range tenant.stats.GetRecentLogs() {
			out = append(out, RecentQuery{
				TenantID:    tenant.originalID(),
				Timestamp:   q.Timestamp.Format(time.RFC3339),
				ClientIP:    q.ClientIP,
				AccountName: q.AccountName,
				Protocol:    q.Protocol,
				Domain:      q.Domain,
				Action:      q.Action,
				Rule:        q.RuleMatched,
				LatencyMs:   int64(q.LatencyMs),
				Cached:      q.Cached,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp < out[j].Timestamp })
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	return out
}
