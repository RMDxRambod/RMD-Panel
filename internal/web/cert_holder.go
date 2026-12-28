package web

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/service"
	"whiteprivatedns/internal/service/acme"
)

// certHolder is the process-lifetime TLS certificate source with hot-swap.
//
// Before v2.2.0, LoadOrGenerateTLSConfig built one *tls.Config at startup and
// every listener held it for the daemon's whole life, so a renewed
// certificate was only ever served after a restart — and a renewal that
// landed while the operator was away meant a dash to the server the day the
// old one expired. The holder keeps a single GetCertificate closure over an
// atomically-replaced pair: listeners built once keep serving whatever the
// holder currently holds, and Swap promotes a new pair without a restart.
//
// Swap validates before promoting (the same fail-closed rule the panel
// listener applies at boot), so a corrupt or self-swap-in of the wrong pair
// can never displace a working certificate.
type certHolder struct {
	mu   sync.RWMutex
	cert *tls.Certificate
	// extra holds SNI certificates for additional names the
	// panel listener serves (round 34: the reseller login domain
	// and verified reseller custom domains). The primary cert
	// stays the default for every other name.
	extra map[string]*tls.Certificate
}

// newCertHolder wraps an initial pair. A nil cert is allowed: the holder then
// answers every handshake with no certificate, which is only useful for
// setups that never enable TLS — the same shape LoadOrGenerateTLSConfig's nil
// return already had.
func newCertHolder(cert *tls.Certificate) *certHolder {
	return &certHolder{cert: cert}
}

// GetCertificate is the tls.Config closure. It never fails: an absent
// certificate returns nil and the handshake itself errors, which is the
// pre-v2.2.0 behaviour of a config with no pair.
func (h *certHolder) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if hello != nil && hello.ServerName != "" && len(h.extra) > 0 {
		if cert, ok := h.extra[strings.ToLower(hello.ServerName)]; ok {
			return cert, nil
		}
	}
	return h.cert, nil
}

// SetExtraForHost installs (or, with nil, removes) the SNI
// certificate for one additional hostname.
func (h *certHolder) SetExtraForHost(host string, cert *tls.Certificate) {
	if h == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cert == nil {
		delete(h.extra, host)
		return
	}
	if h.extra == nil {
		h.extra = map[string]*tls.Certificate{}
	}
	h.extra[host] = cert
}

// ExtraHosts lists the SNI names currently installed.
func (h *certHolder) ExtraHosts() []string {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.extra))
	for host := range h.extra {
		out = append(out, host)
	}
	return out
}

// Swap promotes a new pair under the write lock. Callers validate first.
func (h *certHolder) Swap(cert *tls.Certificate) {
	h.mu.Lock()
	h.cert = cert
	h.mu.Unlock()
	log.Printf("[TLS] live certificate swapped")
}

// Load builds the pair from disk and swaps it in. It returns the load error
// without touching the current certificate when the pair does not parse.
func (h *certHolder) Load(certPath, keyPath string) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	h.Swap(&cert)
	return nil
}

// LoadValidated swaps in a pair only when it is valid for host:
// in date, covering host, and not self-signed. An expired or
// non-covering renewal must never displace the pair currently
// serving, and must never be reported ready.
func (h *certHolder) LoadValidated(certPath, keyPath, host string) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	if status := service.ValidateTLSCertificate(&cert, host, time.Now()); status != service.CertStatusValid {
		return fmt.Errorf("certificate for %q is not valid (%s); keeping the current pair", host, status)
	}
	h.Swap(&cert)
	return nil
}

// SwapValidated is LoadValidated for an already-loaded pair.
func (h *certHolder) SwapValidated(cert *tls.Certificate, host string) error {
	if status := service.ValidateTLSCertificate(cert, host, time.Now()); status != service.CertStatusValid {
		return fmt.Errorf("certificate for %q is not valid (%s)", host, status)
	}
	h.Swap(cert)
	return nil
}

// Leaf returns the currently held leaf, or nil.
func (h *certHolder) Leaf() *x509.Certificate {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return service.CertificateLeaf(h.cert)
}

// Status validates the held pair for host (service.CertStatus*).
func (h *certHolder) Status(host string) string {
	if h == nil {
		return service.CertStatusMissing
	}
	return service.ValidateCertificateLeaf(h.Leaf(), host, time.Now())
}

// NewCertHolder builds an empty holder. Main creates the panel
// holder before the DNS server so DoT/DoH and the panel listener
// share one GetCertificate closure: a panel/IP issuance or
// renewal then reaches 853/8443 by hot-swap, with no restart,
// whenever dot_domain is empty.
func NewCertHolder() *certHolder { return newCertHolder(nil) }

// SetACMEManager attaches the embedded ACME client (test seam: nil in
// harnesses that never issue).
func (ws *WebServer) SetACMEManager(m *acme.Manager) {
	ws.acmeManager = m
}

// SetCertHolder attaches the hot-swap certificate source (test seam).
func (ws *WebServer) SetCertHolder(h *certHolder) {
	ws.certHolderMu.Lock()
	ws.certHolder = h
	ws.certHolderMu.Unlock()
	// SNI certificates for the reseller login/custom domains
	// ride the same holder from boot (round 34).
	ws.loadExtraDomainCerts()
}

// CertHolder is the exported name for the hot-swap certificate source; main
// builds the DoT/DoT holder before the DNS server exists.
type CertHolder = certHolder

// NewCertHolderLoading builds a holder primed with the pair from disk,
// failing if the pair cannot be loaded (the caller decides whether that is
// fatal). Used by main for the DoT/DoH listeners' dedicated certificate.
func NewCertHolderLoading(certPath, keyPath string) *certHolder {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil
	}
	return newCertHolder(&cert)
}

// SetDOTCertHolder attaches the DoH/DoT dedicated certificate source, and
// SetDNSRebinder the listener-rebuild hook. Main wires both after the DNS
// server exists.
//
// The rebind callback receives the source the listeners must carry from now
// on — the holder when a dedicated domain first lands or changes, nil when
// the domain is cleared and the transports must fall back to the panel
// certificate. It returns the rebind error: a rebuild that left a listener
// down must reach the operator as a failed save, not a success log. Passing
// the source through the callback (rather than having the web server mutate
// DNS state and then ask for a bare rebind) is what keeps "the record says
// no dedicated domain" and "the listeners serve no dedicated certificate"
// the same fact.
func (ws *WebServer) SetDOTCertHolder(h *certHolder, rebind func(src *certHolder) error) {
	ws.dotCertHolder = h
	ws.dnsRebind = rebind
}

// SetTransportHooks wires the live DoT/DoH listener state and the
// ensure-listener publish path (main: dns.Server.TransportsState /
// EnsureTLSListeners). Without them the portal cannot claim a
// listener is ready, and a first certificate cannot bind a
// listener that was deferred at boot.
func (ws *WebServer) SetTransportHooks(state func() (dohRunning, dotRunning, available bool), ensure func(host string) error) {
	ws.transportState = state
	ws.transportEnsure = ensure
}

// InternalProbeState is the internal node's transport probe
// verdict as the Private DNS contract consumes it (round 29).
type InternalProbeState struct {
	Hostname  string
	DoTOK     bool
	DoHOK     bool
	CheckedAt int64
}

// SetTransportProbeHook wires the internal node's probe state
// (main: dns.Server.TransportProbeState).
func (ws *WebServer) SetTransportProbeHook(fn func() InternalProbeState) {
	ws.transportProbe = fn
}

// publishTransportCert is called after every panel/IP/dot
// certificate apply: hot-swap already updated live handshakes via
// the shared holder; ensure binds any listener that was deferred
// for lack of a valid pair. Already-running listeners are not
// restarted.
func (ws *WebServer) publishTransportCert() {
	if ws.transportEnsure == nil {
		return
	}
	// The current transport name travels with the publish so a
	// panel-domain rename updates the coverage target too.
	host := ""
	if ws.tlsSettings != nil {
		host = ws.tlsSettings.GetDoTDomain()
		if host == "" {
			host = ws.tlsSettings.GetDomain()
		}
	}
	if host == "" && ws.settings != nil {
		host = ws.settings.GetPublicIP()
	}
	if err := ws.transportEnsure(host); err != nil {
		log.Printf("[TLS] certificate published but a DoT/DoH listener could not start: %v", err)
	}
}
