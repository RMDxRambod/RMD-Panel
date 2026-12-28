package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/netutil"
)

// alpnDoT is the ALPN identifier RFC 7858 registers for DNS-over-TLS.
const alpnDoT = "dot"

// How long an idle stream connection is kept, and how many may be open at once.
//
// miekg/dns closes an idle TCP connection after 8 seconds and after 128 queries.
// That is a fair default for port 53 and the wrong one for DoT, because what a
// DoT client is amortizing is a TLS handshake — two round trips, certificate
// verification, a key exchange — so a stub resolver that looks something up every
// ten seconds was paying for a fresh handshake on every name. On a phone over
// mobile data that is tens of milliseconds added to the query that starts a game.
// RFC 7766 §6.2.3 asks servers to hold idle connections open for as long as is
// reasonable; RFC 7858 §3.4 repeats it for DoT and points at RFC 7828 for telling
// the client the number, which handler.go now does. The asymmetry between the two
// timeouts is the cost being amortized: one round trip for TCP, a whole handshake
// for TLS.
//
// The 128-query ceiling is removed outright (-1). A household on Android Private
// DNS passes 128 queries in a couple of minutes, and forcing a reconnect there is
// exactly the cost this is meant to remove; what actually bounds the daemon is the
// connection cap, not a query counter. See netutil.LimitListener for what happens
// when a cap is reached. Plain TCP DNS is only used for retries and oversized
// answers so it needs the least headroom; DoT is where subscribers live.
const (
	tcpIdleTimeout = 30 * time.Second
	dotIdleTimeout = 60 * time.Second

	maxTCPConns   = 512
	maxDoTConns   = 1024
	maxHTTPSConns = 512
)

// streamReadTimeout/streamWriteTimeout bound the FIRST read on a
// stream connection (round 35) and each answer write. The DNS
// library defaults both to 2 seconds, and on DoT that first read
// includes the whole TLS handshake: a phone on a lossy mobile
// path (one retransmit is ~1s of RTO) or a panel probe crossing
// a filtered egress was cut off mid-handshake, before its first
// query, and read as "853 refuses / short answer" while the
// listener was healthy. Ten seconds is the order known DoT
// servers allow a handshake; the connection caps above bound
// what a slow-loris peer can hold with it.
const (
	streamReadTimeout  = 10 * time.Second
	streamWriteTimeout = 10 * time.Second
)

// The HTTPS listener carries the same handler as the plaintext one in
// internal/web, so its timeouts are deliberately identical — a dashboard that
// behaves differently on 8443 than on 8080 is a trap for whoever debugs it next.
const (
	httpsHeaderTimeout = 10 * time.Second
	httpsIdleTimeout   = 60 * time.Second
	shutdownGrace      = 3 * time.Second
)

// CertSource supplies the certificate the DoT/DoH handshakes present. The
// web server's hot-swap holder satisfies it, which is the point: the
// listeners hold the closure, so a Swap on the holder promotes a renewed
// pair into both live listeners without a rebind.
type CertSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// QueryHandler is what Server serves: the single-tenant Handler, or the
// node gateway's dispatching handler that routes each query to a logical
// tenant by registered source IP. ServeWithProto tags the transport (DoT)
// the way Handler.ServeWithProto does.
type QueryHandler interface {
	ServeDNS(w dns.ResponseWriter, r *dns.Msg)
	ServeWithProto(proto string) dns.Handler
}

type Server struct {
	handler   QueryHandler
	tlsConfig *tls.Config
	webMux    http.Handler
	udpServer *dns.Server
	tcpServer *dns.Server
	// udpConn/tcpLn are the raw sockets behind udpServer/tcpServer.
	// miekg's ShutdownContext can return while its serve goroutine
	// still holds the PacketConn, so Stop closes these explicitly:
	// a restart (node disable/enable, process restart in tests) must
	// never see its own previous socket as "address already in use".
	udpConn   net.PacketConn
	tcpLn     net.Listener
	dotServer *dns.Server
	// dotLn is the raw DoT socket (round 20): ShutdownContext
	// alone does not synchronously free the port, so a dead
	// listener restart hit "address already in use" on our
	// own socket. Closing dotLn frees it immediately.
	dotLn     net.Listener
	dohServer *http.Server
	dohLn     net.Listener
	// dotServingGen/dohServingGen are the REAL serve-loop state
	// (round 20): the generation of the listener currently
	// inside its serve loop, cleared by that goroutine when it
	// returns, for any reason. TransportsState used to read
	// only dotServer/dohServer != nil, so a listener whose
	// serve loop had died still reported ready forever. The
	// generation stops a slow-exiting old goroutine from
	// clearing the flag of its rebound replacement.
	dotServeGen   atomic.Int64
	dotServingGen atomic.Int64
	dohServeGen   atomic.Int64
	dohServingGen atomic.Int64
	// dotBindErr/dohBindErr are the last bind failures of the
	// TLS listeners (round 36), guarded by tlsMu like the
	// listener fields. A rebind/ensure bind failure used to
	// exist only in the node log: the heartbeat report said
	// a generic not-running (or, for the healthy sibling
	// transport, ready) with no reason, so a refused
	// 853/8443 could not be diagnosed from the panel.
	// Cleared on a successful bind and on close/disable.
	dotBindErr string
	dohBindErr string
	bindHost   string
	// extraBindHosts are additional plain-DNS addresses of the
	// SAME host (legacy secondary listener): a second public IP
	// assigned to this server, bound on UDP+TCP 53 internally
	// only — never delivered as Secondary DNS. DoT/DoH and the
	// SNI relay stay on bindHost; proxied answers still point
	// at the primary public IP.
	extraBindHosts []string
	extraServers   []*dns.Server
	extraConns     []net.PacketConn
	extraLns       []net.Listener
	extraMu        sync.Mutex
	extraServing   map[string]int
	port           int
	dotPort        int
	dohPort        int

	// dotCertSource is the DoT/DoH listeners' dedicated certificate (the
	// custom DoH/DoT domain). nil means both ride tlsConfig — the panel pair.
	dotCertSource CertSource

	// certHostname is the name the transport certificate must
	// cover (dot_domain, else the panel domain/IP; the node's
	// ACME/manual domain on a node). Empty = dates only.
	certHostname string

	// dohWanted/dotWanted are the admin's desired DoH/DoT state
	// (1.0.38: managed from the panel, synced to nodes). Default on;
	// turning one off closes only that TLS listener and frees its
	// port while plain DNS keeps serving.
	dohWanted bool
	dotWanted bool

	// running guards Start/Stop pairing: the node agent stops and restarts
	// the same Server when the central panel disables/enables it, and a
	// double Start would double-bind every port.
	running bool

	// tlsMu serializes the TLS-listener lifecycle: SetDOTCertSource and
	// RebindTLS are reachable from concurrent dashboard saves (and from the
	// daily renewal loop racing one), and an interleaved shutdown/start used
	// to race on dotServer/dohServer — a lost update could double-bind a port
	// or leave a listener down with the bind failure only logged. startDoT and
	// startHTTPS read dotCertSource, so they are called under it too.
	tlsMu sync.Mutex

	// probeMu guards the round-23 public transport probe.
	probeMu     sync.Mutex
	probe       TransportProbe
	probeCancel context.CancelFunc
	probeRunMu  sync.Mutex
	// ensureCancel stops the periodic listener self-heal loop
	// (round 31); probeRootCAs is a test seam for the local
	// NAT/hairpin probe leg (nil = system roots).
	ensureCancel context.CancelFunc
	probeRootCAs *x509.CertPool
	// probeGen (round 26) invalidates an in-flight probe result
	// when the listener lifecycle moves (Stop/Start, toggle,
	// rebind, hostname/cert change): a probe that started
	// against the old listener must not resurrect fresh ready
	// for the new one.
	probeGen atomic.Int64
}

func NewServer(
	h QueryHandler,
	tlsCfg *tls.Config,
	webMux http.Handler,
	bindHost string,
	port, dotPort, dohPort int,
) *Server {
	if port == 0 {
		port = 53
	}
	if dotPort == 0 {
		dotPort = 853
	}
	if dohPort == 0 {
		dohPort = 8443
	}
	// Round 21: a negative port disables that listener outright
	// (--disable-extra-ports); it must never bind 853/8443.
	dotWanted, dohWanted := dotPort > 0, dohPort > 0
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}

	return &Server{
		dohWanted: dohWanted,
		dotWanted: dotWanted,
		handler:   h,
		tlsConfig: tlsCfg,
		webMux:    webMux,
		bindHost:  bindHost,
		port:      port,
		dotPort:   dotPort,
		dohPort:   dohPort,
	}
}

func (s *Server) addr(port int) string {
	host := s.bindHost
	// Dual-stack on the unspecified wildcard: "0.0.0.0" binds IPv4 only, but a
	// host with AAAA records is reached (and ACME-validated, for the DoH port)
	// over IPv6. "::" accepts both families on every mainstream stack. An
	// operator who names an address keeps exactly what they named.
	if host == "" || host == "0.0.0.0" {
		host = "::"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func idle(d time.Duration) func() time.Duration {
	return func() time.Duration { return d }
}

// Start binds every listener up front so that a failure (privileged port, port
// already in use, bad bind host) is returned to the caller instead of being
// swallowed inside a goroutine. Plain DNS on :53 is mandatory and produces an
// error; the optional DoT/DoH listeners only warn.
func (s *Server) Start() error { return s.start(false) }

// StartStrict is Start for the node agent: every configured listener —
// plain DNS and, when a certificate is configured, DoT and DoH — must bind
// or nothing stays up and the bind error (address already in use, ...) is
// returned. A node that silently serves DNS without its DoT listener, or
// half a port set beside another instance on the same IP, is worse than a
// node that refuses to start and says why.
func (s *Server) StartStrict() error { return s.start(true) }

func (s *Server) start(strict bool) error {
	s.tlsMu.Lock()
	if s.running {
		s.tlsMu.Unlock()
		return fmt.Errorf("DNS server already running on %s", s.addr(s.port))
	}
	s.running = true
	s.tlsMu.Unlock()
	fail := func(err error) error {
		s.tlsMu.Lock()
		s.running = false
		s.tlsMu.Unlock()
		return err
	}
	udpAddr := s.addr(s.port)
	pc, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		return fail(fmt.Errorf("bind DNS UDP %s: %w", udpAddr, err))
	}
	s.udpConn = pc
	s.udpServer = &dns.Server{PacketConn: pc, Handler: s.handler}
	// Capture the server in a local for the closure (v2.1.0 B-05 remediation):
	// the goroutine read the shared field, and the TCP-bind failure path below
	// nils it — a race whose loser dereferenced nil and took the whole process
	// down during startup error handling. The local never changes, so the
	// goroutine is immune to whatever happens to the field afterwards.
	udpSrv := s.udpServer
	go func() {
		log.Printf("[DNS] Starting UDP listener on %s", udpAddr)
		if err := udpSrv.ActivateAndServe(); err != nil {
			log.Printf("[DNS] UDP server stopped: %v", err)
		}
	}()

	tcpAddr := s.addr(s.port)
	tcpLn, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		// The UDP goroutine holds its own reference, so shutting down through
		// the captured server is safe and the field is simply left pointing at
		// the (now shut-down) server instead of being nilled under it.
		_ = udpSrv.Shutdown()
		_ = pc.Close()
		return fail(fmt.Errorf("bind DNS TCP %s: %w", tcpAddr, err))
	}
	s.tcpLn = tcpLn
	s.tcpServer = &dns.Server{
		Listener:      netutil.LimitListener(tcpLn, maxTCPConns),
		Handler:       s.handler,
		IdleTimeout:   idle(tcpIdleTimeout),
		ReadTimeout:   streamReadTimeout,
		WriteTimeout:  streamWriteTimeout,
		MaxTCPQueries: -1,
	}
	tcpSrv := s.tcpServer
	go func() {
		log.Printf("[DNS] Starting TCP listener on %s (idle %s)", tcpAddr, tcpIdleTimeout)
		if err := tcpSrv.ActivateAndServe(); err != nil {
			log.Printf("[DNS] TCP server stopped: %v", err)
		}
	}()
	s.startExtraBindHosts()

	if strict {
		// DoT/DoH bind under tlsMu like RebindTLS does, so the fields they
		// set are never raced by a concurrent Stop reading them.
		s.tlsMu.Lock()
		dotErr := s.startDoT()
		httpsErr := s.startHTTPS()
		s.tlsMu.Unlock()
		if err := errors.Join(dotErr, httpsErr); err != nil {
			s.Stop()
			return fail(err)
		}
		s.startTransportProbeLoop()
		s.startTransportEnsureLoop()
		return nil
	}
	s.tlsMu.Lock()
	s.startDoT()
	s.startHTTPS()
	s.tlsMu.Unlock()
	s.startTransportProbeLoop()
	s.startTransportEnsureLoop()
	return nil
}

// SetExtraBindHosts records additional plain-DNS bind addresses
// of this same host (the secondary DNS address). Call before
// Start. Wildcards and duplicates of the primary bind are
// dropped: the secondary must be one specific other address.
func (s *Server) SetExtraBindHosts(hosts ...string) {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	seen := map[string]bool{s.bindHost: true, "": true, "0.0.0.0": true, "::": true}
	s.extraBindHosts = nil
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if seen[h] {
			continue
		}
		seen[h] = true
		s.extraBindHosts = append(s.extraBindHosts, h)
	}
}

// ExtraBindServing reports whether both UDP and TCP plain-DNS
// listeners are really bound and serving on host. This is an
// internal listener verdict only; the address is never
// delivered as Secondary DNS.
func (s *Server) ExtraBindServing(host string) bool {
	s.extraMu.Lock()
	defer s.extraMu.Unlock()
	return s.extraServing[strings.TrimSpace(host)] >= 2
}

func (s *Server) extraServeDone(host string) {
	s.extraMu.Lock()
	if s.extraServing[host] > 0 {
		s.extraServing[host]--
	}
	s.extraMu.Unlock()
}

// startExtraBindHosts binds UDP+TCP plain DNS on each extra
// address. Best-effort by design: a secondary listener address
// that is not assigned to this host yet must not take the
// primary DNS down with it — it is logged and left unserved.
func (s *Server) startExtraBindHosts() {
	s.tlsMu.Lock()
	hosts := append([]string(nil), s.extraBindHosts...)
	s.tlsMu.Unlock()
	for _, host := range hosts {
		addr := net.JoinHostPort(host, strconv.Itoa(s.port))
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			log.Printf("[DNS] Secondary listener address %s not serving (UDP bind failed): %v", addr, err)
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			_ = pc.Close()
			log.Printf("[DNS] Secondary listener address %s not serving (TCP bind failed): %v", addr, err)
			continue
		}
		udpSrv := &dns.Server{PacketConn: pc, Handler: s.handler}
		tcpSrv := &dns.Server{
			Listener:      netutil.LimitListener(ln, maxTCPConns),
			Handler:       s.handler,
			IdleTimeout:   idle(tcpIdleTimeout),
			ReadTimeout:   streamReadTimeout,
			WriteTimeout:  streamWriteTimeout,
			MaxTCPQueries: -1,
		}
		s.extraMu.Lock()
		if s.extraServing == nil {
			s.extraServing = map[string]int{}
		}
		s.extraServing[host] += 2
		s.extraMu.Unlock()
		s.extraServers = append(s.extraServers, udpSrv, tcpSrv)
		s.extraConns = append(s.extraConns, pc)
		s.extraLns = append(s.extraLns, ln)
		go func() {
			defer s.extraServeDone(host)
			log.Printf("[DNS] Starting secondary UDP listener on %s", addr)
			if err := udpSrv.ActivateAndServe(); err != nil {
				log.Printf("[DNS] Secondary UDP server %s stopped: %v", addr, err)
			}
		}()
		go func() {
			defer s.extraServeDone(host)
			log.Printf("[DNS] Starting secondary TCP listener on %s", addr)
			if err := tcpSrv.ActivateAndServe(); err != nil {
				log.Printf("[DNS] Secondary TCP server %s stopped: %v", addr, err)
			}
		}()
	}
}

// SetTransportHostname records the name the DoT/DoH certificate
// must cover. Call before Start, or with RebindTLS after a change.
func (s *Server) SetTransportHostname(host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	s.tlsMu.Lock()
	changed := s.certHostname != host
	s.certHostname = host
	running := s.running
	s.tlsMu.Unlock()
	if changed {
		// Round 28: the previous verdict proved the OLD
		// hostname; keeping it let the new name read ready
		// until the re-probe landed (and an in-flight probe of
		// the old name could still publish). Drop it first,
		// then re-probe.
		s.invalidateTransportProbe()
		if running {
			s.kickTransportProbe()
		}
	}
}

// transportCertLocked resolves the certificate the listeners would
// present right now: the dedicated source when wired, else the
// panel config's holder/static pair. Caller holds tlsMu.
func (s *Server) transportCertLocked() *tls.Certificate {
	if s.dotCertSource != nil {
		if cert, err := s.dotCertSource.GetCertificate(nil); err == nil && cert != nil {
			return cert
		}
		return nil
	}
	if s.tlsConfig == nil {
		return nil
	}
	if s.tlsConfig.GetCertificate != nil {
		if cert, err := s.tlsConfig.GetCertificate(nil); err == nil {
			return cert
		}
		return nil
	}
	if len(s.tlsConfig.Certificates) > 0 {
		return &s.tlsConfig.Certificates[0]
	}
	return nil
}

// transportCertStatusLocked: "valid" only when a certificate is
// present, in date, and covers certHostname. Self-signed is
// reported separately: the listener may bind (private-CA manual
// certs), but advertisement layers must not call it ready for
// Android/browsers. Caller holds tlsMu.
func (s *Server) transportCertStatusLocked() string {
	cert := s.transportCertLocked()
	if cert == nil || len(cert.Certificate) == 0 {
		return "missing"
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return "missing"
		}
		leaf = parsed
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return "not_yet_valid"
	}
	if now.After(leaf.NotAfter) {
		return "expired"
	}
	if s.certHostname != "" {
		if err := leaf.VerifyHostname(s.certHostname); err != nil {
			return "not_covering"
		}
	}
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return "self_signed"
	}
	return "valid"
}

// TransportCertStatus is the exported status for advertisement.
func (s *Server) TransportCertStatus() string {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	return s.transportCertStatusLocked()
}

// certBindableLocked: a listener binds only with an in-date,
// covering certificate. Missing/expired/non-covering defers the
// bind until a valid pair is published (EnsureTLSListeners),
// instead of occupying 853/8443 with a handshake every client
// rejects. Caller holds tlsMu.
func (s *Server) certBindableLocked() bool {
	switch s.transportCertStatusLocked() {
	case "valid", "self_signed":
		return true
	}
	return false
}

// EnsureTLSListeners starts any wanted DoT/DoH listener that is
// not yet bound, without touching ones already serving. This is
// the publish path for a first/renewed panel or IP certificate
// when dot_domain is empty: the holder swap alone cannot bind a
// listener that never started because no valid pair existed at
// boot, and a full rebind would drop live handshakes for nothing.
// closeDoTLocked closes the DoT listener synchronously.
// Caller holds tlsMu.
func (s *Server) closeDoTLocked() {
	s.dotBindErr = ""
	s.dotServingGen.Store(0)
	if s.dotLn != nil {
		_ = s.dotLn.Close()
		s.dotLn = nil
	}
	if s.dotServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		_ = s.dotServer.ShutdownContext(ctx)
		cancel()
		s.dotServer = nil
	}
}

func (s *Server) EnsureTLSListeners() error {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	if !s.running {
		return nil
	}
	// Round 27: reconcile calls this every 30s. Invalidating the
	// probe unconditionally made ready flap forever (heartbeat
	// snapshots landed between invalidation and the re-probe),
	// even though both listeners were healthy. Only a listener
	// that actually (re)starts invalidates its verdict.
	var errs []error
	restartedDoT, restartedDoH := false, false
	if s.dotWanted && s.dotPort > 0 && (s.dotServer == nil || !s.dotIsServing()) {
		s.closeDoTLocked() // dead serve loop: free our own socket first
		if err := s.startDoT(); err != nil {
			errs = append(errs, err)
		}
		// Round 31: only a listener that actually came back
		// invalidates its verdict. A cert-deferred start
		// (startDoT no-op) used to invalidate + kick a probe
		// on every 30s ensure tick forever.
		restartedDoT = s.dotServer != nil && s.dotIsServing()
	}
	if s.dohWanted && s.dohPort > 0 && (s.dohServer == nil || !s.dohIsServing()) {
		s.closeDoHLocked()
		if err := s.startHTTPS(); err != nil {
			errs = append(errs, err)
		}
		restartedDoH = s.dohServer != nil && s.dohIsServing()
	}
	if restartedDoT || restartedDoH {
		// Only the restarted transport loses its verdict; the
		// healthy one's ready must not flap (round 27 audit).
		if restartedDoT {
			s.invalidateOneTransportProbe(false)
		}
		if restartedDoH {
			s.invalidateOneTransportProbe(true)
		}
		s.kickTransportProbe()
	}
	return errors.Join(errs...)
}

// startDoT brings up the optional DNS-over-TLS listener. At boot a failure
// here is a warning, not an error — the resolver still answers on 53 — so
// Start discards the return; RebindTLS propagates it, because a rebind that
// leaves the listener down must not read as success.
func (s *Server) startDoT() error {
	if s.tlsConfig == nil || !s.dotWanted || s.dotPort <= 0 {
		return nil
	}
	if !s.certBindableLocked() {
		log.Printf("[DNS] DoT listener deferred: no valid certificate for %q yet (status %s)", s.certHostname, s.transportCertStatusLocked())
		return nil
	}
	dotAddr := s.addr(s.dotPort)

	// Its own copy of the TLS config, and this is not tidiness. http.Server
	// appends "h2" and "http/1.1" to the NextProtos of whatever config it is
	// handed, in place, when ServeTLS starts. While both listeners shared one
	// config that mutation reached this one too, so DoT advertised HTTP/2 — and
	// Go's TLS stack aborts a handshake when the client offers ALPN and nothing
	// matches. A standards-compliant DoT client asking for "dot" was refused
	// outright, and only after the HTTPS dashboard came up, which is the kind of
	// failure that gets blamed on the client.
	dotCfg := s.tlsConfig.Clone()
	dotCfg.NextProtos = []string{alpnDoT}
	applyDOTCertSource(dotCfg, s.dotCertSource)

	dotLn, err := tls.Listen("tcp", dotAddr, dotCfg)
	if err != nil {
		s.dotBindErr = fmt.Sprintf("DoT listener could not bind %s: %v (این پورت از بیرون وصل نمی‌شود؛ پورت را روی سرور آزاد کنید یا سرویس دیگری که آن را گرفته متوقف کنید)", dotAddr, err)
		log.Printf("[DNS] Warning: could not bind DoT on %s: %v", dotAddr, err)
		return fmt.Errorf("bind DoT %s: %w", dotAddr, err)
	}
	s.dotBindErr = ""
	s.dotLn = dotLn
	s.dotServer = &dns.Server{
		Listener:      netutil.LimitListener(dotLn, maxDoTConns),
		Net:           "tcp-tls",
		TLSConfig:     dotCfg,
		Handler:       s.handler.ServeWithProto("DoT"),
		IdleTimeout:   idle(dotIdleTimeout),
		ReadTimeout:   streamReadTimeout,
		WriteTimeout:  streamWriteTimeout,
		MaxTCPQueries: -1,
	}
	dotSrv := s.dotServer
	gen := s.dotServeGen.Add(1)
	s.dotServingGen.Store(gen)
	go func() {
		defer s.dotServingGen.CompareAndSwap(gen, 0)
		log.Printf("[DNS] Starting DoT (DNS-over-TLS) on %s (idle %s, max %d conns)", dotAddr, dotIdleTimeout, maxDoTConns)
		if err := dotSrv.ActivateAndServe(); err != nil {
			log.Printf("[DNS] DoT listener stopped: %v", err)
		}
	}()
	return nil
}

// applyDOTCertSource points a cloned listener config at the dedicated DoH/DoT
// certificate source. Clone copies the function value, not the certificate,
// so the live listener resolves the pair at handshake time — a Swap on the
// holder reaches every already-serving listener with no rebind.
func applyDOTCertSource(cfg *tls.Config, src CertSource) {
	if src == nil {
		return
	}
	cfg.GetCertificate = src.GetCertificate
	cfg.Certificates = nil
}

// SetDOTCertSource wires the dedicated DoH/DoT certificate source. Call
// before Start; to change it on a running server, rebind with RebindTLS.
// Passing nil detaches a dedicated source so the listeners fall back to the
// panel certificate — the clear-the-dot-domain gesture depends on that.
func (s *Server) SetDOTCertSource(src CertSource) {
	s.tlsMu.Lock()
	s.dotCertSource = src
	s.tlsMu.Unlock()
}

// RebindTLS restarts the DoT and DoH listeners so a changed dotCertSource
// (set <-> nil) reaches them. Port 53 and every relay are untouched. Needed
// only for the mode flip: renewals of the same name hot-swap through the
// source's closure and never rebind.
//
// The returned error covers the listeners that could not come back up — a
// bind failure is logged by the starter but must not read as success to the
// caller, which has just told the operator "the listeners now serve X".
func (s *Server) RebindTLS() error {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	if !s.running {
		// Default node disabled: a certificate save must not bind
		// 853/8443 behind the operator's back. The new source is
		// stored and applies when the engine starts again.
		return nil
	}
	s.invalidateTransportProbe()
	s.closeDoTLocked()
	s.closeDoHLocked()
	var errs []error
	if err := s.startDoT(); err != nil {
		errs = append(errs, err)
	}
	if err := s.startHTTPS(); err != nil {
		errs = append(errs, err)
	}
	s.kickTransportProbe()
	return errors.Join(errs...)
}

// startHTTPS brings up the TLS dashboard, which is also where the DoH endpoint
// lives. Optional in the same way DoT is; the error return follows the same
// rule as startDoT's — Start discards it, RebindTLS propagates it.
func (s *Server) startHTTPS() error {
	if s.tlsConfig == nil || s.webMux == nil || !s.dohWanted || s.dohPort <= 0 {
		return nil
	}
	if !s.certBindableLocked() {
		log.Printf("[DNS] DoH listener deferred: no valid certificate for %q yet (status %s)", s.certHostname, s.transportCertStatusLocked())
		return nil
	}
	dohAddr := s.addr(s.dohPort)

	dohLn, err := net.Listen("tcp", dohAddr)
	if err != nil {
		s.dohBindErr = fmt.Sprintf("DoH listener could not bind %s: %v (این پورت از بیرون وصل نمی‌شود؛ پورت را روی سرور آزاد کنید یا سرویس دیگری که آن را گرفته متوقف کنید)", dohAddr, err)
		log.Printf("[DNS] Warning: could not bind HTTPS/DoH on %s: %v", dohAddr, err)
		return fmt.Errorf("bind HTTPS/DoH %s: %w", dohAddr, err)
	}
	s.dohBindErr = ""

	dohCfg := s.tlsConfig.Clone()
	dohCfg.NextProtos = []string{"h2", "http/1.1"}
	applyDOTCertSource(dohCfg, s.dotCertSource)

	s.dohServer = &http.Server{
		Handler:           s.webMux,
		TLSConfig:         dohCfg,
		ReadHeaderTimeout: httpsHeaderTimeout,
		// WriteTimeout must stay 0 here for the same reason it does on the
		// plaintext server: the SSE query stream holds a response open for as
		// long as the dashboard is watching, and a write deadline would sever it
		// every minute.
		WriteTimeout: 0,
		IdleTimeout:  httpsIdleTimeout,
	}
	s.dohLn = dohLn
	dohSrv := s.dohServer
	gen := s.dohServeGen.Add(1)
	s.dohServingGen.Store(gen)
	go func() {
		defer s.dohServingGen.CompareAndSwap(gen, 0)
		log.Printf("[DNS] Starting DoH & public portal on https://%s/dns-query", dohAddr)
		if err := dohSrv.ServeTLS(netutil.LimitListener(dohLn, maxHTTPSConns), "", ""); err != nil && err != http.ErrServerClosed {
			log.Printf("[DNS] HTTPS/DoH TLS server stopped: %v", err)
		}
	}()
	return nil
}

// closeDoHLocked closes the DoH listener synchronously: http.Server
// .Close alone races the ServeTLS goroutine registering the
// listener, which could leave the port bound after a disable.
// Caller holds tlsMu.
func (s *Server) closeDoHLocked() {
	s.dohBindErr = ""
	s.dohServingGen.Store(0)
	if s.dohLn != nil {
		_ = s.dohLn.Close()
		s.dohLn = nil
	}
	if s.dohServer != nil {
		_ = s.dohServer.Close()
		s.dohServer = nil
	}
}

// Running reports whether the plain-DNS listeners are up.
func (s *Server) Running() bool {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	return s.running
}

func (s *Server) dotIsServing() bool {
	gen := s.dotServingGen.Load()
	return gen != 0 && gen == s.dotServeGen.Load()
}

func (s *Server) dohIsServing() bool {
	gen := s.dohServingGen.Load()
	return gen != 0 && gen == s.dohServeGen.Load()
}

// TransportsState reports (dohRunning, dotRunning, available):
// available means a valid (in-date, covering, CA-signed)
// certificate is present; running means the listener is bound
// AND that certificate is still valid — an expired or
// non-covering pair is never reported ready, even if the socket
// is still open waiting for a renewal hot-swap.
func (s *Server) TransportsState() (bool, bool, bool) {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	valid := s.transportCertStatusLocked() == "valid"
	// Round 23: bound+serving is not ready. A fresh public
	// hostname probe must prove customers can really connect;
	// a firewall-refused 853/8443 used to report ready.
	available := valid && s.certHostname != "" && (s.dohWanted || s.dotWanted)
	return s.dohServer != nil && s.dohIsServing() && available && s.probeFreshOK(true),
		s.dotServer != nil && s.dotIsServing() && available && s.probeFreshOK(false), available
}

// TransportPorts reports the configured DoT/DoH ports as the
// listeners really carry them (round 35): a negative port is a
// disabled transport, never the standard port a panel would
// otherwise guess for an ACME-only node with no tls block.
func (s *Server) TransportPorts() (dotPort, dohPort int) {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	return s.dotPort, s.dohPort
}

// TransportBindError reports the last DoT/DoH bind failure
// (round 36), empty when both wanted listeners bound. The
// node heartbeat carries it so the panel names the real
// reason a transport refuses connections instead of a
// generic not-running beside a ready sibling.
func (s *Server) TransportBindError() string {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	var parts []string
	if s.dotWanted && s.dotBindErr != "" {
		parts = append(parts, s.dotBindErr)
	}
	if s.dohWanted && s.dohBindErr != "" {
		parts = append(parts, s.dohBindErr)
	}
	return strings.Join(parts, "; ")
}

// SetTLSConfig installs (or replaces) the DoT/DoH certificate and
// rebinds the wanted TLS listeners. Used by the node agent after a
// panel-requested ACME issuance lands a fresh pair. A nil webMux
// keeps the existing DoH handler.
func (s *Server) SetTLSConfig(cfg *tls.Config, webMux http.Handler) error {
	s.tlsMu.Lock()
	s.tlsConfig = cfg
	if webMux != nil {
		s.webMux = webMux
	}
	running := s.running
	s.tlsMu.Unlock()
	if !running {
		return nil
	}
	return s.RebindTLS()
}

// SetDoHEnabled / SetDoTEnabled apply the admin's desired transport
// state live: disabling closes that listener and frees its port;
// enabling binds it again and returns the bind error (port busy)
// instead of pretending. When the server is stopped the desire is
// recorded and applied on the next Start.
func (s *Server) SetDoHEnabled(want bool) error { return s.setTransport(true, want) }
func (s *Server) SetDoTEnabled(want bool) error { return s.setTransport(false, want) }

func (s *Server) setTransport(doh bool, want bool) error {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	// Round 31: transports_disabled (negative port at
	// construction) wins over any later enable directive —
	// the listener must never bind 853/8443.
	if want && ((doh && s.dohPort <= 0) || (!doh && s.dotPort <= 0)) {
		want = false
	}
	changed := false
	if doh {
		changed = s.dohWanted != want
		s.dohWanted = want
	} else {
		changed = s.dotWanted != want
		s.dotWanted = want
	}
	if !s.running {
		return nil
	}
	// Round 26: applyTransports re-asserts the desired state on
	// every heartbeat; only a real transition (or a dead serve
	// loop being restarted below) invalidates the probe.
	restarting := want && ((doh && (s.dohServer == nil || !s.dohIsServing())) ||
		(!doh && (s.dotServer == nil || !s.dotIsServing())))
	if changed || restarting {
		s.invalidateOneTransportProbe(doh)
		defer s.kickTransportProbe()
	}
	if doh {
		if !want {
			s.closeDoHLocked()
			return nil
		}
		if s.dohServer != nil && s.dohIsServing() {
			return nil
		}
		s.closeDoHLocked()
		return s.startHTTPS()
	}
	if !want {
		s.closeDoTLocked()
		return nil
	}
	if s.dotServer != nil && s.dotIsServing() {
		return nil
	}
	s.closeDoTLocked()
	return s.startDoT()
}

// Stop closes every listener. The same Server may be Started again
// afterwards (the node agent's disable/enable cycle); fields are cleared
// so a restart binds fresh sockets instead of reusing shut-down ones.
func (s *Server) Stop() {
	s.stopTransportProbeLoop()
	s.stopTransportEnsureLoop()
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()

	for _, srv := range append([]*dns.Server{s.udpServer, s.tcpServer}, s.extraServers...) {
		if srv != nil {
			_ = srv.ShutdownContext(ctx)
		}
	}
	// ShutdownContext alone races the serve goroutines releasing
	// the sockets; close the raw listeners so the ports are free
	// the moment Stop returns.
	if s.udpConn != nil {
		_ = s.udpConn.Close()
		s.udpConn = nil
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
		s.tcpLn = nil
	}
	for _, pc := range s.extraConns {
		_ = pc.Close()
	}
	for _, ln := range s.extraLns {
		_ = ln.Close()
	}
	s.extraServers, s.extraConns, s.extraLns = nil, nil, nil
	s.extraMu.Lock()
	s.extraServing = nil
	s.extraMu.Unlock()
	s.udpServer, s.tcpServer = nil, nil
	// The TLS listeners' fields are mutated under tlsMu (RebindTLS); shutdown
	// reads them under the same lock so a concurrent rebind cannot leave a
	// freshly rebound listener that nothing ever closes.
	s.tlsMu.Lock()
	dotServer, dohServer := s.dotServer, s.dohServer
	s.dotServer, s.dohServer = nil, nil
	s.dotBindErr, s.dohBindErr = "", ""
	s.dotServingGen.Store(0)
	s.dohServingGen.Store(0)
	if s.dotLn != nil {
		_ = s.dotLn.Close()
		s.dotLn = nil
	}
	if s.dohLn != nil {
		_ = s.dohLn.Close()
		s.dohLn = nil
	}
	s.running = false
	s.tlsMu.Unlock()
	if dotServer != nil {
		_ = dotServer.ShutdownContext(ctx)
	}
	if dohServer != nil {
		// Shutdown drains in-flight requests, which the SSE stream never
		// finishes, so the deadline is expected to fire; Close then severs what
		// is left instead of leaving it to the process exit.
		if err := dohServer.Shutdown(ctx); err != nil {
			_ = dohServer.Close()
		}
	}
}

// transportEnsureInterval is the listener self-heal cadence
// (round 31). A var-shaped atomicDuration so tests can shrink
// it, like transportProbeLegTimeout.
var transportEnsureInterval = atomicDuration{ns: int64(30 * time.Second)}

// startTransportEnsureLoop is the periodic EnsureTLSListeners
// tick. The node agent already reconciles every 30s, but the
// panel server's internal node had NO periodic ensure: a DoT/
// DoH listener that died (or never bound at boot because the
// certificate landed later without a publish) stayed down
// until a settings save or restart, while plain DNS kept
// serving and ready stayed off. The loop lives with the DNS
// server itself so every embedding (panel internal node,
// node agent) self-heals; Ensure is a no-op for healthy
// listeners and only a real restart invalidates a verdict.
func (s *Server) startTransportEnsureLoop() {
	s.probeMu.Lock()
	if s.ensureCancel != nil {
		s.probeMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ensureCancel = cancel
	s.probeMu.Unlock()
	go func() {
		for {
			interval := transportEnsureInterval.get()
			if interval <= 0 {
				interval = 30 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if err := s.EnsureTLSListeners(); err != nil {
				log.Printf("[DNS] DoT/DoH listener self-heal failed: %v", err)
			}
		}
	}()
}

func (s *Server) stopTransportEnsureLoop() {
	s.probeMu.Lock()
	cancel := s.ensureCancel
	s.ensureCancel = nil
	s.probeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}
