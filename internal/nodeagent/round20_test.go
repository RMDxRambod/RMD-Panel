package nodeagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Round 20 bug 1: the server config hash is recorded only after
// a successful apply, so a failed snapshot is re-sent.
func TestRound20ConfigHashOnlyAfterSuccessfulApply(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "gw-credential",
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	central.joinResp["config"] = gatewayConfigV1()
	if err := agent.joinIfNeeded(context.Background(), "join-code-xyz"); err != nil {
		t.Fatal(err)
	}
	invalid := gatewayConfigV1()
	invalid.ConfigVersion = 3
	invalid.Tenants = append(invalid.Tenants, invalid.Tenants[0])
	raw, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	var invalidMap map[string]any
	if err := json.Unmarshal(raw, &invalidMap); err != nil {
		t.Fatal(err)
	}
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "ok", "enabled": true, "config": invalidMap,
		"config_hash": "hash-of-broken-snapshot",
	})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err == nil {
		t.Fatal("invalid config heartbeat returned no error")
	}
	agent.mu.Lock()
	hash := agent.primary().serverConfigHash
	agent.mu.Unlock()
	if hash == "hash-of-broken-snapshot" {
		t.Fatal("hash recorded after failed apply; snapshot would never re-send")
	}
	// A successful apply records the hash.
	valid := gatewayConfigV1()
	valid.ConfigVersion = 4
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "ok", "enabled": true, "config": valid,
		"config_hash": "hash-of-good-snapshot",
	})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	hash = agent.primary().serverConfigHash
	agent.mu.Unlock()
	if hash != "hash-of-good-snapshot" {
		t.Fatalf("hash after successful apply = %q", hash)
	}
	central.mu.Lock()
	lastReq := central.hbReqs[len(central.hbReqs)-1]
	central.mu.Unlock()
	if lastReq.ConfigHash == "hash-of-broken-snapshot" {
		t.Fatal("heartbeat echoed the broken snapshot hash")
	}
}

// Round 20 multi-panel DoH/DoT ownership: issuance proceeds on a
// multi-panel gateway (the old dead-end refusal kept the Turkey
// node's certificate pending forever), one shared hostname is
// reported to every panel, a different hostname from a non-owner
// is refused actionably with nothing overwritten, the same
// hostname is accepted, and only the owner may change it.
func TestRound20MultiPanelTransportsOwnership(t *testing.T) {
	cfg, _ := multiPanelLabConfig(t, "https://alpha.example.com", "https://beta.example.com")
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	var issues atomic.Int64
	agent.acmeIssue = func(domain, email string) ([]byte, []byte, error) {
		issues.Add(1)
		certPEM, keyPEM := testPair1038For(t, domain)
		return certPEM, keyPEM, nil
	}
	alpha := agent.connectionByName("alpha")
	beta := agent.connectionByName("beta")
	if alpha == nil || beta == nil {
		t.Fatal("connections missing")
	}
	waitIssued := func(domain string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			agent.mu.Lock()
			status := agent.acmeStatus
			agent.mu.Unlock()
			if status == "issued:"+domain {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		agent.mu.Lock()
		defer agent.mu.Unlock()
		t.Fatalf("issuance for %s did not finish, status=%q", domain, agent.acmeStatus)
	}
	apply := func(conn *panelConnection, tr *RemoteTransports) {
		agent.mu.Lock()
		agent.applyTransportsForLocked(conn, tr)
		agent.mu.Unlock()
	}

	// Alpha claims the shared hostname: issuance RUNS.
	apply(alpha, &RemoteTransports{ACMEDomain: "dot.example.com", ACMESeq: 1})
	waitIssued("dot.example.com")
	if got := issues.Load(); got != 1 {
		t.Fatalf("issues = %d, want 1", got)
	}
	agent.mu.Lock()
	repA := agent.transportReportForLocked(alpha)
	repB := agent.transportReportForLocked(beta)
	owner := agent.transportDomainOwner
	agent.mu.Unlock()
	if owner != "alpha" {
		t.Fatalf("owner = %q", owner)
	}
	if repA.Hostname != "dot.example.com" || repB.Hostname != "dot.example.com" ||
		!repA.Shared || !repB.Shared || repA.CertExpiry == 0 || repB.CertExpiry != repA.CertExpiry {
		t.Fatalf("reports alpha=%+v beta=%+v", repA, repB)
	}

	// Beta asks for a different hostname: refused with the real
	// path, nothing overwritten, no issuance.
	apply(beta, &RemoteTransports{ACMEDomain: "other.example.com", ACMESeq: 1})
	agent.mu.Lock()
	betaErr, domain := beta.transportsErr, agent.acmeDomain
	agent.mu.Unlock()
	if domain != "dot.example.com" || issues.Load() != 1 {
		t.Fatalf("non-owner overwrote hostname: domain=%q issues=%d", domain, issues.Load())
	}
	if !strings.Contains(betaErr, "dot.example.com") ||
		!strings.Contains(betaErr, "همان hostname را ثبت کنید") ||
		strings.Contains(betaErr, "مدیریت نمی‌شود") {
		t.Fatalf("conflict message not actionable: %q", betaErr)
	}

	// Beta registers the SAME shared hostname: accepted, error
	// clears, no duplicate issuance for a covered name.
	apply(beta, &RemoteTransports{ACMEDomain: "dot.example.com", ACMESeq: 1})
	agent.mu.Lock()
	betaErr = beta.transportsErr
	agent.mu.Unlock()
	if betaErr != "" {
		t.Fatalf("same-hostname registration kept error %q", betaErr)
	}
	if got := issues.Load(); got != 1 {
		t.Fatalf("same-hostname adoption re-issued: issues = %d", got)
	}

	// Beta switching DoT off records only beta's want; alpha's
	// default-on keeps the union on (listener logic reads wants).
	off := false
	apply(beta, &RemoteTransports{DoTEnabled: &off})
	agent.mu.Lock()
	betaWant, alphaWant := beta.dotWant, alpha.dotWant
	agent.mu.Unlock()
	if betaWant == nil || *betaWant || (alphaWant != nil && !*alphaWant) {
		t.Fatalf("wants alpha=%v beta=%v", alphaWant, betaWant)
	}

	// Owner may change the hostname; issuance follows.
	apply(alpha, &RemoteTransports{ACMEDomain: "new.example.com", ACMESeq: 2})
	waitIssued("new.example.com")
	agent.mu.Lock()
	repB = agent.transportReportForLocked(beta)
	agent.mu.Unlock()
	if repB.Hostname != "new.example.com" {
		t.Fatalf("beta report hostname = %q after owner change", repB.Hostname)
	}
	agent.acmeMu.Lock()
	agent.acmeMu.Unlock()
}

// Round 20 bug 9: an expired stored pair still reports its real
// notAfter (never 0), and the listeners stay deferred.
func TestRound20ExpiredCertExpiryPreserved(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(-24 * time.Hour).Truncate(time.Second)
	certPEM, keyPEM := round16Pair(t, notAfter.Add(-48*time.Hour), notAfter)
	crt, key := agent.acmeCertPaths()
	if err := os.WriteFile(crt, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	agent.acmeDomain = "dns.example.com"
	tlsCfg, got := agent.loadACMETransportCert()
	if tlsCfg != nil {
		t.Fatal("expired pair produced a TLS config")
	}
	if got != notAfter.Unix() {
		t.Fatalf("notAfter = %d, want %d", got, notAfter.Unix())
	}
	// Torn key: expiry still readable from the cert file alone.
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, got := agent.loadACMETransportCert(); got != notAfter.Unix() {
		t.Fatalf("torn-key notAfter = %d, want %d", got, notAfter.Unix())
	}
}

// Round 20 heartbeat timeout: the management transport must not
// reuse a pooled connection across the 30s heartbeat gap.
func TestRound20CentralTransportNoStaleKeepAlive(t *testing.T) {
	tr := centralTransport(nil)
	if !tr.DisableKeepAlives {
		t.Fatal("keep-alives enabled: stale pooled conn can hang heartbeat")
	}
	if tr.ResponseHeaderTimeout <= 0 || tr.ResponseHeaderTimeout >= 20*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v", tr.ResponseHeaderTimeout)
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.DialContext == nil {
		t.Fatal("dial/TLS phase unbounded")
	}
	c := newCentralClient("https://panel.example.com")
	if c.http.Transport == nil {
		t.Fatal("central client has no transport")
	}
}
