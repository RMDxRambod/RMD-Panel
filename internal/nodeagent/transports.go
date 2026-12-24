package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

// loadACMETransportCert returns the stored ACME pair if present.
func (a *Agent) loadACMETransportCert() (*tls.Config, int64) {
	crt, key := a.acmeCertPaths()
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		return nil, 0
	}
	var notAfter int64
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			notAfter = leaf.NotAfter.Unix()
		}
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, notAfter
}

// applyTransportsLocked applies the panel's DoH/DoT desired state.
// The TLS listeners are shared by every panel on this gateway, so a
// multi-panel gateway refuses per-panel transport control instead
// of letting one panel silently switch another panel's transports.
func (a *Agent) applyTransportsLocked(t *RemoteTransports) {
	if t == nil {
		return
	}
	if a.multiPanel() {
		a.transportsErr = "این نود به چند پنل وصل است؛ DoH/DoT مشترک است و از یک پنل مدیریت نمی‌شود"
		return
	}
	if a.dnsServer != nil {
		var errs []string
		if t.DoHEnabled != nil {
			if err := a.dnsServer.SetDoHEnabled(*t.DoHEnabled); err != nil {
				errs = append(errs, fmt.Sprintf("DoH: %v", err))
			}
		}
		if t.DoTEnabled != nil {
			if err := a.dnsServer.SetDoTEnabled(*t.DoTEnabled); err != nil {
				errs = append(errs, fmt.Sprintf("DoT: %v", err))
			}
		}
		a.transportsErr = strings.Join(errs, "; ")
	}
	// ACME: a new seq is an explicit issuance request; a known
	// domain with a certificate expiring inside 30 days renews
	// automatically (once per apply, single-flighted by acmeMu).
	domain := strings.ToLower(strings.TrimSpace(t.ACMEDomain))
	if domain == "" {
		return
	}
	renewDue := a.certNotAfter > 0 && a.certNotAfter-time.Now().Unix() < 30*24*3600
	if t.ACMESeq > a.acmeSeqApplied || renewDue {
		a.acmeSeqApplied = t.ACMESeq
		go a.issueACME(domain, strings.TrimSpace(t.ACMEEmail))
	}
}

func (a *Agent) issueACME(domain, email string) {
	a.acmeMu.Lock()
	defer a.acmeMu.Unlock()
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
	crt, key := a.acmeCertPaths()
	if err := os.WriteFile(crt, certPEM, 0o644); err != nil {
		a.setACMEError(err)
		return
	}
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		a.setACMEError(err)
		return
	}
	cfg, notAfter := a.loadACMETransportCert()
	if cfg == nil {
		a.setACMEError(fmt.Errorf("issued pair did not load"))
		return
	}
	a.mu.Lock()
	a.certNotAfter = notAfter
	a.acmeStatus = "issued:" + domain
	dnsServer := a.dnsServer
	a.mu.Unlock()
	if dnsServer != nil {
		if err := dnsServer.SetTLSConfig(cfg, &dohHandler{gateway: a.gateway}); err != nil {
			log.Printf("[Node] ACME pair installed but TLS rebind failed: %v", err)
		}
	}
	log.Printf("[Node] ACME certificate issued for %s (DoH/DoT)", domain)
}

func (a *Agent) setACMEError(err error) {
	a.mu.Lock()
	a.acmeStatus = "error:" + err.Error()
	a.mu.Unlock()
}

func (a *Agent) issueACMEReal(domain, email string) ([]byte, []byte, error) {
	accountPath := filepath.Join(a.cfg.DataDir, "acme-account.key")
	accountKey, _ := os.ReadFile(accountPath)
	mgr := acme.NewManager("", email, filepath.Join(a.cfg.DataDir, "acme"), accountKey)
	if a.proxyServer != nil {
		// HTTP-01 is answered from this node's own port 80.
		a.proxyServer.SetChallengeResponder(mgr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := mgr.Issue(ctx, domain, "node-doh-dot")
	if err != nil {
		return nil, nil, err
	}
	if len(mgr.AccountKeyPEM) > 0 {
		_ = os.WriteFile(accountPath, mgr.AccountKeyPEM, 0o600)
	}
	return res.CertPEM, res.KeyPEM, nil
}

// transportReportLocked snapshots the real listener state.
func (a *Agent) transportReportLocked() TransportReport {
	rep := TransportReport{Error: a.transportsErr, CertExpiry: a.certNotAfter, ACMEStatus: a.acmeStatus}
	if a.dnsServer != nil {
		rep.DoHRunning, rep.DoTRunning, rep.Available = a.dnsServer.TransportsState()
	}
	return rep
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
