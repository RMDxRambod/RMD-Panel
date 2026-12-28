package web

import (
	"context"
	"sync"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 25: a node probing its own public hostname can hairpin
// locally and bypass a provider firewall / wrong NAT, reporting
// ready while customers get refused or a plaintext service. The
// panel therefore probes DoT/DoH from outside after heartbeats;
// ready requires this fresh external success too.
var externalProbeMu sync.Mutex
var externalProbeInFlight = map[string]bool{}

// probeFreshAt is the two-sided freshness window (round 26): a
// node clock running ahead must not keep a stale probe "fresh"
// for the size of the skew.
func probeFreshAt(checkedAt, now int64) bool {
	return checkedAt > now-180 && checkedAt <= now+300
}

func externalProbeFresh(g *database.Gateway, now int64) bool {
	return g != nil && g.ExternalProbeCheckedAt > now-180 && g.ExternalProbeCheckedAt <= now+300
}

// externalProbePorts resolves the ports to probe externally:
// only the ACTIVE (enabled) transport is probed (round 28) — a
// disabled transport gets port 0, which ProbeTransportsExternal
// skips, so it can neither waste the budget nor store a verdict
// (ok/inconclusive) for a listener the admin turned off.
func externalProbePorts(g *database.Gateway) (dotPort, dohPort int) {
	if boolOrDefault(g.DoTEnabled, true) {
		dotPort = g.DoTPort
		if dotPort < 1 || dotPort > 65535 {
			dotPort = 853
		}
	}
	if boolOrDefault(g.DoHEnabled, true) {
		dohPort = g.DoHPort
		if dohPort < 1 || dohPort > 65535 {
			dohPort = 8443
		}
	}
	return dotPort, dohPort
}

func (ws *WebServer) maybeExternalTransportProbe(g *database.Gateway) {
	if ws == nil || ws.db == nil || g == nil || isInternalGateway(g) {
		return
	}
	host := ws.gatewayDotHostname(g)
	now := time.Now().Unix()
	if host == "" || g.CertNotAfter <= now || (!boolOrDefault(g.DoTEnabled, true) && !boolOrDefault(g.DoHEnabled, true)) { // round 26: desired, not running (running needs the probe: deadlock)
		return
	}
	if g.ExternalProbeCheckedAt > now-60 {
		return
	}
	externalProbeMu.Lock()
	if externalProbeInFlight[g.ID] {
		externalProbeMu.Unlock()
		return
	}
	externalProbeInFlight[g.ID] = true
	externalProbeMu.Unlock()
	// Round 28: probe only the active transport(s).
	dotPort, dohPort := externalProbePorts(g)
	go func(id, host string, dotPort, dohPort int) {
		defer func() {
			externalProbeMu.Lock()
			delete(externalProbeInFlight, id)
			externalProbeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		probe := coredns.ProbeTransportsExternal(ctx, host, dotPort, dohPort)
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		cur, err := ws.db.GetGateway(id)
		if err != nil || cur == nil || ws.gatewayDotHostname(cur) != host {
			return
		}
		// Round 26: a verdict from before a port/enable/cert
		// change is stale; do not resurrect ready with it.
		// externalProbePorts encodes enable+port together, so
		// comparing its output covers both (round 28).
		curDoT, curDoH := externalProbePorts(cur)
		if curDoH != dohPort || curDoT != dotPort ||
			cur.CertNotAfter != g.CertNotAfter {
			return
		}
		cur.ExternalDoTProbeOK = probe.DoTOK
		cur.ExternalDoHProbeOK = probe.DoHOK
		cur.ExternalDoTInconclusive = probe.DoTInconclusive
		cur.ExternalDoHInconclusive = probe.DoHInconclusive
		cur.ExternalProbeCheckedAt = probe.CheckedAt
		cur.ExternalProbeError = capNodeString(probe.Error, nodeReportErrorCap)
		_ = ws.db.SaveGateway(*cur)
	}(g.ID, host, dotPort, dohPort)
}
