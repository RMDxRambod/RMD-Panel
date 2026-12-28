package web

import (
	"context"
	"log"
	"net"
	"strings"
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

// probeFreshWindow is how long a probe verdict stays fresh
// (round 29: 180 -> 420s; with the 60s probe cadence and the
// two-failure hysteresis a 180s window flapped ready on one
// slow or lost probe cycle).
const probeFreshWindow = 420

// probeFreshAt is the two-sided freshness window (round 26): a
// node clock running ahead must not keep a stale probe "fresh"
// for the size of the skew.
func probeFreshAt(checkedAt, now int64) bool {
	return checkedAt > now-probeFreshWindow && checkedAt <= now+300
}

func externalProbeFresh(g *database.Gateway, now int64) bool {
	return g != nil && probeFreshAt(g.ExternalProbeCheckedAt, now)
}

// externalProbeThrottled reports whether the last external
// probe is recent enough to skip a new one. Round 29: a
// CheckedAt far in the future (> now+300) is invalid, not
// "fresh forever" — it must not throttle reprobing until the
// wall clock catches up with a corrupt/skewed stamp.
func externalProbeThrottled(checkedAt, now int64) bool {
	return checkedAt > now-60 && checkedAt <= now+300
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

// externalProbeHostRegistered is the round-29 SSRF guard on the
// probe target name: the panel only ever probes the hostname
// registered for THIS gateway (its ACME domain or the shared
// transport hostname the node reported) — never a name that
// merely arrived in some other field.
func externalProbeHostRegistered(g *database.Gateway, host string) bool {
	if g == nil || host == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, registered := range []string{g.ACMEDomain, g.TransportHostname} {
		if name, err := normalizeResellerSubDomain(registered); err == nil && name != "" && name == host {
			return true
		}
	}
	return false
}

// applyExternalProbeVerdict folds one external probe run into
// the stored gateway verdict with round-29 hysteresis, per
// probed transport (port > 0):
//   - success or inconclusive: verdict stored, streak reset;
//   - conclusive NETWORK failure against a previously
//     positive verdict: failures 1-2 keep the verdict, the
//     3rd drops it;
//   - hard failure (resolve/TLS/certificate/HTTP/DNS, or a
//     refused sensitive port): drops immediately.
//
// An unprobed (disabled) transport is left untouched here;
// toggling a transport clears every verdict field instead
// (clearGatewayProbeVerdicts).
func applyExternalProbeVerdict(cur *database.Gateway, probe coredns.TransportProbe, dotPort, dohPort int) {
	merge := func(prevOK, prevInconclusive bool, prevStreak int,
		ok, inconclusive, networkFailure bool) (bool, bool, int) {
		switch {
		case ok || inconclusive:
			return ok, inconclusive, 0
		case networkFailure && (prevOK || prevInconclusive):
			streak := prevStreak + 1
			if streak <= 2 {
				return prevOK, prevInconclusive, streak
			}
			return false, false, streak
		default:
			return false, false, 0
		}
	}
	if dotPort > 0 {
		cur.ExternalDoTProbeOK, cur.ExternalDoTInconclusive, cur.ExternalDoTFailStreak =
			merge(cur.ExternalDoTProbeOK, cur.ExternalDoTInconclusive, cur.ExternalDoTFailStreak,
				probe.DoTOK, probe.DoTInconclusive, probe.DoTNetworkFailure)
	}
	if dohPort > 0 {
		cur.ExternalDoHProbeOK, cur.ExternalDoHInconclusive, cur.ExternalDoHFailStreak =
			merge(cur.ExternalDoHProbeOK, cur.ExternalDoHInconclusive, cur.ExternalDoHFailStreak,
				probe.DoHOK, probe.DoHInconclusive, probe.DoHNetworkFailure)
	}
	cur.ExternalProbeCheckedAt = probe.CheckedAt
	cur.ExternalProbeError = capNodeString(probe.Error, nodeReportErrorCap)
}

// clearGatewayProbeVerdicts zeroes every internal and external
// probe verdict field (round 29): a hostname change or a
// DoH/DoT toggle must not let the old listener's verdict keep
// the new configuration "ready" until the next probe lands.
func clearGatewayProbeVerdicts(g *database.Gateway) {
	if g == nil {
		return
	}
	g.DoHProbeOK, g.DoTProbeOK = false, false
	g.ProbeCheckedAt, g.ProbeError = 0, ""
	g.ExternalDoHProbeOK, g.ExternalDoTProbeOK = false, false
	g.ExternalDoHInconclusive, g.ExternalDoTInconclusive = false, false
	g.ExternalDoHFailStreak, g.ExternalDoTFailStreak = 0, 0
	g.ExternalProbeCheckedAt, g.ExternalProbeError = 0, ""
}

func (ws *WebServer) maybeExternalTransportProbe(g *database.Gateway) {
	if ws == nil || ws.db == nil || g == nil || isInternalGateway(g) {
		return
	}
	host := ws.gatewayDotHostname(g)
	now := time.Now().Unix()
	if host == "" || !externalProbeHostRegistered(g, host) || g.CertNotAfter <= now || (!boolOrDefault(g.DoTEnabled, true) && !boolOrDefault(g.DoHEnabled, true)) { // round 26: desired, not running (running needs the probe: deadlock)
		return
	}
	if externalProbeThrottled(g.ExternalProbeCheckedAt, now) {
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
	// Round 31 split-horizon fallback: the node's own
	// heartbeat-reported public address (LastReportedIP) is
	// the verified one; the admin-entered ServerIP is only a
	// fallback when the node has never reported (it can be
	// stale or simply wrong, and probing it proved nothing
	// about this node).
	fallbackIP := externalProbeFallbackIP(g)
	go func(id, host string, dotPort, dohPort int) {
		defer func() {
			externalProbeMu.Lock()
			delete(externalProbeInFlight, id)
			externalProbeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		probe := coredns.ProbeTransportsExternalWithFallback(ctx, host, dotPort, dohPort, fallbackIP)
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		cur, err := ws.db.GetGateway(id)
		if err != nil || cur == nil || ws.gatewayDotHostname(cur) != host ||
			!externalProbeHostRegistered(cur, host) {
			return
		}
		// Round 26: a verdict from before a port/enable/cert
		// change is stale; do not resurrect ready with it.
		// externalProbePorts encodes enable+port together, so
		// comparing its output covers both (round 28).
		curDoT, curDoH := externalProbePorts(cur)
		if curDoH != dohPort || curDoT != dotPort ||
			cur.CertNotAfter != g.CertNotAfter ||
			externalProbeFallbackIP(cur) != fallbackIP {
			// Fallback IP included (round 31): the verdict may
			// have been probed at that verified IP when the
			// panel resolver answered split-horizon; a changed
			// heartbeat address makes it stale.
			return
		}
		applyExternalProbeVerdict(cur, probe, dotPort, dohPort)
		if err := ws.db.SaveGateway(*cur); err != nil {
			// Round 29: a swallowed save error left the panel
			// believing a verdict was stored while ready
			// silently aged out; at least leave a trace.
			log.Printf("[Node] external transport probe verdict for gateway %s could not be saved: %v", id, err)
		}
	}(g.ID, host, dotPort, dohPort)
}

// externalProbeFallbackIP resolves the split-horizon fallback
// address: LastReportedIP (authenticated heartbeat) first,
// admin ServerIP only when the node never reported one.
func externalProbeFallbackIP(g *database.Gateway) string {
	if g == nil {
		return ""
	}
	// Round 33 vet-or: a non-public LastReportedIP must not
	// shadow a valid admin ServerIP.
	for _, cand := range []string{g.LastReportedIP, g.ServerIP} {
		ip := strings.TrimSpace(cand)
		if parsed := net.ParseIP(ip); parsed != nil && !parsed.IsPrivate() && !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() && !parsed.IsUnspecified() {
			return ip
		}
	}
	return ""
}
