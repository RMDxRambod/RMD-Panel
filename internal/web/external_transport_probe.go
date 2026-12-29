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

// gatewayDoTOnStandardPort reports whether the gateway's
// effective DoT port is 853 (round 34, host-panel parity):
// Android Private DNS has no port field, so a healthy DoT on
// a custom port must never mint a ready Private DNS hostname
// buyers cannot connect to.
func gatewayDoTOnStandardPort(g *database.Gateway) bool {
	if g == nil {
		return false
	}
	port := g.DoTPort
	if port < 1 || port > 65535 {
		port = 853
	}
	return port == 853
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

// capExternalProbeError caps EACH leg's diagnosis separately
// (round 34): the split-horizon + panel-to-node text is ~700
// chars per leg, so capping the combined text silently cut the
// second leg's diagnosis/next step off mid-sentence. Legs are
// joined with "; " and a leg never contains it.
func capExternalProbeError(v string) string {
	legs := strings.Split(v, "; ")
	for i, leg := range legs {
		legs[i] = capNodeString(leg, nodeReportErrorCap)
	}
	return strings.Join(legs, "; ")
}

// applyExternalProbeVerdict folds one external probe run into
// the stored gateway verdict with round-29 hysteresis, per
// probed transport (port > 0):
//   - success: verdict stored, streak reset (round 43:
//     success may carry inconclusive=true beside ok=true --
//     panel could not dial the node port but the public
//     record verified on 443; both flags store as-is and
//     every reader must surface the inconclusive warning,
//     never "verified");
//   - inconclusive: verdict stored, streak PRESERVED (an
//     inconclusive round must not launder alternating network
//     failures forever, host-panel parity);
//   - definite NETWORK failure against a previously
//     positive verdict: failures 1-2 keep the verdict, the
//     3rd drops it;
//   - hard failure (TLS/certificate/invalid/HTTP/DNS, a
//     reserved-address refusal, or a refused sensitive port):
//     drops immediately.
//
// An unprobed (disabled) transport is left untouched here;
// toggling a transport clears every verdict field instead
// (clearGatewayProbeVerdicts).
func applyExternalProbeVerdict(cur *database.Gateway, probe coredns.TransportProbe, dotPort, dohPort int) {
	merge := func(prevOK, prevInconclusive bool, prevStreak int,
		ok, inconclusive, networkFailure bool) (bool, bool, int) {
		switch {
		case ok:
			return ok, inconclusive, 0
		case inconclusive:
			return ok, inconclusive, prevStreak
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
	cur.ExternalProbeError = capExternalProbeError(probe.Error)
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
	// Round 31/34 split-horizon fallback: every proven
	// address of this gateway (heartbeat-reported, server_ip,
	// heartbeat secondary), vetted public -- see
	// externalProbeFallbackIP. The gateway here already
	// carries this heartbeat's reported addresses
	// (recordGatewayReport folded them in), so a fresh
	// heartbeat report is a fallback source too.
	fallbackIP := externalProbeFallbackIP(g)
	// Round 42: the full proven-IP set of this gateway, for
	// public A/AAAA record verification when the split-horizon
	// fallback leg succeeds. Secondary DNS delivery stays
	// empty whatever this set contains.
	provenIPs := externalProbeProvenIPs(g)
	go func(id, host string, dotPort, dohPort int) {
		defer func() {
			externalProbeMu.Lock()
			delete(externalProbeInFlight, id)
			externalProbeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		probe := coredns.ProbeTransportsExternalWithFallbackIPs(ctx, host, dotPort, dohPort, fallbackIP, provenIPs)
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
			!externalProbeFallbackStillProven(cur, fallbackIP) ||
			!externalProbeProvenStillProven(cur, provenIPs) {
			// Fallback IP included (rounds 31/34): the verdict
			// may have been probed at that verified IP when the
			// panel resolver answered split-horizon. The guard
			// accepts it in ANY proven field (server_ip / last
			// reported / secondary) -- requiring it to still be
			// the single picked fallback silently discarded
			// verdicts probed via a secondary/last-reported
			// address once a higher-priority field filled in.
			// Only a fallback that is no longer proven at all
			// (the gateway moved) makes the verdict stale.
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

// gatewayProvenProbeIPs is every proven address of this
// gateway, in fallback priority order: the heartbeat-reported
// IP, the configured server_ip, and the heartbeat-reported
// secondary (reported only while plain DNS really serves on
// that second address of this same host). Operator-typed guide
// values (GuidePrimary/GuideSecondary/GuidePublicIP) are never
// a fallback source on their own: a typed address could name
// another node or a public resolver.
func gatewayProvenProbeIPs(g *database.Gateway) []string {
	if g == nil {
		return nil
	}
	return []string{g.LastReportedIP, g.ServerIP, g.LastReportedSecondaryIP}
}

// externalProbeFallbackIP resolves the split-horizon fallback
// address from every proven address of the gateway (round 34):
// the DNS pair already treats last-reported/secondary as
// proven (a private bind in server_ip with the public address
// in last_reported_ip delivers a healthy single DNS), but the
// probe looked only at last-reported/server_ip, found no
// fallback, and refused the same healthy node split-horizon
// forever when the public address lived only in the secondary.
func externalProbeFallbackIP(g *database.Gateway) string {
	// Round 33 vet-or: a non-public candidate must not shadow
	// a valid later one. Round 34: vet with the probe's own
	// public-address rule, not a partial one — CGNAT/TEST-NET/
	// benchmarking/reserved/multicast and the IPv6 special
	// ranges passed the old check, were returned here, and
	// were then refused inside the probe, so the split-horizon
	// fallback silently never dialled while a valid address
	// sat shadowed behind them.
	for _, cand := range gatewayProvenProbeIPs(g) {
		ip := strings.TrimSpace(cand)
		if parsed := net.ParseIP(ip); parsed != nil && coredns.IsPublicProbeIP(parsed) {
			return parsed.String()
		}
	}
	return ""
}

// externalProbeProvenIPs is every proven public address of
// this gateway, deduped in fallback priority order (round 42):
// the set the public A/AAAA record may legitimately contain.
// Guide/typed values are never included (see
// gatewayProvenProbeIPs).
func externalProbeProvenIPs(g *database.Gateway) []string {
	seen := map[string]bool{}
	var out []string
	for _, cand := range gatewayProvenProbeIPs(g) {
		parsed := net.ParseIP(strings.TrimSpace(cand))
		if parsed == nil || !coredns.IsPublicProbeIP(parsed) {
			continue
		}
		ip := parsed.String()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}

// externalProbeProvenStillProven is the round-42 verdict-write
// guard for the proven set: an ok verdict may rest on the
// public record being a subset of these addresses, so if any
// of them stopped being proven mid-probe (the gateway moved)
// the verdict is stale and must not land.
func externalProbeProvenStillProven(g *database.Gateway, provenIPs []string) bool {
	for _, ip := range provenIPs {
		if !externalProbeFallbackStillProven(g, ip) {
			return false
		}
	}
	return true
}

// externalProbeFallbackStillProven is the verdict-write guard
// for the fallback (round 34): the probed fallback must still
// be a proven public address of this gateway, in any proven
// field. An empty fallback (none was dialled) always passes.
func externalProbeFallbackStillProven(g *database.Gateway, fallbackIP string) bool {
	fallbackIP = strings.TrimSpace(fallbackIP)
	if fallbackIP == "" {
		return true
	}
	parsed := net.ParseIP(fallbackIP)
	if parsed == nil || !coredns.IsPublicProbeIP(parsed) {
		return false
	}
	for _, cand := range gatewayProvenProbeIPs(g) {
		if candParsed := net.ParseIP(strings.TrimSpace(cand)); candParsed != nil &&
			candParsed.Equal(parsed) {
			return true
		}
	}
	return false
}
