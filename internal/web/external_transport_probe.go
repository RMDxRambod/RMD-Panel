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

func externalProbeFresh(g *database.Gateway, now int64) bool {
	return g != nil && g.ExternalProbeCheckedAt > now-180 && g.ExternalProbeCheckedAt <= now+300
}

func (ws *WebServer) maybeExternalTransportProbe(g *database.Gateway) {
	if ws == nil || ws.db == nil || g == nil || isInternalGateway(g) {
		return
	}
	host := ws.gatewayDotHostname(g)
	now := time.Now().Unix()
	if host == "" || g.CertNotAfter <= now || (!g.DoTRunning && !g.DoHRunning) {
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
	dohPort := g.DoHPort
	if dohPort < 1 || dohPort > 65535 {
		dohPort = 8443
	}
	dotPort := g.DoTPort
	if dotPort < 1 || dotPort > 65535 {
		dotPort = 853
	}
	go func(id, host string, dotPort, dohPort int) {
		defer func() {
			externalProbeMu.Lock()
			delete(externalProbeInFlight, id)
			externalProbeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		probe := coredns.ProbeTransportsExternal(ctx, host, dotPort, dohPort)
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		cur, err := ws.db.GetGateway(id)
		if err != nil || cur == nil || ws.gatewayDotHostname(cur) != host {
			return
		}
		cur.ExternalDoTProbeOK = probe.DoTOK
		cur.ExternalDoHProbeOK = probe.DoHOK
		cur.ExternalProbeCheckedAt = probe.CheckedAt
		cur.ExternalProbeError = capNodeString(probe.Error, nodeReportErrorCap)
		_ = ws.db.SaveGateway(*cur)
	}(g.ID, host, dotPort, dohPort)
}
