package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"strings"

	"whiteprivatedns/internal/database"
)

// Round 6 heartbeat lightening. Every 30s each gateway used to:
//   - authenticate by decrypting/scanning EVERY gateway record,
//   - bill EVERY reseller wallet,
//   - save its gateway row (fsync) even when nothing material moved,
//   - sweep every gateway for offline transitions under the lock,
//   - receive the full config snapshot (all tenants/clients) even
//     when nothing changed.
//
// Now: a credential-digest index (hint only — the fresh record is
// re-verified, so rotation/revoke can never authenticate off a stale
// index), billing scoped to the wallets this gateway can affect
// (the minute PAYG scheduler still bills everyone), save-on-material
// -change with a volatile throttle, offline sweep only on its 60s
// ticker, and a config hash: when the agent's applied hash matches,
// the response omits the snapshot entirely.

type gatewayConfigCacheEntry struct {
	version    int64
	hash       string
	validUntil int64
}

type gatewayCredIndexEntry struct {
	gatewayID string
	kind      string
}

const gatewayCredIndexCap = 8192

// gatewayConfigHash hashes a built config with volatile fields
// removed (per-client traffic counters move every heartbeat and
// must not defeat the unchanged check; the agent's own usage
// reporting is authoritative for those numbers anyway).
func gatewayConfigHash(config map[string]any) string {
	raw, err := json.Marshal(config)
	if err != nil {
		return ""
	}
	// Canonical form (round 8): UseNumber keeps int64 fields exact
	// (float64 rounding made distinct expiries/caps hash alike),
	// map keys marshal sorted, volatile counters are stripped.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return ""
	}
	stripVolatileConfig(generic)
	clean, err := json.Marshal(generic)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(clean)
	return hex.EncodeToString(sum[:])
}

func stripVolatileConfig(v any) {
	switch t := v.(type) {
	case map[string]any:
		delete(t, "traffic_used_bytes")
		for _, child := range t {
			stripVolatileConfig(child)
		}
	case []any:
		for _, child := range t {
			stripVolatileConfig(child)
		}
	}
}

// configValidUntil bounds how long a cached hash may answer
// "unchanged" without rebuilding. Validity is version + expiry,
// not a 45s timer (round 8): the cache entry already keys on the
// gateway config version, so it stays valid until the next
// time-driven flip inside the snapshot — the next client expiry
// (effective_enabled flips there with no version bump). With no
// expiry ahead it is valid until the version moves; the far
// horizon only forces an eventual revalidation.
func configValidUntil(config map[string]any, now int64) int64 {
	valid := now + 24*3600
	tenants, _ := config["tenants"].([]map[string]any)
	for _, tenant := range tenants {
		clients, _ := tenant["clients"].([]map[string]any)
		for _, c := range clients {
			if exp, ok := c["expires_at"].(int64); ok && exp > now && exp < valid {
				valid = exp
			}
		}
	}
	return valid
}

// gatewayConfigForHeartbeat returns the config, its stable hash,
// and whether the agent's applied hash already matches (snapshot
// may be omitted). A cache hit on (version, hash, validity) skips
// the rebuild entirely.
func (ws *WebServer) gatewayConfigForHeartbeat(g *database.Gateway, now int64, agentHash string) (map[string]any, string, bool, error) {
	if agentHash != "" {
		ws.gatewayConfigCacheMu.Lock()
		entry := ws.gatewayConfigCache[g.ID]
		ws.gatewayConfigCacheMu.Unlock()
		if entry != nil && entry.version == g.ConfigVersion &&
			entry.hash == agentHash && now < entry.validUntil {
			return nil, entry.hash, true, nil
		}
	}
	config, boundary, err := ws.gatewayConfigErrBoundary(g, now)
	if err != nil {
		return nil, "", false, err
	}
	hash := gatewayConfigHash(config)
	if until := configValidUntil(config, now); until < boundary {
		boundary = until
	}
	ws.gatewayConfigCacheMu.Lock()
	if ws.gatewayConfigCache == nil {
		ws.gatewayConfigCache = map[string]*gatewayConfigCacheEntry{}
	}
	if len(ws.gatewayConfigCache) > 4096 {
		ws.gatewayConfigCache = map[string]*gatewayConfigCacheEntry{}
	}
	ws.gatewayConfigCache[g.ID] = &gatewayConfigCacheEntry{
		version: g.ConfigVersion, hash: hash, validUntil: boundary,
	}
	ws.gatewayConfigCacheMu.Unlock()
	return config, hash, agentHash != "" && agentHash == hash, nil
}

// lookupGatewayByCredential resolves a heartbeat credential digest
// through the in-memory index, falling back to the full scan (and
// repopulating the index) on a miss or a stale entry. The returned
// gateway is always a fresh record whose digest was re-verified.
func (ws *WebServer) lookupGatewayByCredential(digest string) (*database.Gateway, string, error) {
	ws.gatewayCredIndexMu.Lock()
	entry, hit := ws.gatewayCredIndex[digest]
	ws.gatewayCredIndexMu.Unlock()
	if hit {
		g, err := ws.db.GetGateway(entry.gatewayID)
		if err == nil && g != nil {
			if kind := gatewayCredentialKind(g, digest); kind != "" {
				return g, kind, nil
			}
		}
		// Stale hint (rotated/revoked/deleted): drop and scan.
		ws.gatewayCredIndexMu.Lock()
		delete(ws.gatewayCredIndex, digest)
		ws.gatewayCredIndexMu.Unlock()
	}
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return nil, "", err
	}
	ws.gatewayCredIndexMu.Lock()
	if ws.gatewayCredIndex == nil || len(ws.gatewayCredIndex) > gatewayCredIndexCap {
		ws.gatewayCredIndex = map[string]gatewayCredIndexEntry{}
	}
	for i := range gateways {
		g := &gateways[i]
		for digestValue, kind := range map[string]string{
			g.CredentialHash: "final", g.PrevCredentialHash: "previous",
			g.ProvisionalCredentialHash: "provisional",
		} {
			if digestValue != "" {
				ws.gatewayCredIndex[digestValue] = gatewayCredIndexEntry{g.ID, kind}
			}
		}
	}
	ws.gatewayCredIndexMu.Unlock()
	for i := range gateways {
		if kind := gatewayCredentialKind(&gateways[i], digest); kind != "" {
			return &gateways[i], kind, nil
		}
	}
	return nil, "", nil
}

func gatewayCredentialKind(g *database.Gateway, digest string) string {
	switch {
	case g.CredentialHash != "" && g.CredentialHash == digest:
		return "final"
	case g.PrevCredentialHash != "" && g.PrevCredentialHash == digest:
		return "previous"
	case g.ProvisionalCredentialHash != "" && g.ProvisionalCredentialHash == digest:
		return "provisional"
	}
	return ""
}

// billGatewayRelatedWallets settles only the wallets this gateway's
// config can reflect: its owner reseller, or (master gateway) the
// master-mode resellers assigned one of its logical nodes. The
// minute scheduler still bills everyone; heartbeat/join no longer
// sweep every wallet on every node ping. Caller must NOT hold
// gatewayMu (lock order paygMu -> gatewayMu).
func (ws *WebServer) billGatewayRelatedWallets(g *database.Gateway, now int64) {
	if g == nil || ws.db == nil {
		return
	}
	if g.OwnerResellerID != "" {
		if _, err := ws.billResellerWallet(g.OwnerResellerID, now); err != nil {
			log.Printf("[Node] PAYG billing for reseller %s failed: %v", g.OwnerResellerID, err)
		}
		return
	}
	logical, err := ws.db.ListLogicalNodes(g.ID)
	if err != nil || len(logical) == 0 {
		return
	}
	nodeIDs := map[string]bool{}
	for _, n := range logical {
		nodeIDs[n.ID] = true
	}
	resellers, err := ws.db.ListResellers()
	if err != nil {
		return
	}
	for i := range resellers {
		r := &resellers[i]
		if database.NormalizeNodeMode(r.NodeMode) != database.NodeModeMaster {
			continue
		}
		for _, id := range r.AllowedNodeIDs {
			if nodeIDs[id] {
				if _, err := ws.billResellerWallet(r.ID, now); err != nil {
					log.Printf("[Node] PAYG billing for reseller %s failed: %v", r.ID, err)
				}
				break
			}
		}
	}
}

// gatewayReportMaterialChange reports whether a heartbeat report
// changed anything beyond the volatile telemetry fields. Volatile
// fields refresh on a 45s throttle instead of forcing an fsync
// every 30s per gateway.
func gatewayReportMaterialChange(before, after *database.Gateway) bool {
	a, b := *before, *after
	for _, g := range []*database.Gateway{&a, &b} {
		g.LastHeartbeatAt, g.UpdatedAt = 0, 0
		g.CPUPercent, g.MemoryPercent = 0, 0
		g.DiskPercent, g.DiskFreeMB = 0, 0
		g.UptimeSeconds, g.StatsJSON, g.UsageBytes = 0, "", 0
		g.RecentQueriesJSON, g.RecentQueriesAt = "", 0
		g.PlainDNSJSON = ""
		g.PlainProbeJSON = ""
		g.LastClientCount, g.LastErrorAt = 0, 0
		// Pointer fields compare by value, not address (a fresh
		// load allocates new bools every time).
		g.DoHEnabled, g.DoTEnabled = nil, nil
	}
	if plainReportMaterialKey(before.PlainDNSJSON) !=
		plainReportMaterialKey(after.PlainDNSJSON) {
		return true
	}
	if boolOrDefault(before.DoHEnabled, true) != boolOrDefault(after.DoHEnabled, true) ||
		boolOrDefault(before.DoTEnabled, true) != boolOrDefault(after.DoTEnabled, true) {
		return true
	}
	return a != b
}

// --- round 8: reported stamp/IP hygiene ------------------------------------

// trafficResetSkewSeconds is how far ahead of panel time a node's
// traffic_reset_at stamp may be (clock skew) and still be believed.
const trafficResetSkewSeconds = 300

// validTrafficResetStamp: a reset stamp is only believed inside
// (0, now+skew]. A far-future stamp used to poison the record:
// every later manual reset compared smaller and was ignored, and
// the echoed stamp kept zeroing usage.
func validTrafficResetStamp(stamp, now int64) bool {
	return stamp > 0 && stamp <= now+trafficResetSkewSeconds
}

// applyReportedTrafficReset folds one reported stamp into the
// client, repairing a poisoned stored stamp. It reports whether
// the record changed. Usage bytes are only rewound by a believed
// newer reset, never by a poisoned echo.
func applyReportedTrafficReset(client *database.Client, stamp int64, usedBytes uint64, now int64) bool {
	if client.TrafficManualResetAt > now+trafficResetSkewSeconds {
		// Poisoned stored stamp: restore the node's believed stamp
		// when it has one, else clamp to now so the next manual
		// reset (which stamps > now) wins again.
		if validTrafficResetStamp(stamp, now) {
			client.TrafficManualResetAt = stamp
		} else {
			client.TrafficManualResetAt = now
		}
		return true
	}
	if validTrafficResetStamp(stamp, now) && stamp > client.TrafficManualResetAt {
		client.TrafficManualResetAt = stamp
		client.TrafficUsedBytes = usedBytes
		return true
	}
	return false
}

// sanitizeReportedIPs parses, canonicalises and de-duplicates a
// node-reported address list, capped at capIPs (<=0 means 1).
// Unparseable entries are dropped, never stored.
func sanitizeReportedIPs(raw []string, capIPs int) []string {
	if capIPs <= 0 {
		capIPs = 1
	}
	seen := map[string]bool{}
	out := []string{}
	for _, entry := range raw {
		ip := net.ParseIP(strings.TrimSpace(entry))
		if ip == nil {
			continue
		}
		canon := ip.String()
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
	}
	if len(out) > capIPs {
		// Newest wins, like every other IP-cap trim: the last
		// registered address is the one the buyer uses now.
		out = out[len(out)-capIPs:]
	}
	return out
}

// canonicalNodeIP validates a node-reported public IP; "" when
// the report is not a usable plain-DNS address at all (round
// 18): a private/LAN, CGNAT, link-local, loopback or
// public-resolver report is never stored as the node's address.
func canonicalNodeIP(raw string) string {
	return usableNodeIP(raw)
}
