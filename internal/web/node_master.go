package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
)

// Node-master side of the server panel: the same contract the
// nodeagent speaks to the host panel —
//
//	POST /api/node/join       one-time join code -> provisional credential
//	POST /api/node/heartbeat  Bearer credential -> desired state + config
//	POST /api/node/rotate-credential[/commit|/abort]
//	                           reinstall --new-token: fresh credential,
//	                           same gateway/identity, old one dies
//
// outside the admin path, credential-gated. Join lands in
// pending_approval with no routing/user config; approval mints the
// final credential (delivered via the provisional heartbeat, kept
// until first used so a lost response cannot strand the node) and
// auto-creates the default logical node. Config is a full versioned
// snapshot per gateway: only that gateway's tenants, and inside a
// tenant only its assigned users whose owner may use that node —
// multi-tenant isolation equivalent to the host's gateway_config.

const (
	nodeJoinCodeTTLSeconds      = 30 * 60
	nodeHeartbeatIntervalSecond = 30
	// Round 71 fast-poll: while a config change or a
	// directive (update/reinstall/benchmark, credential
	// delivery, pending approval) is in flight, the node
	// polls every 5s so apply/confirmation latency is
	// seconds, not a full 30s cadence; steady state stays
	// 30s so idle nodes do not hammer the panel.
	nodeHeartbeatFastPollSecond = 5
	nodeOnlineWindowSeconds     = 120
	// Provisional/previous credentials live at most this long
	// after join/approve/rotate; after it they are refused and
	// cleared instead of authenticating forever.
	nodeStaleCredentialTTLSeconds = 7 * 24 * 3600
	// Heartbeat bodies carry per-client usage; the old 1MiB cap
	// 400'd large gateways and the agent treated that as
	// fail-closed, sleeping the whole node.
	nodeHeartbeatMaxBody = 16 << 20
	nodeJoinMaxBody      = 256 << 10
)

// verifyNodeSignature checks the Ed25519 request signature the
// agent sends on every join/heartbeat:
// Ed25519("<ts>.<path>.<hex(sha256(body))>") with a 5-minute
// freshness window. expectedKeyHex, when set, pins the key (the
// one registered at join); otherwise the header key is used and
// returned for pinning.
func verifyNodeSignature(r *http.Request, body []byte, expectedKeyHex string) (string, bool) {
	keyHex := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Node-Public-Key")))
	if expectedKeyHex != "" {
		if keyHex != "" && keyHex != strings.ToLower(expectedKeyHex) {
			return "", false
		}
		keyHex = strings.ToLower(expectedKeyHex)
	}
	pub, err := hex.DecodeString(keyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", false
	}
	tsRaw := strings.TrimSpace(r.Header.Get("X-Node-Timestamp"))
	var ts int64
	if _, err := fmt.Sscan(tsRaw, &ts); err != nil || ts <= 0 {
		return "", false
	}
	if drift := time.Now().Unix() - ts; drift > 300 || drift < -300 {
		return "", false
	}
	sig, err := hex.DecodeString(strings.TrimSpace(r.Header.Get("X-Node-Signature")))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", false
	}
	sum := sha256.Sum256(body)
	msg := fmt.Sprintf("%d.%s.%s", ts, r.URL.Path, hex.EncodeToString(sum[:]))
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		return "", false
	}
	return keyHex, true
}

// deriveKeyFingerprint is the panel-side fingerprint of a
// node identity key: hex(sha256(ed25519 public key)). Round
// 58: the reported fingerprint was attacker-supplied (or the
// old key's, retained on rejoin), so approval could rely on
// a continuity-looking fingerprint for a different key.
func deriveKeyFingerprint(keyHex string) string {
	pub, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(keyHex)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func readNodeBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			// Distinct code: the agent must treat an oversized
			// report as degraded/transport, never fail-closed.
			nodeAPIError(w, http.StatusRequestEntityTooLarge, "heartbeat_too_large")
		} else {
			nodeAPIError(w, http.StatusBadRequest, "bad_request")
		}
		return nil, false
	}
	return body, true
}

func boolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func sortGatewaysInternalFirst(gateways []database.Gateway) {
	for i := range gateways {
		if isInternalGateway(&gateways[i]) && i != 0 {
			g := gateways[i]
			copy(gateways[1:i+1], gateways[0:i])
			gateways[0] = g
			return
		}
	}
}

func nodeSecretHash(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

func newNodeSecret(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// errInternalOp marks a store/save failure (as opposed to a
// validation error the caller can fix), so handlers answer 500
// instead of 400 — and never a false success.
var errInternalOp = errors.New("internal error")

func internalOpErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", errInternalOp, err)
}

func isInternalOp(err error) bool { return errors.Is(err, errInternalOp) }

// gatewayMu serialises every gateway read-modify-write: heartbeat
// reports, config bumps, join-code consumption, approve/reject/
// rotate and gateway item edits/deletes. The records are whole-row
// sealed values, so two unsynchronised writers each save their own
// stale copy and the later save silently undoes the earlier one —
// a bump lost to a heartbeat, a rotated credential resurrected, a
// one-time join code consumed twice, a deleted gateway brought
// back by an in-flight report. Package-level (like paygMu) so two
// WebServer values over one DB still serialise. Locked variants
// below are for callers already holding it.
var gatewayMu sync.Mutex

func (ws *WebServer) bumpGatewayConfig(gatewayID string, now int64) {
	_ = ws.bumpGatewayConfigErr(gatewayID, now)
}

// bumpGatewayConfigErr is bumpGatewayConfig with the save error
// surfaced, for node actions whose success claim depends on the
// node actually re-pulling its config.
func (ws *WebServer) bumpGatewayConfigErr(gatewayID string, now int64) error {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	return ws.bumpGatewayConfigLocked(gatewayID, now)
}

func (ws *WebServer) bumpGatewayConfigLocked(gatewayID string, now int64) error {
	if gatewayID == "" {
		return nil
	}
	g, err := ws.db.GetGateway(gatewayID)
	if err != nil {
		return err
	}
	if g == nil {
		return fmt.Errorf("gateway not found")
	}
	g.ConfigVersion++
	g.UpdatedAt = now
	return ws.db.SaveGateway(*g)
}

func (ws *WebServer) bumpAllGatewayConfigs(now int64) {
	_ = ws.bumpAllGatewayConfigsErr(now)
}

func (ws *WebServer) bumpAllGatewayConfigsErr(now int64) error {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	return ws.bumpAllGatewayConfigsLocked(now)
}

func (ws *WebServer) bumpAllGatewayConfigsLocked(now int64) error {
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return err
	}
	var first error
	for _, g := range gateways {
		g.ConfigVersion++
		g.UpdatedAt = now
		if err := ws.db.SaveGateway(g); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// flushAllGatewayCachesErr advances every gateway's cache-flush
// sequence (and config version, so the next heartbeat carries the
// snapshot the sequence rides in). A panel-local flush that never
// reached external nodes left them serving the answers the
// operator just asked to drop.
func (ws *WebServer) flushAllGatewayCachesErr(now int64) error {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	return ws.flushAllGatewayCachesLocked(now)
}

func (ws *WebServer) flushAllGatewayCachesLocked(now int64) error {
	if ws.db == nil {
		return nil
	}
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return err
	}
	var first error
	for _, g := range gateways {
		if isInternalGateway(&g) {
			continue
		}
		g.CacheFlushSeq++
		g.ConfigVersion++
		g.UpdatedAt = now
		if err := ws.db.SaveGateway(g); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (ws *WebServer) bumpGatewayForNode(nodeID string, now int64) {
	_ = ws.bumpGatewayForNodeErr(nodeID, now)
}

// bumpGatewayForNodeErr is bumpGatewayForNode with lookup/save errors
// surfaced: a mutation whose gateway bump failed must not report
// success while the external node keeps serving the old config.
// The internal default node reads the DB directly, so it needs no
// bump and is not an error.
func (ws *WebServer) bumpGatewayForNodeErr(nodeID string, now int64) error {
	if nodeID == "" || database.IsDefaultInternalNode(nodeID) || ws.db == nil {
		return nil
	}
	node, err := ws.db.GetLogicalNode(nodeID)
	if err != nil && !errors.Is(err, database.ErrLogicalNodeNotFound) {
		return err
	}
	if node == nil {
		// The logical node is gone (deleted while the client
		// still points at it): there is no single gateway to
		// bump, but an external node may still serve the old
		// snapshot carrying this client. Bump every gateway so
		// each re-pulls and drops the orphan, instead of
		// failing the mutation (an IP registration then looked
		// refused and the internal engine never reloaded).
		return ws.bumpAllGatewayConfigsErr(now)
	}
	return ws.bumpGatewayConfigErr(node.GatewayID, now)
}

// pruneResellerAllowedNodeIDs removes deleted logical-node ids from
// every reseller's AllowedNodeIDs assignment, so a reseller never
// keeps a dangling assignment to a node that no longer exists (and
// a future node reusing the id cannot silently become theirs).
func (ws *WebServer) pruneResellerAllowedNodeIDs(deleted map[string]bool) error {
	if len(deleted) == 0 || ws.db == nil {
		return nil
	}
	resellers, err := ws.db.ListResellers()
	if err != nil {
		return err
	}
	var first error
	for i := range resellers {
		changed := false
		for _, id := range resellers[i].AllowedNodeIDs {
			if deleted[id] {
				changed = true
				break
			}
		}
		if !changed {
			continue
		}
		// Mutate the fresh row (round 14): the list snapshot saved
		// whole resurrected a tenant deleted since the list and
		// overwrote concurrent edits. A tenant deleted meanwhile
		// needs no prune.
		err := ws.db.MutateReseller(resellers[i].ID, func(fresh *database.Reseller) error {
			kept := fresh.AllowedNodeIDs[:0:0]
			for _, id := range fresh.AllowedNodeIDs {
				if !deleted[id] {
					kept = append(kept, id)
				}
			}
			fresh.AllowedNodeIDs = kept
			return nil
		})
		if err != nil && !errors.Is(err, database.ErrResellerNotFound) && first == nil {
			first = err
		}
	}
	return first
}

// issueJoinCode issues a fresh join code and revokes the pending
// ones it replaces; only the hash is stored, the raw code is
// returned exactly once. The new code is saved FIRST: if that save
// fails the old codes are untouched, so the gateway never ends up
// with no valid code at all. If revoking an old code then fails,
// the raw code is still returned (it is valid and stored) together
// with the error, so the caller can show the code and warn instead
// of discarding the only copy.
func (ws *WebServer) issueJoinCode(gatewayID string, now int64) (string, error) {
	codes, err := ws.db.ListJoinCodes(gatewayID)
	if err != nil {
		return "", err
	}
	raw := newNodeSecret("rmd_join_", 24)
	if err := ws.db.SaveJoinCode(database.GatewayJoinCode{
		ID: sbRandomHex(16), GatewayID: gatewayID, CodeHash: nodeSecretHash(raw),
		ExpiresAt: now + nodeJoinCodeTTLSeconds, CreatedAt: now,
	}); err != nil {
		return "", err
	}
	var first error
	for _, c := range codes {
		if c.UsedAt == 0 && c.RevokedAt == 0 {
			c.RevokedAt = now
			if err := ws.db.SaveJoinCode(c); err != nil && first == nil {
				first = err
			}
		}
	}
	return raw, first
}

// ensureDefaultLogicalNode: every approved gateway gets one default
// logical node automatically; deleting it later does not resurrect.
// DefaultNodeDone is only persisted after the node itself is saved,
// so a failed save is retried on the next approve instead of the
// gateway being marked done with no node behind it.
func (ws *WebServer) ensureDefaultLogicalNode(g *database.Gateway, now int64) error {
	nodes, err := ws.db.ListLogicalNodes(g.ID)
	if err != nil {
		return err
	}
	if len(nodes) > 0 {
		if !g.DefaultNodeDone {
			g.DefaultNodeDone = true
			if err := ws.db.SaveGateway(*g); err != nil {
				g.DefaultNodeDone = false
				return err
			}
		}
		return nil
	}
	if g.DefaultNodeDone {
		return nil
	}
	slug := regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(g.Name), "-")
	slug = strings.Trim(slug, "-")
	if len(slug) > 40 {
		slug = slug[:40]
	}
	if slug == "" {
		slug = "node"
	}
	tenant := slug + "-" + sbRandomHex(3)
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: sbRandomHex(16), GatewayID: g.ID, TenantID: tenant, Name: g.Name,
		Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return err
	}
	g.DefaultNodeDone = true
	if err := ws.db.SaveGateway(*g); err != nil {
		g.DefaultNodeDone = false
		return err
	}
	return nil
}

// --- views ---------------------------------------------------------------------

type gatewayView struct {
	database.Gateway
	CredentialHash            string                 `json:"credential_hash,omitempty"`
	PrevCredentialHash        string                 `json:"prev_credential_hash,omitempty"`
	ProvisionalCredentialHash string                 `json:"provisional_credential_hash,omitempty"`
	ProvisionalCredential     string                 `json:"provisional_credential,omitempty"`
	PendingCredential         string                 `json:"pending_credential,omitempty"`
	Online                    bool                   `json:"online"`
	Status                    string                 `json:"status"`
	Nodes                     []database.LogicalNode `json:"nodes"`
	// Default-node extras (1.0.38): active assigned users (the
	// disable warning count), live engine counters, and the last
	// reported query batch for external nodes (admin-only).
	ActiveUsers   int              `json:"active_users,omitempty"`
	EngineRunning bool             `json:"engine_running,omitempty"`
	Stats         map[string]any   `json:"stats,omitempty"`
	RecentQueries []map[string]any `json:"recent_queries,omitempty"`
	// Panel-requested reinstall (see node_reinstall.go):
	// can_reinstall gates the «نصب مجدد نود» button (false for
	// the internal default node), reinstall carries the latest
	// request and its honest state, null before the first one.
	CanReinstall bool           `json:"can_reinstall"`
	Reinstall    *reinstallView `json:"reinstall"`
	// Panel-requested upstream benchmark (see node_benchmark.go):
	// can_benchmark gates the «بنچمارک آپ‌استریم‌ها» button,
	// benchmark carries the latest request, its honest state and
	// the node-reported upstream rows, null before the first one.
	CanBenchmark bool           `json:"can_benchmark"`
	Benchmark    *benchmarkView `json:"benchmark"`
	// DoT / Private-DNS contract (round 20): the shared
	// hostname, honest ready verdict (fresh heartbeat + valid
	// cert + serving listener), certificate status, the exact
	// A record to create and the Persian guide. Computed, never
	// stored, so it cannot drift from the reported state.
	DotHostname string `json:"dot_hostname,omitempty"`
	DotReady    bool   `json:"dot_ready"`
	// Round 29: verification basis of dot_ready + the
	// bilingual not-verified-from-outside warning when ready
	// rests on an inconclusive or internal-only check.
	DotExternalVerification string        `json:"dot_external_verification,omitempty"`
	DotWarning              string        `json:"dot_warning,omitempty"`
	DotShared               bool          `json:"dot_shared,omitempty"`
	DotCertStatus           string        `json:"dot_cert_status,omitempty"`
	DotCertExpiresAt        int64         `json:"dot_cert_expires_at,omitempty"`
	DotDNSRecord            *dotDNSRecord `json:"dot_dns_record,omitempty"`
	DotGuide                string        `json:"dot_guide,omitempty"`
	// DNS delivery contract: the exact Primary delivery would
	// hand out for this gateway and its honest state —
	// single | none. DNSSecondary is always empty (the second
	// field always stays blank).
	DNSPrimary    string `json:"dns_primary"`
	DNSSecondary  string `json:"dns_secondary"`
	DNSPairStatus string `json:"dns_pair_status"`
	// Plain UDP/TCP 53 verdict: verified only on a fresh
	// external UDP+TCP success from this panel, never on
	// DoH/DoT evidence. PlainDNSStatus is the honest
	// status/diagnosis text; PlainDNS is the structured
	// node report (admin only, stripped for other roles).
	PlainDNSVerified     bool            `json:"plain_dns_verified"`
	PlainDNSInconclusive bool            `json:"plain_dns_inconclusive,omitempty"`
	PlainDNSStatus       string          `json:"plain_dns_status,omitempty"`
	PlainDNS             *plainDNSReport `json:"plain_dns,omitempty"`
}

// viewGatewayForRole is viewGateway with the operator redaction:
// an operator may watch node status, but the live query log, node
// identity material and update directive details stay admin-only.
func (ws *WebServer) viewGatewayForRole(g *database.Gateway, now int64, role string) gatewayView {
	return ws.viewGatewayForRoleNodes(g, now, role, nil)
}

// viewGatewayForRoleNodes is viewGatewayForRole with the gateway's
// logical nodes preloaded by a list handler (round 18, Go8): the
// list used to rescan+decrypt every logical node (and, via guide
// sanitising, every gateway) once per gateway — O(G x N). A nil
// nodes slice means "load for this one gateway" (single-item
// surfaces); list handlers pass the grouped slice, possibly empty.
func (ws *WebServer) viewGatewayForRoleNodes(g *database.Gateway, now int64, role string, nodes []database.LogicalNode) gatewayView {
	v := ws.viewGatewayNodes(g, now, nodes)
	if role != roleAdmin {
		v.RecentQueries = nil
		v.RecentQueriesJSON = ""
		v.TransportListenersJSON = ""
		v.FirewallDetailJSON = ""
		v.PlainDNS = nil
		v.PlainDNSJSON = ""
		v.PlainProbeJSON = ""
		// Round 83: PlainDNSStatus carries the admin
		// diagnosis (last-query / last-REFUSED source IPs —
		// subscriber data). Non-admins get the plain
		// verdict text only, never the diagnosis.
		_, _, v.PlainDNSStatus = plainDNSVerdict(g, now)
		v.StatsJSON = ""
		v.PublicKey, v.KeyFingerprint, v.InstanceID = "", "", ""
		v.UpdateURL, v.UpdateSHA256, v.ACMEEmail = "", "", ""
		// Read-only operators watch the state; the button is not
		// theirs to press.
		v.CanReinstall = false
		v.CanBenchmark = false
	}
	return v
}

func (ws *WebServer) viewGateway(g *database.Gateway, now int64) gatewayView {
	return ws.viewGatewayNodes(g, now, nil)
}

// gatewayOnlineStatus is the ONE online/status verdict for a
// gateway (round 79): the main panel view and every public-API
// node/gateway view read it, so a pending/rejected/degraded node
// heartbeating can never read "online" in one surface and
// "offline/degraded" in another. Online means really serving:
// approved, enabled, fresh heartbeat, and the node itself
// reporting serving (round 20: health=serving on the heartbeat
// that proves recovery wins over the stale state=offline report;
// round 47: a stale pending_approval report on an approved node
// is not ill health). The internal engine has no heartbeat:
// online is the real listener state (with no engine wired, an
// enabled default node reads online).
func (ws *WebServer) gatewayOnlineStatus(g *database.Gateway, now int64) (bool, string) {
	if g == nil {
		return false, "offline"
	}
	if isInternalGateway(g) {
		online := g.Enabled && (ws.defaultEngine == nil || ws.defaultNodeRunning())
		switch {
		case !g.Enabled:
			return false, "disabled"
		case online:
			return true, "online"
		default:
			return false, "offline"
		}
	}
	servingReport := g.LastReportedStatus == "serving" ||
		g.LastHealthStatus == "serving" ||
		(g.ApprovalStatus == database.GatewayApproved &&
			(g.LastReportedStatus == "pending_approval" ||
				g.LastHealthStatus == "pending_approval"))
	online := g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
		gatewayHeartbeatFresh(g, now) &&
		(servingReport || g.LastReportedStatus == "")
	degraded := !servingReport && (g.LastReportedStatus == "degraded" ||
		g.LastReportedStatus == "error" ||
		g.LastHealthStatus == "degraded" || g.LastHealthStatus == "error")
	switch {
	case degraded && g.Enabled:
		return online, "degraded"
	case !g.Enabled:
		return false, "disabled"
	case online:
		return true, "online"
	case g.LastHeartbeatAt > 0:
		return false, "offline"
	default:
		return false, "pending_join"
	}
}

func (ws *WebServer) viewGatewayNodes(g *database.Gateway, now int64, preloaded []database.LogicalNode) gatewayView {
	if g == nil {
		return gatewayView{Nodes: []database.LogicalNode{}}
	}
	gc := *g
	ws.sanitizeGuideDNS(&gc)
	// Single-DNS delivery: no panel output hands out a second
	// address. The node-reported secondary listener address
	// stays an internal record (primary choice / own-IP
	// validation); it is never rendered as a usable
	// Secondary in admin or reseller gateway views.
	gc.LastReportedSecondaryIP = ""
	gc.GuideSecondary = ""
	v := gatewayView{Gateway: gc}
	v.CredentialHash, v.PrevCredentialHash, v.ProvisionalCredentialHash = "", "", ""
	v.ProvisionalCredential, v.PendingCredential = "", ""
	v.Online, v.Status = ws.gatewayOnlineStatus(g, now)
	if isInternalGateway(g) {
		v.EngineRunning = ws.defaultNodeRunning()
		v.ActiveUsers = ws.defaultNodeActiveUsers(now)
		v.Stats = ws.defaultNodeStats()
	} else if g.RecentQueriesJSON != "" {
		_ = json.Unmarshal([]byte(g.RecentQueriesJSON), &v.RecentQueries)
	}
	nodes := preloaded
	if nodes == nil {
		nodes, _ = ws.db.ListLogicalNodes(g.ID)
	}
	if nodes == nil {
		nodes = []database.LogicalNode{}
	}
	v.Nodes = nodes
	v.CanReinstall = canReinstallGateway(g)
	v.Reinstall = reinstallViewFor(g, now)
	if v.Reinstall != nil {
		// Flat fields mirror the derived verdict too, so a reader
		// of reinstall_state/reinstall_message never sees a stale
		// pending/running past its deadline.
		v.ReinstallState = v.Reinstall.State
		v.ReinstallMessage = v.Reinstall.Message
	}
	// DoT contract fields (round 20). The raw reported
	// dot_running stays in the embedded gateway for diagnosis,
	// but dot_ready is the only verdict a UI may render as
	// "running": it requires a fresh heartbeat.
	v.DotHostname = ws.gatewayDotHostname(g)
	v.DotReady = ws.gatewayDotReady(g, now)
	if isInternalGateway(g) {
		// Round 29: the internal node's dot_ready comes from
		// the same Private DNS contract every other surface
		// reads (internal-probe basis, probed hostname), not
		// from the external-gateway verdict fields it lacks.
		contract := ws.privateDNSForClient(nil)
		v.DotReady = contract.DoTReady
		v.DotExternalVerification = contract.ExternalVerification
		v.DotWarning = contract.Warning
		if v.DotHostname == "" {
			v.DotHostname = contract.Hostname
		}
	} else {
		v.DotExternalVerification, v.DotWarning = gatewayExternalVerification(g, v.DotReady)
	}
	v.DotShared = g.TransportShared
	v.DotCertStatus = ws.gatewayDotCertStatus(g, now)
	if g.CertNotAfter > 0 {
		v.DotCertExpiresAt = g.CertNotAfter
	}
	if v.DotHostname != "" {
		if ip := gatewayNodeIP(g); ip != "" {
			v.DotDNSRecord = &dotDNSRecord{Type: "A", Name: v.DotHostname, Value: ip}
		}
	}
	if !isInternalGateway(g) {
		v.DotGuide = ws.dotGuideText(g, now)
	}
	if isInternalGateway(g) {
		pub := ""
		if ws.settings != nil {
			pub = usableNodeIP(ws.settings.GetPublicIP())
		}
		v.DNSPrimary, v.DNSSecondary = ws.dnsPairForClient(nil, pub)
	} else {
		probe := gc
		probe.Enabled = true
		probe.ApprovalStatus = database.GatewayApproved
		v.DNSPrimary, v.DNSSecondary = gatewayDNSPair(&probe)
	}
	v.DNSPairStatus = dnsPairStatus(v.DNSPrimary, v.DNSSecondary)
	if !isInternalGateway(g) {
		v.PlainDNSVerified, v.PlainDNSInconclusive, v.PlainDNSStatus =
			plainDNSVerdict(g, now)
		if rep, ok := gatewayPlainReport(g); ok {
			repCopy := rep
			v.PlainDNS = &repCopy
		}
		// Admin diagnosis detail rides the status text; the
		// structured report above carries the same facts.
		v.PlainDNSStatus = plainDNSDiagnosis(g, now)
	}
	v.CanBenchmark = canBenchmarkGateway(g)
	v.Benchmark = benchmarkViewFor(g, now)
	if v.Benchmark != nil {
		// Flat fields mirror the derived verdict too, so a reader
		// of benchmark_state/benchmark_message never sees a stale
		// pending/running past its deadline.
		v.BenchmarkState = v.Benchmark.State
		v.BenchmarkMessage = v.Benchmark.Message
	}
	return v
}

// logicalNodesByGateway loads every logical node once and groups
// by gateway for list rendering (round 18, Go8).
func (ws *WebServer) logicalNodesByGateway() map[string][]database.LogicalNode {
	out := map[string][]database.LogicalNode{}
	if ws.db == nil {
		return out
	}
	nodes, _ := ws.db.ListLogicalNodes("")
	for _, n := range nodes {
		out[n.GatewayID] = append(out[n.GatewayID], n)
	}
	return out
}

// nodeViewsForReseller: allowed logical nodes with gateway name and
// plain online/offline state (buyer-facing copy stays jargon-free).
func (ws *WebServer) nodeViewsForReseller(reseller *database.Reseller) []map[string]any {
	now := time.Now().Unix()
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	allowed := map[string]bool{}
	for _, id := range allowedNodeIDsFrom(reseller, nodes, gateways) {
		allowed[id] = true
	}
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	out := []map[string]any{}
	for _, n := range nodes {
		if !allowed[n.ID] {
			continue
		}
		g := byID[n.GatewayID]
		online := false
		if g != nil && isInternalGateway(g) {
			online = g.Enabled && (ws.defaultEngine == nil || ws.defaultNodeRunning())
		} else if g != nil {
			online = n.Enabled && g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
				gatewayHeartbeatFresh(g, now) &&
				(g.LastReportedStatus == "serving" || g.LastHealthStatus == "serving" ||
					g.LastReportedStatus == "pending_approval" ||
					g.LastHealthStatus == "pending_approval")
		}
		entry := map[string]any{
			"id": n.ID, "tenant_id": n.TenantID, "name": n.Name,
			"enabled": n.Enabled, "plan": n.Plan, "gateway_id": n.GatewayID,
			"online": online, "is_internal": isInternalNode(&n),
		}
		if g != nil {
			entry["gateway_name"] = g.Name
			entry["domain"] = g.Domain
			entry["dot_hostname"] = ws.gatewayDotHostname(g)
			entry["dot_ready"] = ws.gatewayDotReady(g, now)
			if isInternalGateway(g) {
				// Round 29: same contract source as every
				// other surface, resolved for THIS reseller
				// (their hostname must be the probed one).
				contract := ws.privateDNSForClient(&database.Client{OwnerResellerID: reseller.ID})
				entry["dot_ready"] = contract.DoTReady
				entry["dot_external_verification"] = contract.ExternalVerification
				entry["dot_warning"] = contract.Warning
				if contract.Hostname != "" {
					entry["dot_hostname"] = contract.Hostname
				}
				if contract.Warning != "" && contract.DoTReady {
					entry["dot_guide"] = "Private DNS آماده است. " + contract.Warning
				}
			} else if verification, warning := gatewayExternalVerification(g, ws.gatewayDotReady(g, now)); verification != "" {
				entry["dot_external_verification"] = verification
				entry["dot_warning"] = warning
			}
			plainVerified, plainInconclusive, plainStatus :=
				plainDNSVerdict(g, now)
			entry["plain_dns_verified"] = plainVerified
			entry["plain_dns_inconclusive"] = plainInconclusive
			entry["plain_dns_status"] = plainStatus
			entry["dot_shared"] = g.TransportShared
			entry["dot_cert_status"] = ws.gatewayDotCertStatus(g, now)
			if !isInternalGateway(g) {
				entry["dot_guide"] = ws.dotGuideText(g, now)
			} else if _, set := entry["dot_guide"]; !set {
				entry["dot_guide"] = ""
			}
			if host := ws.gatewayDotHostname(g); host != "" {
				if ip := gatewayNodeIP(g); ip != "" {
					entry["dot_dns_record"] = dotDNSRecord{Type: "A", Name: host, Value: ip}
				}
			}
			entry["server_ip"] = g.ServerIP
			if entry["server_ip"] == "" {
				entry["server_ip"] = g.LastReportedIP
			}
		}
		out = append(out, entry)
	}
	return out
}

// --- gateway config (heartbeat snapshot) ---------------------------------------

func (ws *WebServer) planDefinitions() map[string][]string {
	if ws.matcher != nil {
		if defs := ws.matcher.PlanDefinitions(); len(defs) > 0 {
			return defs
		}
	}
	return matcher.DefaultPlanDefinitions()
}

// gatewayConfig builds the versioned snapshot for one gateway.
// Before approval no routing/user/plan config is delivered at all.
// Suspended resellers' users are delivered disabled (data kept), so
// they drop out of service and return automatically on charge.
func (ws *WebServer) gatewayConfig(g *database.Gateway, now int64) map[string]any {
	config, err := ws.gatewayConfigErr(g, now)
	if err != nil {
		log.Printf("[Node] gateway config build failed: %v", err)
		return map[string]any{"config_version": g.ConfigVersion, "enabled": false, "tenants": []map[string]any{}}
	}
	return config
}

// gatewayConfigErr is gatewayConfig with store failures surfaced:
// a DB read error must never become an empty snapshot, which the
// node would apply as "every tenant/client deleted".
func (ws *WebServer) gatewayConfigErr(g *database.Gateway, now int64) (map[string]any, error) {
	config, _, err := ws.gatewayConfigErrBoundary(g, now)
	return config, err
}

// gatewayConfigErrBoundary also returns the next time-driven flip
// inside the snapshot (client/reseller expiry, trial end): the
// heartbeat hash cache is valid until then or a version bump,
// whichever comes first (round 8).
func (ws *WebServer) gatewayConfigErrBoundary(g *database.Gateway, now int64) (map[string]any, int64, error) {
	boundary := now + 24*3600
	noteBoundary := func(at int64) {
		if at > now && at < boundary {
			boundary = at
		}
	}
	approval := g.ApprovalStatus
	if approval == "" {
		approval = database.GatewayAwaitingJoin
	}
	approved := approval == database.GatewayApproved
	enabled := g.Enabled && approved
	nodes := []map[string]any{}
	tenants := []map[string]any{}
	allUsers := []map[string]any{}
	planDefs := map[string][]string{}
	ipNoPassword := ws.ipRegisterNoPassword()
	rules := ws.loadRulesConfig()
	// Preset category toggles ride in every tenant (round 4):
	// without them an external node never saw a toggle change —
	// only custom lists synced.
	presetRules := map[string]bool{}
	for key := range matcher.PresetRuleKeys {
		if v, ok := rules[key].(bool); ok {
			presetRules[key] = v
		}
	}
	customBlocked, _ := rules["custom_blocked"].([]string)
	customDirect, _ := rules["custom_direct"].([]string)
	if customBlocked == nil {
		customBlocked = []string{}
	}
	if customDirect == nil {
		customDirect = []string{}
	}
	if approved {
		// PAYG settlement is the CALLER's job, before gatewayMu is
		// taken (lock order paygMu -> gatewayMu). Billing here
		// deadlocked the join handler, which holds gatewayMu.
		planDefs = ws.planDefinitions()
		resellers, err := ws.db.ListResellers()
		if err != nil {
			return nil, boundary, fmt.Errorf("list resellers for gateway config: %w", err)
		}
		wallets, err := ws.db.ListResellerWallets()
		if err != nil {
			return nil, boundary, fmt.Errorf("list wallets for gateway config: %w", err)
		}
		resellerByID := map[string]*database.Reseller{}
		for i := range resellers {
			resellerByID[resellers[i].ID] = &resellers[i]
		}
		walletByID := map[string]*database.ResellerWallet{}
		for i := range wallets {
			walletByID[wallets[i].ResellerID] = &wallets[i]
		}
		for i := range resellers {
			noteBoundary(resellers[i].ExpiresAt)
			// Round 16: the purchased offer duration flips
			// service-active exactly like a legacy expiry, so
			// it must bound the heartbeat hash cache too — a
			// PAYG panel whose offer ran out kept serving from
			// the cached snapshot until an unrelated bump.
			noteBoundary(resellers[i].PanelOfferExpiresAt)
		}
		for i := range wallets {
			noteBoundary(wallets[i].TrialEndsAt)
		}
		clients, err := ws.db.ListClientsRaw()
		if err != nil {
			return nil, boundary, fmt.Errorf("list clients for gateway config: %w", err)
		}
		logical, err := ws.db.ListLogicalNodes(g.ID)
		if err != nil {
			return nil, boundary, fmt.Errorf("list logical nodes for gateway config: %w", err)
		}
		// Group once: scanning every client per logical node was
		// O(nodes x clients) on every heartbeat.
		clientsByNode := map[string][]*database.Client{}
		for i := range clients {
			clientsByNode[clients[i].NodeID] = append(clientsByNode[clients[i].NodeID], &clients[i])
		}
		for _, node := range logical {
			var users []map[string]any
			var tenantClients []map[string]any
			for _, c := range clientsByNode[node.ID] {
				// Tenant isolation: a reseller gateway only ever
				// receives that reseller's own users; a master
				// gateway receives master users plus users of
				// resellers assigned this node (master mode) —
				// never another tenant's users.
				// Round 33: an admin assignment in
				// AllowedNodeIDs is explicit node sharing and
				// wins over mode/owner (host parity). The old
				// filter silently dropped a sub-reseller's
				// client on a shared parent node: IP showed
				// registered, the tenant never reached the
				// node, DNS REFUSED. Unassigned clients of
				// another tenant still never leak.
				if c.OwnerResellerID != "" && c.OwnerResellerID != g.OwnerResellerID {
					owner := resellerByID[c.OwnerResellerID]
					assigned := false
					if owner != nil {
						for _, id := range owner.AllowedNodeIDs {
							if id == node.ID {
								assigned = true
							}
						}
					}
					if !assigned {
						continue
					}
				}
				serviceActive := true
				if c.OwnerResellerID != "" {
					serviceActive = database.ResellerServiceActive(
						resellerByID[c.OwnerResellerID], walletByID[c.OwnerResellerID], now)
				}
				effective := enabled && node.Enabled && c.Enabled && serviceActive &&
					(c.ExpiresAt.IsZero() || c.ExpiresAt.Unix() > now)
				var expires int64
				if !c.ExpiresAt.IsZero() {
					expires = c.ExpiresAt.Unix()
					noteBoundary(expires)
				}
				// The capped (newest-wins) address list is
				// computed once and shared by users[] and
				// tenants[].clients[] so the two views of the
				// same snapshot can never disagree.
				capIPs := c.MaxClients
				ips := c.AllowedIPs
				limit := 16
				if capIPs > 0 {
					limit = capIPs
				}
				if len(ips) > limit {
					ips = ips[len(ips)-limit:]
				}
				if ips == nil {
					ips = []string{}
				}
				users = append(users, map[string]any{
					"user_id": c.ID, "username": c.Name, "node_id": node.ID,
					"tenant_id": node.TenantID, "plan": "gaming",
					"registered_ip": strings.Join(ips, ","),
					"max_clients":   c.MaxClients, "expires_at": expires,
					"enabled": c.Enabled, "effective_enabled": effective,
					"reseller_id": c.OwnerResellerID, "note": c.Note,
					"download_enabled":    downloadEnabledFor(c),
					"traffic_cap_bytes":   trafficGBToBytes(c.TrafficLimitGB), // round 19: negative/NaN/huge stored GB clamps, never a negative cap to the node
					"traffic_reset_cycle": c.TrafficResetCycle,
					"usage_reset_at":      c.TrafficManualResetAt,
				})
				policies := c.CustomPolicies
				if policies == nil {
					policies = []string{}
				}
				tenantClients = append(tenantClients, map[string]any{
					"id": c.ID, "name": c.Name, "allowed_ips": ips,
					"profile_plan": "gaming", "custom_policies": policies,
					"download_enabled": downloadEnabledFor(c), "max_clients": capIPs,
					"traffic_limit_gb":   c.TrafficLimitGB,
					"traffic_used_bytes": c.TrafficUsedBytes,
					"expires_at":         expires, "enabled": effective,
					"note": c.Note, "traffic_reset_cycle": c.TrafficResetCycle,
					"traffic_reset_at": c.TrafficManualResetAt,
					"token":            c.Token, "register_secret": c.RegisterSecret,
				})
			}
			if users == nil {
				users = []map[string]any{}
			}
			if tenantClients == nil {
				tenantClients = []map[string]any{}
			}
			allUsers = append(allUsers, users...)
			sni := node.SNIDomains
			if sni == nil {
				sni = []string{}
			}
			regIPs := node.RegisteredUserIPs
			if regIPs == nil {
				regIPs = []string{}
			}
			nodes = append(nodes, map[string]any{
				"node_id": node.ID, "tenant_id": node.TenantID, "name": node.Name,
				"enabled": node.Enabled, "effective_enabled": enabled && node.Enabled,
				"plan": "gaming", "sni_domains": sni,
				"registered_user_ips": regIPs, "users": users,
				"ip_register_no_password": ipNoPassword,
			})
			domain := ""
			if len(sni) > 0 {
				domain = sni[0]
			}
			tenants = append(tenants, map[string]any{
				"tenant_id": node.TenantID, "node_id": node.ID, "name": node.Name,
				"enabled": node.Enabled, "domain": domain, "sni_domains": sni,
				"allowed_plans": []string{"gaming"}, "plan_definitions": planDefs,
				"allow_all": false, "rules": presetRules, "custom_blocked": customBlocked,
				"custom_direct": customDirect, "clients": tenantClients,
				// Node-level registered IPs/CIDRs ride the tenant
				// itself (not only nodes[]): the node authorizes
				// matching sources for THIS tenant only.
				"registered_user_ips": regIPs,
				// Master opt-in rides the tenant so the node
				// portal registers by token alone and shows
				// no secret field/text (per panel/tenant).
				"ip_register_no_password": ipNoPassword,
			})
		}
	}
	plans := []map[string]any{}
	if approved {
		plans = append(plans, map[string]any{
			"id": "gaming", "label_en": "Gaming", "label_fa": "گیمینگ",
			"policies": planDefs["gaming"],
		})
	}
	return map[string]any{
		"config_version": g.ConfigVersion, "cache_flush_seq": g.CacheFlushSeq,
		"enabled": enabled, "service_active": enabled,
		"approval_status": approval, "gateway_id": g.ID, "name": g.Name,
		"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
		"management":                 map[string]any{"mode": "outbound_heartbeat_pull", "inbound_port_required": false},
		"service_ports":              map[string]int{"dns": 53, "https_sni": 443, "http": 80},
		"sync": map[string]any{
			"mode": "heartbeat_pull", "routing_config_included": approved,
			"assigned_users_included": approved, "plan_catalog_included": approved,
			"plan_definitions_synced": approved,
		},
		"nodes": nodes, "tenants": tenants, "plans": plans,
		"ip_register_no_password": ipNoPassword,
		"plan_definitions":        planDefs, "users": allUsers,
		"transports": map[string]any{
			"doh_enabled": boolOrDefault(g.DoHEnabled, true),
			"dot_enabled": boolOrDefault(g.DoTEnabled, true),
			"acme_domain": g.ACMEDomain, "acme_email": g.ACMEEmail,
			"acme_seq": g.ACMESeq,
		},
	}, boundary, nil
}

// downloadEnabledFor derives the tenant download policy from the
// account's own policies instead of the hardcoded true that made
// the field dead on the panel side.
func downloadEnabledFor(c *database.Client) bool {
	for _, p := range c.CustomPolicies {
		if p == "enable_downloads" {
			return true
		}
	}
	return false
}

// --- join / heartbeat ------------------------------------------------------------

// nodeTransportListener is one DoT/DoH listener's structured
// heartbeat state (round 42).
type nodeTransportListener struct {
	Transport       string   `json:"transport"`
	Wanted          bool     `json:"wanted"`
	Serving         bool     `json:"serving"`
	State           string   `json:"state"`
	Port            int      `json:"port"`
	BindAddress     string   `json:"bind_address,omitempty"`
	BindAddresses   []string `json:"bind_addresses,omitempty"`
	IntendedAddress string   `json:"intended_address,omitempty"`
	CertHostname    string   `json:"cert_hostname,omitempty"`
	CertStatus      string   `json:"cert_status,omitempty"`
	DeferReason     string   `json:"defer_reason,omitempty"`
	BindError       string   `json:"bind_error,omitempty"`
	ExtraBindErrors []string `json:"extra_bind_errors,omitempty"`
}

type nodeReport struct {
	JoinCode   string `json:"join_code"`
	InstanceID string `json:"instance_id"`
	NodeID     string `json:"node_id"`
	GatewayID  string `json:"gateway_id"`
	Mode       string `json:"mode"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Arch       string `json:"arch"`
	BindIP     string `json:"bind_ip"`
	PublicIP   string `json:"public_ip"`
	// SecondaryPublicIP: the node's second address, reported
	// only while plain DNS really serves there (round 22).
	SecondaryPublicIP string         `json:"secondary_public_ip"`
	Domain            string         `json:"domain"`
	Hostname          string         `json:"hostname"`
	PublicKey         string         `json:"public_key"`
	KeyFingerprint    string         `json:"key_fingerprint"`
	Ports             map[string]int `json:"ports"`
	State             string         `json:"state"`
	Enabled           bool           `json:"enabled"`
	Serving           bool           `json:"serving"`
	ConfigVersion     int64          `json:"config_version"`
	// ConfigHash is the stable hash of the snapshot the agent last
	// applied (round 6): when it still matches, the heartbeat
	// answer omits the full config.
	ConfigHash string `json:"config_hash"`
	Health     struct {
		State         string `json:"state"`
		Serving       bool   `json:"serving"`
		ConfigVersion int64  `json:"config_version"`
		LastError     string `json:"last_error"`
		UptimeSec     int64  `json:"uptime_sec"`
		// Round 71: real relay bind outcome. Optional ports
		// that failed to bind ride RelayBindError so a
		// "serving" node with a dead PlayStation port does
		// not read as fully healthy.
		RelayBoundPorts []int  `json:"relay_bound_ports"`
		RelayBindError  string `json:"relay_bind_error"`
	} `json:"health"`
	Usage struct {
		DNSQueries  uint64  `json:"dns_queries"`
		BytesSent   uint64  `json:"bytes_sent"`
		BytesRecv   uint64  `json:"bytes_recv"`
		CPUPercent  float64 `json:"cpu_percent"`
		MemPercent  float64 `json:"mem_percent"`
		DiskPercent float64 `json:"disk_percent"`
		DiskFreeMB  float64 `json:"disk_free_mb"`
		UptimeSec   int64   `json:"uptime_sec"`
	} `json:"usage"`
	Tenants []struct {
		TenantID    string `json:"tenant_id"`
		Clients     int    `json:"clients"`
		TrafficUsed uint64 `json:"traffic_used_bytes"`
		ClientUsage []struct {
			ID               string   `json:"id"`
			TrafficUsedBytes uint64   `json:"traffic_used_bytes"`
			AllowedIPs       []string `json:"allowed_ips"`
			MaxClients       int      `json:"max_clients"`
			TrafficResetAt   int64    `json:"traffic_reset_at"`
			// Last plain query summary (round 83).
			LastPlainQueryAt       int64  `json:"last_plain_query_at"`
			LastPlainQueryProtocol string `json:"last_plain_query_protocol"`
			LastPlainQueryAction   string `json:"last_plain_query_action"`
			LastPlainQueryIP       string `json:"last_plain_query_ip"`
		} `json:"client_usage"`
	} `json:"tenants"`
	UpdateStatus *string `json:"update_status"`
	// ReinstallStatus is the node's report on a panel-requested
	// reinstall (see node_reinstall.go for the contract).
	ReinstallStatus *nodeReinstallReport `json:"reinstall_status"`
	// BenchmarkResult is the node's report on a panel-requested
	// upstream benchmark (see node_benchmark.go for the contract).
	BenchmarkResult *nodeBenchmarkReport `json:"benchmark_result"`
	// RecentQueries is the node's last query-log batch for the
	// admin live log (1.0.38). Stored verbatim (capped) on the
	// gateway; never exposed to resellers/buyers.
	RecentQueries []map[string]any `json:"recent_queries"`
	Transports    struct {
		DoHRunning bool   `json:"doh_running"`
		DoTRunning bool   `json:"dot_running"`
		Available  bool   `json:"available"`
		Error      string `json:"error"`
		CertExpiry int64  `json:"cert_not_after"`
		ACMEStatus string `json:"acme_status"`
		// Hostname/Shared: the gateway's shared DoT hostname
		// reported by the node (round 20 multi-panel).
		Hostname        string `json:"hostname"`
		Shared          bool   `json:"shared"`
		DoHProbeOK      bool   `json:"doh_probe_ok"`
		DoTProbeOK      bool   `json:"dot_probe_ok"`
		ProbeCheckedAt  int64  `json:"probe_checked_at"`
		ProbeError      string `json:"probe_error"`
		FirewallOK      bool   `json:"firewall_ok"`
		FirewallError   string `json:"firewall_error"`
		FirewallWarning string `json:"firewall_warning"`
		// Round 53 helper detail (ports/rules/backends/time).
		FirewallPorts     []int    `json:"firewall_ports"`
		FirewallRules     []string `json:"firewall_rules"`
		FirewallBackends  []string `json:"firewall_backends"`
		FirewallCheckedAt int64    `json:"firewall_checked_at"`
		// Round 42 structured per-listener state.
		Listeners []nodeTransportListener `json:"listeners"`
		// Plain UDP/TCP 53 path report (listener, plain
		// firewall, unsampled activity).
		PlainDNS *plainDNSReport `json:"plain_dns"`
	} `json:"transports"`
}

// Heartbeat string caps (round 20): a heartbeat body may be
// 16MiB of per-client usage, but every free-text field stored
// on the gateway (version, errors, status, recent queries…)
// is capped individually, and the RecentQueries batch is
// capped in total bytes — one hostile/buggy node must not
// persist megabytes of strings into the gateway record that
// every panel list then loads.
const (
	nodeReportStringCap       = 256
	nodeReportErrorCap        = 1024
	nodeReportRecentQueryCap  = 50
	nodeReportRecentBytesCap  = 32 << 10
	nodeReportRecentValueCap  = 256
	nodeReportRecentFieldsCap = 16
)

func capNodeString(v string, max int) string {
	if len(v) <= max {
		return v
	}
	return v[:max]
}

// sanitizeNodeReport caps every string in a heartbeat/join
// report in place. Identity fields (instance/gateway ids,
// public key) are capped well above their real sizes so a
// legitimate report is never altered.
func sanitizeNodeReport(rep *nodeReport) {
	if rep == nil {
		return
	}
	cap256 := func(v *string) { *v = capNodeString(*v, nodeReportStringCap) }
	for _, v := range []*string{
		&rep.JoinCode, &rep.InstanceID, &rep.NodeID, &rep.GatewayID,
		&rep.Mode, &rep.Name, &rep.Version, &rep.Arch, &rep.BindIP,
		&rep.PublicIP, &rep.SecondaryPublicIP, &rep.Domain, &rep.Hostname, &rep.KeyFingerprint,
		&rep.State, &rep.ConfigHash, &rep.Health.State,
		&rep.Transports.ACMEStatus, &rep.Transports.Hostname,
	} {
		cap256(v)
	}
	if rep.UpdateStatus != nil {
		*rep.UpdateStatus = capNodeString(*rep.UpdateStatus, nodeReportStringCap)
	}
	rep.PublicKey = capNodeString(rep.PublicKey, 512)
	rep.Health.LastError = capNodeString(rep.Health.LastError, nodeReportErrorCap)
	rep.Health.RelayBindError = capNodeString(rep.Health.RelayBindError, nodeReportErrorCap)
	if len(rep.Health.RelayBoundPorts) > 32 {
		rep.Health.RelayBoundPorts = rep.Health.RelayBoundPorts[:32]
	}
	rep.Transports.Error = capNodeString(rep.Transports.Error, nodeReportErrorCap)
	rep.Transports.ProbeError = capNodeString(rep.Transports.ProbeError, nodeReportErrorCap)
	rep.Transports.FirewallError = capNodeString(rep.Transports.FirewallError, nodeReportErrorCap)
	rep.Transports.FirewallWarning = capNodeString(rep.Transports.FirewallWarning, nodeReportErrorCap)
	// Round 53: bound the helper-detail lists like every
	// other heartbeat list.
	if len(rep.Transports.FirewallPorts) > 16 {
		rep.Transports.FirewallPorts = rep.Transports.FirewallPorts[:16]
	}
	for _, list := range []*[]string{
		&rep.Transports.FirewallRules,
		&rep.Transports.FirewallBackends,
	} {
		if len(*list) > 16 {
			*list = (*list)[:16]
		}
		for i := range *list {
			(*list)[i] = capNodeString((*list)[i], 64)
		}
	}
	// Round 42: at most the two real transports, every string
	// capped, address/error lists bounded.
	if len(rep.Transports.Listeners) > 4 {
		rep.Transports.Listeners = rep.Transports.Listeners[:4]
	}
	for i := range rep.Transports.Listeners {
		l := &rep.Transports.Listeners[i]
		l.Transport = capNodeString(l.Transport, 16)
		l.State = capNodeString(l.State, 32)
		l.BindAddress = capNodeString(l.BindAddress, 64)
		l.IntendedAddress = capNodeString(l.IntendedAddress, 64)
		l.CertHostname = capNodeString(l.CertHostname, nodeReportStringCap)
		l.CertStatus = capNodeString(l.CertStatus, 32)
		l.DeferReason = capNodeString(l.DeferReason, nodeReportErrorCap)
		l.BindError = capNodeString(l.BindError, nodeReportErrorCap)
		if len(l.BindAddresses) > 8 {
			l.BindAddresses = l.BindAddresses[:8]
		}
		for j := range l.BindAddresses {
			l.BindAddresses[j] = capNodeString(l.BindAddresses[j], 64)
		}
		if len(l.ExtraBindErrors) > 8 {
			l.ExtraBindErrors = l.ExtraBindErrors[:8]
		}
		for j := range l.ExtraBindErrors {
			l.ExtraBindErrors[j] = capNodeString(l.ExtraBindErrors[j], nodeReportErrorCap)
		}
	}
	if len(rep.Ports) > 16 {
		ports := make(map[string]int, 16)
		for k, v := range rep.Ports {
			if len(ports) >= 16 {
				break
			}
			ports[capNodeString(k, 64)] = v
		}
		rep.Ports = ports
	}
	for i := range rep.Tenants {
		rep.Tenants[i].TenantID = capNodeString(rep.Tenants[i].TenantID, nodeReportStringCap)
		for j := range rep.Tenants[i].ClientUsage {
			cu := &rep.Tenants[i].ClientUsage[j]
			cu.ID = capNodeString(cu.ID, nodeReportStringCap)
			if len(cu.AllowedIPs) > 128 {
				cu.AllowedIPs = cu.AllowedIPs[:128]
			}
			for k := range cu.AllowedIPs {
				cu.AllowedIPs[k] = capNodeString(cu.AllowedIPs[k], 64)
			}
			cu.LastPlainQueryProtocol = capNodeString(cu.LastPlainQueryProtocol, 16)
			cu.LastPlainQueryAction = capNodeString(cu.LastPlainQueryAction, 64)
			cu.LastPlainQueryIP = capNodeString(cu.LastPlainQueryIP, 64)
		}
	}
	if rep.ReinstallStatus != nil {
		rep.ReinstallStatus.ID = capNodeString(rep.ReinstallStatus.ID, nodeReportStringCap)
		rep.ReinstallStatus.State = capNodeString(rep.ReinstallStatus.State, 64)
		rep.ReinstallStatus.Message = capNodeString(rep.ReinstallStatus.Message, nodeReportErrorCap)
	}
	if rep.BenchmarkResult != nil {
		rep.BenchmarkResult.ID = capNodeString(rep.BenchmarkResult.ID, nodeReportStringCap)
		rep.BenchmarkResult.State = capNodeString(rep.BenchmarkResult.State, 64)
		rep.BenchmarkResult.Message = capNodeString(rep.BenchmarkResult.Message, nodeReportErrorCap)
		if len(rep.BenchmarkResult.Upstreams) > 64 {
			rep.BenchmarkResult.Upstreams = rep.BenchmarkResult.Upstreams[:64]
		}
		for i := range rep.BenchmarkResult.Upstreams {
			rep.BenchmarkResult.Upstreams[i].Address = capNodeString(rep.BenchmarkResult.Upstreams[i].Address, nodeReportStringCap)
		}
	}
	rep.RecentQueries = sanitizeRecentQueries(rep.RecentQueries)
	// Plain report: validated/capped; ReceivedAt is stamped
	// by the panel at record time, not by the node.
	if rep.Transports.PlainDNS != nil {
		rep.Transports.PlainDNS = sanitizePlainDNSReport(
			rep.Transports.PlainDNS, time.Now().Unix())
		rep.Transports.PlainDNS.ReceivedAt = 0
	}
}

// sanitizeRecentQueries caps the query-log batch: at most 50
// rows, at most 16 scalar fields per row with string values
// capped, and a total marshaled byte budget (oldest rows drop
// first). Non-scalar values are dropped, never stored nested.
func sanitizeRecentQueries(rows []map[string]any) []map[string]any {
	if len(rows) > nodeReportRecentQueryCap {
		rows = rows[len(rows)-nodeReportRecentQueryCap:]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		clean := make(map[string]any, len(row))
		for k, v := range row {
			if len(clean) >= nodeReportRecentFieldsCap {
				break
			}
			key := capNodeString(k, 64)
			switch val := v.(type) {
			case string:
				clean[key] = capNodeString(val, nodeReportRecentValueCap)
			case float64, bool, nil:
				clean[key] = val
			}
		}
		out = append(out, clean)
	}
	for len(out) > 0 {
		raw, err := json.Marshal(out)
		if err != nil {
			return nil
		}
		if len(raw) <= nodeReportRecentBytesCap {
			return out
		}
		out = out[1:]
	}
	return out
}

// recordGatewayReport applies a heartbeat report to the FRESHEST
// stored gateway row under gatewayMu. Saving the caller's copy
// (read before the report was parsed) used to overwrite any bump,
// rotation, approval or flush that landed in between — and to
// resurrect a gateway deleted in that window. A row that is gone
// stays gone.
func (ws *WebServer) recordGatewayReport(g *database.Gateway, rep *nodeReport, now int64) error {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	return ws.recordGatewayReportLocked(g, rep, now)
}

// errGatewayCredentialStale: the credential/approval the heartbeat
// authenticated with no longer matches the stored row (revoked,
// rejected, rotated or re-joined while the request was in
// flight). The report must not land.
var errGatewayCredentialStale = fmt.Errorf("gateway credential no longer valid")

// recordGatewayReportChecked is recordGatewayReport with the
// final approval/credential review INSIDE gatewayMu, on the
// freshest row, before any report field is applied (round 17).
// The old flow applied the report first and reviewed approval/
// credential afterwards on a reload: a revoke landing between
// the auth lookup and the report still got its heartbeat state,
// usage and reinstall report written over the revoked row.
func (ws *WebServer) recordGatewayReportChecked(g *database.Gateway, rep *nodeReport, now int64, digest, kind string) error {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	fresh, err := ws.db.GetGateway(g.ID)
	if err != nil || fresh == nil {
		if err != nil {
			return err
		}
		return fmt.Errorf("gateway %s not found", g.ID)
	}
	if gatewayCredentialKind(fresh, digest) != kind {
		return errGatewayCredentialStale
	}
	switch kind {
	case "final", "previous":
		if fresh.ApprovalStatus != database.GatewayApproved {
			return errGatewayCredentialStale
		}
		if kind == "previous" && fresh.PrevExpiresAt > 0 && now > fresh.PrevExpiresAt {
			return errGatewayCredentialStale
		}
	case "provisional":
		switch fresh.ApprovalStatus {
		case database.GatewayPendingApproval, database.GatewayApproved,
			database.GatewayRejected:
		default:
			return errGatewayCredentialStale
		}
		if fresh.ProvisionalExpiresAt > 0 && now > fresh.ProvisionalExpiresAt {
			return errGatewayCredentialStale
		}
	default:
		return errGatewayCredentialStale
	}
	if fresh.InstanceID != "" && rep.InstanceID != fresh.InstanceID {
		return errGatewayCredentialStale
	}
	if g.PublicKey != "" && fresh.PublicKey != g.PublicKey {
		return errGatewayCredentialStale
	}
	*g = *fresh
	return ws.recordGatewayReportLocked(g, rep, now)
}

func (ws *WebServer) recordGatewayReportLocked(g *database.Gateway, rep *nodeReport, now int64) error {
	sanitizeNodeReport(rep)
	if fresh, err := ws.db.GetGateway(g.ID); err == nil && fresh != nil {
		*g = *fresh
	} else {
		log.Printf("[Node] heartbeat report for gateway %s dropped: reload failed: %v", g.ID, err)
		if err != nil {
			return err
		}
		return fmt.Errorf("gateway %s not found", g.ID)
	}
	// A finished node update clears its own directive: the node now
	// runs the target version, or it reports the rolled-back
	// failure. Leaving the directive in place re-pushed the same
	// update on every heartbeat — after a rollback that is an
	// install/rollback loop.
	if g.UpdateVersion != "" {
		reported := strings.TrimPrefix(strings.TrimSpace(rep.Version), "v")
		target := strings.TrimPrefix(strings.TrimSpace(g.UpdateVersion), "v")
		reportedUpdate := ""
		if rep.UpdateStatus != nil {
			reportedUpdate = *rep.UpdateStatus
		}
		failed := strings.HasPrefix(reportedUpdate, "failed-rolled-back:") &&
			strings.Contains(reportedUpdate, g.UpdateVersion)
		reached := reported != "" && !nodeVersionOlderThan(reported, target)
		if reached || failed {
			g.UpdateVersion, g.UpdateURL, g.UpdateSHA256 = "", "", ""
			if failed {
				g.UpdateStatus = reportedUpdate
			}
			if reached {
				// The node passed the target (maybe via another
				// panel): a downgrade note for it is history.
				empty := ""
				rep.UpdateStatus = &empty
				g.UpdateStatus = ""
				if strings.Contains(strings.ToLower(g.LastHealthMessage), "downgrade refused") {
					g.LastHealthMessage = ""
				}
			}
		}
	}
	wasOnline := g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds &&
		g.LastReportedStatus == "serving"
	before := *g
	// Offline transitions are the 60s watcher's job (round 6):
	// sweeping every gateway inside every heartbeat, under
	// gatewayMu, made each node's ping O(all gateways).
	ws.startNodeOfflineWatcher()
	if rep.Version != "" {
		g.Version = rep.Version
	}
	if rep.Arch != "" {
		g.Arch = rep.Arch
	}
	if rep.Domain != "" {
		g.LastReportedDomain = rep.Domain
	}
	if ip := canonicalNodeIP(rep.PublicIP); ip != "" {
		g.LastReportedIP = ip
	}
	// Round 22: the secondary is stored only as a usable,
	// distinct address of this same gateway, and a heartbeat
	// that stops reporting it (removed address, failed bind,
	// older node) clears it — never deliver a dead second
	// address, a duplicate, or a public resolver.
	if ip := canonicalNodeIP(rep.SecondaryPublicIP); ip != "" &&
		ip != g.LastReportedIP && ip != usableNodeIP(g.ServerIP) {
		g.LastReportedSecondaryIP = ip
	} else {
		g.LastReportedSecondaryIP = ""
	}
	if rep.PublicKey != "" && g.PublicKey == "" {
		// Pin once (at join); a heartbeat must never re-pin the
		// identity key to a different one.
		g.PublicKey = rep.PublicKey
	}
	if g.InstanceID == "" && rep.InstanceID != "" {
		// Round 61: pin the instance too; an unpinned gateway
		// accepted any instance from a copied credential.
		g.InstanceID = rep.InstanceID
	}
	// Fingerprint is always derived from the pinned key,
	// never trusted from the report (round 58).
	if fp := deriveKeyFingerprint(g.PublicKey); fp != "" {
		g.KeyFingerprint = fp
	}
	g.LastHeartbeatAt = now
	g.LastReportedStatus = rep.State
	g.LastHealthStatus = rep.Health.State
	g.LastError = rep.Health.LastError
	// Round 71: a degraded relay bind (optional port held by
	// another service) surfaces through the existing
	// last-error channel instead of hiding behind "serving".
	if rep.Health.RelayBindError != "" {
		note := "relay bind degraded: " + rep.Health.RelayBindError
		if g.LastError == "" {
			g.LastError = note
		} else if !strings.Contains(g.LastError, note) {
			g.LastError = capNodeString(
				g.LastError+"; "+note, nodeReportErrorCap)
		}
	}
	if g.LastError != "" {
		g.LastErrorAt = now
	}
	g.CPUPercent, g.MemoryPercent = rep.Usage.CPUPercent, rep.Usage.MemPercent
	g.DiskPercent, g.DiskFreeMB = rep.Usage.DiskPercent, rep.Usage.DiskFreeMB
	if rep.Usage.UptimeSec > 0 {
		g.UptimeSeconds = rep.Usage.UptimeSec
	} else if rep.Health.UptimeSec > 0 {
		g.UptimeSeconds = rep.Health.UptimeSec
	}
	if rep.ConfigVersion > 0 {
		g.LastAppliedConfigVersion = rep.ConfigVersion
	} else if rep.Health.ConfigVersion > 0 {
		g.LastAppliedConfigVersion = rep.Health.ConfigVersion
	}
	if rep.UpdateStatus != nil {
		// Explicit empty clears a stale note after restart/update;
		// an older node omitting the field keeps panel-side state.
		g.UpdateStatus = *rep.UpdateStatus
	} else if strings.Contains(strings.ToLower(g.UpdateStatus), "downgrade refused") {
		// Older nodes omit update_status after restart: once the
		// running version reaches the version named in the stale
		// downgrade note, that note is history.
		if i := strings.Index(strings.ToLower(g.UpdateStatus), "running "); i >= 0 {
			rest := strings.Fields(g.UpdateStatus[i+len("running "):])
			if len(rest) > 0 && rep.Version != "" &&
				!nodeVersionOlderThan(rep.Version, strings.Trim(rest[0], "v;,")) {
				g.UpdateStatus = ""
				if strings.Contains(strings.ToLower(g.LastHealthMessage), "downgrade refused") {
					g.LastHealthMessage = ""
				}
			}
		}
	}
	// Panel-requested reinstall report: only the current request
	// id, forward transitions only (applyReinstallReport). A
	// changed state is material, so it saves immediately below.
	applyReinstallReport(g, rep.ReinstallStatus, now)
	// Panel-requested upstream benchmark report: only the
	// current request id, forward transitions only
	// (applyBenchmarkReport). A changed state is material, so
	// it saves immediately below.
	applyBenchmarkReport(g, rep.BenchmarkResult, now)
	g.DoHRunning = rep.Transports.DoHRunning
	g.DoTRunning = rep.Transports.DoTRunning
	g.DoHProbeOK = rep.Transports.DoHProbeOK
	g.DoTProbeOK = rep.Transports.DoTProbeOK
	g.ProbeCheckedAt = rep.Transports.ProbeCheckedAt
	g.ProbeError = capNodeString(rep.Transports.ProbeError, nodeReportErrorCap)
	g.FirewallOK = rep.Transports.FirewallOK
	g.FirewallError = capNodeString(rep.Transports.FirewallError, nodeReportErrorCap)
	g.FirewallWarning = capNodeString(rep.Transports.FirewallWarning, nodeReportErrorCap)
	// Round 53: helper port/rule/backend/time record, stored
	// as one JSON detail. An older node omitting it clears
	// the field rather than leaving a stale claim behind.
	if len(rep.Transports.FirewallPorts) > 0 ||
		len(rep.Transports.FirewallRules) > 0 ||
		rep.Transports.FirewallCheckedAt > 0 {
		detail := map[string]any{
			"ports":      rep.Transports.FirewallPorts,
			"rules":      rep.Transports.FirewallRules,
			"backends":   rep.Transports.FirewallBackends,
			"checked_at": rep.Transports.FirewallCheckedAt,
		}
		if raw, err := json.Marshal(detail); err == nil {
			g.FirewallDetailJSON = string(raw)
		}
	} else {
		g.FirewallDetailJSON = ""
	}
	// Round 42: structured listener state, stored verbatim
	// (sanitized above). An older node omitting it clears the
	// field rather than leaving a stale bind address behind.
	if len(rep.Transports.Listeners) > 0 {
		if raw, err := json.Marshal(rep.Transports.Listeners); err == nil {
			g.TransportListenersJSON = string(raw)
		}
	} else {
		g.TransportListenersJSON = ""
	}
	// Plain report stored verbatim (sanitized above); an
	// older node omitting it clears the field rather than
	// leaving a stale listener/activity claim behind.
	if rep.Transports.PlainDNS != nil {
		stored := *rep.Transports.PlainDNS
		stored.ReceivedAt = now
		if raw, err := json.Marshal(stored); err == nil {
			g.PlainDNSJSON = string(raw)
		}
	} else {
		g.PlainDNSJSON = ""
	}
	if p := rep.Ports["doh"]; p >= 1 && p <= 65535 {
		g.DoHPort = p
	}
	if p := rep.Ports["dot"]; p >= 1 && p <= 65535 {
		g.DoTPort = p
	}
	g.TransportsAvail = rep.Transports.Available
	g.TransportsError = rep.Transports.Error
	if rep.Transports.CertExpiry > 0 {
		g.CertNotAfter = rep.Transports.CertExpiry
	}
	if rep.Transports.ACMEStatus != "" {
		g.ACMEStatus = rep.Transports.ACMEStatus
	}
	if host, err := normalizeResellerSubDomain(rep.Transports.Hostname); err == nil && host != "" {
		// The node's shared DoT hostname (round 20): every
		// panel of this gateway shows/advertises this name.
		g.TransportHostname = host
		g.TransportShared = rep.Transports.Shared
	}
	if len(rep.RecentQueries) > 0 {
		batch := rep.RecentQueries
		if len(batch) > 50 {
			batch = batch[len(batch)-50:]
		}
		if raw, err := json.Marshal(batch); err == nil {
			g.RecentQueriesJSON = string(raw)
			g.RecentQueriesAt = now
		}
	}
	stats, _ := json.Marshal(map[string]any{
		"dns_queries": rep.Usage.DNSQueries, "bytes_sent": rep.Usage.BytesSent,
		"bytes_recv": rep.Usage.BytesRecv, "state": rep.State, "serving": rep.Serving,
	})
	g.StatsJSON = string(stats)
	usageTotal := rep.Usage.BytesSent + rep.Usage.BytesRecv
	if usageTotal < rep.Usage.BytesSent || usageTotal > 1<<62 {
		usageTotal = 1 << 62
	}
	g.UsageBytes = int64(usageTotal)
	var clientCount int64
	for _, t := range rep.Tenants {
		if t.Clients > 0 {
			clientCount += int64(t.Clients)
		}
	}
	g.LastClientCount = clientCount
	// Clamp reported percents into sane ranges.
	clampPct := func(v float64, max float64) float64 {
		if v < 0 || v != v {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	g.CPUPercent = clampPct(g.CPUPercent, 1000)
	g.MemoryPercent = clampPct(g.MemoryPercent, 100)
	g.DiskPercent = clampPct(g.DiskPercent, 100)
	if g.DiskFreeMB < 0 {
		g.DiskFreeMB = 0
	}
	g.UpdatedAt = now
	// Save only on a material change, or when the volatile fields
	// (heartbeat stamp, CPU/mem, stats, recent queries) are due
	// their throttle refresh (round 6). The 45s throttle stays
	// well inside the 120s online window at a 30s heartbeat, and
	// a transition to online is material by construction
	// (LastReportedStatus / first heartbeat).
	if gatewayReportMaterialChange(&before, g) || before.LastHeartbeatAt == 0 ||
		now-before.LastHeartbeatAt >= 45 {
		if err := ws.db.SaveGateway(*g); err != nil {
			log.Printf("[Node] heartbeat report for gateway %s was not saved: %v", g.ID, err)
			return err
		}
	} else {
		// Keep the caller's copy consistent with the store for
		// the volatile stamp the online check reads.
		g.LastHeartbeatAt = before.LastHeartbeatAt
	}
	// The online event fires only after the report is durably
	// saved AND the node reports itself serving: a failed save or
	// a degraded node must not announce a false online.
	if !wasOnline && g.Enabled && g.ApprovalStatus == database.GatewayApproved &&
		rep.Serving && rep.State == "serving" {
		ws.emitPublicEvent("node.online", map[string]any{
			"gateway_id": g.ID, "name": g.Name, "owner_reseller_id": g.OwnerResellerID,
		})
	}
	return nil
}

func nodeAPIError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"status": code, "error": code, "code": code})
}

// reloadGateway re-reads a gateway after a write; a failed reload
// is a clean 500, never a nil dereference in the config builder.
func (ws *WebServer) reloadGateway(w http.ResponseWriter, id string) (*database.Gateway, bool) {
	g, err := ws.db.GetGateway(id)
	if err != nil || g == nil {
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return nil, false
	}
	return g, true
}

func (ws *WebServer) handleNodeJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	rawBody, ok := readNodeBody(w, r, nodeJoinMaxBody)
	if !ok {
		return
	}
	var rep nodeReport
	if err := json.Unmarshal(rawBody, &rep); err != nil ||
		strings.TrimSpace(rep.JoinCode) == "" || strings.TrimSpace(rep.InstanceID) == "" {
		nodeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// The join must be signed by the identity key it registers:
	// otherwise anyone holding a leaked join code could pin THEIR
	// key (or none) and the approved fingerprint would be fiction.
	signedKey, sigOK := verifyNodeSignature(r, rawBody, "")
	if !sigOK || !strings.EqualFold(signedKey, strings.TrimSpace(rep.PublicKey)) {
		nodeAPIError(w, http.StatusForbidden, "invalid_node_signature")
		return
	}
	now := time.Now().Unix()
	// Settle PAYG before gatewayMu (lock order paygMu -> gatewayMu)
	// so an exhausted panel drops out of the config below — only
	// the wallets this gateway can reflect (round 6); the minute
	// scheduler bills everyone. The pre-lookup only scopes the
	// billing; the authoritative check-consume runs under the lock.
	if code, err := ws.db.GetJoinCodeByHash(nodeSecretHash(rep.JoinCode)); err == nil && code != nil {
		if gw, err := ws.db.GetGateway(code.GatewayID); err == nil && gw != nil {
			ws.billGatewayRelatedWallets(gw, now)
		}
	}
	// One-time means one-time under concurrency too: the whole
	// check-consume-issue sequence serialises on gatewayMu, so two
	// simultaneous joins with the same code cannot both mint a
	// provisional credential.
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	code, err := ws.db.GetJoinCodeByHash(nodeSecretHash(rep.JoinCode))
	if err != nil {
		if errors.Is(err, database.ErrJoinCodeNotFound) {
			nodeAPIError(w, http.StatusForbidden, "invalid_join_code")
		} else {
			// A store failure is not a bad code: answering 403
			// would make the node discard a valid code.
			log.Printf("[Node] join code lookup failed: %v", err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}
	if code.RevokedAt != 0 {
		nodeAPIError(w, http.StatusForbidden, "invalid_join_code")
		return
	}
	gateway, err := ws.db.GetGateway(code.GatewayID)
	if err != nil || gateway == nil {
		if err != nil && !errors.Is(err, database.ErrGatewayNotFound) {
			log.Printf("[Node] join gateway lookup failed: %v", err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		nodeAPIError(w, http.StatusForbidden, "invalid_join_code")
		return
	}
	if code.UsedAt != 0 {
		// Idempotent retry: same code + same instance + the EXACT
		// identity key registered at join returns the same
		// provisional (or undelivered final) credential (round 7:
		// instance alone was enough, so anyone holding a leaked
		// code + instance id could sign with their own key and
		// collect the credential). Once the credential has been
		// used (a heartbeat cleared the plaintext copy) the join
		// code is dead: credential stays "" and this is a conflict.
		if gateway.InstanceID == rep.InstanceID && gateway.PublicKey != "" &&
			strings.EqualFold(signedKey, strings.TrimSpace(gateway.PublicKey)) {
			approval := gateway.ApprovalStatus
			credential, status := "", ""
			// Round 20: an expired provisional is dead even on
			// the idempotent join retry — it must not be
			// re-delivered (the heartbeat path already refuses
			// it). The admin issues a fresh join code.
			provisionalExpired := gateway.ProvisionalExpiresAt > 0 &&
				now > gateway.ProvisionalExpiresAt
			if approval == database.GatewayPendingApproval && gateway.ProvisionalCredential != "" &&
				!provisionalExpired {
				credential, status = gateway.ProvisionalCredential, "pending_approval"
			} else if approval == database.GatewayApproved && gateway.PendingCredential != "" &&
				gateway.ProvisionalCredential != "" && !provisionalExpired {
				// Final undelivered AND provisional never used: if
				// the node already heartbeated with the provisional,
				// the final credential is delivered by heartbeat,
				// never again by the join code (a rotation's pending
				// credential likewise stays unreachable here).
				credential, status = gateway.PendingCredential, "approved"
			}
			if credential != "" {
				_ = ws.recordGatewayReportLocked(gateway, &rep, now)
				ws.maybeExternalTransportProbe(gateway)
				ws.maybePlainDNSProbe(gateway)
				fresh, ok := ws.reloadGateway(w, gateway.ID)
				if !ok {
					return
				}
				gateway = fresh
				config, configErr := ws.gatewayConfigErr(gateway, now)
				if configErr != nil {
					log.Printf("[Node] gateway config build failed: %v", configErr)
					nodeAPIError(w, http.StatusInternalServerError, "internal_error")
					return
				}
				enabled := status == "approved" && gateway.Enabled
				writeJSON(w, http.StatusOK, map[string]any{
					"status": status, "code": status, "gateway_id": gateway.ID,
					"node_id": gateway.ID, "name": gateway.Name,
					"approval_status": approval, "enabled": enabled,
					"service_active": enabled, "credential": credential,
					"credential_type": "bearer",
					"public_ip":       gateway.ServerIP, "domain": gateway.Domain,
					"heartbeat_interval_seconds": nodeHeartbeatFastPollSecond,
					"heartbeat_interval_sec":     nodeHeartbeatFastPollSecond,
					"config_version":             config["config_version"], "config": config,
					"server_time": now,
				})
				return
			}
		}
		nodeAPIError(w, http.StatusConflict, "join_code_used")
		return
	}
	if code.ExpiresAt <= now {
		nodeAPIError(w, http.StatusForbidden, "join_code_expired")
		return
	}
	if !gateway.Enabled {
		// Do not consume the code; it works after re-enabling.
		writeJSON(w, http.StatusForbidden, map[string]any{
			"status": "gateway_disabled", "error": "gateway_disabled",
			"gateway_id": gateway.ID, "enabled": false,
		})
		return
	}
	code.UsedAt = now
	if err := ws.db.SaveJoinCode(*code); err != nil {
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	provisional := newNodeSecret("rmd_node_", 32)
	gateway.ProvisionalCredentialHash = nodeSecretHash(provisional)
	gateway.ProvisionalCredential = provisional
	gateway.ProvisionalExpiresAt = now + nodeStaleCredentialTTLSeconds
	gateway.PendingCredential = ""
	gateway.PrevCredentialHash = ""
	gateway.PrevExpiresAt = 0
	gateway.PublicKey = signedKey
	gateway.KeyFingerprint = deriveKeyFingerprint(signedKey)
	gateway.ApprovalStatus = database.GatewayPendingApproval
	gateway.JoinRequestedAt = now
	gateway.ApprovedAt, gateway.RejectedAt = 0, 0
	gateway.InstanceID = rep.InstanceID
	if gateway.JoinedAt == 0 {
		gateway.JoinedAt = now
	}
	gateway.ConfigVersion++
	if err := ws.db.SaveGateway(*gateway); err != nil {
		// The provisional credential was not stored, so it must not
		// be handed out; un-consume the join code for a retry.
		code.UsedAt = 0
		_ = ws.db.SaveJoinCode(*code)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	_ = ws.recordGatewayReportLocked(gateway, &rep, now)
	fresh, ok := ws.reloadGateway(w, gateway.ID)
	if !ok {
		return
	}
	gateway = fresh
	config, configErr := ws.gatewayConfigErr(gateway, now)
	if configErr != nil {
		log.Printf("[Node] gateway config build failed: %v", configErr)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "pending_approval", "code": "pending_approval",
		"gateway_id": gateway.ID, "node_id": gateway.ID, "name": gateway.Name,
		"approval_status": "pending_approval", "enabled": false,
		"service_active": false, "credential": provisional,
		"credential_type": "bearer", "credential_state": "provisional",
		"public_ip": gateway.ServerIP, "domain": gateway.Domain,
		"heartbeat_interval_seconds": nodeHeartbeatFastPollSecond,
		"heartbeat_interval_sec":     nodeHeartbeatFastPollSecond,
		"config_version":             config["config_version"], "config": config,
		"server_time": now,
	})
}

func (ws *WebServer) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	credential := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if credential == r.Header.Get("Authorization") {
		credential = ""
	}
	rawBody, bodyOK := readNodeBody(w, r, nodeHeartbeatMaxBody)
	if !bodyOK {
		return
	}
	var gateway *database.Gateway
	kind := ""
	digest := ""
	if credential != "" {
		digest = nodeSecretHash(credential)
		// Credential-digest index with fresh-record verification
		// (round 6); full scan only on a miss/stale hint.
		found, foundKind, err := ws.lookupGatewayByCredential(digest)
		if err != nil {
			// A store failure must not read as a bad credential:
			// 401 tells the agent its credential is dead and it
			// blocks the connection; 5xx is retryable.
			log.Printf("[Node] heartbeat gateway lookup failed: %v", err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		gateway, kind = found, foundKind
	}
	if gateway == nil {
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	now0 := time.Now().Unix()
	// Stale provisional/previous credentials expire: after the
	// bound they authenticate nobody and are cleared.
	if (kind == "provisional" && gateway.ProvisionalExpiresAt > 0 && now0 > gateway.ProvisionalExpiresAt) ||
		(kind == "previous" && gateway.PrevExpiresAt > 0 && now0 > gateway.PrevExpiresAt) {
		gatewayMu.Lock()
		if cur, err := ws.db.GetGateway(gateway.ID); err == nil && cur != nil {
			if kind == "provisional" {
				cur.ProvisionalCredentialHash, cur.ProvisionalCredential, cur.ProvisionalExpiresAt = "", "", 0
			} else {
				cur.PrevCredentialHash, cur.PrevExpiresAt = "", 0
				// The undelivered final credential dies with the
				// previous one; admin rotates again to recover.
				cur.PendingCredential = ""
			}
			_ = ws.db.SaveGateway(*cur)
		}
		gatewayMu.Unlock()
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	// Signature pinned to the key registered at join. Gateways
	// joined before pinning (no stored key) must present a valid
	// signature with the key they report, which then pins.
	signedKey, sigOK := verifyNodeSignature(r, rawBody, gateway.PublicKey)
	if !sigOK {
		nodeAPIError(w, http.StatusForbidden, "invalid_node_signature")
		return
	}
	var rep nodeReport
	if err := json.Unmarshal(rawBody, &rep); err != nil {
		nodeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Round 61: the body-reported key must be the signing key.
	// Pinning rep.PublicKey unchecked let a bearer-only caller
	// pin a wrong/empty key and lock the real node out.
	if rep.PublicKey != "" && !strings.EqualFold(rep.PublicKey, signedKey) {
		nodeAPIError(w, http.StatusForbidden, "invalid_node_signature")
		return
	}
	if gateway.PublicKey == "" {
		rep.PublicKey = signedKey
	}
	reportedID := rep.GatewayID
	if reportedID == "" {
		reportedID = rep.NodeID
	}
	if reportedID != "" && reportedID != gateway.ID {
		nodeAPIError(w, http.StatusForbidden, "gateway_mismatch")
		return
	}
	// instance_id is mandatory and must be the joined instance:
	// a copied credential on a second machine must not heartbeat
	// as this node by simply omitting the field.
	if strings.TrimSpace(rep.InstanceID) == "" ||
		(gateway.InstanceID != "" && rep.InstanceID != gateway.InstanceID) {
		nodeAPIError(w, http.StatusForbidden, "instance_mismatch")
		return
	}
	now := time.Now().Unix()
	if err := ws.recordGatewayReportChecked(gateway, &rep, now, digest, kind); err != nil {
		if errors.Is(err, errGatewayCredentialStale) {
			nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
			return
		}
		// A heartbeat whose report was not saved must not answer
		// ok: the node would believe its state/usage landed.
		log.Printf("[Node] heartbeat report save failed for gateway %s: %v", gateway.ID, err)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	ws.maybeExternalTransportProbe(gateway)
	ws.maybePlainDNSProbe(gateway)
	fresh, ok := ws.reloadGateway(w, gateway.ID)
	if !ok {
		return
	}
	gateway = fresh
	if kind == "provisional" && gateway.ProvisionalCredential != "" {
		// The provisional credential has been collected and used:
		// drop its plaintext copy so the one-time join code can
		// never re-deliver it (round 7). The hash stays — heartbeat
		// auth is unaffected.
		gatewayMu.Lock()
		if cur, err := ws.db.GetGateway(gateway.ID); err == nil && cur != nil &&
			cur.ProvisionalCredentialHash == digest && cur.ProvisionalCredential != "" {
			cur.ProvisionalCredential = ""
			if err := ws.db.SaveGateway(*cur); err == nil {
				gateway.ProvisionalCredential = ""
			} else {
				log.Printf("[Node] provisional plaintext cleanup for gateway %s failed: %v", gateway.ID, err)
			}
		}
		gatewayMu.Unlock()
	}
	approval := gateway.ApprovalStatus
	if approval != database.GatewayApproved {
		config, configErr := ws.gatewayConfigErr(gateway, now)
		if configErr != nil {
			log.Printf("[Node] gateway config build failed: %v", configErr)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		status := "pending_approval"
		if approval == database.GatewayRejected {
			status = "rejected"
		}
		if approval == database.GatewayRejected {
			// One-shot decision delivery: the provisional
			// credential carried the rejection to the node, and
			// dies with this response. Leaving it valid let a
			// rejected node keep authenticating indefinitely.
			gatewayMu.Lock()
			if cur, err := ws.db.GetGateway(gateway.ID); err == nil && cur != nil &&
				cur.ApprovalStatus == database.GatewayRejected {
				cur.ProvisionalCredentialHash, cur.ProvisionalCredential = "", ""
				cur.ProvisionalExpiresAt, cur.PrevExpiresAt = 0, 0
				cur.CredentialHash, cur.PrevCredentialHash, cur.PendingCredential = "", "", ""
				if err := ws.db.SaveGateway(*cur); err != nil {
					log.Printf("[Node] rejected credential cleanup for gateway %s failed: %v", gateway.ID, err)
				}
			}
			gatewayMu.Unlock()
		}
		// Round 71: pending approval is a decision in
		// flight — fast-poll it; a rejection is terminal
		// and keeps the steady cadence.
		interval := nodeHeartbeatIntervalFor(
			status == "pending_approval", false)
		writeJSON(w, http.StatusOK, map[string]any{
			"status": status, "code": status, "gateway_id": gateway.ID,
			"node_id": gateway.ID, "approval_status": approval,
			"enabled": false, "service_active": false,
			"credential_state": kind, "public_ip": gateway.ServerIP,
			"domain":                     gateway.Domain,
			"heartbeat_interval_seconds": interval,
			"heartbeat_interval_sec":     interval,
			"config_version":             config["config_version"], "config": config,
			"server_time": now,
		})
		return
	}
	delivered := ""
	credentialCleanupErr := ""
	switch kind {
	case "previous", "provisional":
		// The presented credential must still be the stored
		// previous/provisional one: a rotation that landed after
		// the auth lookup must not hand its pending secret to the
		// holder of an older credential.
		stillValid := (kind == "previous" && gateway.PrevCredentialHash == digest) ||
			(kind == "provisional" && gateway.ProvisionalCredentialHash == digest)
		if !stillValid {
			nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
			return
		}
		delivered = gateway.PendingCredential
		if delivered == "" {
			nodeAPIError(w, http.StatusInternalServerError, "credential_delivery_failed")
			return
		}
	case "final":
		if gateway.CredentialHash != digest {
			// Rotated since the auth lookup: this credential is
			// now the previous one, and the cleanup below would
			// wipe the new pending credential. Refuse; the next
			// heartbeat resolves as "previous" and is delivered.
			nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
			return
		}
		if gateway.ProvisionalCredentialHash != "" || gateway.PrevCredentialHash != "" {
			gatewayMu.Lock()
			cur, err := ws.db.GetGateway(gateway.ID)
			if err == nil && cur != nil && cur.CredentialHash == digest {
				if cur.PrevCredentialHash != "" {
					// Implicit rotation commit (round 17): stamp
					// the cooldown/reinstall slot exactly like the
					// explicit commit endpoint.
					cur.CredentialRotatedAt = now
				}
				cur.ProvisionalCredentialHash, cur.ProvisionalCredential = "", ""
				cur.ProvisionalExpiresAt, cur.PrevExpiresAt = 0, 0
				cur.PrevCredentialHash, cur.PendingCredential = "", ""
				if err := ws.db.SaveGateway(*cur); err != nil {
					// The old credential is still valid in the
					// store; say so in the log and the response
					// instead of pretending the cleanup landed.
					log.Printf("[Node] stale credential cleanup for gateway %s failed: %v", gateway.ID, err)
					credentialCleanupErr = err.Error()
				} else {
					*gateway = *cur
				}
			}
			gatewayMu.Unlock()
		}
	}
	// Usage bookkeeping: unknown/foreign tenant ids are ignored,
	// never created from a heartbeat. Reported IPs persist only
	// from a node that applied the current config version.
	//
	// Diff + one batch transaction: the old path re-read and
	// re-saved every reported client (a decrypt + fsync each) and
	// scanned every account per reported IP, on every heartbeat.
	logical, err := ws.db.ListLogicalNodes(gateway.ID)
	if err != nil {
		log.Printf("[Node] heartbeat logical-node lookup for gateway %s failed: %v", gateway.ID, err)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	byTenant := map[string]*database.LogicalNode{}
	for i := range logical {
		byTenant[logical[i].TenantID] = &logical[i]
		byTenant[logical[i].ID] = &logical[i]
	}
	stale := rep.ConfigVersion > 0 && rep.ConfigVersion < gateway.ConfigVersion
	// Point-read only the reported clients (round 8): the old path
	// decrypted every client record on every heartbeat, and built
	// the IP-owner map from all of them. Ownership now comes from
	// the blind IP index (database.ClientIPOwners).
	var clientByID map[string]*database.Client
	reportedIPs := map[string][]string{} // clientID -> sanitized IPs
	{
		var ids []string
		for _, t := range rep.Tenants {
			if byTenant[t.TenantID] == nil {
				continue
			}
			for _, cu := range t.ClientUsage {
				ids = append(ids, cu.ID)
			}
		}
		if len(ids) > 0 {
			loaded, err := ws.db.GetClientsRawByIDs(ids)
			if err != nil {
				log.Printf("[Node] heartbeat client lookup failed: %v", err)
				nodeAPIError(w, http.StatusInternalServerError, "internal_error")
				return
			}
			clientByID = loaded
		}
	}
	ipOwner := map[string]string{}
	if !stale && len(clientByID) > 0 {
		var candidates []string
		for _, t := range rep.Tenants {
			node := byTenant[t.TenantID]
			if node == nil {
				continue
			}
			for _, cu := range t.ClientUsage {
				client := clientByID[cu.ID]
				if client == nil || client.NodeID != node.ID || cu.AllowedIPs == nil {
					continue
				}
				ips := sanitizeReportedIPs(cu.AllowedIPs, client.MaxClients)
				if len(cu.AllowedIPs) > 0 && len(ips) == 0 {
					continue // all garbage: never unbind on a bad report
				}
				reportedIPs[cu.ID] = ips
				candidates = append(candidates, ips...)
			}
		}
		if len(candidates) > 0 {
			owners, err := ws.db.ClientIPOwners(candidates)
			if err != nil {
				log.Printf("[Node] heartbeat IP owner lookup failed: %v", err)
				nodeAPIError(w, http.StatusInternalServerError, "internal_error")
				return
			}
			ipOwner = owners
		}
	}
	// Round 12: usage lands on the FRESHEST stored rows inside the
	// write transaction (MutateLogicalNode/MutateClients), touching
	// only usage columns. Saving the whole rows read at heartbeat
	// start resurrected a node/client deleted or disabled while the
	// heartbeat was in flight.
	type hbClientReport struct {
		id, nodeID string
		usedBytes  uint64
		resetAt    int64
		// Last plain query summary (round 83).
		plainAt       int64
		plainProtocol string
		plainAction   string
		plainIP       string
		ips           []string
		hasIPs        bool
		// snapshotIPs is AllowedIPs as read at heartbeat start
		// (clientByID). Round 78: the write closure compares
		// the fresh row against it -- a panel-side IP
		// registration that landed mid-heartbeat must win
		// over the node's older report, not be overwritten
		// by it.
		snapshotIPs []string
	}
	var reports []hbClientReport
	reportSeen := map[string]bool{}
	var usageErr error
	for _, t := range rep.Tenants {
		node := byTenant[t.TenantID]
		if node == nil {
			continue
		}
		{
			clients, traffic := t.Clients, t.TrafficUsed
			_, err := ws.db.MutateLogicalNode(node.ID, func(fresh *database.LogicalNode) bool {
				changed := false
				if clients >= 0 && fresh.LastClientCount != int64(clients) {
					fresh.LastClientCount = int64(clients)
					changed = true
				}
				if !stale && traffic <= 1<<62 && fresh.UsageBytes != int64(traffic) {
					fresh.UsageBytes = int64(traffic)
					changed = true
				}
				if changed {
					fresh.UpdatedAt = now
				}
				return changed
			})
			if err != nil {
				log.Printf("[Node] heartbeat usage for node %s was not saved: %v", node.ID, err)
				if usageErr == nil {
					usageErr = err
				}
			}
		}
		for _, cu := range t.ClientUsage {
			client := clientByID[cu.ID]
			if client == nil || client.NodeID != node.ID || reportSeen[cu.ID] {
				continue
			}
			reportSeen[cu.ID] = true
			rep := hbClientReport{id: cu.ID, nodeID: node.ID,
				usedBytes: cu.TrafficUsedBytes, resetAt: cu.TrafficResetAt,
				plainAt: cu.LastPlainQueryAt, plainProtocol: cu.LastPlainQueryProtocol,
				plainAction: cu.LastPlainQueryAction, plainIP: cu.LastPlainQueryIP,
				snapshotIPs: append([]string(nil), client.AllowedIPs...)}
			if ips, ok := reportedIPs[cu.ID]; ok && !stale {
				dup := false
				for _, ip := range ips {
					if owner, taken := ipOwner[ip]; taken && owner != client.ID {
						dup = true
						break
					}
				}
				if dup {
					log.Printf("[Node] heartbeat IP report for client %s rejected: address bound to another account", client.ID)
				} else {
					rep.ips = append([]string(nil), ips...)
					rep.hasIPs = true
					for _, ip := range ips {
						ipOwner[ip] = client.ID
					}
				}
			}
			reports = append(reports, rep)
		}
	}
	if len(reports) > 0 {
		byID := make(map[string]hbClientReport, len(reports))
		ids := make([]string, 0, len(reports))
		for _, rep := range reports {
			byID[rep.id] = rep
			ids = append(ids, rep.id)
		}
		// Round 16: a node-reported reset rewinds the stored
		// counter below; settle the owning panels first so the
		// manual accumulator folds the pre-reset total instead
		// of losing the delta since the last sync. (A panel-
		// initiated reset already settled at reset time; this
		// second fold is a no-op then.) A settle failure keeps
		// the old counter: the heartbeat answers 500 and the
		// node retries, rather than the usage being gifted.
		owners := map[string]bool{}
		for _, rep := range reports {
			c := clientByID[rep.id]
			if c != nil && c.OwnerResellerID != "" &&
				validTrafficResetStamp(rep.resetAt, now) &&
				rep.resetAt > c.TrafficManualResetAt {
				owners[c.OwnerResellerID] = true
			}
		}
		for ownerID := range owners {
			if err := ws.settleResellerBilling(ownerID, now); err != nil {
				log.Printf("[Node] heartbeat reset settle for reseller %s failed: %v", ownerID, err)
				if usageErr == nil {
					usageErr = err
				}
			}
		}
		if usageErr != nil {
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		needReload := false
		err := ws.db.MutateClients(ids, func(fresh *database.Client) bool {
			rep, ok := byID[fresh.ID]
			if !ok || fresh.NodeID != rep.nodeID {
				return false // moved/deleted meanwhile: usage has no home
			}
			changed := false
			if !(stale && fresh.TrafficManualResetAt > 0) &&
				rep.usedBytes > fresh.TrafficUsedBytes {
				fresh.TrafficUsedBytes = rep.usedBytes
				changed = true
			}
			// Stamp hygiene (round 8): only a stamp inside
			// (0, now+skew] is believed; a poisoned stored stamp
			// is repaired instead of blocking resets forever.
			if applyReportedTrafficReset(fresh, rep.resetAt, rep.usedBytes, now) {
				changed = true
				needReload = true
			}
			// Last plain query summary (round 83): only a
			// newer, sane stamp with a plain protocol and a
			// parseable source replaces the stored one; a
			// stale heartbeat window never rewinds it.
			if rep.plainAt > fresh.LastPlainQueryAt &&
				rep.plainAt <= now+300 &&
				(rep.plainProtocol == "UDP" || rep.plainProtocol == "TCP") {
				if ip := normalizeSeenIPWeb(rep.plainIP); ip != "" {
					fresh.LastPlainQueryAt = rep.plainAt
					fresh.LastPlainQueryProtocol = rep.plainProtocol
					fresh.LastPlainQueryAction = rep.plainAction
					fresh.LastPlainQueryIP = ip
					changed = true
				}
			}
			if rep.hasIPs &&
				heartbeatReportedIPsApply(fresh.AllowedIPs, rep.snapshotIPs, rep.ips) {
				fresh.AllowedIPs = append([]string(nil), rep.ips...)
				changed = true
				needReload = true
			} else if rep.hasIPs &&
				strings.Join(rep.ips, ",") != strings.Join(fresh.AllowedIPs, ",") &&
				strings.Join(fresh.AllowedIPs, ",") != strings.Join(rep.snapshotIPs, ",") {
				// Round 78: AllowedIPs changed on the panel
				// while this heartbeat was in flight (a fresh
				// IP registration). The panel change wins;
				// the node's older report is dropped and the
				// new binding rides the next config snapshot
				// to the node instead of being lost here.
				log.Printf("[Node] heartbeat IP report for client %s skipped: panel registration landed mid-heartbeat", fresh.ID)
			}
			return changed
		})
		if err != nil {
			log.Printf("[Node] heartbeat client usage batch was not saved: %v", err)
			if usageErr == nil {
				usageErr = err
			}
		} else if ws.clients != nil && needReload {
			// Round 72: usage-only heartbeats no longer reload
			// (and decrypt) every client twice; only IP/reset
			// changes affect resolver indexes.
			ws.clients.ReloadCacheOnly()
		}
	}
	if usageErr != nil {
		// Usage that did not land must not answer ok.
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	// Stale-panel guard: an applied version from the future (panel
	// restored from an older backup) rebases the panel version past
	// it, or the agent would ignore every snapshot as stale.
	if rep.ConfigVersion > gateway.ConfigVersion {
		gatewayMu.Lock()
		if cur, err := ws.db.GetGateway(gateway.ID); err == nil && cur != nil &&
			rep.ConfigVersion > cur.ConfigVersion {
			cur.ConfigVersion = rep.ConfigVersion + 1
			if err := ws.db.SaveGateway(*cur); err != nil {
				log.Printf("[Node] config-version rebase for gateway %s was not saved: %v", gateway.ID, err)
			}
		}
		gatewayMu.Unlock()
	}
	fresh, ok = ws.reloadGateway(w, gateway.ID)
	if !ok {
		return
	}
	gateway = fresh
	ws.billGatewayRelatedWallets(gateway, now)
	if fresh2, ok2 := ws.reloadGateway(w, gateway.ID); ok2 {
		gateway = fresh2
	}
	config, configHash, unchanged, configErr := ws.gatewayConfigForHeartbeat(gateway, now, rep.ConfigHash)
	if configErr != nil {
		log.Printf("[Node] gateway config build failed: %v", configErr)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	enabled := gateway.Enabled
	body := map[string]any{
		"status": "ok", "code": "ok", "gateway_id": gateway.ID,
		"node_id": gateway.ID, "approval_status": "approved",
		"enabled": enabled, "service_active": enabled,
		"credential_state": "final", "public_ip": gateway.ServerIP,
		"domain":                     gateway.Domain,
		"heartbeat_interval_seconds": nodeHeartbeatIntervalSecond,
		"heartbeat_interval_sec":     nodeHeartbeatIntervalSecond,
		"config_version":             gateway.ConfigVersion,
		"config_hash":                configHash,
		"server_time":                now,
	}
	// Light response (round 6): the agent already runs this exact
	// snapshot, so it is not re-sent. Credential delivery and the
	// update directive below still ride every response.
	if unchanged && delivered == "" {
		body["config_unchanged"] = true
	} else {
		if config == nil {
			// Cache said unchanged but a credential is being
			// delivered: approval transitions always carry the
			// full snapshot.
			config, configErr = ws.gatewayConfigErr(gateway, now)
			if configErr != nil {
				log.Printf("[Node] gateway config build failed: %v", configErr)
				nodeAPIError(w, http.StatusInternalServerError, "internal_error")
				return
			}
		}
		body["config"] = config
	}
	if !enabled {
		body["status"], body["code"] = "disabled", "disabled"
	}
	if gateway.UpdateVersion != "" && officialNodeUpdateURL(gateway.UpdateURL, gateway.UpdateVersion) && gateway.UpdateSHA256 != "" {
		body["update"] = map[string]any{
			"version": gateway.UpdateVersion, "url": gateway.UpdateURL,
			"sha256": gateway.UpdateSHA256, "issued_at": gateway.UpdateIssuedAt,
		}
	}
	// Panel-requested reinstall directive for THIS node only,
	// re-delivered until its terminal report lands (the node
	// dedupes by id). Rides light responses too. Round 48:
	// first delivery stamps the execution window start, so
	// an offline node's queued request is not already
	// expired when it finally heartbeats.
	if directive := ws.reinstallDirectiveForHeartbeat(gateway.ID, now); directive != nil {
		body["reinstall"] = directive
	}
	// Panel-requested upstream benchmark directive for THIS node
	// only, re-delivered until its terminal report lands (the
	// node dedupes by id). Rides light responses too.
	if directive := benchmarkDirective(gateway, now); directive != nil {
		body["benchmark"] = directive
	}
	if credentialCleanupErr != "" {
		body["credential_cleanup_error"] = credentialCleanupErr
	}
	if delivered != "" {
		body["credential"] = delivered
		body["credential_type"] = "bearer"
		body["status"], body["code"] = "approved", "approved"
	}
	// Round 71 fast-poll: a changed config or any directive
	// in this response drops the next poll to 5s so the
	// apply/terminal report lands in seconds; an unchanged,
	// directive-free heartbeat keeps the 30s cadence.
	_, hasUpdate := body["update"]
	_, hasReinstall := body["reinstall"]
	_, hasBenchmark := body["benchmark"]
	interval := nodeHeartbeatIntervalFor(
		!unchanged || delivered != "",
		hasUpdate || hasReinstall || hasBenchmark)
	body["heartbeat_interval_seconds"] = interval
	body["heartbeat_interval_sec"] = interval
	writeJSON(w, http.StatusOK, body)
}

// nodeHeartbeatIntervalFor is the round-71 fast-poll rule:
// 5s while a config change or directive is in flight, else
// the steady 30s.
func nodeHeartbeatIntervalFor(configChanged, directive bool) int {
	if configChanged || directive {
		return nodeHeartbeatFastPollSecond
	}
	return nodeHeartbeatIntervalSecond
}

// heartbeatReportedIPsApply decides whether a node's reported
// AllowedIPs may overwrite the stored row (round 78). The
// heartbeat reads the client rows once at its start
// (snapshot) and writes usage/IPs later inside MutateClients
// against the freshest row; without this check a panel-side
// IP registration landing between the two was silently
// overwritten by the node's older report -- the subscriber
// registered, the panel said ok, and the binding vanished.
// The report applies only when the fresh row still carries
// exactly the snapshot the heartbeat started from (nothing
// panel-side moved) and the report actually differs. Any
// mid-heartbeat panel change wins; the node learns the new
// binding from the next config snapshot and its following
// report then agrees with the panel.
func heartbeatReportedIPsApply(fresh, snapshot, reported []string) bool {
	if strings.Join(fresh, ",") != strings.Join(snapshot, ",") {
		return false
	}
	return strings.Join(reported, ",") != strings.Join(fresh, ",")
}

// --- reinstall --new-token: node-initiated credential rotation ----------
//
// Reinstall has two token modes. Default: the node keeps its exact
// credential (no panel call at all). With --new-token the node asks
// THIS panel for a fresh credential for the same gateway — same
// gateway id, instance_id, name, logical nodes, users, IPs, usage,
// quota and expiry; no join code, no new registration and no
// re-approval, so no new period can start. The old credential is
// invalid once the rotation commits.
//
// Three calls, all authenticated exactly like heartbeat (Bearer
// credential + Ed25519 signature pinned to the key registered at
// join + matching instance_id), so a leaked token alone — without
// the node identity key — can neither rotate nor abort:
//
//	POST /api/node/rotate-credential         prepare: mint the new
//	                                         credential; the old one
//	                                         becomes "previous" and
//	                                         stays valid until commit
//	POST /api/node/rotate-credential/commit  present the NEW
//	                                         credential: previous is
//	                                         cleared, old is dead
//	POST /api/node/rotate-credential/abort   present old or new
//	                                         before commit: the old
//	                                         credential is restored
//	                                         as final, new is dead
//
// Prepare is idempotent: presenting the previous credential (or the
// already-minted new one) returns the same pending credential
// instead of minting another, so a lost response never strands the
// node. A first final heartbeat with the new credential also
// commits (the existing stale-credential cleanup), so even a lost
// commit response cannot leave the old credential valid forever.
// Only an approved gateway rotates; a provisional (pending
// approval) credential is refused and nothing changes.
// nodeRotationCooldownSeconds bounds node-initiated credential
// rotation that is NOT tied to a panel reinstall request (round
// 17). Rotation used to be repeatable without limit by whoever
// held the node credential+identity key. The contract now:
//   - a panel reinstall request with new_token authorises exactly
//     one rotation (a mint after that request was stamped, while
//     it is pending/running and unexpired);
//   - otherwise (installer --new-token run by hand on the node)
//     one rotation per cooldown window, stamped by
//     CredentialRotatedAt — legitimate reinstalls keep working,
//     a loop cannot keep minting fresh credentials.
//
// Collecting an already-minted pending credential (prepare retry
// / admin rotation) and commit/abort are never rate-limited.
const nodeRotationCooldownSeconds = 3600

func nodeRotationMintAllowed(g *database.Gateway, now int64) bool {
	if g.ReinstallNewToken && reinstallActive(g, now) &&
		g.CredentialRotatedAt < g.ReinstallRequestedAt {
		return true
	}
	return g.CredentialRotatedAt == 0 ||
		now-g.CredentialRotatedAt >= nodeRotationCooldownSeconds
}

func (ws *WebServer) handleNodeRotateCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	action := "prepare"
	switch r.URL.Path {
	case "/api/node/rotate-credential/commit":
		action = "commit"
	case "/api/node/rotate-credential/abort":
		action = "abort"
	}
	credential := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if credential == r.Header.Get("Authorization") {
		credential = ""
	}
	rawBody, bodyOK := readNodeBody(w, r, nodeJoinMaxBody)
	if !bodyOK {
		return
	}
	if credential == "" {
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	digest := nodeSecretHash(credential)
	gateway, kind, err := ws.lookupGatewayByCredential(digest)
	if err != nil {
		log.Printf("[Node] rotate-credential gateway lookup failed: %v", err)
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if gateway == nil {
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	now := time.Now().Unix()
	if kind == "previous" && gateway.PrevExpiresAt > 0 && now > gateway.PrevExpiresAt {
		gatewayMu.Lock()
		if cur, err := ws.db.GetGateway(gateway.ID); err == nil && cur != nil &&
			cur.PrevCredentialHash == digest {
			cur.PrevCredentialHash, cur.PrevExpiresAt = "", 0
			cur.PendingCredential = ""
			_ = ws.db.SaveGateway(*cur)
		}
		gatewayMu.Unlock()
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	signedKey, sigOK := verifyNodeSignature(r, rawBody, gateway.PublicKey)
	if !sigOK {
		nodeAPIError(w, http.StatusForbidden, "invalid_node_signature")
		return
	}
	var rep nodeReport
	if err := json.Unmarshal(rawBody, &rep); err != nil {
		nodeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Round 61: the body-reported key must be the signing key.
	// Pinning rep.PublicKey unchecked let a bearer-only caller
	// pin a wrong/empty key and lock the real node out.
	if rep.PublicKey != "" && !strings.EqualFold(rep.PublicKey, signedKey) {
		nodeAPIError(w, http.StatusForbidden, "invalid_node_signature")
		return
	}
	if gateway.PublicKey == "" {
		rep.PublicKey = signedKey
	}
	reportedID := rep.GatewayID
	if reportedID == "" {
		reportedID = rep.NodeID
	}
	if reportedID != "" && reportedID != gateway.ID {
		nodeAPIError(w, http.StatusForbidden, "gateway_mismatch")
		return
	}
	if strings.TrimSpace(rep.InstanceID) == "" ||
		(gateway.InstanceID != "" && rep.InstanceID != gateway.InstanceID) {
		nodeAPIError(w, http.StatusForbidden, "instance_mismatch")
		return
	}
	if kind == "provisional" || gateway.ApprovalStatus != database.GatewayApproved {
		// Pending/rejected nodes have no final token to rotate;
		// approval mints the final credential as before.
		nodeAPIError(w, http.StatusConflict, "credential_rotation_not_approved")
		return
	}

	// Decide on the freshest row under gatewayMu: a rotation,
	// revoke or approval that landed after the auth lookup must
	// not be undone or double-minted by this call.
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	cur, err := ws.db.GetGateway(gateway.ID)
	if err != nil || cur == nil {
		if err != nil {
			log.Printf("[Node] rotate-credential reload failed: %v", err)
		}
		nodeAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if cur.ApprovalStatus != database.GatewayApproved {
		nodeAPIError(w, http.StatusConflict, "credential_rotation_not_approved")
		return
	}
	if !cur.Enabled && action != "abort" {
		// Round 17: no rotation for a disabled gateway. Abort
		// stays open so an in-flight rotation can always be
		// unwound back to the old credential.
		nodeAPIError(w, http.StatusConflict, "credential_rotation_gateway_disabled")
		return
	}
	freshKind := gatewayCredentialKind(cur, digest)
	if freshKind != "final" && freshKind != "previous" {
		nodeAPIError(w, http.StatusUnauthorized, "invalid_gateway_credential")
		return
	}
	respond := func(status, delivered string) {
		body := map[string]any{
			"status": status, "code": status,
			"gateway_id": cur.ID, "node_id": cur.ID, "name": cur.Name,
			"approval_status": cur.ApprovalStatus,
			"enabled":         cur.Enabled, "service_active": cur.Enabled,
			"public_ip": cur.ServerIP, "domain": cur.Domain,
			"server_time": now,
		}
		if delivered != "" {
			body["credential"] = delivered
			body["credential_type"] = "bearer"
			body["credential_state"] = "final"
		}
		writeJSON(w, http.StatusOK, body)
	}
	switch action {
	case "prepare":
		if cur.PendingCredential != "" {
			// Rotation already in flight (this call retried, or
			// an admin rotation the node is now collecting):
			// hand back the same pending credential, never mint
			// a second one that would strand the first.
			if freshKind == "final" && nodeSecretHash(cur.PendingCredential) != digest {
				nodeAPIError(w, http.StatusConflict, "credential_rotation_unavailable")
				return
			}
			respond("rotation_pending", cur.PendingCredential)
			return
		}
		if freshKind != "final" {
			nodeAPIError(w, http.StatusConflict, "credential_rotation_unavailable")
			return
		}
		if !nodeRotationMintAllowed(cur, now) {
			nodeAPIError(w, http.StatusTooManyRequests, "credential_rotation_rate_limited")
			return
		}
		next := newNodeSecret("rmd_node_", 32)
		cur.PrevCredentialHash = cur.CredentialHash
		cur.PrevExpiresAt = now + nodeStaleCredentialTTLSeconds
		cur.CredentialHash = nodeSecretHash(next)
		cur.PendingCredential = next
		// CredentialRotatedAt stamps at COMMIT (round 17): an
		// aborted rotation must not consume the cooldown/reinstall
		// slot — the installer legitimately prepares again.
		cur.UpdatedAt = now
		if err := ws.db.SaveGateway(*cur); err != nil {
			// Nothing was handed out and the stored row is
			// unchanged: the old credential stays final.
			log.Printf("[Node] rotate-credential save failed for gateway %s: %v", cur.ID, err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		respond("rotation_pending", next)
	case "commit":
		if freshKind != "final" {
			nodeAPIError(w, http.StatusConflict, "credential_rotation_not_committed")
			return
		}
		if cur.PendingCredential == "" && cur.PrevCredentialHash == "" {
			respond("rotated", "") // already committed: idempotent
			return
		}
		if cur.PendingCredential != "" && nodeSecretHash(cur.PendingCredential) != digest {
			nodeAPIError(w, http.StatusConflict, "credential_rotation_unavailable")
			return
		}
		cur.PrevCredentialHash, cur.PendingCredential = "", ""
		cur.PrevExpiresAt = 0
		cur.ProvisionalCredentialHash, cur.ProvisionalCredential = "", ""
		cur.ProvisionalExpiresAt = 0
		cur.CredentialRotatedAt = now
		cur.UpdatedAt = now
		if err := ws.db.SaveGateway(*cur); err != nil {
			log.Printf("[Node] rotate-credential commit save failed for gateway %s: %v", cur.ID, err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		respond("rotated", "")
	case "abort":
		if cur.PendingCredential == "" || cur.PrevCredentialHash == "" {
			// Already committed (or never prepared): the old
			// credential cannot come back; the caller must
			// keep the new one.
			nodeAPIError(w, http.StatusConflict, "credential_rotation_already_committed")
			return
		}
		cur.CredentialHash = cur.PrevCredentialHash
		cur.PrevCredentialHash, cur.PendingCredential = "", ""
		cur.PrevExpiresAt = 0
		cur.UpdatedAt = now
		if err := ws.db.SaveGateway(*cur); err != nil {
			log.Printf("[Node] rotate-credential abort save failed for gateway %s: %v", cur.ID, err)
			nodeAPIError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		respond("rotation_aborted", "")
	}
}

// --- gateway / logical-node management -------------------------------------------

type gatewayInput struct {
	Confirm         bool   `json:"confirm"`
	Name            string `json:"name"`
	OwnerResellerID string `json:"owner_reseller_id"`
	Enabled         *bool  `json:"enabled"`
	Domain          string `json:"domain"`
	ServerIP        string `json:"server_ip"`
	GuidePrimary    string `json:"guide_primary"`
	GuideSecondary  string `json:"guide_secondary"`
	GuideDoHURL     string `json:"guide_doh_url"`
	GuidePublicIP   string `json:"guide_public_ip"`
}

func (ws *WebServer) createGateway(in gatewayInput, owner string, now int64) (*database.Gateway, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 80 {
		return nil, "", fmt.Errorf("نام نود لازم است")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	// ServerIP is validated at creation exactly like at update
	// (round 18): a private/LAN, CGNAT, link-local, hostname or
	// public-resolver value must never be stored as the node's
	// advertised DNS address.
	serverIP := ""
	if ip := strings.TrimSpace(in.ServerIP); ip != "" {
		serverIP = usableNodeIP(ip)
		if serverIP == "" {
			return nil, "", fmt.Errorf("server_ip is not a valid public IP address")
		}
	}
	g := &database.Gateway{
		ID: sbRandomHex(16), Name: name, OwnerResellerID: owner, Enabled: enabled,
		Domain:        strings.ToLower(strings.TrimSpace(in.Domain)),
		ServerIP:      serverIP,
		ConfigVersion: 1, ApprovalStatus: database.GatewayAwaitingJoin,
		GuidePrimary: in.GuidePrimary, GuideSecondary: in.GuideSecondary,
		GuideDoHURL: in.GuideDoHURL, GuidePublicIP: in.GuidePublicIP,
		CreatedAt: now, UpdatedAt: now,
	}
	ws.sanitizeGuideDNS(g)
	if err := ws.db.SaveGateway(*g); err != nil {
		return nil, "", internalOpErr(err)
	}
	raw, err := ws.issueJoinCode(g.ID, now)
	if err != nil && raw == "" {
		// No join code was stored: compensate so a gateway with no
		// way to join is not left behind as an orphan.
		if derr := ws.db.DeleteGateway(g.ID); derr != nil {
			return nil, "", internalOpErr(fmt.Errorf("%v (compensating delete also failed: %v)", err, derr))
		}
		return nil, "", internalOpErr(err)
	}
	// raw != "" with err != nil means the code is stored and valid
	// but revoking a replaced code failed; a fresh gateway has no
	// replaced codes, so this is unreachable in practice — the
	// gateway and its code both exist either way.
	return g, raw, nil
}

// saveGatewayBump persists a gateway mutation and the config-version
// bump that makes the node re-pull, in one save. The old
// save-then-bump pair swallowed both errors and could report
// success for a change the node would never see.
func (ws *WebServer) saveGatewayBump(g *database.Gateway, now int64) error {
	g.ConfigVersion++
	g.UpdatedAt = now
	return ws.db.SaveGateway(*g)
}

// latestReleaseOpener fetches a URL for the one-click node update;
// tests substitute it. Production uses a bounded client.
var latestReleaseOpener = func(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RMD-PANEL")
	req.Header.Set("Accept", "application/vnd.github+json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release fetch: %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2<<20))
}

const nodeUpdateRepo = "RMDxRambod/RMD-Panel"

// officialNodeUpdateURL is the Go twin of the host check
// (round 68): only the official repo, exact tag and a linux
// binary asset may be a stored/manual node update directive.
func officialNodeUpdateURL(rawURL, version string) bool {
	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if ver == "" {
		return false
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if rawURL == "https://github.com/"+nodeUpdateRepo+
			"/releases/download/v"+ver+"/rmd-panel-linux-"+arch {
			return true
		}
	}
	return false
}

// fetchLatestReleaseUpdate returns (version,url,sha256) for the
// latest GitHub release's linux binary for arch, checksum from the
// release SHA256SUMS.txt — exactly the host panel's contract. The
// node agent still verifies the checksum itself before applying.
func fetchLatestReleaseUpdate(arch string) (string, string, string, bool) {
	if arch != "amd64" && arch != "arm64" {
		return "", "", "", false
	}
	asset := "rmd-panel-linux-" + arch
	raw, err := latestReleaseOpener(
		"https://api.github.com/repos/" + nodeUpdateRepo + "/releases/latest")
	if err != nil {
		return "", "", "", false
	}
	var release struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if json.Unmarshal(raw, &release) != nil {
		return "", "", "", false
	}
	version := strings.TrimSpace(release.TagName)
	if len(version) > 64 {
		version = version[:64]
	}
	assets := map[string]string{}
	for _, a := range release.Assets {
		assets[a.Name] = a.URL
	}
	url, sumsURL := assets[asset], assets["SHA256SUMS.txt"]
	if version == "" || !strings.HasPrefix(url, "https://") ||
		!strings.HasPrefix(sumsURL, "https://") {
		return "", "", "", false
	}
	sumsRaw, err := latestReleaseOpener(sumsURL)
	if err != nil || len(sumsRaw) > 256<<10 {
		return "", "", "", false
	}
	for _, line := range strings.Split(string(sumsRaw), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 && strings.TrimPrefix(parts[len(parts)-1], "*") == asset &&
			regexp.MustCompile(`^[0-9a-fA-F]{64}$`).MatchString(parts[0]) {
			return version, url, strings.ToLower(parts[0]), true
		}
	}
	return "", "", "", false
}

// gatewayAction performs approve/reject/rotate/etc. Caller has
// already authorized ownership (admin, or the owning reseller).
// Save failures are returned as errInternalOp (500), validation
// failures as plain errors (400); no action reports success over a
// failed save.
func (ws *WebServer) gatewayAction(g *database.Gateway, action string, in map[string]any, now int64) (map[string]any, error) {
	if g == nil {
		return nil, internalOpErr(fmt.Errorf("gateway not found"))
	}
	// Round 11: settle PAYG before an enable/disable/approval
	// change (host parity) — before gatewayMu, lock order
	// paygMu -> gatewayMu. The per-user fee then stops for the
	// disabled/unapproved period instead of accruing through it.
	switch action {
	case "enable", "disable", "approve", "reject", "revoke-credential":
		// Round 12: a failed settle blocks the toggle — flipping
		// first would erase the unbilled period.
		if err := ws.settleBillingForGateway(g.ID, now); err != nil {
			return nil, internalOpErr(err)
		}
	}
	// One-click update-latest: fetch the latest release +
	// checksum BEFORE gatewayMu so a slow GitHub call never
	// blocks heartbeats; enabled/arch are re-checked on the
	// fresh record inside the lock.
	var latestVersion, latestURL, latestSHA string
	if action == "update-latest" && !isInternalGateway(g) {
		if !g.Enabled {
			return nil, fmt.Errorf("این نود غیرفعال است؛ اول آن را فعال کنید، بعد آپدیت بخواهید. چیزی تغییر نکرد")
		}
		if g.Arch != "amd64" && g.Arch != "arm64" {
			return nil, fmt.Errorf("معماری این نود هنوز مشخص نیست؛ منتظر اتصال نود بمانید یا از فرم دستی استفاده کنید")
		}
		var ok bool
		latestVersion, latestURL, latestSHA, ok = fetchLatestReleaseUpdate(g.Arch)
		if !ok {
			return nil, fmt.Errorf("دریافت آخرین نسخه ممکن نشد؛ دوباره تلاش کنید یا از فرم دستی استفاده کنید")
		}
	}
	// Serialise against heartbeat/join/bump and re-read: the
	// caller's copy may predate a rotation or approval, and acting
	// on it (double approve, double rotate) must be decided on the
	// stored state, not the stale one.
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	// Ownership the caller authorised against (round 9): if the
	// gateway changed hands since that read, the action — above
	// all minting a join code — must not run for the old owner.
	// Fail closed for admin callers too; a retry re-reads.
	authorisedOwner := g.OwnerResellerID
	if fresh, err := ws.db.GetGateway(g.ID); err == nil && fresh != nil {
		if fresh.OwnerResellerID != authorisedOwner {
			return nil, fmt.Errorf("سرور نود پیدا نشد")
		}
		*g = *fresh
	} else if !isInternalGateway(g) {
		return nil, internalOpErr(fmt.Errorf("gateway reload failed: %v", err))
	}
	if isInternalGateway(g) {
		switch action {
		case "enable", "disable":
			confirm, _ := in["confirm"].(bool)
			if err := ws.setDefaultNodeEnabled(action == "enable", confirm, now); err != nil {
				return nil, err
			}
			fresh, err := ws.db.GetGateway(g.ID)
			if err != nil || fresh == nil {
				return nil, internalOpErr(fmt.Errorf("gateway reload failed: %v", err))
			}
			return map[string]any{"gateway": ws.viewGateway(fresh, now)}, nil
		case "cache-flush":
			if ws.cache != nil {
				ws.cache.Flush()
			}
			return map[string]any{"gateway": ws.viewGateway(g, now)}, nil
		case "reinstall":
			return nil, fmt.Errorf("نود پیش‌فرض داخلی روی همین سرور پنل اجرا می‌شود و نصب مجدد ندارد؛ برای آن دکمه یا عملیات نصب مجدد وجود ندارد")
		case "benchmark":
			return nil, fmt.Errorf("نود پیش‌فرض داخلی روی همین سرور پنل اجرا می‌شود و بنچمارک نود ندارد؛ برای آن دکمه یا عملیات بنچمارک آپ‌استریم وجود ندارد")
		default:
			return nil, fmt.Errorf("نود پیش‌فرض داخلی کد اتصال و کلید ندارد؛ فقط فعال/غیرفعال و پاک‌کردن کش روی آن انجام می‌شود")
		}
	}
	save := func() error { return internalOpErr(ws.db.SaveGateway(*g)) }
	saveBump := func() error { return internalOpErr(ws.saveGatewayBump(g, now)) }
	switch action {
	case "doh-enable", "doh-disable", "dot-enable", "dot-disable":
		enabled := strings.HasSuffix(action, "enable")
		if strings.HasPrefix(action, "doh") {
			g.DoHEnabled = &enabled
		} else {
			g.DoTEnabled = &enabled
		}
		// Round 29: a toggle invalidates every probe verdict
		// (internal and external, both transports) — the old
		// listener state must not keep the toggled
		// configuration ready until the next probe lands.
		clearGatewayProbeVerdicts(g)
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "acme-set":
		// Round 20: validate hostname + email BEFORE any
		// mutation. The subscription subdomain, a master
		// domain, another reseller's name, another node's
		// hostname, or a different name than the shared
		// multi-panel hostname are all refused in Persian
		// with nothing changed.
		domain, _ := in["acme_domain"].(string)
		email, _ := in["acme_email"].(string)
		host, err := ws.validateDoTHostname(g, domain)
		if err != nil {
			return nil, err
		}
		cleanEmail, err := validateACMEEmail(email)
		if err != nil {
			return nil, err
		}
		// Round 29: a hostname change invalidates every probe
		// verdict (internal and external) — they proved the
		// OLD name. Re-registering the same name keeps them.
		if host != ws.gatewayDotHostname(g) {
			clearGatewayProbeVerdicts(g)
		}
		g.ACMEDomain = host
		g.ACMEEmail = cleanEmail
		g.ACMESeq++
		if host == "" {
			g.ACMEStatus = ""
		} else {
			g.ACMEStatus = "requested"
			// Registering the hostname is the activation
			// gesture: DoT turns on with it, issuance and
			// renewal run on the node itself.
			enabled := true
			g.DoTEnabled = &enabled
		}
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "join-code":
		raw, err := ws.issueJoinCode(g.ID, now)
		if raw == "" {
			return nil, internalOpErr(err)
		}
		out := map[string]any{"join_code": raw, "expires_at": now + nodeJoinCodeTTLSeconds}
		if err != nil {
			// The new code is stored and valid; only revoking a
			// replaced code failed. Show the code (shown once) and
			// warn, rather than discarding it.
			out["warning"] = "کد جدید ساخته شد ولی ابطال کد قبلی ناموفق بود: " + err.Error()
		}
		return out, nil
	case "revoke-join-code":
		codes, err := ws.db.ListJoinCodes(g.ID)
		if err != nil {
			return nil, internalOpErr(err)
		}
		var first error
		for _, c := range codes {
			if c.UsedAt == 0 && c.RevokedAt == 0 {
				c.RevokedAt = now
				if err := ws.db.SaveJoinCode(c); err != nil && first == nil {
					first = err
				}
			}
		}
		if first != nil {
			return nil, internalOpErr(first)
		}
	case "approve":
		if g.ApprovalStatus != database.GatewayPendingApproval {
			return nil, fmt.Errorf("این سرور نود در انتظار تأیید نیست")
		}
		// Default node FIRST, approval second, in one final save
		// (with the config bump folded in). The old order persisted
		// "approved" and then failed on node creation: the gateway
		// was approved with no node, and a retry approve was
		// refused as "not pending" — half-approved forever. Now a
		// failure before the final save leaves it pending and
		// retryable, and a failure of the final save does too.
		if err := ws.ensureDefaultLogicalNode(g, now); err != nil {
			return nil, internalOpErr(err)
		}
		final := newNodeSecret("rmd_node_", 32)
		g.ApprovalStatus = database.GatewayApproved
		g.ApprovedAt, g.RejectedAt = now, 0
		g.CredentialHash = nodeSecretHash(final)
		g.PrevCredentialHash = ""
		g.PrevExpiresAt = 0
		// The provisional credential only has to survive until
		// the node collects the final one: bound it from now.
		g.ProvisionalExpiresAt = now + nodeStaleCredentialTTLSeconds
		g.PendingCredential = final
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "reject":
		if g.ApprovalStatus != database.GatewayPendingApproval {
			return nil, fmt.Errorf("این سرور نود در انتظار تأیید نیست")
		}
		g.ApprovalStatus = database.GatewayRejected
		g.RejectedAt = now
		// Final/previous credentials die at reject time. The
		// provisional hash survives only to deliver the rejection
		// on the node's next heartbeat, which clears it (one-shot).
		g.PendingCredential, g.ProvisionalCredential = "", ""
		g.CredentialHash, g.PrevCredentialHash = "", ""
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "rotate-credential":
		if g.ApprovalStatus != database.GatewayApproved || g.CredentialHash == "" {
			return nil, fmt.Errorf("فقط کلید اتصال سرور نود تأییدشده قابل چرخش است")
		}
		if !g.Enabled {
			return nil, fmt.Errorf("این نود غیرفعال است؛ اول آن را فعال کنید، بعد کلیدش را بچرخانید. چیزی تغییر نکرد")
		}
		if g.PendingCredential != "" {
			// A rotation is already in flight: rotating again
			// would replace PrevCredentialHash and strand the
			// node on a credential the panel no longer accepts.
			return nil, fmt.Errorf("چرخش قبلی کلید هنوز به نود تحویل نشده است؛ اول صبر کنید نود وصل شود")
		}
		next := newNodeSecret("rmd_node_", 32)
		g.PrevCredentialHash = g.CredentialHash
		g.PrevExpiresAt = now + nodeStaleCredentialTTLSeconds
		g.CredentialHash = nodeSecretHash(next)
		g.PendingCredential = next
		g.CredentialRotatedAt = now
		if err := save(); err != nil {
			return nil, err
		}
	case "revoke-credential":
		g.CredentialHash, g.PrevCredentialHash = "", ""
		g.ProvisionalCredentialHash, g.ProvisionalCredential, g.PendingCredential = "", "", ""
		g.ProvisionalExpiresAt, g.PrevExpiresAt = 0, 0
		// A pending reinstall directive can never be delivered
		// to a revoked credential; drop it instead of leaving a
		// request that reads pending forever.
		g.ReinstallID, g.ReinstallState, g.ReinstallMessage = "", "", ""
		g.ReinstallRequestedAt, g.ReinstallExpiresAt, g.ReinstallUpdatedAt = 0, 0, 0
		g.ReinstallNewToken = false
		// Same for a pending benchmark directive.
		g.BenchmarkID, g.BenchmarkState, g.BenchmarkMessage = "", "", ""
		g.BenchmarkRequestedAt, g.BenchmarkExpiresAt, g.BenchmarkUpdatedAt = 0, 0, 0
		g.BenchmarkResultJSON = ""
		g.ApprovalStatus = database.GatewayAwaitingJoin
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "enable", "disable":
		g.Enabled = action == "enable"
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "cache-flush":
		g.CacheFlushSeq++
		if err := saveBump(); err != nil {
			return nil, err
		}
	case "reinstall":
		// «نصب مجدد نود» from the panel: same token by default,
		// fresh token (old one revoked by the node's existing
		// rotate flow) with new_token=true. The request is only
		// stored here; it rides the node's next heartbeat and the
		// state stays pending until the node itself reports —
		// this action never claims the reinstall happened.
		newToken, _ := in["new_token"].(bool)
		if err := ws.requestGatewayReinstall(g, newToken, now); err != nil {
			return nil, err
		}
	case "benchmark":
		// «بنچمارک آپ‌استریم‌ها» from the panel: the request is
		// stored here, rides the node's next heartbeat and the
		// state stays pending until the node itself reports —
		// this action never claims a latency was measured.
		if err := ws.requestGatewayBenchmark(g, now); err != nil {
			return nil, err
		}
	case "update-latest":
		if !g.Enabled {
			return nil, fmt.Errorf("این نود غیرفعال است؛ اول آن را فعال کنید، بعد آپدیت بخواهید. چیزی تغییر نکرد")
		}
		if needsMultiPanelUpdateBootstrap(g) {
			// Round 21 bootstrap: this shared node's binary
			// ignores panel-pushed updates. The reinstall
			// directive (same token) is the path it accepts;
			// it installs the official latest binary and
			// preserves every panel connection. No server
			// access and no operator text needed.
			g.UpdateVersion, g.UpdateURL, g.UpdateSHA256 = "", "", ""
			g.UpdateStatus = "shared gateway: updating via same-token reinstall (official latest, all panels preserved)"
			if err := ws.requestGatewayReinstall(g, false, now); err != nil {
				return nil, err
			}
			break
		}
		if g.Arch != "amd64" && g.Arch != "arm64" {
			return nil, fmt.Errorf("معماری این نود هنوز مشخص نیست؛ منتظر اتصال نود بمانید یا از فرم دستی استفاده کنید")
		}
		g.UpdateVersion, g.UpdateURL, g.UpdateSHA256, g.UpdateStatus = latestVersion, latestURL, latestSHA, ""
		g.UpdateIssuedAt = now
		if err := save(); err != nil {
			return nil, err
		}
	case "update-directive":
		version, _ := in["update_version"].(string)
		url, _ := in["update_url"].(string)
		sha, _ := in["update_sha256"].(string)
		sha = strings.ToLower(strings.TrimSpace(sha))
		if version != "" && needsMultiPanelUpdateBootstrap(g) {
			g.UpdateVersion, g.UpdateURL, g.UpdateSHA256 = "", "", ""
			g.UpdateStatus = "shared gateway: updating via same-token reinstall (official latest, all panels preserved)"
			if err := ws.requestGatewayReinstall(g, false, now); err != nil {
				return nil, err
			}
			break
		}
		if version != "" || url != "" || sha != "" {
			if !g.Enabled {
				return nil, fmt.Errorf("این نود غیرفعال است؛ اول آن را فعال کنید، بعد آپدیت بخواهید. چیزی تغییر نکرد")
			}
			if version == "" || !officialNodeUpdateURL(url, version) ||
				!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sha) {
				return nil, fmt.Errorf("آپدیت به نسخه، آدرس باینری رسمی ریلیز و SHA-256 نیاز دارد")
			}
		}
		g.UpdateVersion, g.UpdateURL, g.UpdateSHA256, g.UpdateStatus = version, url, sha, ""
		g.UpdateIssuedAt = 0
		if version != "" {
			g.UpdateIssuedAt = now
		}
		if err := save(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("عملیات نامعتبر است")
	}
	fresh, err := ws.db.GetGateway(g.ID)
	if err != nil || fresh == nil {
		return nil, internalOpErr(fmt.Errorf("gateway reload failed: %v", err))
	}
	return map[string]any{"gateway": ws.viewGateway(fresh, now)}, nil
}

// deleteGatewayCascade removes a gateway, its logical nodes, the
// clients on those nodes (with their billing records) and its join
// codes. Every list is gathered before the first delete, deletions
// are best-effort, and the first failure is returned — callers must
// not report deleted:true unless this returns nil.
func (ws *WebServer) deleteGatewayCascade(g *database.Gateway, now int64) error {
	if g == nil {
		return fmt.Errorf("gateway not found")
	}
	if isInternalGateway(g) {
		return fmt.Errorf("%s", defaultNodeDeleteError)
	}
	nodes, err := ws.db.ListLogicalNodes(g.ID)
	if err != nil {
		return err
	}
	clients, err := ws.db.ListClientsRaw()
	if err != nil {
		return err
	}
	codes, err := ws.db.ListJoinCodes(g.ID)
	if err != nil {
		return err
	}
	nodeIDs := map[string]bool{}
	for _, n := range nodes {
		nodeIDs[n.ID] = true
	}
	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	// Round 12: clients + ended billing segments in ONE
	// transaction, first. A crash/disk error mid-cascade can no
	// longer erase the unbilled debt, and a failure here aborts
	// before the nodes/gateway go, so the cascade stays retryable.
	var clientIDs []string
	for _, c := range clients {
		if nodeIDs[c.NodeID] {
			clientIDs = append(clientIDs, c.ID)
		}
	}
	// Round 16: settle the owning panels before their users'
	// counters disappear with the cascade (manual accumulator
	// fold + PAYG segment charge), like the node delete path.
	if err := ws.settleBillingForGateway(g.ID, now); err != nil {
		return err
	}
	if err := ws.db.DeleteClientsAndEndBilling(clientIDs, now, false); err != nil {
		if ws.clients != nil {
			ws.clients.Reload()
		}
		return err
	}
	for _, n := range nodes {
		note(ws.db.DeleteLogicalNode(n.ID))
	}
	for _, code := range codes {
		note(ws.db.DeleteJoinCode(code.ID))
	}
	note(ws.pruneResellerAllowedNodeIDs(nodeIDs))
	note(ws.db.DeleteGateway(g.ID))
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return first
}

// writeOpError maps an operation error to 500 for store failures
// (errInternalOp) and 400 for validation failures.
func writeOpError(w http.ResponseWriter, err error) {
	if errors.Is(err, errInternalOp) {
		httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
		return
	}
	httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
}

// Admin routes: /api/nodes/gateways[/<id>[/action]], /api/nodes/logical[/<id>]
// Exact arity: /gateways/<id>/garbage is a 404, never a delete.
func (ws *WebServer) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	// Admin: everything. Operator: read-only list/item (redacted
	// view). Viewer/reseller: nothing — node topology and status
	// are operations data, not a read-only dashboard extra.
	role := ws.sessionIdentity(r).Role
	readOnly := r.Method == http.MethodGet || r.Method == http.MethodHead
	if role != roleAdmin && !(role == roleOperator && readOnly) {
		httpx.WriteJSONError(w, http.StatusForbidden, "فقط مدیر مستر به این بخش دسترسی دارد")
		return
	}
	now := time.Now().Unix()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/nodes"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	if len(parts) == 0 || parts[0] == "gateways" {
		if len(parts) <= 1 {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				ws.ensureDefaultNode(now)
				gateways, _ := ws.db.ListGateways()
				sortGatewaysInternalFirst(gateways)
				byGateway := ws.logicalNodesByGateway()
				views := make([]gatewayView, 0, len(gateways))
				for i := range gateways {
					nodes := byGateway[gateways[i].ID]
					if nodes == nil {
						nodes = []database.LogicalNode{}
					}
					views = append(views, ws.viewGatewayForRoleNodes(&gateways[i], now, role, nodes))
				}
				writeJSON(w, http.StatusOK, map[string]any{"gateways": views})
			case http.MethodPost:
				var in gatewayInput
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
					httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
					return
				}
				owner := in.OwnerResellerID
				if owner != "" {
					if _, err := ws.db.GetReseller(owner); err != nil {
						httpx.WriteJSONError(w, http.StatusBadRequest, "نماینده پیدا نشد")
						return
					}
				}
				g, raw, err := ws.createGateway(in, owner, now)
				if err != nil {
					writeOpError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"gateway": ws.viewGateway(g, now), "join_code": raw,
					"join_code_expires_at": now + nodeJoinCodeTTLSeconds,
				})
			default:
				httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
			}
			return
		}
		if len(parts) > 3 || (len(parts) == 3 && parts[2] != "action") {
			httpx.WriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		g, err := ws.db.GetGateway(parts[1])
		if err != nil || g == nil {
			httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
			return
		}
		ws.handleGatewayItem(w, r, g, now, len(parts) == 3)
		return
	}
	if parts[0] == "logical" {
		ws.handleLogicalNodes(w, r, parts[1:], "", now)
		return
	}
	httpx.WriteJSONError(w, http.StatusNotFound, "not found")
}

// handleGatewayItem serves one gateway; isAction is the exact-arity
// verdict from the caller (…/gateways/<id>/action), so a gateway
// whose id happens to end in "action" is still just an item.
func (ws *WebServer) handleGatewayItem(w http.ResponseWriter, r *http.Request, g *database.Gateway, now int64, isAction bool) {
	if !isAction && r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Round 11: settle PAYG before a possible enable toggle /
		// delete, before gatewayMu (lock order paygMu -> gatewayMu).
		// Round 12: a failed settle blocks the mutation.
		if err := ws.settleBillingForGateway(g.ID, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		// Mutations serialise with heartbeat/join/actions and act
		// on the stored row, not the caller's possibly stale copy
		// (a PUT must not resurrect a rotated credential, a DELETE
		// must not race a heartbeat save back into existence).
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		if fresh, err := ws.db.GetGateway(g.ID); err == nil && fresh != nil {
			// Ownership may have changed since the caller's read;
			// the reseller route authorised against the old row.
			if fresh.OwnerResellerID != g.OwnerResellerID {
				httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
				return
			}
			*g = *fresh
		} else if !isInternalGateway(g) {
			httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
			return
		}
	}
	if isAction {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		var in map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		action, _ := in["action"].(string)
		out, err := ws.gatewayAction(g, action, in, now)
		if err != nil {
			writeOpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, ws.viewGatewayForRole(g, now, ws.sessionIdentity(r).Role))
	case http.MethodPut, http.MethodPost:
		var in gatewayInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if in.Name != "" {
			g.Name = in.Name
		}
		if isInternalGateway(g) {
			// Domain/IP mirror the panel itself; only the name, guide
			// fields and the enable switch are editable here.
			if in.Enabled != nil && *in.Enabled != g.Enabled {
				if err := ws.setDefaultNodeEnabled(*in.Enabled, in.Confirm, now); err != nil {
					httpx.WriteJSONError(w, http.StatusConflict, err.Error())
					return
				}
				fresh, err := ws.db.GetGateway(g.ID)
				if err != nil || fresh == nil {
					httpx.WriteJSONError(w, http.StatusInternalServerError, "gateway reload failed")
					return
				}
				g = fresh
				if in.Name != "" {
					g.Name = in.Name
				}
			}
			g.GuidePrimary, g.GuideSecondary = in.GuidePrimary, in.GuideSecondary
			g.GuideDoHURL, g.GuidePublicIP = in.GuideDoHURL, in.GuidePublicIP
			ws.sanitizeGuideDNS(g)
			g.UpdatedAt = now
			if err := ws.db.SaveGateway(*g); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, http.StatusOK, ws.viewGateway(g, now))
			return
		}
		if in.Enabled != nil {
			g.Enabled = *in.Enabled
		}
		if ip := strings.TrimSpace(in.ServerIP); ip != "" && usableNodeIP(ip) == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "server_ip is not a valid public IP address")
			return
		}
		g.Domain = strings.ToLower(strings.TrimSpace(in.Domain))
		g.ServerIP = usableNodeIP(in.ServerIP)
		g.GuidePrimary, g.GuideSecondary = in.GuidePrimary, in.GuideSecondary
		g.GuideDoHURL, g.GuidePublicIP = in.GuideDoHURL, in.GuidePublicIP
		ws.sanitizeGuideDNS(g)
		if err := ws.saveGatewayBump(g, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		fresh, err := ws.db.GetGateway(g.ID)
		if err != nil || fresh == nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "gateway reload failed")
			return
		}
		writeJSON(w, http.StatusOK, ws.viewGateway(fresh, now))
	case http.MethodDelete:
		if isInternalGateway(g) {
			httpx.WriteJSONError(w, http.StatusForbidden, defaultNodeDeleteError)
			return
		}
		if err := ws.deleteGatewayCascade(g, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

type logicalNodeInput struct {
	Confirm           bool     `json:"confirm"`
	GatewayID         string   `json:"gateway_id"`
	TenantID          string   `json:"tenant_id"`
	Name              string   `json:"name"`
	Enabled           *bool    `json:"enabled"`
	Plan              string   `json:"plan"`
	SNIDomains        []string `json:"sni_domains"`
	RegisteredUserIPs []string `json:"registered_user_ips"`
}

var tenantIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Logical-node list rules, mirroring the host panel's node form
// (the same values the node then validates in its snapshot): at
// most 100 SNI domains, each a real domain; at most 500 registered
// IPs/CIDRs, each parseable. Values are normalised (lowercase,
// canonical IP/CIDR) and de-duplicated; anything invalid is a 400
// here instead of a snapshot the node rejects whole.
var logicalDomainRe = regexp.MustCompile(`^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func normalizeLogicalSNIDomains(in []string) ([]string, error) {
	if len(in) > 100 {
		return nil, fmt.Errorf("حداکثر ۱۰۰ دامنهٔ سرویس")
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		domain := strings.ToLower(strings.TrimSpace(raw))
		domain = strings.TrimPrefix(domain, "*.")
		domain = strings.TrimSuffix(domain, ".")
		if len(domain) > 253 || !logicalDomainRe.MatchString(domain) {
			return nil, fmt.Errorf("دامنهٔ سرویس معتبر نیست: %s", raw)
		}
		if !seen[domain] {
			seen[domain] = true
			out = append(out, domain)
		}
	}
	return out, nil
}

func normalizeLogicalRegisteredIPs(in []string) ([]string, error) {
	if len(in) > 500 {
		return nil, fmt.Errorf("حداکثر ۵۰۰ IP ثبت‌شدهٔ کاربر")
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		value := strings.TrimSpace(raw)
		var canonical string
		if strings.Contains(value, "/") {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return nil, fmt.Errorf("IP/CIDR ثبت‌شده معتبر نیست: %s", raw)
			}
			ones, bits := network.Mask.Size()
			// Round 29: a registered range authorises every
			// source inside it, so it is capped at /24 (IPv4)
			// and /64 (IPv6) — a /0 or a broad prefix would
			// authorise the whole internet for this tenant.
			minOnes := 64
			if bits == 32 {
				minOnes = 24
			}
			if ones < minOnes {
				return nil, fmt.Errorf("بازهٔ IP ثبت‌شده بیش از حد بزرگ است (حداکثر /%d): %s", minOnes, raw)
			}
			if !isGlobalIP(network.IP) {
				return nil, fmt.Errorf("IP ثبت‌شده نباید خصوصی یا رزروشده باشد: %s", raw)
			}
			canonical = fmt.Sprintf("%s/%d", network.IP.String(), ones)
		} else {
			ip := net.ParseIP(value)
			if ip == nil {
				return nil, fmt.Errorf("IP/CIDR ثبت‌شده معتبر نیست: %s", raw)
			}
			if !isGlobalIP(ip) {
				return nil, fmt.Errorf("IP ثبت‌شده نباید خصوصی یا رزروشده باشد: %s", raw)
			}
			canonical = ip.String()
		}
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	return out, nil
}

// handleLogicalNodes: owner "" = admin (any gateway); otherwise the
// reseller may only touch logical nodes on its own gateways.
func (ws *WebServer) handleLogicalNodes(w http.ResponseWriter, r *http.Request, parts []string, owner string, now int64) {
	if len(parts) > 1 {
		httpx.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	ownGateway := func(gatewayID string) (*database.Gateway, bool) {
		g, err := ws.db.GetGateway(gatewayID)
		if err != nil || g == nil {
			return nil, false
		}
		if owner != "" && g.OwnerResellerID != owner {
			return nil, false
		}
		return g, true
	}
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			nodes, _ := ws.db.ListLogicalNodes(r.URL.Query().Get("gateway_id"))
			out := []database.LogicalNode{}
			for _, n := range nodes {
				if _, ok := ownGateway(n.GatewayID); ok {
					out = append(out, n)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
		case http.MethodPost:
			var in logicalNodeInput
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
				return
			}
			gw, ok := ownGateway(in.GatewayID)
			if !ok {
				httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
				return
			}
			if isInternalGateway(gw) {
				httpx.WriteJSONError(w, http.StatusForbidden, "نود پیش‌فرض داخلی فقط یک نود دارد و نود منطقی تازه روی آن ساخته نمی‌شود")
				return
			}
			tenant := strings.ToLower(strings.TrimSpace(in.TenantID))
			if tenant == "" {
				tenant = "node-" + sbRandomHex(3)
			}
			if !tenantIDRe.MatchString(tenant) || strings.TrimSpace(in.Name) == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "نام یا شناسهٔ نود نامعتبر است")
				return
			}
			sniDomains, err := normalizeLogicalSNIDomains(in.SNIDomains)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			registeredIPs, err := normalizeLogicalRegisteredIPs(in.RegisteredUserIPs)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			node := database.LogicalNode{
				ID: sbRandomHex(16), GatewayID: in.GatewayID, TenantID: tenant,
				Name: strings.TrimSpace(in.Name), Enabled: enabled, Plan: "gaming",
				SNIDomains: sniDomains, RegisteredUserIPs: registeredIPs,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := ws.db.SaveLogicalNode(node); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := ws.bumpGatewayConfigErr(in.GatewayID, now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, http.StatusOK, node)
		default:
			httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
		}
		return
	}
	node, err := ws.db.GetLogicalNode(parts[0])
	if err != nil || node == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "نود پیدا نشد")
		return
	}
	if _, ok := ownGateway(node.GatewayID); !ok {
		httpx.WriteJSONError(w, http.StatusNotFound, "نود پیدا نشد")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, node)
	case http.MethodPut, http.MethodPost:
		var in logicalNodeInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if in.SNIDomains != nil {
			sniDomains, err := normalizeLogicalSNIDomains(in.SNIDomains)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			in.SNIDomains = sniDomains
		}
		if in.RegisteredUserIPs != nil {
			registeredIPs, err := normalizeLogicalRegisteredIPs(in.RegisteredUserIPs)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			in.RegisteredUserIPs = registeredIPs
		}
		// Round 11: settle PAYG before the node enable toggle so
		// the disabled period accrues no per-user fee (host parity).
		// Round 12: a failed settle blocks the toggle.
		if in.Enabled != nil && *in.Enabled != node.Enabled {
			if err := ws.settleBillingForNodeIDs(map[string]bool{node.ID: true}, isInternalNode(node), now); err != nil {
				httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
				return
			}
		}
		if isInternalNode(node) && in.Enabled != nil && *in.Enabled != node.Enabled {
			if err := ws.setDefaultNodeEnabled(*in.Enabled, in.Confirm, now); err != nil {
				httpx.WriteJSONError(w, http.StatusConflict, err.Error())
				return
			}
			fresh, err := ws.db.GetLogicalNode(node.ID)
			if err != nil || fresh == nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, "node reload failed")
				return
			}
			writeJSON(w, http.StatusOK, fresh)
			return
		}
		// Round 12: apply only the edited fields to the freshest
		// stored row — saving the whole copy read above resurrected
		// a node deleted meanwhile and clobbered heartbeat usage.
		var updated *database.LogicalNode
		moved := false
		found, err := ws.db.MutateLogicalNode(node.ID, func(fresh *database.LogicalNode) bool {
			if fresh.GatewayID != node.GatewayID {
				moved = true
				return false
			}
			if in.Name != "" {
				fresh.Name = in.Name
			}
			if in.Enabled != nil {
				fresh.Enabled = *in.Enabled
			}
			if in.SNIDomains != nil {
				fresh.SNIDomains = in.SNIDomains
			}
			if in.RegisteredUserIPs != nil {
				fresh.RegisteredUserIPs = in.RegisteredUserIPs
			}
			fresh.UpdatedAt = now
			cp := *fresh
			updated = &cp
			return true
		})
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !found || moved || updated == nil {
			httpx.WriteJSONError(w, http.StatusNotFound, "نود پیدا نشد")
			return
		}
		if err := ws.bumpGatewayConfigErr(updated.GatewayID, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		if isInternalNode(node) {
			httpx.WriteJSONError(w, http.StatusForbidden, defaultNodeDeleteError)
			return
		}
		// Round 11: settle before the cascade ends the segments.
		// Round 12: a failed settle blocks the delete.
		if err := ws.settleBillingForNodeIDs(map[string]bool{node.ID: true}, false, now); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		clients, err := ws.db.ListClientsRaw()
		if err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		var first error
		note := func(err error) {
			if err != nil && first == nil {
				first = err
			}
		}
		// Round 12: clients + ended segments atomically, first;
		// failure aborts before the node itself is deleted.
		var clientIDs []string
		for _, c := range clients {
			if c.NodeID == node.ID {
				clientIDs = append(clientIDs, c.ID)
			}
		}
		if err := ws.db.DeleteClientsAndEndBilling(clientIDs, now, false); err != nil {
			if ws.clients != nil {
				ws.clients.Reload()
			}
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		note(ws.db.DeleteLogicalNode(node.ID))
		note(ws.pruneResellerAllowedNodeIDs(map[string]bool{node.ID: true}))
		if first == nil {
			note(ws.bumpGatewayConfigErr(node.GatewayID, now))
		}
		if ws.clients != nil {
			ws.clients.Reload()
		}
		if first != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, first)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT, DELETE")
	}
}

// Reseller node routes: allowed nodes list; own-mode gateway
// management (create/action/logical) limited to its own gateways.
func (ws *WebServer) handleResellerNodes(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	now := time.Now().Unix()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/reseller/nodes"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	if len(parts) == 0 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		ws.ensureDefaultNode(now)
		gateways, _ := ws.db.ListGateways()
		byGateway := ws.logicalNodesByGateway()
		own := []gatewayView{}
		for i := range gateways {
			if gateways[i].OwnerResellerID == reseller.ID {
				nodes := byGateway[gateways[i].ID]
				if nodes == nil {
					nodes = []database.LogicalNode{}
				}
				own = append(own, ws.viewGatewayNodes(&gateways[i], now, nodes))
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node_mode": database.NormalizeNodeMode(reseller.NodeMode),
			"nodes":     ws.nodeViewsForReseller(reseller),
			"gateways":  own,
		})
		return
	}
	// Exact arity before anything mutates (or leaks mode rules):
	// gateways[/<id>[/action]] and logical[/<id>] only.
	if (parts[0] == "gateways" && (len(parts) > 3 || (len(parts) == 3 && parts[2] != "action"))) ||
		(parts[0] == "logical" && len(parts) > 2) ||
		(parts[0] != "gateways" && parts[0] != "logical") {
		httpx.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if database.NormalizeNodeMode(reseller.NodeMode) != database.NodeModeOwn {
		httpx.WriteJSONError(w, http.StatusForbidden, "در حالت نود مستر، مدیریت نود با مدیر مستر است")
		return
	}
	if parts[0] == "gateways" {
		if len(parts) == 1 {
			if r.Method != http.MethodPost {
				httpx.WriteMethodNotAllowed(w, "POST")
				return
			}
			var in gatewayInput
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
				return
			}
			g, raw, err := ws.createGateway(in, reseller.ID, now)
			if err != nil {
				writeOpError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"gateway": ws.viewGateway(g, now), "join_code": raw,
				"join_code_expires_at": now + nodeJoinCodeTTLSeconds,
			})
			return
		}
		g, err := ws.db.GetGateway(parts[1])
		if err != nil || g == nil || g.OwnerResellerID != reseller.ID {
			httpx.WriteJSONError(w, http.StatusNotFound, "سرور نود پیدا نشد")
			return
		}
		ws.handleGatewayItem(w, r, g, now, len(parts) == 3)
		return
	}
	if parts[0] == "logical" {
		ws.handleLogicalNodes(w, r, parts[1:], reseller.ID, now)
		return
	}
	httpx.WriteJSONError(w, http.StatusNotFound, "not found")
}

var _ = netutil.ClientIP
