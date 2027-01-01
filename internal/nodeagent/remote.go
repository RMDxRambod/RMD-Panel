package nodeagent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
)

// RemoteConfig is the versioned snapshot the central service sends at
// join and whenever config_version moves. It is a full snapshot, not a
// delta: tenants or clients absent from it are removed locally. That
// makes application idempotent — re-applying the same version is a
// no-op, and a failed apply is retried by simply receiving it again.
//
// Canonical shape (gateway; dedicated is the same with one tenant):
//
//	{
//	  "config_version": 42,
//	  "enabled": true,
//	  "default_tenant_id": "t1",            // optional, for unknown IPs
//	  "tenants": [{
//	    "tenant_id": "t1", "enabled": true, "domain": "t1.example.com",
//	    "allowed_plans": ["gaming"], "allow_all": false,
//	    "rules": {"enable_riot": true},
//	    "custom_blocked": [], "custom_direct": [],
//	    "clients": [{
//	      "id": "c1", "name": "…", "allowed_ips": ["203.0.113.7"],
//	      "profile_plan": "gaming", "custom_policies": [],
//	      "traffic_limit_gb": 50, "traffic_used_bytes": 123,
//	      "expires_at": 1798761600, "enabled": true
//	    }]
//	  }]
//	}
//
// A legacy single-tenant shape ({enabled, allowed_plans, clients, …} with
// no tenants array) is normalised to one tenant named after the node.
type RemoteConfig struct {
	ConfigVersion int64 `json:"config_version"`
	Enabled       *bool `json:"enabled,omitempty"`
	// CacheFlushSeq is the panel's monotonic cache-flush command:
	// when it advances past the last applied value, this panel's
	// tenant DNS caches are flushed (even on a same-version
	// snapshot). Absent/0 = no command.
	CacheFlushSeq int64 `json:"cache_flush_seq,omitempty"`
	// ExpiresAt is the whole node/gateway expiry (unix/RFC3339); past it
	// listeners close exactly like a disable.
	ExpiresAt       FlexUnix `json:"expires_at,omitempty"`
	DefaultTenantID string   `json:"default_tenant_id,omitempty"`
	// Tenants has no omitempty: an explicit empty array (every
	// logical node deleted) must survive a JSON round trip and stay
	// distinguishable from the legacy shape with no tenants field.
	Tenants []RemoteTenant `json:"tenants"`

	// Transports is the panel-managed DoH/DoT desired state plus the
	// node-side ACME request (1.0.38). Absent = defaults (both on, no
	// ACME request). Applied even on a same-version snapshot.
	Transports *RemoteTransports `json:"transports,omitempty"`

	// Legacy single-tenant fields (used only when Tenants is absent).
	Domain       string   `json:"domain,omitempty"`
	AllowedPlans []string `json:"allowed_plans,omitempty"`
	// PlanDefinitions is the panel-synced gaming category set
	// (enable_* keys). Absent = built-in defaults. Legacy
	// social/combined definitions merge into gaming with social
	// categories stripped.
	PlanDefinitions map[string][]string `json:"plan_definitions,omitempty"`
	AllowAll        bool                `json:"allow_all,omitempty"`
	Rules           map[string]bool     `json:"rules,omitempty"`
	CustomBlocked   []string            `json:"custom_blocked,omitempty"`
	CustomDirect    []string            `json:"custom_direct,omitempty"`
	// RegisteredUserIPs is the legacy-shape twin of
	// RemoteTenant.RegisteredUserIPs.
	RegisteredUserIPs []string `json:"registered_user_ips,omitempty"`
	// IPRegisterNoPassword is the legacy-shape twin of
	// RemoteTenant.IPRegisterNoPassword.
	IPRegisterNoPassword bool           `json:"ip_register_no_password,omitempty"`
	Clients              []RemoteClient `json:"clients,omitempty"`
}

type RemoteTransports struct {
	DoHEnabled *bool  `json:"doh_enabled,omitempty"`
	DoTEnabled *bool  `json:"dot_enabled,omitempty"`
	ACMEDomain string `json:"acme_domain,omitempty"`
	ACMEEmail  string `json:"acme_email,omitempty"`
	ACMESeq    int64  `json:"acme_seq,omitempty"`
}

type RemoteTenant struct {
	TenantID string `json:"tenant_id"`
	NodeID   string `json:"node_id,omitempty"` // alias for tenant_id
	// Name is the logical node's display name (panel node name), shown
	// in the seller-facing terminal usage report.
	Name    string `json:"name,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	Domain  string `json:"domain,omitempty"`
	// SNIDomains are the tenant's extra names (panel sni_domains);
	// they serve the subscription portal on plain HTTP like Domain.
	SNIDomains   []string `json:"sni_domains,omitempty"`
	AllowedPlans []string `json:"allowed_plans,omitempty"`
	// PlanDefinitions is the panel-synced gaming category set for
	// this tenant; absent = built-in defaults.
	PlanDefinitions map[string][]string `json:"plan_definitions,omitempty"`
	AllowAll        bool                `json:"allow_all,omitempty"`
	Rules           map[string]bool     `json:"rules,omitempty"`
	CustomBlocked   []string            `json:"custom_blocked,omitempty"`
	CustomDirect    []string            `json:"custom_direct,omitempty"`
	// RateLimitQPS overrides the instance default for this tenant when
	// present; negative disables limiting for the tenant.
	RateLimitQPS *int `json:"rate_limit_qps,omitempty"`
	// Upstreams replaces the instance upstream pool for this tenant
	// only (its own pool, so panels sharing one node stay isolated).
	// Public IPs on port 53 only; absent = instance default.
	Upstreams []string `json:"upstreams,omitempty"`
	// ExpiresAt is this logical node's expiry; MaxClients and
	// TrafficLimitGB/Bytes are its caps (0 = uncapped). A snapshot whose
	// client list exceeds MaxClients is rejected whole.
	ExpiresAt         FlexUnix `json:"expires_at,omitempty"`
	MaxClients        int      `json:"max_clients,omitempty"`
	TrafficLimitGB    float64  `json:"traffic_limit_gb,omitempty"`
	TrafficLimitBytes uint64   `json:"traffic_limit_bytes,omitempty"`
	// RegisteredUserIPs are node-level authorized source IPs/CIDRs
	// for THIS tenant only (panel logical-node "registered IPs"):
	// a matching source is routed to and authorized by this tenant
	// even with no subscriber account, under the tenant's gaming
	// plan. A real subscriber account for the same address (in any
	// tenant) always wins, so a broad CIDR here can never steal or
	// ambiguously block another tenant's registered subscriber.
	RegisteredUserIPs []string `json:"registered_user_ips,omitempty"`
	// IPRegisterNoPassword is the panel master's opt-in
	// "register IP without password" for THIS tenant's panel:
	// the node portal then registers by token alone and shows
	// no secret field/text. Per-tenant, so panels sharing one
	// gateway never inherit each other's choice.
	IPRegisterNoPassword bool           `json:"ip_register_no_password,omitempty"`
	Clients              []RemoteClient `json:"clients,omitempty"`
}

func (t *RemoteTenant) ID() string {
	if strings.TrimSpace(t.TenantID) != "" {
		return strings.TrimSpace(t.TenantID)
	}
	return strings.TrimSpace(t.NodeID)
}

func (t *RemoteTenant) IsEnabled() bool { return t.Enabled == nil || *t.Enabled }

// FlexUnix accepts unix seconds or an RFC3339 string for expires_at.
type FlexUnix int64

func (f *FlexUnix) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*f = 0
		return nil
	}
	var secs int64
	if err := json.Unmarshal(data, &secs); err == nil {
		*f = FlexUnix(secs)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("expires_at must be unix seconds or RFC3339")
	}
	if strings.TrimSpace(s) == "" {
		*f = 0
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Errorf("expires_at %q is not RFC3339: %w", s, err)
	}
	*f = FlexUnix(t.Unix())
	return nil
}

func (f FlexUnix) MarshalJSON() ([]byte, error) { return json.Marshal(int64(f)) }

// RemoteClient is one subscriber account as the node needs it. DNS/SNI
// access is by registered IP + plan + quota. Token/RegisterSecret are
// optional: send them only when this node should serve the subscription
// portal / IP-registration surface for the account (they are stored
// sealed in the tenant database, like the panel). Absent, the node keeps
// a local synthetic token nobody knows and the portal cannot be used for
// that account.
type RemoteClient struct {
	ID             string   `json:"id"`
	Name           string   `json:"name,omitempty"`
	AllowedIPs     []string `json:"allowed_ips,omitempty"`
	ProfilePlan    string   `json:"profile_plan,omitempty"`
	CustomPolicies []string `json:"custom_policies,omitempty"`
	// DownloadEnabled is the per-user game download/update flag.
	// True keeps enable_downloads in CustomPolicies (the matcher
	// lifts its download veto for this client only); the category
	// is otherwise locked, so the policy filters would strip it.
	// It never lifts the PlayStation bulk/update trees
	// (dl/update.playstation.net stay direct, round 61); only an
	// explicit matcher.PolicyPSBulkDownloads entry in
	// CustomPolicies does (round 84), and the filters below
	// preserve that key untouched.
	DownloadEnabled *bool   `json:"download_enabled,omitempty"`
	TrafficLimitGB  float64 `json:"traffic_limit_gb,omitempty"`
	// MaxClients caps this account's registered IPs/devices
	// (0 = uncapped, hard ceiling maxIPsPerClient). A snapshot
	// carrying more allowed_ips than the cap is rejected whole.
	MaxClients       int      `json:"max_clients,omitempty"`
	TrafficUsedBytes *uint64  `json:"traffic_used_bytes,omitempty"`
	ExpiresAt        FlexUnix `json:"expires_at,omitempty"`
	Enabled          *bool    `json:"enabled,omitempty"`
	// TrafficResetCycle: "", "daily", "weekly", "monthly" (existing core
	// semantics). The anchor is kept locally from first sight.
	TrafficResetCycle string `json:"traffic_reset_cycle,omitempty"`
	// TrafficResetAt is the panel's last manual usage reset (unix).
	// A value newer than the stored one zeroes the local cumulative
	// counter once; re-applying the same snapshot is a no-op.
	TrafficResetAt FlexUnix `json:"traffic_reset_at,omitempty"`
	// Note is the panel's admin note for this account.
	Note           string `json:"note,omitempty"`
	Token          string `json:"token,omitempty"`
	RegisterSecret string `json:"register_secret,omitempty"`
}

func (c *RemoteClient) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// downloadsOpen reports whether this client's download/update
// domains go through the service: an explicit download_enabled, or
// the enable_downloads policy an older panel sent on its own.
func (c *RemoteClient) downloadsOpen() bool {
	if c.DownloadEnabled != nil {
		return *c.DownloadEnabled
	}
	for _, p := range c.CustomPolicies {
		if strings.TrimSpace(p) == "enable_downloads" {
			return true
		}
	}
	return false
}

// withDownloads re-attaches enable_downloads after a policy filter
// (which strips it as a locked category) when downloads are open,
// and removes it when they are closed.
func withDownloads(policies []string, open bool) []string {
	out := policies[:0]
	seen := false
	for _, p := range policies {
		if strings.TrimSpace(p) == "enable_downloads" {
			seen = true
			if !open {
				continue
			}
		}
		out = append(out, p)
	}
	if open && !seen {
		out = append(out, "enable_downloads")
	}
	return out
}

var (
	tenantIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

const (
	maxTenants        = 256
	maxClientsPerNode = 100000
	maxIPsPerClient   = 16
)

// normalized is a validated snapshot ready to apply.
type normalizedConfig struct {
	warnings        []string
	version         int64
	enabled         bool
	expiresAt       int64
	cacheFlushSeq   int64
	transports      *RemoteTransports
	defaultTenantID string
	tenants         []RemoteTenant
}

// normalize validates the snapshot and folds the legacy shape into one
// tenant. fallbackTenantID names that tenant (the node_id). Validation
// failure rejects the whole snapshot: the previous config keeps serving
// and the version does not advance, so the central side sees the error
// in the next heartbeat and can fix and re-send.
func (rc *RemoteConfig) normalize(fallbackTenantID string, mode Mode) (*normalizedConfig, error) {
	if rc == nil {
		return nil, fmt.Errorf("remote config is empty")
	}
	if rc.ExpiresAt < 0 {
		return nil, fmt.Errorf("remote config expires_at must not be negative")
	}
	if rc.CacheFlushSeq < 0 {
		return nil, fmt.Errorf("remote config cache_flush_seq must not be negative")
	}
	out := &normalizedConfig{version: rc.ConfigVersion, enabled: rc.Enabled == nil || *rc.Enabled, expiresAt: int64(rc.ExpiresAt), cacheFlushSeq: rc.CacheFlushSeq, transports: rc.Transports}
	tenants := rc.Tenants
	// An explicit empty tenants array is a snapshot with every
	// logical node deleted: it applies as zero tenants (this panel
	// serves nobody; other panels on the gateway are untouched).
	// Only an ABSENT tenants field is the legacy single-tenant shape.
	if len(tenants) == 0 && rc.Tenants == nil {
		id := fallbackTenantID
		if id == "" {
			id = "default"
		}
		tenants = []RemoteTenant{{
			TenantID:             id,
			Domain:               rc.Domain,
			AllowedPlans:         rc.AllowedPlans,
			PlanDefinitions:      rc.PlanDefinitions,
			AllowAll:             rc.AllowAll,
			Rules:                rc.Rules,
			CustomBlocked:        rc.CustomBlocked,
			CustomDirect:         rc.CustomDirect,
			RegisteredUserIPs:    rc.RegisteredUserIPs,
			IPRegisterNoPassword: rc.IPRegisterNoPassword,
			Clients:              rc.Clients,
		}}
	}
	if mode == ModeDedicated && len(tenants) > 1 {
		return nil, fmt.Errorf("dedicated node received %d tenants; a dedicated instance serves exactly one logical node (use gateway mode for several on one IP)", len(tenants))
	}
	if len(tenants) > maxTenants {
		return nil, fmt.Errorf("remote config has %d tenants, limit is %d", len(tenants), maxTenants)
	}
	out.defaultTenantID = strings.TrimSpace(rc.DefaultTenantID)

	seenTenants := map[string]bool{}
	seenGlobalIPs := map[string]string{} // ip -> tenant/client, across tenants
	// Tokens are portal credentials routed across tenants: the same
	// token in two tenants would shadow one account, so the later
	// copy is quarantined exactly like an in-tenant duplicate.
	seenGlobalTokens := map[string]string{}
	totalClients := 0
	for i := range tenants {
		t := &tenants[i]
		id := t.ID()
		if !tenantIDPattern.MatchString(id) || id == "." || id == ".." {
			return nil, fmt.Errorf("tenant_id %q is invalid (letters, digits, '.', '_', '-', max 64)", id)
		}
		t.TenantID = id
		if seenTenants[id] {
			return nil, fmt.Errorf("duplicate tenant_id %q in remote config", id)
		}
		seenTenants[id] = true
		t.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Domain), "."))
		for i, d := range t.SNIDomains {
			t.SNIDomains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		}
		if err := validateDomains(id, "sni_domains", t.SNIDomains); err != nil {
			return nil, err
		}
		if t.Domain == "" && len(t.SNIDomains) > 0 {
			t.Domain = t.SNIDomains[0]
		}
		plans := matcher.NormalizePlans(t.AllowedPlans)
		if len(t.AllowedPlans) > 0 && len(plans) == 0 {
			return nil, fmt.Errorf("tenant %s: allowed_plans %v contains no known plan (gaming; legacy social/combined migrate to gaming)", id, t.AllowedPlans)
		}
		t.AllowedPlans = plans
		if t.PlanDefinitions != nil {
			defs, err := matcher.NormalizePlanDefinitions(t.PlanDefinitions)
			if err != nil {
				return nil, fmt.Errorf("tenant %s: %w", id, err)
			}
			t.PlanDefinitions = defs
		}
		for key := range t.Rules {
			if _, known := matcher.PresetRuleKeys[key]; !known {
				// A newer panel's rule key must not freeze this
				// node's whole config: drop the key, apply rest.
				out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: unknown rule key %q dropped", id, key))
				delete(t.Rules, key)
				continue
			}
			if matcher.IsLockedPolicy(key) {
				// Gaming-only: social/locked toggles from an old panel
				// snapshot are forced off, never honoured.
				t.Rules[key] = false
			}
		}
		if err := validateDomains(id, "custom_blocked", t.CustomBlocked); err != nil {
			return nil, err
		}
		if err := validateDomains(id, "custom_direct", t.CustomDirect); err != nil {
			return nil, err
		}
		if err := validateUpstreams(id, t.Upstreams); err != nil {
			return nil, err
		}
		t.RegisteredUserIPs = normalizeRegisteredUserIPs(id, t.RegisteredUserIPs, &out.warnings)
		if t.ExpiresAt < 0 || t.MaxClients < 0 || t.TrafficLimitGB < 0 {
			return nil, fmt.Errorf("tenant %s: expires_at/max_clients/traffic_limit_gb must not be negative", id)
		}
		if t.MaxClients > 0 && len(t.Clients) > t.MaxClients {
			out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: %d clients exceeds max_clients cap %d; extra clients quarantined", id, len(t.Clients), t.MaxClients))
			t.Clients = t.Clients[:t.MaxClients]
		}
		totalClients += len(t.Clients)
		if totalClients > maxClientsPerNode {
			return nil, fmt.Errorf("remote config has more than %d clients", maxClientsPerNode)
		}
		seenClients := map[string]bool{}
		seenTokens := map[string]string{}
		seenActiveIPs := map[string]string{}
		for j := range t.Clients {
			c := &t.Clients[j]
			c.ID = strings.TrimSpace(c.ID)
			if !clientIDPattern.MatchString(c.ID) {
				out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: client id %q invalid; client quarantined", id, c.ID))
				c.ID = ""
				continue
			}
			if seenClients[c.ID] {
				out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: duplicate client id %q; later copy quarantined", id, c.ID))
				c.ID = ""
				continue
			}
			seenClients[c.ID] = true
			if len(c.AllowedIPs) > maxIPsPerClient {
				out.warnings = append(out.warnings, fmt.Sprintf("tenant %s client %s: %d allowed_ips over limit %d; truncated", id, c.ID, len(c.AllowedIPs), maxIPsPerClient))
				c.AllowedIPs = c.AllowedIPs[len(c.AllowedIPs)-maxIPsPerClient:]
			}
			ips := make([]string, 0, len(c.AllowedIPs))
			seenIP := map[string]bool{}
			for _, raw := range c.AllowedIPs {
				raw = strings.TrimSpace(raw)
				// A host-route CIDR (/32, /128) is the same single
				// address; wider CIDRs are rejected, never widened.
				if strings.Contains(raw, "/") {
					if ip, network, err := net.ParseCIDR(raw); err == nil {
						ones, bits := network.Mask.Size()
						if ones == bits {
							raw = ip.String()
						}
					}
				}
				ip := net.ParseIP(raw)
				if ip == nil {
					out.warnings = append(out.warnings, fmt.Sprintf("tenant %s client %s: allowed_ip %q is not an IP address; dropped", id, c.ID, raw))
					continue
				}
				s := ip.String()
				if !seenIP[s] {
					seenIP[s] = true
					ips = append(ips, s)
				}
			}
			c.AllowedIPs = ips
			// Duplicate token/IP would shadow one account in the
			// resolver/portal indexes; reject the snapshot whole
			// instead of serving the wrong subscriber.
			if tok := strings.TrimSpace(c.Token); tok != "" {
				if other, dup := seenGlobalTokens[tok]; dup && !strings.HasPrefix(other, id+"/") {
					out.warnings = append(out.warnings, fmt.Sprintf("tenant %s client %s shares one token with %s; quarantined", id, c.ID, other))
					c.ID = ""
					continue
				}
				if other, dup := seenTokens[tok]; dup {
					// One bad client must not freeze the gateway:
					// quarantine the later copy, apply the rest.
					out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: clients %s and %s share one token; %s quarantined", id, other, c.ID, c.ID))
					c.ID = ""
					continue
				}
				seenTokens[tok] = c.ID
				seenGlobalTokens[tok] = id + "/" + c.ID
			}
			// Round 65: an expired-but-enabled holder must not
			// claim the address in snapshot normalisation and
			// starve the live account behind the same CGNAT IP
			// (the round-63 live predicate never reached here).
			live := c.IsEnabled() &&
				(int64(c.ExpiresAt) == 0 ||
					int64(c.ExpiresAt) > time.Now().Unix())
			if live {
				kept := ips[:0]
				for _, ip := range ips {
					if other, dup := seenActiveIPs[ip]; dup {
						out.warnings = append(out.warnings, fmt.Sprintf("tenant %s: clients %s and %s share allowed_ip %s; dropped from %s", id, other, c.ID, ip, c.ID))
						continue
					}
					// Cross-tenant shared IP is the gateway design
					// (domain/SNI disambiguates where only one
					// tenant would proxy/block); keep it, but warn
					// plainly: where both would, route() serves the
					// first tenant in table order (round 67), so the
					// later tenant's subscriber silently gets the
					// first tenant's rules/quota unless the operator
					// acts on this warning (round 84).
					if other, dup := seenGlobalIPs[ip]; dup && !strings.HasPrefix(other, id+"/") {
						out.warnings = append(out.warnings, fmt.Sprintf("allowed_ip %s shared by %s and tenant %s client %s; shared/CGNAT address: where both tenants would proxy/block a name, the first tenant in table order serves it — re-register one from a different address if that is wrong", ip, other, id, c.ID))
					} else if !dup {
						seenGlobalIPs[ip] = id + "/" + c.ID
					}
					seenActiveIPs[ip] = c.ID
					kept = append(kept, ip)
				}
				ips = kept
				c.AllowedIPs = ips
			}
			if c.MaxClients < 0 {
				c.MaxClients = 0
			}
			if c.MaxClients > 0 && len(c.AllowedIPs) > c.MaxClients {
				out.warnings = append(out.warnings, fmt.Sprintf("tenant %s client %s: %d allowed_ips exceeds max_clients cap %d; truncated", id, c.ID, len(c.AllowedIPs), c.MaxClients))
				c.AllowedIPs = c.AllowedIPs[len(c.AllowedIPs)-c.MaxClients:]
			}
			if strings.TrimSpace(c.ProfilePlan) != "" {
				plan := matcher.NormalizePlan(c.ProfilePlan)
				if plan == "" {
					return nil, fmt.Errorf("tenant %s client %s: profile_plan %q is not gaming (legacy social/combined migrate to gaming)", id, c.ID, c.ProfilePlan)
				}
				c.ProfilePlan = plan
			}
			c.CustomPolicies = withDownloads(matcher.FilterClientPoliciesForPlan(matcher.PlanGaming, c.CustomPolicies), c.downloadsOpen())
			if c.TrafficLimitGB < 0 {
				return nil, fmt.Errorf("tenant %s client %s: traffic_limit_gb must not be negative", id, c.ID)
			}
			if c.ExpiresAt < 0 {
				return nil, fmt.Errorf("tenant %s client %s: expires_at must not be negative", id, c.ID)
			}
			if c.TrafficResetAt < 0 {
				return nil, fmt.Errorf("tenant %s client %s: traffic_reset_at must not be negative", id, c.ID)
			}
			switch strings.ToLower(strings.TrimSpace(c.TrafficResetCycle)) {
			case "", "daily", "weekly", "monthly":
				c.TrafficResetCycle = strings.ToLower(strings.TrimSpace(c.TrafficResetCycle))
			default:
				return nil, fmt.Errorf("tenant %s client %s: traffic_reset_cycle %q is not daily, weekly or monthly", id, c.ID, c.TrafficResetCycle)
			}
		}
	}
	for i := range tenants {
		kept := tenants[i].Clients[:0]
		for _, c := range tenants[i].Clients {
			if c.ID != "" {
				kept = append(kept, c)
			}
		}
		tenants[i].Clients = kept
	}
	if out.defaultTenantID != "" && !seenTenants[out.defaultTenantID] {
		return nil, fmt.Errorf("default_tenant_id %q is not one of the tenants", out.defaultTenantID)
	}
	out.tenants = tenants
	return out, nil
}

const maxRegisteredUserIPs = 500

// normalizeRegisteredUserIPs canonicalises node-level registered
// IPs/CIDRs (bare IP stays bare, CIDR becomes its network address),
// de-duplicates, caps at the panel's 500 and drops unparseable
// entries with a warning — one bad entry must not freeze the whole
// snapshot, and a dropped entry simply authorizes nobody.
//
// Round 86: the panel's own policy is mirrored node-side (defense
// in depth — a buggy/compromised panel snapshot must not turn the
// node into an open resolver): a CIDR may be at most /24 (IPv4) or
// /64 (IPv6), and private/loopback/link-local/CGNAT/reserved
// addresses are dropped, exactly as normalizeLogicalRegisteredIPs
// rejects them panel-side (CGNAT included: the panel does NOT
// accept a bare CGNAT address here either). Documentation ranges
// stay accepted, mirroring sinkholeAddr's round-85 carve-out:
// they are this codebase's test-fixture "public" addresses and no
// real source ever arrives from them.
func normalizeRegisteredUserIPs(tenantID string, in []string, warnings *[]string) []string {
	if len(in) > maxRegisteredUserIPs {
		*warnings = append(*warnings, fmt.Sprintf("tenant %s: %d registered_user_ips over limit %d; truncated", tenantID, len(in), maxRegisteredUserIPs))
		in = in[:maxRegisteredUserIPs]
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		value := strings.TrimSpace(raw)
		var canonical string
		if strings.Contains(value, "/") {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				*warnings = append(*warnings, fmt.Sprintf("tenant %s: registered_user_ip %q is not an IP/CIDR; dropped", tenantID, raw))
				continue
			}
			ones, bits := network.Mask.Size()
			minOnes := 64
			if bits == 32 {
				minOnes = 24
			}
			if ones < minOnes {
				*warnings = append(*warnings, fmt.Sprintf("tenant %s: registered_user_ip %q is broader than /%d; dropped", tenantID, raw, minOnes))
				continue
			}
			if !isGlobalRegisteredIP(network.IP) {
				*warnings = append(*warnings, fmt.Sprintf("tenant %s: registered_user_ip %q is private/reserved; dropped", tenantID, raw))
				continue
			}
			canonical = fmt.Sprintf("%s/%d", network.IP.String(), ones)
		} else {
			ip := net.ParseIP(value)
			if ip == nil {
				*warnings = append(*warnings, fmt.Sprintf("tenant %s: registered_user_ip %q is not an IP/CIDR; dropped", tenantID, raw))
				continue
			}
			if !isGlobalRegisteredIP(ip) {
				*warnings = append(*warnings, fmt.Sprintf("tenant %s: registered_user_ip %q is private/reserved; dropped", tenantID, raw))
				continue
			}
			canonical = ip.String()
		}
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	return out
}

// nonGlobalRegisteredPrefixes mirrors the panel's
// nonGlobalPrefixes (internal/web) minus the documentation
// ranges (see normalizeRegisteredUserIPs).
var nonGlobalRegisteredPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.31.196.0/24", "192.52.193.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
		"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/32", "2001:2::/48",
		"2001:20::/28", "2002::/16", "2620:4f:8000::/48",
		"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// isGlobalRegisteredIP is the panel's isGlobalIP, node-side.
func isGlobalRegisteredIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonGlobalRegisteredPrefixes {
		if p.Addr().Is4() == addr.Is4() && p.Contains(addr) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}

func validateDomains(tenantID, field string, domains []string) error {
	if len(domains) > 10000 {
		return fmt.Errorf("tenant %s: %s has %d entries, limit is 10000", tenantID, field, len(domains))
	}
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" || strings.ContainsAny(d, " \t/\\") || !strings.Contains(strings.TrimPrefix(d, "*."), ".") {
			return fmt.Errorf("tenant %s: %s entry %q is not a domain", tenantID, field, d)
		}
	}
	return nil
}

// validateUpstreams accepts only public-IP DNS upstreams on port 53
// (a bare IP means :53). A panel setting must never turn the node
// into an internal-network probe, and the per-tenant pool keeps one
// panel's choice from moving another panel's traffic.
func validateUpstreams(tenantID string, upstreams []string) error {
	if len(upstreams) > 8 {
		return fmt.Errorf("tenant %s: upstreams has %d entries, limit is 8", tenantID, len(upstreams))
	}
	for i, u := range upstreams {
		host, port, err := net.SplitHostPort(strings.TrimSpace(u))
		if err != nil {
			host, port = strings.TrimSpace(u), "53"
		}
		if port != "53" {
			return fmt.Errorf("tenant %s: upstream %q must use port 53", tenantID, u)
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !isPublicUpstreamIP(ip) {
			return fmt.Errorf("tenant %s: upstream %q is not a public IP", tenantID, u)
		}
		upstreams[i] = net.JoinHostPort(ip.String(), "53")
	}
	return nil
}

// isPublicUpstreamIP rejects private, loopback, link-local,
// multicast, CGNAT and documentation ranges: only a genuinely
// public resolver address may be configured from the panel.
func isPublicUpstreamIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, cidr := range []string{
		"100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24",
		"203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"2001:db8::/32",
	} {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}
