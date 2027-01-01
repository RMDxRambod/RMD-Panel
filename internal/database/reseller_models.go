package database

// Multi-tenant reseller + node-master records, mirroring the host
// panel's tables (resellers, reseller_wallets, reseller_wallet_tx,
// reseller_user_billing, gateways, nodes, gateway_join_codes) so the
// server panel is a master too, beside its own DNS engine.
//
// Every record in these buckets is sealed whole with the master key
// (the settings-envelope pattern): reseller bot tokens, webhook
// secrets and undelivered node credentials live inside them and must
// never sit in cleartext in a copied data.db. Only hashes of join
// codes and node credentials are stored as lookup values; the
// provisional/pending credential copies needed for idempotent
// delivery are inside the sealed record, never in the clear.

const (
	// DefaultInternalGatewayID / DefaultInternalNodeID are the fixed
	// ids of the server panel's own built-in node (1.0.38). The panel
	// process itself is the DNS engine + SNI relay; this gateway +
	// logical node pair is how that engine appears in the Nodes list
	// beside joined external nodes. It can be disabled (freeing
	// 53/80/443 for a separate node) but never deleted.
	DefaultInternalGatewayID = "default-internal"
	DefaultInternalNodeID    = "default-internal-node"
	DefaultInternalTenantID  = "default-internal"

	BillingLegacy = "legacy"
	BillingTrial  = "trial"
	BillingPayg   = "payg"
	// BillingManual is the fixed-term panel («دستی» / Manual):
	// a fixed duration, a user cap and a traffic cap for a fixed
	// price. No wallet accrual — the panel serves until its term
	// or its traffic cap runs out, then pauses until renewed.
	BillingManual = "manual"

	NodeModeMaster = "master"
	NodeModeOwn    = "own"

	GatewayAwaitingJoin    = "awaiting_join"
	GatewayPendingApproval = "pending_approval"
	GatewayApproved        = "approved"
	GatewayRejected        = "rejected"
)

// Reseller is one tenant panel account. Caps are set by the master
// admin only (0 = unlimited); NodeMode decides whether the reseller
// sells on admin-assigned master nodes (AllowedNodeIDs) or on its own
// gateways (gateways whose OwnerResellerID is this reseller). The
// buyer never chooses NodeMode.
type Reseller struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	Name         string `json:"name,omitempty"`
	BrandName    string `json:"brand_name,omitempty"`
	NeonColor    string `json:"neon_color,omitempty"`
	Enabled      bool   `json:"enabled"`

	MaxUsers        int   `json:"max_users,omitempty"`
	TrafficCapBytes int64 `json:"traffic_cap_bytes,omitempty"`
	ExpiresAt       int64 `json:"expires_at,omitempty"` // unix; legacy cap
	// PanelOfferExpiresAt is the end of the duration the buyer
	// purchased with the panel offer (0 = no fixed duration;
	// balance-driven PAYG as before). It is deliberately separate
	// from the legacy ExpiresAt: a PAYG panel's legacy expiry was
	// historically ignored, and suddenly enforcing it would kill
	// existing panels whose admin-set/trial-leftover expiry is in
	// the past. Only a panel purchase/renewal under an offer with
	// a duration sets this, and ResellerServiceActive enforces it
	// in every billing mode.
	PanelOfferExpiresAt int64 `json:"panel_offer_expires_at,omitempty"`
	// UserCapEnforced marks MaxUsers as a cap that also binds a
	// PAYG panel (set by a panel-offer purchase or an explicit
	// admin max_users edit). Without it a PAYG panel keeps the
	// historical behaviour — MaxUsers ignored — so existing PAYG
	// panels (including trial leftovers) are not suddenly capped
	// by the offer-cap feature. Legacy/trial panels always
	// enforce MaxUsers, flag or not.
	UserCapEnforced bool `json:"user_cap_enforced,omitempty"`
	// PanelOfferOrderID is the last panel order whose offer caps
	// were applied; it makes offer application idempotent across
	// settle retries (a retry must not extend the duration twice).
	PanelOfferOrderID string `json:"panel_offer_order_id,omitempty"`
	// AllowedPlans: nil (JSON null / absent in a legacy record)
	// means unrestricted legacy; an explicit [] means NO plan may
	// be sold (round 78). No omitempty: it dropped [] on save, so
	// an admin clearing every plan silently reverted to legacy
	// all-plans on the next load (fail-open).
	AllowedPlans []string `json:"allowed_plans"`
	NodeMode     string   `json:"node_mode"`
	// AllowedNodeIDs is the reseller_nodes assignment (master mode).
	AllowedNodeIDs []string `json:"allowed_node_ids,omitempty"`

	TelegramUserID string `json:"telegram_user_id,omitempty"`

	// Own sales bot. Token/webhook secret are sealed with the record
	// and never returned by any API view.
	BotToken            string `json:"bot_token,omitempty"`
	BotUsername         string `json:"bot_username,omitempty"`
	BotEnabled          bool   `json:"bot_enabled,omitempty"`
	BotAdminTelegramID  string `json:"bot_admin_telegram_id,omitempty"`
	BotCardNumber       string `json:"bot_card_number,omitempty"`
	BotCardHolder       string `json:"bot_card_holder,omitempty"`
	BotSupport          string `json:"bot_support,omitempty"`
	BotWelcome          string `json:"bot_welcome,omitempty"`
	BotRules            string `json:"bot_rules,omitempty"`
	BotFAQ              string `json:"bot_faq,omitempty"`
	BotTrialDays        int    `json:"bot_trial_days,omitempty"`
	BotReferralPercent  int    `json:"bot_referral_percent,omitempty"`
	BotBanner           string `json:"bot_banner,omitempty"`
	BotPauseDNS         bool   `json:"bot_pause_dns,omitempty"`
	BotWebhookSecret    string `json:"bot_webhook_secret,omitempty"`
	BotWebhookConnected bool   `json:"bot_webhook_connected,omitempty"`
	BotWebhookURL       string `json:"bot_webhook_url,omitempty"`
	BotWebhookStatus    string `json:"bot_webhook_status,omitempty"`
	BotWebhookError     string `json:"bot_webhook_error,omitempty"`
	// BotGateways is this scope's online-payment gateway config
	// (sales_shop.go shape, opaque JSON here so the database layer
	// does not import the web layer).
	BotGatewaysJSON string `json:"bot_gateways_json,omitempty"`
	BotPlansJSON    string `json:"bot_plans_json,omitempty"`

	// Subscription-page brand of this reseller's own users.
	SubSlogan    string `json:"sub_slogan,omitempty"`
	SubDomain    string `json:"sub_domain,omitempty"`
	SubThemeMode string `json:"sub_theme_mode,omitempty"`
	SubBgColor   string `json:"sub_bg_color,omitempty"`
	SubLocked    bool   `json:"sub_locked,omitempty"`
	// SubThemeID is the subscription theme assigned to this reseller
	// (built-in or imported theme id from the themes page; "" = the
	// panel-wide theme). Applied on this reseller's users' /sub page.
	SubThemeID string `json:"sub_theme_id,omitempty"`
	// SubLogoData is this reseller's own subscription-page logo
	// (PNG/JPEG/WebP data URL, magic-checked, <=200 KB). It is the
	// only logo this reseller's users ever see; the master logo
	// never renders on a reseller user's page.
	SubLogoData string `json:"sub_logo_data,omitempty"`
	// AllowedThemeIDs is the admin-set theme allowlist (round 34,
	// host parity): empty = every built-in and admin-imported
	// theme may be activated; non-empty = only the listed theme
	// ids (built-in ids and imported ids) may be activated,
	// including this reseller's own imports.
	AllowedThemeIDs []string `json:"allowed_theme_ids,omitempty"`
	// SubThemeAssigned marks SubThemeID as admin-assigned (host
	// assigned_theme_id): it renders even outside the allowlist,
	// while a reseller-chosen theme must stay inside it.
	SubThemeAssigned bool `json:"sub_theme_assigned,omitempty"`
	// Custom subscription-domain ownership (round 34, host
	// parity). SubDomainStatus is none|pending|verified|failed;
	// "" is a legacy pre-verification domain (kept working, never
	// reported as verified). A new claim is pending with a TXT
	// token the owner publishes at _rmd-verify.<domain>; only a
	// TXT + DNS + TLS pass flips it to verified, and only then do
	// subscription links use the domain. An unverified claim
	// older than 7 days is released.
	SubDomainStatus    string            `json:"sub_domain_status,omitempty"`
	SubDomainToken     string            `json:"sub_domain_token,omitempty"`
	SubDomainClaimedAt int64             `json:"sub_domain_claimed_at,omitempty"`
	SubDomainCheckedAt int64             `json:"sub_domain_checked_at,omitempty"`
	SubDomainDetail    map[string]string `json:"sub_domain_detail,omitempty"`

	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

// ResellerWallet is the Pay-as-you-go panel wallet. Money is
// micro-Toman so per-minute billing of an hourly price stays exact.
type ResellerWallet struct {
	ResellerID   string `json:"reseller_id"`
	BillingMode  string `json:"billing_mode"` // legacy|trial|payg|manual
	BalanceMicro int64  `json:"balance_micro"`
	TrialEndsAt  int64  `json:"trial_ends_at,omitempty"`
	LastBilledAt int64  `json:"last_billed_at"`
	// BillingRemainder is the sub-micro-Toman numerator (over
	// 3600) carried between PAYG billing runs, exactly like the
	// host panel, so short runs never systematically round the
	// charge up or down.
	BillingRemainder int64 `json:"billing_remainder,omitempty"`
	Suspended        bool  `json:"suspended,omitempty"`
	// Manual («دستی») traffic accounting: the accumulated bytes
	// this panel's users consumed in the current manual term,
	// plus the last-seen per-client usage the accumulator was
	// built from. The seen map is what makes the total survive
	// per-client traffic resets and deletions: a reset client
	// counts its post-reset bytes again, a deleted client's
	// already-counted bytes stay counted. ManualOrderID stamps
	// the panel order whose renewal already reset the
	// accumulator, so a settle retry never resets it twice.
	ManualTrafficUsedBytes int64            `json:"manual_traffic_used_bytes,omitempty"`
	ManualTrafficSeen      map[string]int64 `json:"manual_traffic_seen,omitempty"`
	ManualOrderID          string           `json:"manual_order_id,omitempty"`
	// ManualCarryBytes is the unconsumed volume of the previous
	// manual term, folded atomically with the accumulator reset
	// that starts the term ManualOrderID names (round 16). The
	// renewal adds it on top of the new product's traffic cap;
	// persisting it here means a settle retry after the reset
	// landed but before the cap save still applies the exact
	// carry instead of recomputing it from a zeroed accumulator.
	ManualCarryBytes int64 `json:"manual_carry_bytes,omitempty"`
	// ManualTermExpiresAt is the absolute term end an admin manual
	// renewal (ManualOrderID "admin-renewal:<hash>") granted, so a
	// double-click/retry with the same idempotency key re-applies
	// the same end instead of extending the term again (round 17).
	ManualTermExpiresAt int64 `json:"manual_term_expires_at,omitempty"`
	CreatedAt           int64 `json:"created_at"`
	UpdatedAt           int64 `json:"updated_at"`
}

// ResellerWalletTx is one ledger row. A non-empty OrderID makes the
// movement idempotent per (order, kind): duplicate payment callbacks
// never double-credit.
type ResellerWalletTx struct {
	ID                string `json:"id"`
	ResellerID        string `json:"reseller_id"`
	AmountMicro       int64  `json:"amount_micro"`
	BalanceAfterMicro int64  `json:"balance_after_micro"`
	Kind              string `json:"kind,omitempty"`
	OrderID           string `json:"order_id,omitempty"`
	PeriodStart       int64  `json:"period_start,omitempty"`
	PeriodEnd         int64  `json:"period_end,omitempty"`
	Detail            string `json:"detail,omitempty"`
	CreatedAt         int64  `json:"created_at"`
}

// ResellerUserBilling is one user's PAYG accrual segment.
type ResellerUserBilling struct {
	UserID     string `json:"user_id"`
	ResellerID string `json:"reseller_id"`
	StartedAt  int64  `json:"started_at"`
	EndedAt    int64  `json:"ended_at,omitempty"`
}

// Gateway is one physical node server joined outbound-only to this
// master (join code -> provisional credential -> approval -> final
// credential -> heartbeat config pull).
type Gateway struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	OwnerResellerID string `json:"owner_reseller_id,omitempty"` // "" = master
	Enabled         bool   `json:"enabled"`
	// IsInternal marks the panel's own built-in default node. It has
	// no credential/join flow, cannot be deleted, and its Enabled
	// flag is the persisted master switch for the in-process DNS
	// engine + SNI relay.
	IsInternal bool `json:"is_internal,omitempty"`

	CredentialHash            string `json:"credential_hash,omitempty"`
	PrevCredentialHash        string `json:"prev_credential_hash,omitempty"`
	ProvisionalCredentialHash string `json:"provisional_credential_hash,omitempty"`
	// Undelivered credential copies for idempotent delivery; sealed
	// with the whole record at rest.
	ProvisionalCredential string `json:"provisional_credential,omitempty"`
	PendingCredential     string `json:"pending_credential,omitempty"`
	// ProvisionalExpiresAt / PrevExpiresAt bound how long the
	// provisional (pre-approval) and previous (pre-rotation)
	// credentials stay valid. Without a bound, a leaked
	// provisional/previous credential authenticates forever
	// whenever the node never comes back to collect the final one.
	ProvisionalExpiresAt int64 `json:"provisional_expires_at,omitempty"`
	PrevExpiresAt        int64 `json:"prev_expires_at,omitempty"`

	InstanceID     string `json:"instance_id,omitempty"`
	Domain         string `json:"domain,omitempty"`
	ServerIP       string `json:"server_ip,omitempty"`
	Version        string `json:"version,omitempty"`
	Arch           string `json:"arch,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	PublicKey      string `json:"public_key,omitempty"`

	LastReportedDomain string `json:"last_reported_domain,omitempty"`
	LastReportedIP     string `json:"last_reported_ip,omitempty"`
	// LastReportedSecondaryIP is the SECOND address of this same
	// gateway, reported only while plain DNS really serves there
	// (round 22). Cleared by any heartbeat that stops reporting
	// it, so a removed second address is never delivered.
	LastReportedSecondaryIP string  `json:"last_reported_secondary_ip,omitempty"`
	LastClientCount         int64   `json:"last_client_count,omitempty"`
	UsageBytes              int64   `json:"usage_bytes,omitempty"`
	LastReportedStatus      string  `json:"last_reported_status,omitempty"`
	LastHealthStatus        string  `json:"last_health_status,omitempty"`
	LastHealthMessage       string  `json:"last_health_message,omitempty"`
	LastError               string  `json:"last_error,omitempty"`
	LastErrorAt             int64   `json:"last_error_at,omitempty"`
	CPUPercent              float64 `json:"cpu_percent,omitempty"`
	MemoryPercent           float64 `json:"memory_percent,omitempty"`
	DiskPercent             float64 `json:"disk_percent,omitempty"`
	DiskFreeMB              float64 `json:"disk_free_mb,omitempty"`
	UptimeSeconds           int64   `json:"uptime_seconds,omitempty"`
	StatsJSON               string  `json:"stats_json,omitempty"`

	ConfigVersion            int64  `json:"config_version"`
	CacheFlushSeq            int64  `json:"cache_flush_seq,omitempty"`
	ApprovalStatus           string `json:"approval_status"`
	JoinRequestedAt          int64  `json:"join_requested_at,omitempty"`
	ApprovedAt               int64  `json:"approved_at,omitempty"`
	RejectedAt               int64  `json:"rejected_at,omitempty"`
	CredentialRotatedAt      int64  `json:"credential_rotated_at,omitempty"`
	LastAppliedConfigVersion int64  `json:"last_applied_config_version,omitempty"`
	JoinedAt                 int64  `json:"joined_at,omitempty"`
	LastHeartbeatAt          int64  `json:"last_heartbeat_at,omitempty"`
	DefaultNodeDone          bool   `json:"default_node_done,omitempty"`

	UpdateVersion string `json:"update_version,omitempty"`
	UpdateURL     string `json:"update_url,omitempty"`
	UpdateSHA256  string `json:"update_sha256,omitempty"`
	UpdateStatus  string `json:"update_status,omitempty"`
	// UpdateIssuedAt distinguishes a re-issued directive (admin
	// deliberately pushing the same version again) from the
	// original one a node already rolled back: the node refuses
	// only the exact issuance it failed.
	UpdateIssuedAt int64 `json:"update_issued_at,omitempty"`

	// Panel-requested reinstall (نصب مجدد نود از داخل پنل): the
	// owner (master admin or the owning reseller) asks from the
	// panel, the directive rides the next heartbeat
	// ({"reinstall":{id,new_token,requested_at,expires_at}}) and
	// the node reports back in its heartbeat request
	// ({"reinstall_status":{id,state,message,updated_at}} with
	// state running|succeeded|failed|rolled_back). Stored state
	// is pending until the node itself reports; pending past
	// ReinstallExpiresAt reads expired and running with no
	// report for too long reads unknown — never a false success.
	// No token material is stored here: new_token only selects
	// the existing rotate-credential flow on the node.
	ReinstallID          string `json:"reinstall_id,omitempty"`
	ReinstallNewToken    bool   `json:"reinstall_new_token,omitempty"`
	ReinstallRequestedAt int64  `json:"reinstall_requested_at,omitempty"`
	ReinstallExpiresAt   int64  `json:"reinstall_expires_at,omitempty"`
	ReinstallState       string `json:"reinstall_state,omitempty"` // pending|running|succeeded|failed|rolled_back
	ReinstallMessage     string `json:"reinstall_message,omitempty"`
	ReinstallUpdatedAt   int64  `json:"reinstall_updated_at,omitempty"`

	// Panel-requested upstream benchmark (بنچمارک آپ‌استریم از داخل
	// پنل), the host panel's contract mirrored: the directive
	// rides the heartbeat ({"benchmark":{id,requested_at,
	// expires_at}}, ten-minute pending window) and the node
	// reports back ({"benchmark_result":{id,state,message,
	// updated_at,upstreams:[{address,latency_ms,hits,errors}]}}).
	// Stored state is pending until the node itself reports;
	// BenchmarkResultJSON is the node's reported upstream list,
	// never panel-invented latencies.
	BenchmarkID          string `json:"benchmark_id,omitempty"`
	BenchmarkRequestedAt int64  `json:"benchmark_requested_at,omitempty"`
	BenchmarkExpiresAt   int64  `json:"benchmark_expires_at,omitempty"`
	BenchmarkState       string `json:"benchmark_state,omitempty"` // pending|running|succeeded|failed
	BenchmarkMessage     string `json:"benchmark_message,omitempty"`
	BenchmarkUpdatedAt   int64  `json:"benchmark_updated_at,omitempty"`
	BenchmarkResultJSON  string `json:"benchmark_result_json,omitempty"`

	// DoH/DoT transport management (1.0.38): desired state set by the
	// admin (nil = default on), reported state from the node's last
	// heartbeat, and the node-side ACME request for its DoH/DoT
	// certificate. The host panel mirrors these as columns.
	DoHEnabled      *bool  `json:"doh_enabled,omitempty"`
	DoTEnabled      *bool  `json:"dot_enabled,omitempty"`
	DoHRunning      bool   `json:"doh_running,omitempty"`
	DoTRunning      bool   `json:"dot_running,omitempty"`
	TransportsAvail bool   `json:"transports_available,omitempty"`
	TransportsError string `json:"transports_error,omitempty"`
	CertNotAfter    int64  `json:"cert_not_after,omitempty"`
	ACMEDomain      string `json:"acme_domain,omitempty"`
	ACMEEmail       string `json:"acme_email,omitempty"`
	ACMESeq         int64  `json:"acme_seq,omitempty"`
	ACMEStatus      string `json:"acme_status,omitempty"`
	// TransportHostname is the shared DoT hostname the node
	// reports (round 20 multi-panel): one hostname/certificate
	// for the whole gateway, identical in every panel.
	TransportHostname      string `json:"transport_hostname,omitempty"`
	TransportShared        bool   `json:"transport_shared,omitempty"`
	DoHProbeOK             bool   `json:"doh_probe_ok,omitempty"`
	DoTProbeOK             bool   `json:"dot_probe_ok,omitempty"`
	ProbeCheckedAt         int64  `json:"probe_checked_at,omitempty"`
	ProbeError             string `json:"probe_error,omitempty"`
	ExternalDoHProbeOK     bool   `json:"external_doh_probe_ok,omitempty"`
	ExternalDoTProbeOK     bool   `json:"external_dot_probe_ok,omitempty"`
	ExternalProbeCheckedAt int64  `json:"external_probe_checked_at,omitempty"`
	ExternalProbeError     string `json:"external_probe_error,omitempty"`
	// Round 26: panel egress blocked (control probe failed too);
	// external verification inconclusive, ready rests on the
	// node's fresh probe with a warning.
	ExternalDoHInconclusive bool `json:"external_doh_inconclusive,omitempty"`
	ExternalDoTInconclusive bool `json:"external_dot_inconclusive,omitempty"`
	// Round 29 hysteresis: consecutive conclusive NETWORK
	// failures of the external probe held against a positive
	// verdict (1-2 keep ready, the 3rd drops it; success or
	// inconclusive resets, TLS/certificate/DNS drops at
	// once). Migration: gateways are JSON records in bbolt,
	// so records written before this field decode with a
	// zero streak — no backfill needed or possible.
	ExternalDoHFailStreak int    `json:"external_doh_fail_streak,omitempty"`
	ExternalDoTFailStreak int    `json:"external_dot_fail_streak,omitempty"`
	FirewallOK            bool   `json:"firewall_ok,omitempty"`
	FirewallError         string `json:"firewall_error,omitempty"`
	// Round 47: warning-severity backend problem (ports
	// opened by another backend); never a hard error.
	FirewallWarning string `json:"firewall_warning,omitempty"`
	// FirewallDetailJSON is the root helper's last port/rule/
	// backend/checked-at record from the node heartbeat
	// (round 53): which exact ports it opened and when, so
	// "helper never opened 8443" is distinguishable from
	// "opened here, provider still refuses". Admin diagnosis
	// only; cleared from non-admin gateway views.
	FirewallDetailJSON string `json:"firewall_detail_json,omitempty"`
	// TransportListenersJSON is the node's structured DoT/DoH
	// listener state from its last heartbeat (round 42): real
	// bind address(es), cert hostname/status, defer reason and
	// bind error per transport. Admin diagnosis only; cleared
	// from non-admin gateway views.
	TransportListenersJSON string `json:"transport_listeners_json,omitempty"`
	DoHPort                int    `json:"doh_port,omitempty"`
	DoTPort                int    `json:"dot_port,omitempty"`
	// RecentQueriesJSON is the node's last heartbeat query-log batch
	// (admin-only display; never sent to resellers or buyers).
	RecentQueriesJSON string `json:"recent_queries_json,omitempty"`
	RecentQueriesAt   int64  `json:"recent_queries_at,omitempty"`
	// PlainDNSJSON is the node's plain UDP/TCP 53 report
	// (listener, plain firewall, unsampled last-query /
	// last-REFUSED activity) from its last heartbeat.
	// Admin diagnosis only; cleared from non-admin views
	// because it carries subscriber source IPs.
	PlainDNSJSON string `json:"plain_dns_json,omitempty"`
	// PlainProbeJSON is this panel's external plain-DNS
	// probe verdict (UDP+TCP to the proven node IP).
	PlainProbeJSON string `json:"plain_probe_json,omitempty"`

	GuidePrimary   string `json:"guide_primary,omitempty"`
	GuideSecondary string `json:"guide_secondary,omitempty"`
	GuideDoHURL    string `json:"guide_doh_url,omitempty"`
	GuidePublicIP  string `json:"guide_public_ip,omitempty"`

	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

// LogicalNode is one tenant living on a shared physical gateway.
type LogicalNode struct {
	ID                string   `json:"id"`
	GatewayID         string   `json:"gateway_id"`
	TenantID          string   `json:"tenant_id"`
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	IsInternal        bool     `json:"is_internal,omitempty"`
	Plan              string   `json:"plan"`
	SNIDomains        []string `json:"sni_domains,omitempty"`
	RegisteredUserIPs []string `json:"registered_user_ips,omitempty"`
	LastClientCount   int64    `json:"last_client_count,omitempty"`
	UsageBytes        int64    `json:"usage_bytes,omitempty"`
	CreatedAt         int64    `json:"created_at"`
	UpdatedAt         int64    `json:"updated_at"`
}

// GatewayJoinCode is a one-time join code; only its SHA-256 hash is
// stored, the raw code is shown to the master exactly once.
type GatewayJoinCode struct {
	ID        string `json:"id"`
	GatewayID string `json:"gateway_id"`
	CodeHash  string `json:"code_hash"`
	ExpiresAt int64  `json:"expires_at"`
	UsedAt    int64  `json:"used_at,omitempty"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// NormalizeNodeMode: anything unknown reads as the safe "own" for a
// freshly bought panel; callers that create admin resellers pass the
// mode explicitly.
func NormalizeNodeMode(mode string) string {
	if mode == NodeModeMaster {
		return NodeModeMaster
	}
	return NodeModeOwn
}

// ResellerServiceActive reports whether a reseller's users may be
// served at `now` (unix seconds), from stored state alone — billing
// settlement lives in the web layer and updates Suspended/balance
// before this is consulted on config generation. Legacy resellers
// are exempt from PAYG until converted; a trial serves until its
// end; payg serves while balance remains and not suspended; a
// manual («دستی») panel serves while its fixed term runs and its
// traffic cap is not spent (the web layer's sweep folds the
// users' usage into ManualTrafficUsedBytes and flips Suspended
// when the cap is reached; the cap check here reads that stored
// accumulator so config generation needs no client scan). A
// disabled panel never serves; a legacy expiry still applies to
// legacy/manual panels, a PAYG/trial panel has no legacy expiry
// cap. The purchased panel offer duration (PanelOfferExpiresAt)
// applies in every mode: once it passes, the panel stops serving
// until renewed, exactly like an exhausted PAYG balance.
func ResellerServiceActive(r *Reseller, w *ResellerWallet, now int64) bool {
	if r == nil || !r.Enabled {
		return false
	}
	if r.PanelOfferExpiresAt > 0 && r.PanelOfferExpiresAt <= now {
		return false
	}
	if w == nil || w.BillingMode == BillingLegacy || w.BillingMode == "" {
		return r.ExpiresAt == 0 || r.ExpiresAt > now
	}
	if w.BillingMode == BillingManual {
		if r.ExpiresAt > 0 && r.ExpiresAt <= now {
			return false
		}
		if r.TrafficCapBytes > 0 && w.ManualTrafficUsedBytes >= r.TrafficCapBytes {
			return false
		}
		return !w.Suspended
	}
	if w.BillingMode == BillingTrial && w.TrialEndsAt > now {
		return true
	}
	return w.BalanceMicro > 0 && !w.Suspended
}
