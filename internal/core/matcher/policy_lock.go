package matcher

import (
	"fmt"
	"strings"
)

// Gaming is the only subscription plan. The matcher — the one decision
// point every DNS answer passes through — enforces it, so no config
// file, persisted policy row, REST call or dashboard toggle can widen
// it. gaming is the seventeen game categories. The seven social /
// streaming categories (Discord, Twitch, Kick, Spotify, SoundCloud,
// Google and Social) are always locked, as are platforms_extra, ai,
// dev403, downloads, adblock and familysafe (downloads locked OFF
// keeps its bulk-download veto permanently active). Their preset domain
// lists remain only so the locked-domain guard can refuse custom-proxy
// entries that would walk around the lock.
//
// Legacy stored profile_plan / allowed_plans values "social" and
// "combined" are migrated to gaming by NormalizePlan / NormalizePlans;
// they are not plans any more and no fresh record is created with them.
// Before any configuration (bare matcher in tests and tooling) the same
// games-only lock applies.
const PlanGaming = "gaming"

// legacyPlanSocial / legacyPlanCombined are the retired plan names, kept
// only so old stored data can be recognised and migrated to gaming.
const (
	legacyPlanSocial   = "social"
	legacyPlanCombined = "combined"
)

// AllPlans is every subscriber profile the panel sells: gaming only.
var AllPlans = []string{PlanGaming}

var gamePolicyKeys = map[string]bool{
	"enable_riot":           true,
	"enable_epic":           true,
	"enable_steam":          true,
	"enable_pubg":           true,
	"enable_call_of_duty":   true,
	"enable_supercell":      true,
	"enable_ea":             true,
	"enable_blizzard":       true,
	"enable_ubisoft":        true,
	"enable_rockstar":       true,
	"enable_xbox":           true,
	"enable_playstation":    true,
	"enable_roblox":         true,
	"enable_shooters_extra": true,
	"enable_anime_gacha":    true,
	"enable_sports_racing":  true,
	"enable_coop_survival":  true,
}

// socialPolicyKeys are the retired social/streaming categories. They are
// always locked; the set exists so migration code can strip them from
// legacy plan definitions instead of rejecting the whole payload.
var socialPolicyKeys = map[string]bool{
	"enable_discord":    true,
	"enable_twitch":     true,
	"enable_kick":       true,
	"enable_spotify":    true,
	"enable_soundcloud": true,
	"enable_google":     true,
	"enable_social":     true,
}

// alwaysLockedPolicyKeys can never be enabled. It includes every social
// category: gaming-only means Discord/Twitch/Kick/Spotify/SoundCloud/
// Google/Social stay locked even if a synced plan definition, a stored
// toggle or a per-client selection names them.
var alwaysLockedPolicyKeys = map[string]bool{
	"enable_discord":         true,
	"enable_twitch":          true,
	"enable_kick":            true,
	"enable_spotify":         true,
	"enable_soundcloud":      true,
	"enable_google":          true,
	"enable_social":          true,
	"enable_platforms_extra": true,
	"enable_ai":              true,
	"enable_dev403":          true,
	"enable_downloads":       true,
	"enable_adblock":         true,
	"enable_familysafe":      true,
}

// NormalizePlan canonicalises a stored plan value. Gaming stays gaming;
// the retired social/combined values migrate safely to gaming (their
// social categories stay locked, so migration can only narrow what
// proxies, never widen it). Unknown plans return "".
//
// This is the migration path for old data. Fresh creation validates the
// raw requested value separately and only accepts gaming (or empty,
// which defaults to gaming), so a new social/combined record is never
// created.
func NormalizePlan(plan string) string {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case PlanGaming, legacyPlanSocial, legacyPlanCombined:
		return PlanGaming
	default:
		return ""
	}
}

// IsLegacyPlan reports whether plan is a retired social/combined value
// that NormalizePlan migrates to gaming.
func IsLegacyPlan(plan string) bool {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case legacyPlanSocial, legacyPlanCombined:
		return true
	default:
		return false
	}
}

// NormalizePlans canonicalises an allowed_plans list: legacy social/
// combined entries migrate to gaming, unknown entries drop, duplicates
// collapse. The result is therefore always [] or ["gaming"].
func NormalizePlans(plans []string) []string {
	out := make([]string, 0, len(plans))
	seen := map[string]bool{}
	for _, p := range plans {
		if n := NormalizePlan(p); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// PlansAllowedKeys is the union of categories several plans may enable.
func PlansAllowedKeys(plans []string) map[string]bool {
	out := map[string]bool{}
	for _, p := range NormalizePlans(plans) {
		for k := range planAllowedKeys(p) {
			out[k] = true
		}
	}
	return out
}

// PlanPolicyKeys returns the enable_* keys a plan may switch on, catalogue order.
func PlanPolicyKeys(plan string) []string {
	allowed := planAllowedKeys(plan)
	out := make([]string, 0, len(allowed))
	for _, key := range policyCatalogOrder {
		if allowed[key] {
			out = append(out, key)
		}
	}
	return out
}

// DefaultPlanDefinitions returns the built-in category keys per plan,
// catalogue order. The panel seeds its editable plan rules from exactly
// this shape and syncs the edited result back to nodes.
func DefaultPlanDefinitions() map[string][]string {
	return map[string][]string{
		PlanGaming: PlanPolicyKeys(PlanGaming),
	}
}

// NormalizePlanDefinitions validates a panel-synced plan definition set
// and returns it canonicalised to the single gaming plan: enable_* keys
// in catalogue order, duplicates dropped. Legacy social/combined
// definitions merge into gaming with their social categories stripped,
// so an old panel payload migrates safely instead of failing the sync
// or widening the node. Unknown categories and the other always-locked
// categories (platforms_extra/ai/dev403/downloads/adblock/familysafe)
// are rejected whole, so a bad payload can never half-apply.
func NormalizePlanDefinitions(defs map[string][]string) (map[string][]string, error) {
	if defs == nil {
		return nil, nil
	}
	seen := map[string]bool{}
	for rawPlan, keys := range defs {
		plan := NormalizePlan(rawPlan)
		if plan == "" {
			return nil, fmt.Errorf("unknown plan %q in plan_definitions", rawPlan)
		}
		for _, raw := range keys {
			key := strings.TrimSpace(raw)
			if k := presetKeyByName[key]; k != "" {
				key = k
			}
			if _, known := PresetRuleKeys[key]; !known {
				return nil, fmt.Errorf("plan %s: unknown policy key %q", plan, raw)
			}
			if socialPolicyKeys[key] {
				// Retired social category in a legacy (or gaming)
				// definition: strip it. It stays always-locked.
				continue
			}
			if alwaysLockedPolicyKeys[key] {
				return nil, fmt.Errorf("plan %s: policy %s is locked in every plan", plan, key)
			}
			seen[key] = true
		}
	}
	ordered := make([]string, 0, len(seen))
	for _, key := range policyCatalogOrder {
		if seen[key] {
			ordered = append(ordered, key)
		}
	}
	return map[string][]string{PlanGaming: ordered}, nil
}

// planAllowedKeysLocked is planAllowedKeys honouring synced definitions.
// Caller holds m.mu (read or write).
func (m *Matcher) planAllowedKeysLocked(plan string) map[string]bool {
	plan = NormalizePlan(plan)
	if m != nil && m.planDefinitions != nil {
		if keys, ok := m.planDefinitions[plan]; ok {
			out := make(map[string]bool, len(keys))
			for k := range keys {
				// Defence in depth: a synced definition can only
				// subset the game categories, never add a social
				// (or other locked) one.
				if gamePolicyKeys[k] {
					out[k] = true
				}
			}
			return out
		}
	}
	return planAllowedKeys(plan)
}

// PlanDefinitions returns the effective category keys per plan
// (synced where present, built-in default otherwise).
func (m *Matcher) PlanDefinitions() map[string][]string {
	out := DefaultPlanDefinitions()
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for plan, keys := range m.planDefinitions {
		if NormalizePlan(plan) != PlanGaming {
			continue
		}
		ordered := make([]string, 0, len(keys))
		for _, key := range policyCatalogOrder {
			if keys[key] && gamePolicyKeys[key] {
				ordered = append(ordered, key)
			}
		}
		out[PlanGaming] = ordered
	}
	return out
}

// SetPlanDefinitions installs panel-synced gaming plan rules. Nil
// restores the built-in defaults. The active allowed set is recomputed
// immediately, so removing a game category stops it proxying on the
// next query. Social categories can never be added (see
// NormalizePlanDefinitions).
func (m *Matcher) SetPlanDefinitions(defs map[string][]string) error {
	normalized, err := NormalizePlanDefinitions(defs)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if normalized == nil {
		m.planDefinitions = nil
	} else {
		m.planDefinitions = make(map[string]map[string]bool, len(normalized))
		for plan, keys := range normalized {
			set := make(map[string]bool, len(keys))
			for _, k := range keys {
				set[k] = true
			}
			m.planDefinitions[plan] = set
		}
	}
	m.recomputeAllowedLocked()
	return nil
}

// recomputeAllowedLocked rebuilds allowedKeys/allowedNames from the
// active plans and current definitions. Caller holds m.mu.
func (m *Matcher) recomputeAllowedLocked() {
	allowed := map[string]bool{}
	for _, p := range m.plans {
		for k := range m.planAllowedKeysLocked(p) {
			allowed[k] = true
		}
	}
	m.allowedKeys = allowed
	m.allowedNames = make(map[string]bool, len(allowed))
	for key := range allowed {
		m.allowedNames[PresetRuleKeys[key]] = true
	}
}

func planAllowedKeys(plan string) map[string]bool {
	out := map[string]bool{}
	if NormalizePlan(plan) == PlanGaming {
		for k := range gamePolicyKeys {
			out[k] = true
		}
	}
	return out
}

// IsSocialPolicy reports whether rule names one of the retired social /
// streaming categories (Discord, Twitch, Kick, Spotify, SoundCloud,
// Google, Social), by key or display name. They are always locked.
func IsSocialPolicy(rule string) bool {
	r := strings.TrimSpace(rule)
	if socialPolicyKeys[r] {
		return true
	}
	key := presetKeyByName[r]
	return key != "" && socialPolicyKeys[key]
}

// IsPolicyAllowedForPlan reports whether plan may enable rule (key or name).
func IsPolicyAllowedForPlan(plan, rule string) bool {
	r := strings.TrimSpace(rule)
	if key := presetKeyByName[r]; key != "" {
		r = key
	}
	return planAllowedKeys(plan)[r]
}

// IsAlwaysLockedPolicy reports whether rule is locked in every plan.
func IsAlwaysLockedPolicy(rule string) bool {
	r := strings.TrimSpace(rule)
	if alwaysLockedPolicyKeys[r] {
		return true
	}
	key := presetKeyByName[r]
	return key != "" && alwaysLockedPolicyKeys[key]
}

// lockedPolicyKeys is the legacy games-only lock: everything non-game.
// Derived from PresetRuleKeys so a preset added later is locked by default.
var lockedPolicyKeys = func() map[string]bool {
	locked := make(map[string]bool)
	for key := range PresetRuleKeys {
		if !gamePolicyKeys[key] {
			locked[key] = true
		}
	}
	return locked
}()

// lockedRuleNames is lockedPolicyKeys in the display-name form the rule index
// is keyed by, which is the form policyFilter.accept sees.
var lockedRuleNames = func() map[string]bool {
	names := make(map[string]bool, len(lockedPolicyKeys))
	for key := range lockedPolicyKeys {
		names[PresetRuleKeys[key]] = true
	}
	return names
}()

// IsLockedPolicy reports whether a policy key ("enable_discord") or preset
// display name ("Discord Voice & RTC") names a category this build keeps
// permanently off. Unknown identifiers are not locked; they simply match
// nothing, as before.
func IsLockedPolicy(rule string) bool {
	r := strings.TrimSpace(rule)
	if lockedPolicyKeys[r] {
		return true
	}
	return lockedRuleNames[r]
}

// IsGamePolicy reports whether a policy key or preset display name names one
// of the seventeen game categories that may be enabled.
func IsGamePolicy(rule string) bool {
	r := strings.TrimSpace(rule)
	if gamePolicyKeys[r] {
		return true
	}
	key := presetKeyByName[r]
	return key != "" && gamePolicyKeys[key]
}

// GamePolicyKeys returns the seventeen enable_* keys that may be switched on,
// in catalogue order.
func GamePolicyKeys() []string {
	out := make([]string, 0, len(gamePolicyKeys))
	for _, key := range policyCatalogOrder {
		if gamePolicyKeys[key] {
			out = append(out, key)
		}
	}
	return out
}

// LockedPolicyKeys returns the enable_* keys locked off in this build, in
// catalogue order.
func LockedPolicyKeys() []string {
	out := make([]string, 0, len(lockedPolicyKeys))
	for _, key := range policyCatalogOrder {
		if lockedPolicyKeys[key] {
			out = append(out, key)
		}
	}
	return out
}

// isDownloadsPolicy reports whether p names a per-client download
// switch: enable_downloads, or the explicit PlayStation-bulk opt-in
// PolicyPSBulkDownloads (round 84, downloads.go). enable_downloads is
// the one locked category a client selection may carry: globally
// locked off (veto active), per-client it lifts the veto for that
// client only when their game category proxies the name (matcher.go
// matchProfile) — except the PlayStation bulk trees, which only the
// opt-in lifts. Filters preserve both; every other locked category
// is still dropped.
func isDownloadsPolicy(p string) bool {
	p = strings.TrimSpace(p)
	return p == "enable_downloads" || p == RuleDownloads ||
		p == PolicyPSBulkDownloads
}

// FilterClientPolicies drops locked (and blank) entries from a per-client
// policy selection, so an account can never be sold a category the matcher
// will refuse to honor. Unknown keys are kept: they match nothing today, and
// dropping them would silently rewrite an operator's stored selection if a
// future build adds the preset they named.
func FilterClientPolicies(policies []string) []string {
	if policies == nil {
		return nil
	}
	out := make([]string, 0, len(policies))
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" || (IsLockedPolicy(p) && !isDownloadsPolicy(p)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// FilterClientPoliciesForPlan is FilterClientPolicies narrowed to one
// profile under the built-in plan definitions.
func FilterClientPoliciesForPlan(profile string, policies []string) []string {
	if policies == nil {
		return nil
	}
	profile = NormalizePlan(profile)
	out := make([]string, 0, len(policies))
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" || (IsLockedPolicy(p) && !isDownloadsPolicy(p)) {
			continue
		}
		if profile != "" && !isDownloadsPolicy(p) && !IsPolicyAllowedForPlan(profile, p) {
			key := p
			if k := presetKeyByName[p]; k != "" {
				key = k
			}
			if _, known := PresetRuleKeys[key]; known {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// customProxyAllowedLocked reports whether an operator-typed Custom Proxy
// entry may enter the proxy index. Caller holds m.mu and the presets have been
// rebuilt, so m.lockedDomains is current.
//
// Custom Proxy is the one path that could walk around the games-only lock: the
// presets for Discord & co. can be locked all day, but typing "discord.com"
// into the custom list proxied it anyway. So an entry is refused when it is
// covered by a locked preset's domains (discord.com, *.discord.com), when it
// covers one (a parent typed to catch a whole tree that contains a locked
// name), or when it is a bare TLD-shaped pattern ("*.com") that would proxy
// everything. A custom game domain — a new title's hostname, a regional
// endpoint — passes all three checks and keeps working.
//
// The downloads veto set is deliberately not part of lockedDomains: its names
// are game CDN hosts the game presets already proxy, and refusing a custom
// entry for one would break the legitimate "relay this one CDN" use.
func (m *Matcher) customProxyAllowedLocked(entry string) bool {
	d := normalizeDomain(entry)
	d = strings.TrimPrefix(d, "=")
	d = strings.TrimPrefix(d, "*.")
	if d == "" || strings.Contains(d, "*") || strings.Contains(d, "=") {
		return false
	}
	if !strings.Contains(d, ".") {
		return false
	}
	if m.lockedDomains == nil {
		return true
	}
	// Covered by a locked preset: the entry itself or any parent of it is a
	// locked name. lookup walks parents, so "gateway.discord.gg" is caught by
	// the "discord.gg" entry without enumerating subdomains.
	if _, ok := m.lockedDomains.lookup(d, acceptAll); ok {
		return false
	}
	// Covers a locked preset: some locked name sits below the entry. This runs
	// on rule saves, not on queries, so scanning the locked index is fine.
	suffix := "." + d
	// Both maps: an exact-only locked host ("=copilot.microsoft.com")
	// lives only in exact, and a parent typed over it covers it just
	// the same.
	for locked := range m.lockedDomains.wildcard {
		if strings.HasSuffix(locked, suffix) {
			return false
		}
	}
	for locked := range m.lockedDomains.exact {
		if strings.HasSuffix(locked, suffix) {
			return false
		}
	}
	return true
}

// customRecordAllowedLocked is the same guard for custom A records: pinning a
// locked category's hostname to the proxy address would hand subscribers the
// proxy IP for a name the whitelist says must resolve direct, even though the
// relay itself would then refuse the SNI. Game hostnames keep their records.
func (m *Matcher) customRecordAllowedLocked(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" || m.lockedDomains == nil {
		return d != ""
	}
	_, covered := m.lockedDomains.lookup(d, acceptAll)
	return !covered
}

// SetAllowedPlan configures a single active plan (tests/tooling). An
// unknown plan allows no category at all.
func (m *Matcher) SetAllowedPlan(plan string) {
	if plan = NormalizePlan(plan); plan == "" {
		m.SetAllowedPlans(nil)
		return
	}
	m.SetAllowedPlans([]string{plan})
}

// SetAllowedPlans configures every profile this matcher may serve: all
// plans on the master panel, the panel-synced subset on a node tenant.
// No known plan allows no category at all. Operator toggles are
// untouched: accept() refuses out-of-plan categories, and a category
// that becomes allowed again resumes its previous toggle state (on by
// default). Per-subscriber narrowing to one profile happens in
// MatchForClientProfile.
func (m *Matcher) SetAllowedPlans(plans []string) {
	plans = NormalizePlans(plans)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.plans = plans
	m.plan = ""
	if len(plans) > 0 {
		m.plan = plans[0]
	}
	m.planConfigured = true
	m.recomputeAllowedLocked()
	// No preset rebuild: the indexes already hold every preset; the plan
	// filter in accept() decides what may match, and rebuilding would drop
	// the operator's custom blocked list.
}

// AllowedPlan returns the first configured plan and whether one is configured.
func (m *Matcher) AllowedPlan() (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.plan, m.planConfigured
}

// AllowedPlans returns every configured allowed profile.
func (m *Matcher) AllowedPlans() ([]string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.plans...), m.planConfigured
}

// IsPlanAllowed reports whether profile is currently allowed. Before the
// matcher is configured it reports false for every profile: the daemon
// always configures it, and a bare matcher must not invent plans.
func (m *Matcher) IsPlanAllowed(profile string) bool {
	profile = NormalizePlan(profile)
	if profile == "" || m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.plans {
		if p == profile {
			return true
		}
	}
	return false
}

// IsLockedPolicy is the plan-aware lock for this matcher instance.
func (m *Matcher) IsLockedPolicy(rule string) bool {
	if m == nil {
		return IsLockedPolicy(rule)
	}
	r := strings.TrimSpace(rule)
	key := r
	if k := presetKeyByName[r]; k != "" {
		key = k
	}
	if _, ok := PresetRuleKeys[key]; !ok {
		return false
	}
	if lockedPolicyKeys[key] {
		// Non-game categories (social included) are locked even if a
		// synced definition or stale allowed set named them.
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.planConfigured {
		return false
	}
	return !m.allowedKeys[key]
}

// FilterClientPolicies drops entries the active plans do not allow.
func (m *Matcher) FilterClientPolicies(policies []string) []string {
	if policies == nil {
		return nil
	}
	out := make([]string, 0, len(policies))
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" || (m.IsLockedPolicy(p) && !isDownloadsPolicy(p)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// IsPolicyAllowedForPlan is IsPolicyAllowedForPlan honouring this
// matcher's synced plan definitions.
func (m *Matcher) IsPolicyAllowedForPlan(plan, rule string) bool {
	r := strings.TrimSpace(rule)
	if key := presetKeyByName[r]; key != "" {
		r = key
	}
	if m == nil {
		return IsPolicyAllowedForPlan(plan, r)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.planAllowedKeysLocked(plan)[r]
}

// FilterClientPoliciesForPlan drops entries outside one subscriber
// profile: a gaming subscriber can never be sold a social category;
// a legacy social/combined profile migrates to gaming first.
func (m *Matcher) FilterClientPoliciesForPlan(profile string, policies []string) []string {
	if policies == nil {
		return nil
	}
	profile = NormalizePlan(profile)
	out := make([]string, 0, len(policies))
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" || (m.IsLockedPolicy(p) && !isDownloadsPolicy(p)) {
			continue
		}
		if profile != "" && !isDownloadsPolicy(p) && !m.IsPolicyAllowedForPlan(profile, p) {
			// Unknown keys are kept (they match nothing today); known
			// categories outside the profile are dropped.
			key := p
			if k := presetKeyByName[p]; k != "" {
				key = k
			}
			if _, known := PresetRuleKeys[key]; known {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// PolicyCatalog is PolicyCatalog with Locked resolved against the active plan.
func (m *Matcher) PolicyCatalog() []PolicyCatalogEntry {
	out := PolicyCatalog()
	if m == nil {
		return out
	}
	for i := range out {
		out[i].Locked = m.IsLockedPolicy(out[i].Key)
	}
	return out
}
