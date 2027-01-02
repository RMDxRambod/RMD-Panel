package matcher

import (
	"slices"
	"strings"
	"sync"
)

type Action int

const (
	ActionDirect Action = iota
	ActionProxy
	ActionBlock
)

func (a Action) String() string {
	switch a {
	case ActionProxy:
		return "PROXY"
	case ActionBlock:
		return "BLOCK"
	default:
		return "DIRECT"
	}
}

// Rule names for the operator's own three lists. These are admin-wide: a domain
// typed into one of them applies to every client, including clients that carry
// their own policy selection. The per-client policy picker offers only enable_*
// preset keys, so gating these on a client's selection — as the previous version
// did — meant an explicitly blocked domain stayed resolvable for every subscriber.
const (
	RuleCustomDirect = "Custom Direct"
	RuleCustomBlock  = "Custom Block"
	RuleCustomProxy  = "Custom Proxy"
)

// Rule names for the forced-direct plane described in realtime.go: names the SNI
// proxy has no path for, which are answered directly no matter what the presets
// say. Neither is a category, neither can be switched off, and both apply to every
// client. They appear in the query log so an operator who expects a name to be
// proxied can see which rule answered it directly instead — and which of the two
// reasons applied, since one is about transport and the other about ports.
//
// isForcedDirect is the predicate; add a rule name here and to forcedDirectGroups
// together, or the new label will be filterable like an ordinary preset.
const (
	RuleRealtimeDirect    = "Realtime Media"
	RuleUnproxyableDirect = "Unproxyable Port"
)

func isForcedDirect(rule string) bool {
	return rule == RuleRealtimeDirect || rule == RuleUnproxyableDirect
}

// IsForcedDirectRule is isForcedDirect for the DNS handler, which must
// answer these names' AAAA/SVCB queries differently from an ordinary
// direct name (see handler.go): the A record goes upstream for the real
// address, but an AAAA or SVCB answer would send a UDP/NAT client down
// an IPv6 path this IPv4 relay product does not carry.
func IsForcedDirectRule(rule string) bool {
	return isForcedDirect(rule)
}

// RelayAdmissionVeto reports whether a name's OWN verdict
// bars it from the TCP relay even when a CNAME hop proxies
// (rounds 78/86): a block verdict, or a forced-direct /
// downloads-vetoed direct verdict. DNS served such a name
// its real chain address, so a connection presenting it at
// the relay is not one DNS steered there; admitting it via
// a proxied hop walked around the block, put bulk download
// bytes on the relay the veto keeps them off, and put
// forced-direct realtime names on a TCP relay that cannot
// carry them. A downloads name the client may relay
// (enable_downloads lift) verdicts ActionProxy, so it
// never vetoes. Shared by the node gateway and the
// internal default node (round 87: the internal engine had
// no veto at all, so the same name relayed there).
func RelayAdmissionVeto(action Action, rule string) bool {
	if action == ActionBlock {
		return true
	}
	return action == ActionDirect &&
		(isForcedDirect(rule) || rule == RuleDownloads)
}

// acceptAll is the zero policyFilter: no disable map, perClient false, so accept
// returns true for everything. It turns a lookup into the question "is this name in
// this set at all", separately from whether the rule that owns it is switched on —
// which is what the download veto needs, because for that set being switched *off*
// is the state that changes the verdict.
var acceptAll = policyFilter{all: true}

// blockPresets names the preset categories whose domains are sinkholed rather than
// proxied. Every preset used to be loaded into the proxy index, so switching on
// "AdBlock & Tracker Sinkhole" relayed ad and tracker traffic through the
// operator's own SNI proxy — paying VPS bandwidth to deliver the ads it was meant
// to remove — and "FamilySafe Protection" routed adult sites through that proxy
// instead of blocking them.
var blockPresets = map[string]bool{
	"AdBlock & Tracker Sinkhole": true,
	"FamilySafe Protection":      true,
}

// defaultOffPresets names every category that ships disabled — the two sinkholes
// plus the download veto, which has the same "surprising if it fired on its own"
// property for a different reason: it takes traffic off the proxy rather than
// putting it there, so a subscriber whose only route to a CDN is the proxy would
// find installs failing on a fresh install of this daemon.
//
// Derived from blockPresets rather than restating it, so a new sinkhole category is
// off by default without anyone remembering to add it twice. Go orders package
// variable initialisation by dependency, so reading blockPresets here is safe
// regardless of declaration order.
var defaultOffPresets = func() map[string]bool {
	off := map[string]bool{RuleDownloads: true}
	for name := range blockPresets {
		off[name] = true
	}
	return off
}()

// ruleSet indexes rule domains for one action. exact holds names that match
// themselves; wildcard holds parent domains that match any strict subdomain. A
// plain rule ("riotgames.com") is indexed in both, a wildcard rule
// ("*.riotgames.com") only in wildcard — so "*.foo.com" never matches "foo.com",
// which is what the previous leading-dot suffix encoding did as well. An
// exact-only rule ("=login.live.com", round 80) is indexed only in exact: it
// names one host, and its subdomains are somebody else's names. Before that
// form existed, a preset that listed a specific third-party host to avoid
// claiming the provider's whole zone still claimed every subdomain of the
// host itself, because plain meant both maps.
//
// This replaced a []struct{suffix, ruleName} scanned with strings.HasSuffix on
// every query. The built-in presets alone made that 845 string comparisons before
// a clean domain could be declared DIRECT (~2µs on the reference machine), and the
// cost grew with every domain the operator added, so loading a real blocklist
// would have taxed every unrelated lookup. A label walk costs one map probe per
// label instead.
// A domain may be claimed by more than one preset — "rainbow6.com" is listed by
// both "Ubisoft & Rainbow Six" and the tactical-shooters category, "ea.com" by both
// the EA policy and the sports one. One map key holds one rule name, so the domain
// used to be attributed to whichever preset sorted first, and that attribution was
// also the only one honored: a subscriber sold the sports plan did not get "ea.com"
// proxied, because the key said "EA & Origin", and an operator who switched the
// shooters category off turned Rainbow Six off for their Ubisoft users too.
//
// exactAlso and wildcardAlso record the losing claims, so a rejected owner can fall
// back to a co-owner the filter does accept. They are consulted only after a
// rejection and are nil for every domain with a single owner, which is nearly all of
// them — the accepted-on-first-try path is exactly what it was.
type ruleSet struct {
	exact    map[string]string
	wildcard map[string]string

	exactAlso    map[string][]string
	wildcardAlso map[string][]string
}

func newRuleSet() *ruleSet {
	return &ruleSet{
		exact:    make(map[string]string),
		wildcard: make(map[string]string),
	}
}

// addOwner appends a co-owner, allocating the map on first use. Repeats are dropped:
// a preset that lists both "foo.com" and "*.foo.com" indexes the same key twice.
func addOwner(m map[string][]string, domain, ruleName string) map[string][]string {
	if slices.Contains(m[domain], ruleName) {
		return m
	}
	if m == nil {
		m = make(map[string][]string, 4)
	}
	m[domain] = append(m[domain], ruleName)
	return m
}

// acceptFirst returns the first rule in names the filter accepts.
func acceptFirst(names []string, f policyFilter) (string, bool) {
	for _, n := range names {
		if f.accept(n) {
			return n, true
		}
	}
	return "", false
}

// index adds one rule domain. It accepts "foo.com" (the name and every
// subdomain), "*.foo.com" (subdomains only), "=foo.com" (the name only) and
// trailing dots.
// When overwrite is false an already-indexed domain keeps the rule it has, which is
// how presets are loaded: they are applied in sorted order, so a domain listed by
// two presets is attributed to the same one on every start instead of to whichever
// preset map iteration happened to reach first. The rule that lost is kept as a
// co-owner rather than discarded — see the ruleSet comment.
//
// overwrite is for the operator's own lists, and it drops the co-owners with the
// entry it replaces: a domain typed into Custom Proxy belongs to that rule alone.
func (rs *ruleSet) index(domain, ruleName string, overwrite bool) {
	d := normalizeDomain(domain)
	exactOnly := strings.HasPrefix(d, "=")
	if exactOnly {
		d = d[1:]
	}
	wild := strings.HasPrefix(d, "*.")
	if wild {
		d = d[2:]
	}
	// A pattern the index cannot honor is dropped rather than stored under a
	// literal "*" label, where it would silently never match. "=*.foo.com"
	// asks for exact and wildcard at once, which is no rule at all.
	if d == "" || strings.Contains(d, "*") || strings.Contains(d, "=") ||
		(exactOnly && wild) {
		return
	}
	if !wild {
		if cur, dup := rs.exact[d]; !dup || overwrite {
			rs.exact[d] = ruleName
			if overwrite {
				delete(rs.exactAlso, d)
			}
		} else if cur != ruleName {
			rs.exactAlso = addOwner(rs.exactAlso, d, ruleName)
		}
	}
	if exactOnly {
		return
	}
	if cur, dup := rs.wildcard[d]; !dup || overwrite {
		rs.wildcard[d] = ruleName
		if overwrite {
			delete(rs.wildcardAlso, d)
		}
	} else if cur != ruleName {
		rs.wildcardAlso = addOwner(rs.wildcardAlso, d, ruleName)
	}
}

// unindex removes one rule domain, accepting the same forms index does. It exists
// so a domain can be lifted out of a set that was built before the caller knew
// about a higher-priority entry covering it — specifically, so an operator's own
// Custom Proxy entry can override the forced-direct real-time set.
//
// It removes only the exact pattern given: unindexing "voice.example.com" leaves a
// "example.com" entry in place. That asymmetry is deliberate for the one caller —
// a too-narrow override keeps the guarded name direct, which is the behaviour that
// works.
func (rs *ruleSet) unindex(domain string) {
	d := normalizeDomain(domain)
	exactOnly := strings.HasPrefix(d, "=")
	if exactOnly {
		d = d[1:]
	}
	wild := strings.HasPrefix(d, "*.")
	if wild {
		d = d[2:]
	}
	if d == "" || strings.Contains(d, "*") || strings.Contains(d, "=") ||
		(exactOnly && wild) {
		return
	}
	if !wild {
		delete(rs.exact, d)
		delete(rs.exactAlso, d)
	}
	if exactOnly {
		return
	}
	delete(rs.wildcard, d)
	delete(rs.wildcardAlso, d)
}

// lookup returns the rule matching d, walking from the most specific candidate to
// the least and skipping rules the filter rejects. Skipping rather than stopping is
// deliberate: a rule the operator disabled, or one a client has not selected, must
// not shadow a shorter rule that does apply.
//
// A rejected owner is retried against the domain's co-owners before the walk moves
// on, so a domain two presets claim is honored for a client holding either policy.
//
// Precedence inside a set is longest-suffix-wins. That is a deliberate change: the
// previous linear scan returned whichever overlapping rule happened to be indexed
// first, which for the presets was map-iteration order and therefore differed
// between restarts.
func (rs *ruleSet) lookup(d string, f policyFilter) (string, bool) {
	if len(rs.exact) > 0 {
		if name, ok := rs.exact[d]; ok {
			if f.accept(name) {
				return name, true
			}
			if alt, ok := acceptFirst(rs.exactAlso[d], f); ok {
				return alt, true
			}
		}
	}
	// An empty set is the normal state for the operator's custom lists, and the
	// label walk is the expensive half of a lookup — skip it rather than probe an
	// empty map once per label of every queried name.
	if len(rs.wildcard) == 0 {
		return "", false
	}
	// Probe each parent domain in turn: for "a.b.riotgames.com" that is
	// "b.riotgames.com", then "riotgames.com", then "com". The substrings share
	// d's backing array, so the walk allocates nothing.
	for i := 0; i < len(d); {
		dot := strings.IndexByte(d[i:], '.')
		if dot < 0 {
			break
		}
		i += dot + 1
		if i >= len(d) {
			break
		}
		if name, ok := rs.wildcard[d[i:]]; ok {
			if f.accept(name) {
				return name, true
			}
			if alt, ok := acceptFirst(rs.wildcardAlso[d[i:]], f); ok {
				return alt, true
			}
		}
	}
	return "", false
}

// size is the number of distinct rule domains indexed: the union of both
// maps, since an exact-only rule writes only exact and a wildcard rule only
// wildcard.
func (rs *ruleSet) size() int {
	n := len(rs.wildcard)
	for d := range rs.exact {
		if _, ok := rs.wildcard[d]; !ok {
			n++
		}
	}
	return n
}

// policyFilter decides whether a matched rule may be returned. perClient is false
// for the global view, where only the operator's disable switches apply.
type policyFilter struct {
	// all is the acceptAll escape: the lookup asks "is this name in the set at
	// all", so even the plan lock must not filter the answer. Without it the
	// downloads veto and the locked-domain index — both read through acceptAll
	// precisely because their rules are refused by ordinary filters — would
	// silently match nothing.
	all            bool
	disabled       map[string]bool
	policies       []string
	perClient      bool
	planConfigured bool
	allowedNames   map[string]bool
	// profileSet/profileNames narrow a single subscriber to their own
	// profile_plan categories. A profile the matcher no longer allows
	// resolves to an empty set: nothing proxies for that subscriber.
	profileSet   bool
	profileNames map[string]bool
}

func (f policyFilter) accept(rule string) bool {
	if f.all {
		return true
	}
	// The plan lock (policy_lock.go). A category outside the active plan is
	// refused here, at the decision point, so no combination of persisted
	// toggles, per-client selections or a stale disabledRules map can make it
	// match. For the downloads veto this refusal is what keeps the veto
	// permanently active: match() reads a refused downloads rule as "send it
	// direct". Before a plan is configured the legacy games-only lock applies.
	// Gaming-only: every non-game category (Discord/Twitch/Kick/
	// Spotify/SoundCloud/Google/Social and the other locked presets)
	// is refused here regardless of the configured plan or a synced
	// plan definition, so no stored toggle can ever proxy it.
	if lockedRuleNames[rule] {
		return false
	}
	if f.planConfigured {
		if _, isPreset := presetKeyByName[rule]; isPreset && !f.allowedNames[rule] {
			return false
		}
	}
	// Per-subscriber profile: even when several plans are allowed,
	// this subscriber only ever gets their own profile's categories.
	if f.profileSet {
		if _, isPreset := presetKeyByName[rule]; isPreset && !f.profileNames[rule] {
			return false
		}
	}
	// The forced-direct plane is neither an opt-in category nor a switch: proxying
	// a UDP media plane or a port nothing listens on does not degrade the service,
	// it removes it. Checked before the disable map so it cannot be turned off by
	// name either.
	if isForcedDirect(rule) {
		return true
	}
	if f.disabled[rule] {
		return false
	}
	if !f.perClient {
		return true
	}
	// The operator's own lists are not opt-in categories.
	switch rule {
	case RuleCustomDirect, RuleCustomBlock, RuleCustomProxy:
		return true
	}
	return policyAllows(f.policies, rule)
}

// Matcher resolves a domain to an action against five indexed rule sets. Reads
// take the read lock, so rules can be replaced at runtime while queries are served.
//
// downloads is the odd one out: it holds no action of its own, only the names the
// bulk-download veto may pull back out of proxied. See downloads.go.
type Matcher struct {
	mu            sync.RWMutex
	disabledRules map[string]bool
	direct        *ruleSet
	realtime      *ruleSet
	blocked       *ruleSet
	proxied       *ruleSet
	downloads     *ruleSet
	// downloadExempt holds the small account-plane names that live inside
	// a vetoed bulk tree (PlayStation profile/avatar resources and
	// uploads under dl.playstation.net) and must stay proxied even while
	// the veto sends packages direct. See downloads.go.
	downloadExempt *ruleSet
	// lockedDomains indexes the locked presets' hostnames (minus the downloads
	// veto set) so Custom Proxy / custom records cannot walk around the
	// games-only lock. See policy_lock.go.
	lockedDomains *ruleSet
	customRecords map[string]string // domain -> IP override
	// proxyDisabled is the master proxy switch: while set, every name that would
	// resolve PROXY resolves DIRECT instead, so subscribers get the real
	// upstream address and no traffic reaches the relay. It defaults to false
	// (proxy on) because the matcher alone knows nothing about licensing; the
	// operator switch in the daemon sets it
	// before any listener starts, and on every state change after that.
	proxyDisabled bool
	// plan/planConfigured/allowedKeys/allowedNames are the gaming-only
	// lock (policy_lock.go SetAllowedPlans). plans holds ["gaming"] once configured;
	// allowedKeys/allowedNames are their union (the global toggle surface),
	// while each subscriber is narrowed to their own profile at match time.
	plan           string
	plans          []string
	planConfigured bool
	allowedKeys    map[string]bool
	allowedNames   map[string]bool
	// planDefinitions is the panel-synced category set per plan. Nil
	// means the built-in defaults in policy_lock.go; a synced definition
	// replaces the default for that plan only.
	planDefinitions map[string]map[string]bool
}

func NewMatcher() *Matcher {
	m := &Matcher{
		disabledRules:  make(map[string]bool),
		direct:         newRuleSet(),
		realtime:       newRuleSet(),
		blocked:        newRuleSet(),
		proxied:        newRuleSet(),
		downloads:      newRuleSet(),
		downloadExempt: newRuleSet(),
		lockedDomains:  newRuleSet(),
		customRecords:  make(map[string]string),
	}
	// Blocking categories start off, and so does the download veto. A resolver that
	// begins sinkholing names because a config key was absent is worse than one that
	// forwards them; a resolver that begins relaying game installs because a key was
	// absent bills the operator for them. Both the dashboard defaults and
	// config.example.json ship these disabled.
	for name := range defaultOffPresets {
		m.disabledRules[name] = true
	}
	// Locked categories are refused by accept()/IsRuleEnabled via the
	// gaming-only lock, not via disabledRules: disabledRules is the
	// operator's own toggle state for the game categories.
	m.LoadDefaultPresets()
	return m
}

// ReplaceWith atomically adopts an offline-built matcher's
// indexes (round 23). Tenant apply used to build nextMatcher
// offline for validation and then configure the live matcher a
// second time, re-indexing every preset twice per apply.
func (m *Matcher) ReplaceWith(next *Matcher) {
	if next == nil || next == m {
		return
	}
	next.mu.RLock()
	disabledRules := next.disabledRules
	direct, realtime, blocked := next.direct, next.realtime, next.blocked
	proxied, downloads, locked := next.proxied, next.downloads, next.lockedDomains
	downloadExempt := next.downloadExempt
	customRecords := next.customRecords
	proxyDisabled := next.proxyDisabled
	plan, plans, configured := next.plan, next.plans, next.planConfigured
	allowedKeys, allowedNames := next.allowedKeys, next.allowedNames
	planDefinitions := next.planDefinitions
	next.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.disabledRules = disabledRules
	m.direct, m.realtime, m.blocked = direct, realtime, blocked
	m.proxied, m.downloads, m.lockedDomains = proxied, downloads, locked
	m.downloadExempt = downloadExempt
	m.customRecords = customRecords
	m.proxyDisabled = proxyDisabled
	m.plan, m.plans, m.planConfigured = plan, plans, configured
	m.allowedKeys, m.allowedNames = allowedKeys, allowedNames
	m.planDefinitions = planDefinitions
}

// LoadDefaultPresets rebuilds the built-in preset indexes. It discards custom rule
// lists; a caller holding both should use SetCustomRules, which restores the
// presets and the custom rules together.
func (m *Matcher) LoadDefaultPresets() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rebuildPresetsLocked()
}

// rebuildPresetsLocked indexes every built-in preset from scratch. Caller holds mu.
func (m *Matcher) rebuildPresetsLocked() {
	m.proxied = newRuleSet()
	m.blocked = newRuleSet()
	m.downloads = newRuleSet()
	m.lockedDomains = newRuleSet()

	presets := GetAllPresets()
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		target := m.proxied
		switch {
		case blockPresets[name]:
			target = m.blocked
		case name == RuleDownloads:
			// Not an action index. These names stay in whichever game preset already
			// proxies them; this set only records that the veto may pull them out
			// again. Indexing them into m.proxied as well would proxy a CDN whose own
			// game preset the operator had switched off.
			target = m.downloads
		}
		for _, d := range presets[name] {
			target.index(d, name, false)
			// The locked index mirrors every locked preset except the downloads
			// veto, whose game-CDN names must stay available to Custom Proxy.
			if lockedRuleNames[name] && name != RuleDownloads {
				m.lockedDomains.index(d, name, false)
			}
		}
	}

	// Names the proxy has no path for are forced direct. Rebuilt here rather than
	// once at startup so that every path which restores the presets — the
	// dashboard's save, a config reload — restores this guard with them.
	m.realtime = newRuleSet()
	for _, g := range forcedDirectGroups {
		for _, d := range g.domains {
			m.realtime.index(d, g.rule, true)
		}
	}

	// The downloads-veto exemptions rebuild with the presets for the same
	// reason: a dashboard save must not silently re-veto a profile host.
	m.downloadExempt = newRuleSet()
	for _, d := range downloadVetoExempt {
		m.downloadExempt.index(d, RuleDownloads, true)
	}
}

// resolveRuleName normalizes a rule identifier to the canonical preset display
// name that the rule index is keyed by. It accepts both dashboard policy keys
// ("enable_riot") and preset display names ("Riot Games & Valorant"), so a caller
// that only has the key cannot silently toggle a rule that never matches.
func resolveRuleName(rule string) string {
	r := strings.TrimSpace(rule)
	if name, ok := PresetRuleKeys[r]; ok {
		return name
	}
	return r
}

// IsBlockingRule reports whether a rule sinkholes the domains it matches rather than
// proxying them. Accepts a policy key or a preset display name.
//
// It exists so callers that need the safe default for a category — the dashboard's
// initial rules map, the config template — derive it from blockPresets instead of
// hardcoding the pair of names. A hardcoded list means a third blocking category
// added later defaults to ON in the UI while the matcher keeps it OFF, and the first
// save silently switches on sinkholing the operator never asked for.
func IsBlockingRule(rule string) bool {
	return blockPresets[resolveRuleName(rule)]
}

// DefaultRuleEnabled reports whether a category is on for a fresh install, which is
// what NewMatcher itself does. Accepts a policy key or a preset display name.
//
// IsBlockingRule used to be enough for this, because sinkholing was the only reason
// to ship a category off. The download veto is the second reason and is not a
// blocking rule, so a caller still deriving its default from IsBlockingRule would
// offer it as ON while the matcher held it OFF — and the operator's first save of an
// unrelated toggle would post that ON back and start relaying game installs nobody
// asked to pay for.
func DefaultRuleEnabled(rule string) bool {
	if IsLockedPolicy(rule) {
		return false
	}
	return !defaultOffPresets[resolveRuleName(rule)]
}

// SetRuleEnabled toggles a rule on/off in memory. Accepts a policy key or a preset
// display name. It reports whether the requested state is now in force: asking
// to enable a locked (non-game) category is refused and returns false, with the
// category left disabled, so config files, persisted rows and API calls cannot
// switch one on. Disabling anything always succeeds.
func (m *Matcher) SetRuleEnabled(ruleKey string, enabled bool) bool {
	name := resolveRuleName(ruleKey)
	if name == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if enabled {
		// Non-game categories are always locked (gaming-only); a game
		// category outside the synced gaming definition is locked too.
		locked := lockedRuleNames[name]
		if m.planConfigured && !locked {
			_, isPreset := presetKeyByName[name]
			locked = isPreset && !m.allowedNames[name]
		}
		if locked {
			return false
		}
	}
	if enabled {
		delete(m.disabledRules, name)
	} else {
		m.disabledRules[name] = true
	}
	return true
}

// SetProxyEnabled is the master switch on the whole proxy plane. Disabling it
// makes every PROXY verdict a DIRECT one (see match), which is how an absent,
// switching it off stops relay traffic without touching the
// operator's rule toggles: re-enabling restores exactly the configuration that
// was there.
func (m *Matcher) SetProxyEnabled(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyDisabled = !enabled
}

// ProxyEnabled reports whether the master switch currently lets names resolve
// to the proxy address.
func (m *Matcher) ProxyEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.proxyDisabled
}

// IsRuleEnabled reports whether a rule (policy key or preset name) is active.
func (m *Matcher) IsRuleEnabled(rule string) bool {
	name := resolveRuleName(rule)
	if lockedRuleNames[name] {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.planConfigured {
		if _, isPreset := presetKeyByName[name]; isPreset && !m.allowedNames[name] {
			return false
		}
	}
	return !m.disabledRules[name]
}

// DefaultRuleEnabled is the instance form: a category the active plan allows
// defaults on unless it is a sinkhole / the download veto (both always locked).
func (m *Matcher) DefaultRuleEnabled(rule string) bool {
	if m.IsLockedPolicy(rule) {
		return false
	}
	return !defaultOffPresets[resolveRuleName(rule)]
}

// normalizeDomain lowercases a name and strips the trailing root label. DNS names
// are case-insensitive, and the rule index is keyed without the root dot.
func normalizeDomain(domain string) string {
	d := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	return strings.ToLower(d)
}

// Match resolves a domain against the global rule set.
func (m *Matcher) Match(domain string) (Action, string) {
	return m.match(domain, nil)
}

// MatchForClient resolves a domain honoring a client's own policy selection. An
// empty selection inherits the global rules.
func (m *Matcher) MatchForClient(domain string, clientPolicies []string) (Action, string) {
	return m.match(domain, clientPolicies)
}

// MatchForClientProfile is MatchForClient narrowed to one subscriber's
// profile_plan: gaming categories only. A legacy social/combined
// profile_plan migrates to gaming here (social domains stay direct);
// an unknown named profile proxies nothing. An empty profile (a record
// the migration has not backfilled yet, or a bare matcher) keeps the
// global gaming-only behaviour.
func (m *Matcher) MatchForClientProfile(domain, profilePlan string, clientPolicies []string) (Action, string) {
	return m.matchProfile(domain, profilePlan, clientPolicies)
}

func (m *Matcher) match(domain string, policies []string) (Action, string) {
	return m.matchProfile(domain, "", policies)
}

// matchProfile is the single implementation behind every entry point, so
// the global, per-client and per-profile paths cannot drift apart in
// precedence or in rule handling.
func (m *Matcher) matchProfile(domain, profilePlan string, policies []string) (Action, string) {
	d := normalizeDomain(domain)
	if d == "" {
		return ActionDirect, "Direct"
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	f := policyFilter{
		disabled:       m.disabledRules,
		policies:       policies,
		perClient:      hasPolicy(policies),
		planConfigured: m.planConfigured,
		allowedNames:   m.allowedNames,
	}
	if strings.TrimSpace(profilePlan) != "" {
		profile := NormalizePlan(profilePlan)
		f.profileSet = true
		f.profileNames = map[string]bool{}
		// The profile only counts while the matcher still allows it (or
		// before the matcher was configured, when the legacy lock
		// in accept() still applies on top).
		if !m.planConfigured || slices.Contains(m.plans, profile) {
			for key := range m.planAllowedKeysLocked(profile) {
				f.profileNames[PresetRuleKeys[key]] = true
			}
		}
	}

	// Precedence: the operator's whitelist, then blocks, then the forced-direct
	// real-time plane, then the bulk-download veto, then proxy rules.
	//
	// Blocks outrank the real-time set on purpose. An operator who typed a name
	// into Custom Block asked for it to stop resolving, which is a stronger
	// statement than "do not proxy this"; the real-time set only has to beat the
	// presets, and it does.
	directName, directOK := m.direct.lookup(d, f)
	if name, ok := m.blocked.lookup(d, f); ok && !directOK {
		return ActionBlock, name
	}
	// Round 63: Custom Direct must not hide the forced-direct
	// label. An operator who whitelisted a STUN/qdmux name got
	// A direct but real AAAA/HTTPS too, sending the console
	// down the broken IPv6/QUIC leg the sink exists to avoid.
	if name, ok := m.realtime.lookup(d, f); ok {
		return ActionDirect, name
	}
	// STUN/TURN by label (realtime.go isNATTraversalName): a publisher's
	// NAT-traversal host inside a wildcarded preset zone must resolve to
	// its real server even when nobody has enumerated that subtree yet.
	// Checked here, with the rest of the forced-direct plane, so it
	// outranks the downloads veto and every proxy rule but not an
	// operator's explicit block above.
	if isNATTraversalName(d) {
		return ActionDirect, RuleRealtimeDirect
	}
	// Round 78: nat/ice/webrtc labels are forced-direct only
	// where a proxy preset actually claims the name for this
	// client (realtime.go). Outside a preset zone they are
	// ordinary relayable hosts and keep their normal verdict
	// instead of the forced-direct label and everything that
	// rides it (AAAA sink, chain learning, relay veto).
	if isWeakNATTraversalName(d) {
		if _, proxied := m.proxied.lookup(d, f); proxied {
			return ActionDirect, RuleRealtimeDirect
		}
	}
	if directOK {
		if _, exempt := m.downloadExempt.lookup(d, acceptAll); !exempt {
			if name, ok := m.downloads.lookup(d, acceptAll); ok {
				return ActionDirect, name
			}
		}
		return ActionDirect, directName
	}
	// The download veto (downloads.go). Read with acceptAll, because the question is
	// whether this name is bulk payload — a fact about the name, not a setting — and
	// then answered with the ordinary filter, because whether the operator or this
	// client wants that payload relayed is exactly what the filter decides. Off means
	// direct: the CDN resolves to its real address and the install uses the
	// subscriber's own line.
	//
	// A veto and nothing more. If it does not fire, the loop below proxies the name
	// under whichever game preset owns it, unchanged.
	//
	// The exemption check is part of "does not fire": a profile/avatar or
	// upload host that happens to live inside a vetoed bulk tree
	// (downloadVetoExempt) is account-plane traffic, not a package, and
	// sending it direct re-blocks exactly the profile edit the preset
	// exists to unblock. It still needs its game preset to proxy it
	// below — the exemption lifts the veto, it does not create a claim.
	if _, exempt := m.downloadExempt.lookup(d, acceptAll); !exempt {
		if name, ok := m.downloads.lookup(d, acceptAll); ok && !f.accept(name) {
			// Per-client exception (round 8): the global category stays
			// locked off (veto active for everyone by default), but a
			// client whose own policy selection carries enable_downloads
			// AND whose game category actually proxies this name gets the
			// download relayed. The switch alone proxies nothing new:
			// it only lifts the veto where the proxied lookup below —
			// inherited categories for a downloads-only selection
			// (round 9), the explicit selection otherwise — already
			// proxies the name. With the game category off/unselected
			// that lookup finds nothing and the name stays direct.
			// Round 61: PlayStation bulk/update trees are NOT
			// liftable by enable_downloads. Every client-creation
			// path defaults that switch ON, so the round-55 veto
			// never fired for a default client and the console
			// speed test measured the relay at 23 kbps against
			// 4.6 Mbps direct. Profile/upload hosts are exempt
			// above and stay proxied.
			// Round 84: the separate explicit opt-in
			// PolicyPSBulkDownloads (never defaulted on) lifts
			// exactly those trees for a client whose direct leg
			// is blocked; it does not need enable_downloads and
			// lifts nothing else.
			lift := policyAllows(policies, RuleDownloads) &&
				!isPlayStationBulkName(d)
			if isPlayStationBulkName(d) &&
				hasPSBulkDownloadOptIn(policies) {
				lift = true
			}
			if lift {
				if _, proxied := m.proxied.lookup(d, f); proxied {
					// Fall through to the proxy verdict below.
					goto proxiedVerdict
				}
			}
			return ActionDirect, name
		}
	}
proxiedVerdict:
	if name, ok := m.proxied.lookup(d, f); ok {
		if m.proxyDisabled {
			// No allowed plan configured: the game
			// name resolves to its real address instead of the proxy's. The rule
			// name says why, so the query log does not read as a broken preset.
			return ActionDirect, "Proxy Disabled (" + name + ")"
		}
		return ActionProxy, name
	}
	return ActionDirect, "Direct"
}

// GetCustomRecord always reports no record: custom_records are locked empty
// in the customer panel (see SetCustomRules), so a pinned address can never
// walk around the plan lock.
func (m *Matcher) GetCustomRecord(domain string) (string, bool) {
	return "", false
}

// RuleCounts is the number of distinct rule domains indexed per action. It exists
// so documentation and tests can state real index sizes instead of estimates. The
// direct figure covers both the operator's whitelist and the forced-direct
// real-time set, since a name in either resolves DIRECT.
//
// The download set is absent on purpose: it carries no action of its own, and every
// name in it is already counted under the game preset that proxies it.
func (m *Matcher) RuleCounts() (direct, blocked, proxied int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.direct.size() + m.realtime.size(), m.blocked.size(), m.proxied.size()
}

// hasPolicy reports whether a client's selection carries at least one real
// category entry, i.e. whether it is an explicit selection at all. A list
// holding only blanks is treated as no selection, so it inherits the global
// rules: len(policies) > 0 alone meant a single stray empty string — a UI or
// migration artifact — silently stripped every category from a subscriber's
// plan and left them resolving everything DIRECT.
//
// enable_downloads is not a category: it is the per-client download switch
// (downloads.go), surfaced in the panel as its own toggle on top of whatever
// categories the client has. A fresh client created with only that switch on
// stored custom_policies=["enable_downloads"], which read as an explicit
// selection of no game at all and cut every game off (round 9). A
// downloads-only list therefore inherits the global categories exactly like
// an empty list, with the veto lifted by the exception in matchProfile; the
// moment any real category is present the selection is explicit again and
// only those categories proxy. PolicyPSBulkDownloads (round 84) is the same
// kind of non-category switch and is treated identically.
func hasPolicy(policies []string) bool {
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" || p == "enable_downloads" || p == RuleDownloads ||
			p == PolicyPSBulkDownloads {
			continue
		}
		return true
	}
	return false
}

// policyAllows reports whether a client's policy selection authorizes ruleName.
// Entries may be policy keys ("enable_riot") or preset display names.
//
// MatchForClient used to build a map[string]bool from the policy list on every
// query — three heap allocations on the DNS hot path, for a list that is never
// longer than the number of presets and is usually a handful of entries. A scan
// against the reverse name→key map allocates nothing.
func policyAllows(policies []string, ruleName string) bool {
	key := presetKeyByName[ruleName]
	for _, p := range policies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == ruleName || p == key {
			return true
		}
	}
	return false
}

// SetCustomRules atomically rebuilds the operator's custom blocked/direct
// lists while restoring the built-in presets. customProxied and customRecords
// are accepted for signature compatibility but deliberately ignored and kept
// empty: a customer must not add a custom proxied domain or a pinned record,
// because either walks straight around the plan whitelist. Custom blocked and
// direct lists stay — they can only take names off the proxy, never put one
// on it. Safe for concurrent use and can be called repeatedly at runtime.
func (m *Matcher) SetCustomRules(customProxied, customBlocked, customDirect []string, customRecords map[string]string) {
	_ = customProxied
	_ = customRecords
	m.mu.Lock()
	defer m.mu.Unlock()

	m.rebuildPresetsLocked()

	m.direct = newRuleSet()
	for _, d := range customDirect {
		m.direct.index(d, RuleCustomDirect, true)
	}
	for _, d := range customBlocked {
		m.blocked.index(d, RuleCustomBlock, true)
	}
	m.customRecords = make(map[string]string)
}

// PresetRuleKeys maps dashboard/frontend policy keys (enable_*) to the built-in
// preset rule names used by GetAllPresets(). Every preset must appear here: a
// preset with no key cannot be toggled from the config file or the dashboard, and
// cannot be selected as a per-client policy. "SoundCloud Music" was missing, so
// config.json's enable_soundcloud was read and silently discarded.
var PresetRuleKeys = map[string]string{
	"enable_riot":            "Riot Games & Valorant",
	"enable_epic":            "Epic Games & Fortnite",
	"enable_steam":           "Steam & Valve (CS2, Dota 2)",
	"enable_pubg":            "PUBG & Krafton",
	"enable_call_of_duty":    "Call of Duty & Activision",
	"enable_supercell":       "Supercell (Clash & Brawl Stars)",
	"enable_discord":         "Discord Voice & RTC",
	"enable_ea":              "EA & Origin (FC, Apex Legends)",
	"enable_blizzard":        "Blizzard & Battle.net (WoW, Overwatch)",
	"enable_ubisoft":         "Ubisoft & Rainbow Six",
	"enable_rockstar":        "Rockstar Games & GTA V",
	"enable_xbox":            "Xbox Live & Game Pass",
	"enable_playstation":     "PlayStation Network (PSN)",
	"enable_roblox":          "Roblox Gaming Platform",
	"enable_shooters_extra":  "Tactical & Shooters Extra (Escape from Tarkov, Rust)",
	"enable_anime_gacha":     "Anime, Gacha & Eastern RPGs (Genshin, Honkai)",
	"enable_sports_racing":   "Sports, Racing & Simulators (Forza, Rocket League)",
	"enable_coop_survival":   "Co-op, Survival & MMOs (Warframe, DayZ, ESO)",
	"enable_platforms_extra": "Platforms & Tools (GeForce NOW, GOG, GameLoop)",
	"enable_spotify":         "Spotify Music",
	"enable_soundcloud":      "SoundCloud Music",
	"enable_twitch":          "Twitch Streaming",
	"enable_kick":            "Kick Streaming",
	"enable_google":          "Google Services (Search, Gmail, YouTube)",
	"enable_ai":              "AI Assistants & Platforms (Copilot, Gemini, Perplexity)",
	"enable_social":          "Social & Messaging (X, Instagram, Telegram)",
	"enable_dev403":          "Developer 403 Bypass (Docker, AWS, npm, OpenAI)",
	"enable_downloads":       RuleDownloads,
	"enable_adblock":         "AdBlock & Tracker Sinkhole",
	"enable_familysafe":      "FamilySafe Protection",
}

// presetKeyByName is the inverse of PresetRuleKeys, built once so a matched rule
// can be tested against a client's policy list without allocating.
var presetKeyByName = func() map[string]string {
	inv := make(map[string]string, len(PresetRuleKeys))
	for key, name := range PresetRuleKeys {
		inv[name] = key
	}
	return inv
}()

// policyCatalogOrder is the order a front-end lists the presets in.
//
// PresetRuleKeys cannot carry it: Go randomises map iteration, so a dropdown filled
// from it reshuffles every time it opens, and the entry an operator was reaching for
// is somewhere else by the time they click. Which order is not arbitrary either —
// this is what a reseller sells, so the titles that sell go first and the utility
// categories that sinkhole go last, where an accidental click is least likely.
//
// It must name every key in PresetRuleKeys and nothing else. TestPolicyCatalog
// enforces that, because the failure otherwise is silent in the direction that
// matters: a preset added to PresetRuleKeys and forgotten here simply cannot be
// selected as a per-client policy, and nothing in the UI says the list is short.
var policyCatalogOrder = []string{
	"enable_riot",
	"enable_epic",
	"enable_steam",
	"enable_pubg",
	"enable_call_of_duty",
	"enable_supercell",
	"enable_ea",
	"enable_blizzard",
	"enable_ubisoft",
	"enable_rockstar",
	"enable_roblox",
	"enable_shooters_extra",
	"enable_anime_gacha",
	"enable_sports_racing",
	"enable_coop_survival",

	"enable_xbox",
	"enable_playstation",
	"enable_platforms_extra",

	"enable_discord",
	"enable_twitch",
	"enable_kick",
	"enable_spotify",
	"enable_soundcloud",

	"enable_google",
	"enable_ai",
	"enable_social",

	"enable_dev403",
	"enable_downloads",
	"enable_adblock",
	"enable_familysafe",
}

// PolicyCatalogEntry is one selectable policy as a front-end has to list it.
type PolicyCatalogEntry struct {
	Key   string `json:"key"`
	Label string `json:"label"`

	// Blocking marks a category that sinkholes what it matches instead of proxying
	// it. Attaching one to a client is the opposite kind of decision from attaching a
	// game — "FamilySafe Protection" takes domains away — so a list that does not say
	// which is which invites the mistake.
	Blocking bool `json:"blocking"`

	// Locked marks a non-game category this build keeps permanently off (see
	// policy_lock.go). A front-end renders it disabled; the backend refuses to
	// enable it whether the front-end cooperates or not.
	Locked bool `json:"locked"`
}

// PolicyCatalog is every preset that can be toggled globally or attached to one
// client, in display order.
//
// It exists because both front-ends had this table transcribed into JavaScript by
// hand. A copy of a Go map in a JS literal cannot be checked by anything, and it had
// already drifted: four labels were shorter than the ones here, so the dashboard and
// the resolver named the same category differently. Worse in one direction — a preset
// added to PresetRuleKeys was invisible to the panel until someone remembered to
// retype it, which is how enable_soundcloud stayed unselectable.
func PolicyCatalog() []PolicyCatalogEntry {
	out := make([]PolicyCatalogEntry, 0, len(policyCatalogOrder))
	for _, key := range policyCatalogOrder {
		name, ok := PresetRuleKeys[key]
		if !ok {
			// Unreachable while TestPolicyCatalog passes. Skipped rather than emitted
			// with an empty label, because a row a client can select but the matcher
			// cannot resolve is a policy that silently allows nothing.
			continue
		}
		out = append(out, PolicyCatalogEntry{
			Key:      key,
			Label:    name,
			Blocking: blockPresets[name],
			Locked:   lockedPolicyKeys[key],
		})
	}
	return out
}
