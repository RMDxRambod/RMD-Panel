package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Round 24: DoH/DoT must not depend on the operator remembering
// to open TCP 853/8443 by hand. The root paths that already own
// the node lifecycle (installer install/reinstall, the staged
// update applier, and the root helper reacting to a transport
// enable request) call EnsureTransportFirewall. It adds ONLY the
// exact inbound TCP rules for the configured DoT/DoH ports:
// no flush, no rule deletion, no default-policy change, no other
// port, no other service. Every backend is idempotent, and a
// failure is persisted and reported to the panel instead of a
// false "ready".

type firewallStatus struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Warning (round 31): a backend problem that did NOT keep
	// the ports closed because another backend really opened
	// them (live: `ufw status` exit 1 on the Turkey node while
	// iptables had the ACCEPT at the chain head and check-host
	// reached both ports — the hard error kept ready off
	// forever). OK follows the real opening; the warning is
	// persisted and reported so the broken backend is never
	// silent.
	Warning string `json:"warning,omitempty"`
	// Stale (round 42) is set by loadFirewallStatus when a
	// persisted OK is too old (or for the wrong ports) to
	// claim the firewall is open now. The helper never writes
	// it; it is a read-side verdict only.
	Stale     bool     `json:"stale,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	Backends  []string `json:"backends,omitempty"`
	CheckedAt int64    `json:"checked_at"`
}

type transportsDesired struct {
	DoH bool `json:"doh"`
	DoT bool `json:"dot"`
}

func (c *InstanceConfig) firewallStatusPath() string {
	return filepath.Join(c.DataDir, "firewall-status.json")
}

func (c *InstanceConfig) transportsDesiredPath() string {
	return filepath.Join(c.DataDir, "transports-desired.json")
}

func (c *InstanceConfig) firewallRequestPath() string {
	return filepath.Join(c.DataDir, "firewall-request.json")
}

// transportPorts returns the exact TCP ports that need inbound
// rules for the currently desired transports. Extra ports off
// (or both transports switched off in every panel) means no
// rules are touched at all. A MISSING desired file is the
// fresh-install default (both on); a corrupt/unreadable one
// is an error (round 29) — silently defaulting both-on opened
// ports the admin may have switched off, and silently
// defaulting off would close DoT/DoH; the caller changes
// nothing and reports the error.
func (c *InstanceConfig) transportPorts() ([]int, error) {
	if c == nil || c.TransportsDisabled {
		return nil, nil
	}
	desired := transportsDesired{DoH: true, DoT: true}
	raw, err := readStateFileBounded(c.transportsDesiredPath(), 4096)
	switch {
	case err == nil:
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var stored transportsDesired
		if err := dec.Decode(&stored); err != nil || dec.More() {
			return nil, fmt.Errorf("فایل وضعیت مطلوب DoH/DoT خراب است (%s)؛ هیچ قانون فایروالی تغییر نکرد", c.transportsDesiredPath())
		}
		desired = stored
	case os.IsNotExist(err):
		// Fresh install: default both on.
	default:
		return nil, fmt.Errorf("خواندن فایل وضعیت مطلوب DoH/DoT ناموفق بود (%s): %v؛ هیچ قانون فایروالی تغییر نکرد", c.transportsDesiredPath(), err)
	}
	dot, doh := StandardDoTPort, StandardDoHPort
	if c.TLS != nil {
		if c.TLS.DoTPort > 0 {
			dot = c.TLS.DoTPort
		}
		if c.TLS.DoHPort > 0 {
			doh = c.TLS.DoHPort
		}
	}
	seen := map[int]bool{}
	var ports []int
	if desired.DoT && !seen[dot] {
		seen[dot] = true
		ports = append(ports, dot)
	}
	if desired.DoH && !seen[doh] {
		seen[doh] = true
		ports = append(ports, doh)
	}
	sort.Ints(ports)
	return ports, nil
}

type firewallRunner func(ctx context.Context, name string, args ...string) (string, error)

func defaultFirewallRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	prepareCommandKill(cmd, 10*time.Second)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type firewallEnsurer struct {
	run      firewallRunner
	lookPath func(string) (string, error)
	euid     func() int
	now      func() time.Time
	// readFile + ufwConfPath (round 31): second detection
	// source when `ufw status` itself fails. Test seams; nil
	// readFile means the bounded real read.
	readFile    func(string) ([]byte, error)
	ufwConfPath string
}

func (e *firewallEnsurer) readUFWConf() ([]byte, error) {
	path := e.ufwConfPath
	if path == "" {
		path = "/etc/ufw/ufw.conf"
	}
	if e.readFile != nil {
		return e.readFile(path)
	}
	return readStateFileBounded(path, 64<<10)
}

func (e *firewallEnsurer) runCmd(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return e.run(ctx, name, args...)
}

// EnsureTransportFirewall opens the exact DoT/DoH TCP ports in
// the host firewall and persists the outcome for heartbeat
// reporting. It must run as root (installer / root helper).
func EnsureTransportFirewall(ctx context.Context, cfg *InstanceConfig) error {
	e := &firewallEnsurer{
		run: defaultFirewallRunner, lookPath: exec.LookPath,
		euid: os.Geteuid, now: time.Now,
	}
	return e.ensure(ctx, cfg)
}

func (e *firewallEnsurer) ensure(ctx context.Context, cfg *InstanceConfig) error {
	// Round 29: EVERY active backend is checked and applied
	// (ufw + firewalld + iptables/ip6tables + native nft),
	// and OK means all of them succeeded. The old shape
	// stopped at the first active manager: a host running
	// ufw AND a native nft input chain with policy drop (or
	// raw iptables rules beside firewalld) reported OK while
	// one layer still refused 853/8443. A detection-tool
	// failure is an explicit error, never read as "inactive".
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	ports, portsErr := cfg.transportPorts()
	st := firewallStatus{Ports: ports, CheckedAt: e.now().Unix()}
	var warnings []string
	finish := func(err error) error {
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		st.Warning = strings.Join(warnings, "؛ ")
		// Round 29: a status-write failure is never swallowed
		// — claiming OK while the heartbeat keeps reporting
		// the previous (failed) status is a false ready.
		raw, merr := json.Marshal(st)
		if merr != nil {
			return errors.Join(err, fmt.Errorf("ثبت وضعیت فایروال ناموفق بود: %w", merr))
		}
		if mkErr := os.MkdirAll(cfg.DataDir, 0o700); mkErr != nil {
			return errors.Join(err, fmt.Errorf("ثبت وضعیت فایروال ناموفق بود: %w", mkErr))
		}
		if werr := writeFileAtomic(cfg.firewallStatusPath(), raw, 0o644); werr != nil {
			return errors.Join(err, fmt.Errorf("ثبت وضعیت فایروال ناموفق بود: %w", werr))
		}
		return err
	}
	if portsErr != nil {
		// Corrupt desired file: error, no firewall change.
		return finish(portsErr)
	}
	if len(ports) == 0 {
		return finish(nil)
	}
	if e.euid() != 0 {
		return finish(fmt.Errorf(
			"بازکردن فایروال برای پورت‌های TCP %s به دسترسی root نیاز دارد؛ نصب/آپدیت/نصب مجدد نود را با sudo اجرا کنید یا همین پورت‌ها را در فایروال سرور باز کنید",
			joinPorts(ports)))
	}

	var errs []error
	activeOK := 0 // backends that really open the ports now
	recordedInactive := []string{}

	// --- ufw ---
	// Round 31: a ufw problem (status exit 1, broken install,
	// container without netfilter access, allow refused) is a
	// WARNING when another backend really opened the ports —
	// live on the Turkey node it was a permanent hard error
	// while iptables had the ACCEPT at the chain head and the
	// ports answered from outside, so ready never lit. It
	// stays a hard error only when nothing else opened them.
	ufwProblem := ""
	if _, err := e.lookPath("ufw"); err == nil {
		opened, recorded, problem := e.ensureUFW(ctx, ports, &st)
		if opened {
			activeOK++
		}
		if recorded {
			recordedInactive = append(recordedInactive, "ufw")
		}
		ufwProblem = problem
	}

	// --- firewalld ---
	if _, err := e.lookPath("firewall-cmd"); err == nil {
		out, runErr := e.runCmd(ctx, "firewall-cmd", "--state")
		switch strings.TrimSpace(out) {
		case "running":
			ok := true
			for _, p := range ports {
				spec := fmt.Sprintf("%d/tcp", p)
				// Runtime + permanent, never --reload (a reload
				// would drop other services' runtime-only rules).
				if _, err := e.runCmd(ctx, "firewall-cmd",
					"--add-port="+spec); err != nil {
					ok = false
					errs = append(errs, fmt.Errorf(
						"بازکردن TCP %d در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --add-port=%s && sudo firewall-cmd --permanent --add-port=%s",
						p, err, spec, spec))
					continue
				}
				if _, err := e.runCmd(ctx, "firewall-cmd",
					"--permanent", "--add-port="+spec); err != nil {
					ok = false
					errs = append(errs, fmt.Errorf(
						"ثبت دائمی TCP %d در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --permanent --add-port=%s",
						p, err, spec))
				}
			}
			if ok {
				st.Backends = append(st.Backends, "firewalld")
				activeOK++
			}
		case "not running":
			for _, p := range ports {
				if _, err := e.runCmd(ctx, "firewall-cmd", "--permanent",
					fmt.Sprintf("--add-port=%d/tcp", p)); err != nil {
					errs = append(errs, fmt.Errorf("ثبت قانون دائمی TCP %d در firewalld خاموش ناموفق بود: %v", p, err))
				}
			}
			st.Backends = append(st.Backends, "firewalld (not running, rule recorded)")
			recordedInactive = append(recordedInactive, "firewalld")
		default:
			errs = append(errs, fmt.Errorf("تشخیص وضعیت firewalld ناموفق بود: %v (%s)؛ در حال اجرا بودنش مشخص نیست و OK اعلام نمی‌شود", runErr, out))
		}
	}

	// --- raw iptables / ip6tables ---
	{
		for _, tool := range []string{"iptables", "ip6tables"} {
			if _, err := e.lookPath(tool); err != nil {
				continue
			}
			// Round 31: rule POSITION decides, not existence.
			// `-C` said OK while an earlier DROP/REJECT (or a
			// jump into a dropping user chain) sat in front of
			// our ACCEPT and customers were refused. Read the
			// chain order from `-S INPUT`; only an unrestricted
			// ACCEPT ahead of every blocker counts as open,
			// otherwise insert at the chain head. No flush, no
			// policy change, no user rule is ever deleted.
			listing, listErr := e.runCmd(ctx, tool, "--wait", "5", "-S", "INPUT")
			if listErr != nil {
				if tool == "ip6tables" && ip6Unsupported(listing) {
					continue
				}
				errs = append(errs, fmt.Errorf(
					"خواندن زنجیره INPUT در %s ناموفق بود: %v (%s)؛ ترتیب قوانین مشخص نیست و OK اعلام نمی‌شود؛ دستی بررسی کنید: sudo %s -S INPUT",
					tool, listErr, truncateFirewallOut(listing), tool))
				continue
			}
			ok := true
			for _, p := range ports {
				if iptablesPortOpen(listing, p) {
					continue // unrestricted ACCEPT ahead of blockers
				}
				args := []string{"-p", "tcp", "--dport",
					fmt.Sprint(p), "-m", "comment", "--comment",
					"rmd-node-dot-doh", "-j", "ACCEPT"}
				out, err := e.runCmd(ctx, tool,
					append([]string{"--wait", "5", "-I", "INPUT", "1"}, args...)...)
				if err != nil {
					// xt_comment may be missing: retry without it,
					// still at the chain head (position is the fix).
					plain := []string{"-p", "tcp", "--dport", fmt.Sprint(p), "-j", "ACCEPT"}
					if out2, err2 := e.runCmd(ctx, tool, append([]string{"--wait", "5", "-I", "INPUT", "1"}, plain...)...); err2 == nil {
						err = nil
					} else {
						out, err = out2, err2
					}
				}
				if err != nil {
					if tool == "ip6tables" && ip6Unsupported(out) {
						continue
					}
					ok = false
					errs = append(errs, fmt.Errorf(
						"بازکردن TCP %d در %s ناموفق بود: %v (%s)؛ دستی بزنید: sudo %s -I INPUT 1 -p tcp --dport %d -j ACCEPT",
						p, tool, err, truncateFirewallOut(out), tool, p))
				}
			}
			if ok {
				st.Backends = append(st.Backends, tool)
				activeOK++
			}
		}
	}

	// --- native nftables ---
	if _, err := e.lookPath("nft"); err == nil {
		out, err := e.runCmd(ctx, "nft", "list", "ruleset")
		if err != nil {
			errs = append(errs, fmt.Errorf(
				"خواندن قوانین nftables ناموفق بود: %v؛ پورت‌های TCP %s را در فایروال سرور باز کنید",
				err, joinPorts(ports)))
		} else {
			// Only native input chains: ufw/firewalld-owned
			// chains are covered by their manager rules above
			// and are never edited directly.
			allChains := nftInputChains(out)
			var chains []nftChain
			for _, ch := range allChains {
				if nftManagerOwnedChain(ch) {
					continue
				}
				chains = append(chains, ch)
			}
			if len(allChains) == 0 {
				// nft filters nothing inbound here.
				st.Backends = append(st.Backends, "nftables (no input chain)")
				activeOK++
			} else if len(chains) == 0 {
				// Only manager-owned chains: the manager
				// result above decides; nft adds nothing.
				st.Backends = append(st.Backends, "nftables (manager chains only)")
			} else {
				ok := true
				for _, ch := range chains {
					for _, p := range ports {
						if nftRulePresent(out, ch, p) {
							continue
						}
						if _, err := e.runCmd(ctx, "nft", "insert", "rule",
							ch.family, ch.table, ch.chain,
							"tcp", "dport", fmt.Sprint(p),
							"accept", "comment", `"rmd-node-dot-doh"`); err != nil {
							ok = false
							errs = append(errs, fmt.Errorf(
								"بازکردن TCP %d در nftables ناموفق بود: %v؛ دستی بزنید: sudo nft insert rule %s %s %s tcp dport %d accept",
								p, err, ch.family, ch.table, ch.chain, p))
						}
					}
				}
				if ok {
					st.Backends = append(st.Backends, "nftables")
					activeOK++
				}
			}
		}
	}

	if ufwProblem != "" {
		if activeOK > 0 && len(errs) == 0 {
			// Another backend really opened the ports (rule
			// at the chain head); ufw stays an explicit
			// warning, never a permanent hard error.
			warnings = append(warnings, ufwProblem+
				"؛ بااین‌حال بک‌اند دیگری قانون ACCEPT را سر chain زده و پورت‌ها بازند، پس وضعیت OK است و این فقط هشدار است")
		} else {
			errs = append([]error{fmt.Errorf("%s", ufwProblem)}, errs...)
		}
	}
	if len(errs) > 0 {
		return finish(errors.Join(errs...))
	}
	if activeOK == 0 {
		if len(recordedInactive) > 0 {
			return finish(fmt.Errorf("%s غیرفعال است و قانون فقط ثبت شد؛ ورودی TCP %s هنوز از این مسیر باز نشده است؛ اگر فایروال ارائه‌دهنده فعال است همین پورت‌ها را همان‌جا باز کنید",
				strings.Join(recordedInactive, " و "), joinPorts(ports)))
		}
		return finish(fmt.Errorf(
			"ابزار فایروال روی این سرور پیدا نشد (ufw/firewalld/iptables/nftables نیست)؛ اگر فایروال ارائه‌دهنده فعال است ورودی TCP %s را همان‌جا باز کنید، وگرنه DoT/DoH از بیرون وصل نمی‌شود",
			joinPorts(ports)))
	}
	return finish(nil)
}

// nftManagerOwnedChain reports whether a chain belongs to ufw
// or firewalld (their rules are managed through the manager,
// never edited directly in nft).
func nftManagerOwnedChain(ch nftChain) bool {
	table := strings.ToLower(ch.table)
	chain := strings.ToLower(ch.chain)
	return strings.Contains(table, "ufw") || strings.Contains(table, "firewalld") ||
		strings.HasPrefix(chain, "ufw-") || strings.HasPrefix(chain, "firewalld") ||
		strings.HasPrefix(chain, "filter_") && strings.Contains(table, "firewalld")
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprint(p)
	}
	return strings.Join(parts, " و ")
}

type nftChain struct{ family, table, chain string }

var (
	nftTableRe = regexp.MustCompile(`(?m)^table\s+(\S+)\s+(\S+)\s*\{`)
	nftChainRe = regexp.MustCompile(`(?m)^\s*chain\s+(\S+)\s*\{`)
)

// nftInputChains finds base chains hooked on input. Only those
// can drop inbound DoT/DoH; other chains are never touched.
func nftInputChains(ruleset string) []nftChain {
	var out []nftChain
	family, table, chain := "", "", ""
	for _, line := range strings.Split(ruleset, "\n") {
		if m := nftTableRe.FindStringSubmatch(line); m != nil {
			family, table, chain = m[1], m[2], ""
			continue
		}
		if m := nftChainRe.FindStringSubmatch(line); m != nil {
			chain = m[1]
			continue
		}
		if chain != "" && strings.Contains(line, "type filter hook input") {
			out = append(out, nftChain{family, table, chain})
			chain = ""
		}
	}
	return out
}

// nftRulePresent reports whether the chain already accepts the
// port UNRESTRICTEDLY (round 29): an accept limited by source
// address/interface/state/etc. does not open the port to
// customers, and any preceding drop/reject for the port wins
// over a later accept in nft order — both used to read as
// "present", so no rule was inserted and the port stayed
// refused while the status said OK. Counter/log/comment
// decorations on an otherwise bare accept still count
// (round 27), as do port sets and ranges containing the port.
func nftRulePresent(ruleset string, ch nftChain, port int) bool {
	inTable, inChain := false, false
	policyDrop := false
	for _, line := range strings.Split(ruleset, "\n") {
		if m := nftTableRe.FindStringSubmatch(line); m != nil {
			inTable = m[1] == ch.family && m[2] == ch.table
			inChain = false
			continue
		}
		if m := nftChainRe.FindStringSubmatch(line); m != nil {
			inChain = inTable && m[1] == ch.chain
			policyDrop = false
			continue
		}
		if !inChain {
			continue
		}
		rule := strings.TrimSpace(line)
		if strings.HasPrefix(rule, "type ") {
			policyDrop = strings.Contains(rule, "policy drop")
			continue
		}
		if rule == "" || rule == "}" {
			continue
		}
		// An unrestricted accept ahead of every blocker is
		// the only "present" (round 29/31 ordering).
		if nftRuleMatchesPort(rule, port) &&
			nftRuleVerdict(rule) == "accept" &&
			nftAcceptUnrestricted(rule, port) {
			return true
		}
		// Blockers ahead of that accept (round 31): a
		// drop/reject selecting this port, a GENERIC
		// drop/reject with no dport selector at all, a
		// jump/goto into another chain that may drop it
		// (port-specific or generic), or return under a
		// drop policy. Any of them means the accept (if
		// any later) does not reliably open the port: not
		// present, the caller inserts at the chain head.
		// A rule selecting OTHER ports (dport present, not
		// matching, negated or not) never blocks this one.
		if nftRuleBlocksPort(rule, port, policyDrop) {
			return false
		}
	}
	return false
}

// nftRuleBlocksPort reports whether one nft rule, sitting
// ahead of an accept for port, can keep the port closed.
func nftRuleBlocksPort(rule string, port int, policyDrop bool) bool {
	bare := nftCommentRe.ReplaceAllString(rule, "")
	fields := strings.Fields(bare)
	jump := false
	for _, f := range fields {
		if f == "jump" || f == "goto" {
			jump = true
		}
	}
	verdict := nftRuleVerdict(rule)
	if verdict != "drop" && verdict != "reject" && !jump &&
		!(policyDrop && verdict == "" && len(fields) > 0 &&
			fields[len(fields)-1] == "return") {
		return false
	}
	if nftRuleMatchesPort(rule, port) {
		return true
	}
	// Generic blocker: no dport selector at all. A selector
	// for other ports (including `tcp dport != 853 drop` and
	// `udp dport 853 drop`) does not block this port.
	return !strings.Contains(bare, "dport")
}

// nftRuleMatchesPort: the rule selects tcp dport == port
// (single, set member, or range containing it).
func nftRuleMatchesPort(rule string, port int) bool {
	m := nftDportRe.FindStringSubmatch(rule)
	if m == nil {
		return false
	}
	return nftPortSpecContains(m[1], port)
}

var nftDportRe = regexp.MustCompile(`\btcp dport (\{[^}]*\}|\d+(?:-\d+)?)(?:\s|$)`)

func nftPortSpecContains(spec string, port int) bool {
	spec = strings.TrimSpace(strings.Trim(spec, "{}"))
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 == nil && err2 == nil && port >= loN && port <= hiN {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n == port {
			return true
		}
	}
	return false
}

func nftRuleVerdict(rule string) string {
	// Verdict is the last bare accept/drop/reject token
	// (comment text is quoted and stripped first).
	rule = nftCommentRe.ReplaceAllString(rule, "")
	fields := strings.Fields(rule)
	for i := len(fields) - 1; i >= 0; i-- {
		switch fields[i] {
		case "accept", "drop", "reject":
			return fields[i]
		}
	}
	return ""
}

var (
	nftCommentRe = regexp.MustCompile(`\bcomment\s+"[^"]*"`)
	nftLogRe     = regexp.MustCompile(`\blog\b(?:\s+prefix\s+"[^"]*")?(?:\s+level\s+\S+)?`)
)

// nftAcceptUnrestricted: after removing counter/log/comment
// decorations, the rule is exactly "tcp dport <spec> accept".
// Any other match expression (saddr, iifname, ct state, ...)
// restricts it.
func nftAcceptUnrestricted(rule string, port int) bool {
	rule = nftCommentRe.ReplaceAllString(rule, "")
	rule = nftLogRe.ReplaceAllString(rule, "")
	rule = strings.ReplaceAll(rule, "counter", "")
	rule = strings.Join(strings.Fields(rule), " ")
	m := regexp.MustCompile(`^tcp dport (\{[^}]*\}|\d+(?:-\d+)?) accept$`).FindStringSubmatch(rule)
	return m != nil && nftPortSpecContains(m[1], port)
}

// firewallStatusFreshWindow bounds how long a persisted
// helper OK may be reported as current (round 42). The helper
// re-asserts every ~10 minutes while the node heartbeats, so
// a status older than this means the helper is not running
// (reboot/firewall reset, dead watcher) and the rules it
// opened may no longer exist: reporting OK from the stale
// file minted a false ready. A future stamp beyond clock-skew
// tolerance is likewise not fresh forever.
const firewallStatusFreshWindow = 30 * time.Minute

// loadFirewallStatus reads the persisted outcome for heartbeat
// reporting; a missing/corrupt file reads as unknown (not ok,
// no error) so an old node never claims the firewall is open.
// Round 42: a stale OK (too old, future-dated, or covering
// different ports than currently desired) reads NOT ok with
// the exact stale reason, never a silent OK.
func (c *InstanceConfig) loadFirewallStatus() firewallStatus {
	return c.loadFirewallStatusAt(time.Now())
}

func (c *InstanceConfig) loadFirewallStatusAt(now time.Time) firewallStatus {
	raw, err := readStateFileBounded(c.firewallStatusPath(), 8192)
	if err != nil {
		return firewallStatus{}
	}
	var st firewallStatus
	if json.Unmarshal(raw, &st) != nil {
		return firewallStatus{}
	}
	if !st.OK {
		return st
	}
	stale := func(reason string) firewallStatus {
		st.OK = false
		st.Stale = true
		st.Error = reason
		return st
	}
	switch {
	case st.CheckedAt <= 0:
		return stale("وضعیت فایروال کهنه است (زمان بررسی ثبت نشده) و OK اعلام نمی‌شود؛ helper ریشه باید دوباره پورت‌های DoT/DoH را بررسی کند / firewall status is stale (no checked_at recorded) and is not reported OK; the root helper must re-check the DoT/DoH ports")
	case st.CheckedAt > now.Unix()+300:
		return stale(fmt.Sprintf("وضعیت فایروال کهنه/نامعتبر است (checked_at در آینده است: %d) و OK اعلام نمی‌شود؛ ساعت سرور و helper ریشه را بررسی کنید / firewall status is stale/invalid (checked_at %d is in the future) and is not reported OK; check the server clock and the root helper", st.CheckedAt, st.CheckedAt))
	case now.Unix()-st.CheckedAt > int64(firewallStatusFreshWindow/time.Second):
		return stale(fmt.Sprintf("وضعیت فایروال کهنه است (آخرین بررسی %d ثانیه پیش بوده) و OK اعلام نمی‌شود؛ ممکن است بعد از ری‌بوت/ریست فایروال قانون‌ها نباشند، helper ریشه باید دوباره اجرا شود / firewall status is stale (last checked %ds ago) and is not reported OK; after a reboot or firewall reset the rules may be gone and the root helper must run again", now.Unix()-st.CheckedAt, now.Unix()-st.CheckedAt))
	}
	// An OK for different ports than currently desired (port
	// change, transport toggled on since) proves nothing about
	// the ports customers need now.
	ports, portsErr := c.transportPorts()
	if portsErr != nil {
		return stale(fmt.Sprintf("وضعیت فایروال قابل اعتماد نیست و OK اعلام نمی‌شود: %v / firewall status cannot be trusted and is not reported OK: %v", portsErr, portsErr))
	}
	covered := map[int]bool{}
	for _, port := range st.Ports {
		covered[port] = true
	}
	for _, port := range ports {
		if !covered[port] {
			return stale(fmt.Sprintf("وضعیت فایروال کهنه است: آخرین OK برای پورت‌های %s بوده ولی الان TCP %d لازم است و OK اعلام نمی‌شود؛ helper ریشه باید دوباره اجرا شود / firewall status is stale: the last OK covered ports %s but TCP %d is required now, so it is not reported OK; the root helper must run again", joinPorts(st.Ports), port, joinPorts(st.Ports), port))
		}
	}
	return st
}

// requestFirewallHelper writes the root-helper request file
// when the persisted desired state wants a transport open
// (round 42). It never changes the desired state itself: a
// missing desired file is the fresh-install default (both
// on), a corrupt one or both-off writes nothing, so calling
// it at boot or on an empty transports directive is safe and
// cannot open ports an admin switched off. The daemon itself
// is unprivileged and never touches firewall tools.
func (a *Agent) requestFirewallHelper() bool {
	if a == nil || a.cfg == nil || a.transportsDisabled || a.cfg.TransportsDisabled {
		return false
	}
	ports, err := a.cfg.transportPorts()
	if err != nil || len(ports) == 0 {
		return false
	}
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return false
	}
	req, _ := json.Marshal(map[string]int64{
		"requested_at": time.Now().Unix()})
	return writeFileAtomic(a.cfg.firewallRequestPath(), req, 0o644) == nil
}

// persistTransportsDesired records the union desired state and,
// when a transport is on, asks the root helper (via its watched
// request file) to open the firewall. The daemon itself is
// unprivileged and never touches firewall tools.
func (a *Agent) persistTransportsDesired(dohOn, dotOn bool) {
	raw, err := json.Marshal(transportsDesired{DoH: dohOn, DoT: dotOn})
	if err != nil {
		return
	}
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return
	}
	_ = writeFileAtomic(a.cfg.transportsDesiredPath(), raw, 0o644)
	// Request at most every 10 minutes, and immediately on an
	// enable transition: applyTransports runs on every
	// heartbeat and must not spin the root helper.
	changed := !a.transportsKnown ||
		a.transportsDoH != dohOn || a.transportsDoT != dotOn
	a.transportsKnown, a.transportsDoH, a.transportsDoT = true, dohOn, dotOn
	// Round 27: a failed ensure (xtables lock, timeout) retries
	// within a minute, not ten; a healthy one re-asserts every
	// ten. The timestamp moves only after a successful write —
	// a swallowed write error used to suppress retry silently.
	retryAfter := 10 * time.Minute
	if st := a.cfg.loadFirewallStatus(); !st.OK && st.CheckedAt > 0 {
		retryAfter = 2 * time.Minute
	}
	if (dohOn || dotOn) &&
		(changed || time.Since(a.firewallReqAt) > retryAfter) {
		if a.requestFirewallHelper() {
			a.firewallReqAt = time.Now()
		}
	}
}
