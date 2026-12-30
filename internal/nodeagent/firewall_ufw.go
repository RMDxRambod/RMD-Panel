package nodeagent

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Round 31 firewall ordering + ufw detection failure.
//
// Two live false-OK / false-error shapes:
//   - Existence is not opening: a deny/drop/reject (or a jump
//     into a dropping chain) placed BEFORE our allow/accept
//     wins in ufw, iptables and nft order, while the old
//     checks read "rule present" and reported OK with the
//     port refused. Position is now read back (ufw status
//     numbered, iptables -S INPUT, nft ruleset order) and the
//     allow/accept is inserted at the head when a blocker is
//     ahead. No flush, no policy change, no user rule deleted.
//   - `ufw status` exit 1 (Turkey node) made the whole ensure
//     a permanent hard error even though iptables had the
//     ACCEPT at the chain head and both ports answered from
//     outside. ufw state is now cross-checked against
//     /etc/ufw/ufw.conf (ENABLED=yes/no), the allow is still
//     attempted head-first, known failure causes are named
//     with a next step, and a ufw-only problem degrades to an
//     explicit warning when another backend really opened
//     the ports (see ensure).

func truncateFirewallOut(out string) string {
	out = strings.Join(strings.Fields(out), " ")
	if len(out) > 300 {
		out = out[:300] + "…"
	}
	if out == "" {
		return "خروجی خالی"
	}
	return out
}

func ip6Unsupported(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "ipv6") ||
		strings.Contains(lower, "protocol not supported") ||
		strings.Contains(lower, "address family not supported") ||
		strings.Contains(lower, "can't initialize ip6tables") ||
		strings.Contains(lower, "table does not exist")
}

// parseUFWConfEnabled reads ENABLED=yes/no from ufw.conf
// content. known=false when the key is absent/unparseable.
func parseUFWConfEnabled(raw []byte) (enabled, known bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "ENABLED") {
			continue
		}
		switch strings.ToLower(strings.Trim(strings.TrimSpace(value), `"'`)) {
		case "yes", "true", "1":
			return true, true
		case "no", "false", "0":
			return false, true
		default:
			return false, false
		}
	}
	return false, false
}

// classifyUFWFailure names the likely cause of a ufw command
// failure and the operator's next step, instead of a bare
// "exit status 1" (round 31 live report).
func classifyUFWFailure(out string, err error) string {
	lower := strings.ToLower(out + " " + fmt.Sprint(err))
	raw := truncateFirewallOut(out)
	switch {
	case strings.Contains(lower, "invalid position"):
		return fmt.Sprintf("ufw قانون را در موقعیت خواسته‌شده ثبت نکرد (%s)؛ معمولاً لیست قانون‌های ذخیره‌شده خالی است و insert 1 روی لیست خالی نامعتبر است؛ قدم بعدی: نود را آپدیت کنید تا اول append شود", raw)
	case strings.Contains(lower, "ufw.lock") &&
		(strings.Contains(lower, "read-only") ||
			strings.Contains(lower, "permission denied")):
		return fmt.Sprintf("ufw قفل خودش (/run/ufw.lock) را نمی‌تواند بگیرد (%s)؛ معمولاً یعنی یونیت helper نود در ReadWritePaths مسیر /run/ufw.lock را ندارد و ProtectSystem=strict آن را فقط‌خواندنی کرده است؛ قدم بعدی: نود را از داخل پنل آپدیت یا نصب مجدد کنید تا یونیت تازه ساخته شود", raw)
	case strings.Contains(lower, "another app is currently holding the xtables lock"),
		strings.Contains(lower, "xtables lock"):
		return fmt.Sprintf("قفل xtables دست برنامه دیگری است (%s)؛ چند ثانیه بعد دوباره تلاش می‌شود و اگر ماند، روی سرور بزنید: sudo ufw status verbose", raw)
	case strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "operation not permitted"),
		strings.Contains(lower, "you need to be root"),
		strings.Contains(lower, "must be root"),
		strings.Contains(lower, "cap_net_admin"):
		return fmt.Sprintf("ufw دسترسی netfilter ندارد (%s)؛ معمولاً یعنی کانتینر/مجازی‌سازی بدون قابلیت NET_ADMIN یا اجرا بدون root واقعی؛ قدم بعدی: نصب/آپدیت نود را با sudo روی خود سرور اجرا کنید و اگر سرور کانتینری است پورت‌های TCP 853 و 8443 را در فایروال ارائه‌دهنده باز کنید", raw)
	case strings.Contains(lower, "can't initialize iptables table"),
		strings.Contains(lower, "cannot initialize iptables"),
		strings.Contains(lower, "no chain/target/match"),
		strings.Contains(lower, "couldn't load match"),
		strings.Contains(lower, "couldn't load target"),
		strings.Contains(lower, "modprobe"),
		strings.Contains(lower, "nf_tables"),
		strings.Contains(lower, "table does not exist"),
		strings.Contains(lower, "protocol not supported"):
		return fmt.Sprintf("هسته/محیط این سرور دسترسی iptables/nftables به ufw نمی‌دهد (%s)؛ معمولاً کانتینر بدون NET_ADMIN یا ماژول netfilter غایب است؛ قدم بعدی: پورت‌های TCP 853 و 8443 را در فایروال ارائه‌دهنده باز کنید یا روی سرور بزنید: sudo ufw status verbose", raw)
	case strings.Contains(lower, "modulenotfounderror"),
		strings.Contains(lower, "traceback"),
		strings.Contains(lower, "command not found"),
		strings.Contains(lower, "no such file or directory"):
		return fmt.Sprintf("نصب ufw روی این سرور خراب/ناقص است (%s)؛ قدم بعدی: روی سرور بزنید sudo apt install --reinstall ufw یا اگر ufw را نمی‌خواهید غیرفعالش کنید: sudo ufw disable", raw)
	default:
		return fmt.Sprintf("علت دقیق از خروجی ufw معلوم نیست (%s؛ %v)؛ قدم بعدی: روی سرور بزنید sudo ufw status verbose و خروجی‌اش را بررسی کنید", raw, err)
	}
}

// ufwAddedRuleCount counts stored user rules from
// `ufw show added` (works while inactive, unlike status).
// known=false when the listing cannot be read.
func (e *firewallEnsurer) ufwAddedRuleCount(ctx context.Context) (int, bool) {
	out, err := e.runCmd(ctx, "ufw", "show", "added")
	if err != nil {
		return 0, false
	}
	count := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ufw ") {
			count++
		}
	}
	return count, true
}

// ensureUFW applies the ufw side. opened = ufw itself now
// opens the ports; recorded = rules stored on an inactive
// ufw (opens nothing now); problem = explicit Persian cause +
// next step when anything about ufw could not be proven or
// applied. The caller decides warning vs hard error from
// whether another backend really opened the ports.
//
// Round 47 live failure (Turkey node): ufw inactive with an
// EMPTY stored rule list, and every rule was recorded with
// `ufw insert 1 allow ...` — insert position 1 does not exist
// in an empty list, so ufw refused ("ثبت قانون UDP 53 در ufw
// غیرفعال ناموفق بود") even though inactive ufw blocks
// nothing and a plain append would have recorded fine. Head
// insertion is only for beating an earlier deny, which needs
// a non-empty list; with no stored rules there is no deny to
// beat, so append. The first append makes the list non-empty
// and later rules insert at the head as before.
func (e *firewallEnsurer) ensureUFW(ctx context.Context, rules []fwRule, st *firewallStatus) (opened, recorded bool, problem string) {
	allow := func(insertHead bool, r fwRule) (string, error) {
		if insertHead {
			return e.runCmd(ctx, "ufw", "insert", "1", "allow", r.spec())
		}
		return e.runCmd(ctx, "ufw", "allow", r.spec())
	}
	// allowHead records at the head when a stored list exists
	// to insert into; on a provably empty list it appends
	// (insert 1 would fail) and remembers the list now has a
	// rule so the next one can head-insert.
	storedCount, storedKnown := -1, false
	allowHead := func(r fwRule) (string, error) {
		if storedCount < 0 {
			storedCount, storedKnown = e.ufwAddedRuleCount(ctx)
		}
		if storedKnown && storedCount == 0 {
			out, err := allow(false, r)
			if err == nil {
				storedCount = 1
			}
			return out, err
		}
		return allow(true, r)
	}
	out, runErr := e.runCmd(ctx, "ufw", "status")
	lower := strings.ToLower(out)
	switch {
	case runErr == nil && strings.Contains(lower, "status: active"):
		// Ordering (round 31): an earlier deny/reject beats a
		// later allow, so read the numbered rules and insert
		// at position 1 when a blocker is ahead (or when the
		// order cannot be read — head insertion is the safe
		// side and never deletes the user's rule).
		numbered, numErr := e.runCmd(ctx, "ufw", "status", "numbered")
		// Round 47: insert 1 into an empty rule list fails;
		// with no stored rules there is no deny to beat.
		numberedRules := 0
		for _, line := range strings.Split(numbered, "\n") {
			if ufwNumberedRe.MatchString(strings.TrimSpace(line)) {
				numberedRules++
			}
		}
		if numberedRules > 0 {
			// Numbered rules prove the stored list is
			// non-empty; do not let a blank `show added`
			// reading downgrade head insertion to append.
			storedCount, storedKnown = numberedRules, true
		}
		var failures []string
		for _, r := range rules {
			insertHead := (numErr != nil || ufwDenyBeforeAllowRule(numbered, r)) &&
				!(numErr == nil && numberedRules == 0)
			apply := allow
			if insertHead {
				// allowHead appends instead when the stored
				// list is provably empty (insert 1 fails).
				apply = func(_ bool, r fwRule) (string, error) {
					return allowHead(r)
				}
			}
			if o, err := apply(insertHead, r); err != nil {
				failures = append(failures, fmt.Sprintf(
					"بازکردن %s در ufw ناموفق بود: %s؛ دستی بزنید: sudo ufw insert 1 allow %s",
					r.label(), classifyUFWFailure(o, err), r.spec()))
			}
		}
		if len(failures) > 0 {
			return false, false, strings.Join(failures, "؛ ")
		}
		st.Backends = append(st.Backends, "ufw")
		return true, false, ""
	case runErr == nil && strings.Contains(lower, "status: inactive"):
		// Record at the head so a deny recorded earlier does
		// not win the day ufw is enabled; opens nothing now.
		var failures []string
		for _, r := range rules {
			if o, err := allowHead(r); err != nil {
				failures = append(failures, fmt.Sprintf(
					"ثبت قانون %s در ufw غیرفعال ناموفق بود: %s",
					r.label(), classifyUFWFailure(o, err)))
			}
		}
		if len(failures) > 0 {
			return false, false, strings.Join(failures, "؛ ")
		}
		st.Backends = append(st.Backends, "ufw (inactive, rule recorded)")
		return false, true, ""
	default:
		// `ufw status` itself failed (or answered garbage):
		// cross-check /etc/ufw/ufw.conf, still attempt the
		// head-first allow (it applies on an active ufw and
		// records on an inactive one), and name the cause.
		cause := ""
		if runErr != nil {
			cause = "تشخیص وضعیت ufw ناموفق بود: " + classifyUFWFailure(out, runErr)
		} else {
			cause = fmt.Sprintf("خروجی تشخیص ufw قابل فهم نبود (%s)؛ قدم بعدی: روی سرور بزنید sudo ufw status verbose",
				truncateFirewallOut(out))
		}
		enabled, known := false, false
		if raw, err := e.readUFWConf(); err == nil {
			enabled, known = parseUFWConfEnabled(raw)
		}
		var failures []string
		for _, r := range rules {
			if o, err := allowHead(r); err != nil {
				failures = append(failures, fmt.Sprintf(
					"اعمال allow برای %s هم ناموفق بود: %s؛ دستی بزنید: sudo ufw insert 1 allow %s",
					r.label(), classifyUFWFailure(o, err), r.spec()))
			}
		}
		if len(failures) > 0 {
			return false, false, cause + "؛ " + strings.Join(failures, "؛ ")
		}
		switch {
		case known && enabled:
			// ufw.conf says active and the head allow landed:
			// ufw itself opened the ports; the broken status
			// command stays a warning.
			st.Backends = append(st.Backends, "ufw (status failed, insert applied)")
			return true, false, cause +
				"؛ ولی /etc/ufw/ufw.conf می‌گوید ufw فعال است (ENABLED=yes) و allow با insert 1 اعمال شد"
		case known && !enabled:
			st.Backends = append(st.Backends, "ufw (inactive per ufw.conf, rule recorded)")
			return false, true, cause +
				"؛ /etc/ufw/ufw.conf می‌گوید ufw غیرفعال است (ENABLED=no) و قانون فقط ثبت شد"
		default:
			// Allow landed but active/inactive is unproven:
			// do not claim ufw opened anything.
			st.Backends = append(st.Backends, "ufw (state unknown, insert applied)")
			return false, false, cause +
				"؛ allow با insert 1 اعمال شد ولی فعال/غیرفعال بودن ufw از /etc/ufw/ufw.conf هم معلوم نشد، پس بازشدن از مسیر ufw قطعی نیست"
		}
	}
}

var ufwNumberedRe = regexp.MustCompile(
	`^\[\s*\d+\]\s+(\S+)(?:\s+\(v6\))?\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\b\s*(.*)$`)

// ufwToMatchesPort: the numbered rule's To column selects the
// TCP port ("853/tcp", "853", a range "8000:9000/tcp", or the
// generic "Anywhere"). Kept for the TCP callers/tests.
func ufwToMatchesPort(to string, port int) bool {
	return ufwToMatchesRule(to, fwRule{"tcp", port})
}

// ufwToMatchesRule is ufwToMatchesPort for one proto+port: a
// bare "53" (no /proto) selects both protocols, "53/udp"
// selects UDP only and must never read as opening TCP 53.
func ufwToMatchesRule(to string, r fwRule) bool {
	to = strings.ToLower(strings.TrimSpace(to))
	if to == "anywhere" {
		return true
	}
	if strings.HasSuffix(to, "/tcp") || strings.HasSuffix(to, "/udp") {
		if !strings.HasSuffix(to, "/"+r.proto) {
			return false
		}
		to = strings.TrimSuffix(to, "/"+r.proto)
	}
	if lo, hi, ok := strings.Cut(to, ":"); ok {
		loN, err1 := strconv.Atoi(lo)
		hiN, err2 := strconv.Atoi(hi)
		return err1 == nil && err2 == nil && r.port >= loN && r.port <= hiN
	}
	n, err := strconv.Atoi(to)
	return err == nil && n == r.port
}

// ufwDenyBeforeAllow reports whether a DENY/REJECT for the
// TCP port sits ahead of the first ALLOW for it (per address
// family) in `ufw status numbered` output — the shape where
// a plain appended allow never opens the port.
func ufwDenyBeforeAllow(numbered string, port int) bool {
	return ufwDenyBeforeAllowRule(numbered, fwRule{"tcp", port})
}

func ufwDenyBeforeAllowRule(numbered string, r fwRule) bool {
	allowSeen := map[bool]bool{} // v6 -> allow already ahead
	for _, line := range strings.Split(numbered, "\n") {
		m := ufwNumberedRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || m[3] != "IN" || !ufwToMatchesRule(m[1], r) {
			continue
		}
		v6 := strings.Contains(line, "(v6)")
		switch m[2] {
		case "ALLOW":
			// Round 40: only an unrestricted allow opens
			// the port; a source-limited allow ahead of a
			// deny does not.
			from := strings.TrimSpace(m[4])
			if from == "Anywhere" || from == "Anywhere (v6)" {
				allowSeen[v6] = true
			}
		case "DENY", "REJECT", "LIMIT":
			if !allowSeen[v6] {
				return true
			}
		}
	}
	return false
}

// --- iptables -S INPUT ordering ---

// splitIPTablesLine tokenizes one -S line, keeping quoted
// comment text as one token so a comment containing "-j DROP"
// cannot fake a verdict.
func splitIPTablesLine(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case !inQuote && (r == ' ' || r == '\t'):
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// iptablesRulePortMatch: does this rule select inbound TCP
// traffic to port (generic rules with no dport select it
// too)? Negated selectors select everything EXCEPT the port.
func iptablesRulePortMatch(tokens []string, port int) bool {
	return iptablesRuleMatch(tokens, fwRule{"tcp", port})
}

// iptablesRuleMatch is iptablesRulePortMatch for one
// proto+port: a "-p udp --dport 53" rule selects UDP 53
// only, never TCP 53.
func iptablesRuleMatch(tokens []string, r fwRule) bool {
	port := r.port
	protoOK := true // no -p = all protocols
	// Round 57: a negated selector (! --dport 22) selects
	// every port EXCEPT 22, so a DROP with it ahead of our
	// ACCEPT blocks 8443. The old code only ever set
	// dportMatch for a positive hit, reading that DROP as
	// "not this port" and reporting the port open while it
	// stayed closed (DoH refused, firewall OK). Selectors
	// AND together: each one must admit the port.
	dportOK := true
	for i := 0; i < len(tokens); i++ {
		negated := i > 0 && tokens[i-1] == "!"
		switch tokens[i] {
		case "-m":
			// Round 58: "-m tcp --dport 53" without -p is a
			// TCP selector, not all protocols; it must not
			// count as opening UDP 53 (or vice versa).
			if i+1 < len(tokens) {
				p := strings.ToLower(tokens[i+1])
				if p == "tcp" || p == "udp" {
					protoOK = (p == r.proto) && !negated ||
						negated && p != r.proto
				}
			}
		case "-p":
			if i+1 < len(tokens) {
				p := strings.ToLower(tokens[i+1])
				protoOK = (p == r.proto || p == "all") && !negated ||
					negated && p != r.proto && p != "all"
			}
		case "--dport", "--destination-port":
			if i+1 < len(tokens) {
				contains := iptablesPortSpecContains(tokens[i+1], port)
				if contains == negated {
					dportOK = false
				}
			}
		case "--dports":
			if i+1 < len(tokens) {
				contains := false
				for _, part := range strings.Split(tokens[i+1], ",") {
					if iptablesPortSpecContains(part, port) {
						contains = true
					}
				}
				if contains == negated {
					dportOK = false
				}
			}
		}
	}
	return protoOK && dportOK
}

func iptablesPortSpecContains(spec string, port int) bool {
	if lo, hi, ok := strings.Cut(spec, ":"); ok {
		loN, err1 := strconv.Atoi(lo)
		hiN, err2 := strconv.Atoi(hi)
		return err1 == nil && err2 == nil && port >= loN && port <= hiN
	}
	n, err := strconv.Atoi(spec)
	return err == nil && n == port
}

func iptablesRuleTarget(tokens []string) string {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "-j" || tokens[i] == "--jump" ||
			tokens[i] == "-g" || tokens[i] == "--goto" {
			return tokens[i+1]
		}
	}
	return ""
}

// iptablesAcceptUnrestricted: the rule is a bare dport
// ACCEPT for the rule's protocol (comment/counter
// decorations allowed). A source-, interface- or
// state-restricted accept does not open the port to
// customers.
func iptablesAcceptUnrestricted(tokens []string, port int) bool {
	return iptablesAcceptUnrestrictedRule(tokens, fwRule{"tcp", port})
}

func iptablesAcceptUnrestrictedRule(tokens []string, r fwRule) bool {
	if iptablesRuleTarget(tokens) != "ACCEPT" ||
		!iptablesRuleMatch(tokens, r) {
		return false
	}
	for i := 0; i < len(tokens); i++ {
		switch tokens[i] {
		case "-A", "INPUT", "-p", "tcp", "udp", "all", "-m", "--dport",
			"--destination-port", "--dports", "-j", "--jump",
			"ACCEPT":
			// value tokens are skipped by the cases below
			if tokens[i] == "-m" && i+1 < len(tokens) &&
				tokens[i+1] != "tcp" && tokens[i+1] != "udp" &&
				tokens[i+1] != "comment" &&
				tokens[i+1] != "multiport" {
				return false
			}
		case "comment", "multiport":
		case "--comment":
			i++ // skip comment text
		case "-c":
			i += 2 // packet/byte counters
		case "-s", "--source", "-d", "--destination":
			// Only the wildcard source/destination is bare.
			if i+1 >= len(tokens) ||
				(tokens[i+1] != "0.0.0.0/0" && tokens[i+1] != "::/0") {
				return false
			}
			i++
		default:
			// A bare value of a whitelisted option above
			// (protocol/port number) is fine; anything else
			// restricts the rule.
			if i > 0 {
				switch tokens[i-1] {
				case "-p", "--dport", "--destination-port", "--dports":
					continue
				}
			}
			return false
		}
	}
	return true
}

// iptablesNonTerminatingTargets never decide the packet, so a
// jump to one ahead of our ACCEPT is not a blocker.
var iptablesNonTerminatingTargets = map[string]bool{
	"LOG": true, "ULOG": true, "NFLOG": true, "MARK": true,
	"CONNMARK": true, "TCPMSS": true, "TOS": true, "DSCP": true,
	"ECN": true, "CLASSIFY": true, "SET": true, "AUDIT": true,
	"CHECKSUM": true, "NOTRACK": true, "CT": true, "TRACE": true,
	"LED": true, "IDLETIMER": true, "RATEEST": true,
}

// iptablesPortOpen reads `-S INPUT` order: open only when an
// unrestricted ACCEPT for the port appears before every
// blocker (DROP/REJECT selecting the port, a jump/goto into
// another chain that may drop it, or RETURN under a DROP
// policy). Anything else means insert at the head.
func iptablesPortOpen(listing string, port int) bool {
	return iptablesRuleOpen(listing, fwRule{"tcp", port})
}

func iptablesRuleOpen(listing string, r fwRule) bool {
	policyDrop := false
	for _, line := range strings.Split(listing, "\n") {
		tokens := splitIPTablesLine(strings.TrimSpace(line))
		if len(tokens) >= 3 && tokens[0] == "-P" && tokens[1] == "INPUT" {
			policyDrop = tokens[2] == "DROP"
			continue
		}
		if len(tokens) < 2 || tokens[0] != "-A" || tokens[1] != "INPUT" {
			continue
		}
		if iptablesAcceptUnrestrictedRule(tokens, r) {
			return true
		}
		if !iptablesRuleMatch(tokens, r) {
			continue
		}
		switch target := iptablesRuleTarget(tokens); {
		case target == "DROP" || target == "REJECT":
			return false
		case target == "RETURN" && policyDrop:
			return false
		case target != "" && target != "ACCEPT" && target != "RETURN" &&
			!iptablesNonTerminatingTargets[target]:
			// Jump/goto into a user chain (ufw-*, fail2ban,
			// DOCKER, ...) that may drop the port before our
			// later ACCEPT is ever reached.
			return false
		}
	}
	return false
}
