package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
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
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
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
// rules are touched at all.
func (c *InstanceConfig) transportPorts() []int {
	if c == nil || c.TransportsDisabled {
		return nil
	}
	desired := transportsDesired{DoH: true, DoT: true}
	if raw, err := readStateFileBounded(c.transportsDesiredPath(), 4096); err == nil {
		var stored transportsDesired
		if json.Unmarshal(raw, &stored) == nil {
			desired = stored
		}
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
	return ports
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
	// Round 27: 15s total starved the second port when ufw was
	// slow; per-command 10s caps (runCmd) inside a 45s budget.
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ports := cfg.transportPorts()
	st := firewallStatus{Ports: ports, CheckedAt: e.now().Unix()}
	finish := func(err error) error {
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		if raw, merr := json.Marshal(st); merr == nil {
			if mkErr := os.MkdirAll(cfg.DataDir, 0o700); mkErr == nil {
				_ = writeFileAtomic(cfg.firewallStatusPath(), raw, 0o644)
			}
		}
		return err
	}
	if len(ports) == 0 {
		return finish(nil)
	}
	if e.euid() != 0 {
		return finish(fmt.Errorf(
			"بازکردن فایروال برای پورت‌های TCP %s به دسترسی root نیاز دارد؛ نصب/آپدیت/نصب مجدد نود را با sudo اجرا کنید یا همین پورت‌ها را در فایروال سرور باز کنید",
			joinPorts(ports)))
	}

	// Active managers own the ruleset: use them and only them.
	if _, err := e.lookPath("ufw"); err == nil {
		out, _ := e.runCmd(ctx, "ufw", "status")
		if strings.Contains(strings.ToLower(out), "status: active") {
			for _, p := range ports {
				if _, err := e.runCmd(ctx, "ufw", "allow",
					fmt.Sprintf("%d/tcp", p)); err != nil {
					return finish(fmt.Errorf(
						"بازکردن TCP %d در ufw ناموفق بود: %v؛ دستی بزنید: sudo ufw allow %d/tcp",
						p, err, p))
				}
			}
			st.Backends = append(st.Backends, "ufw")
			return finish(nil)
		}
	}
	if _, err := e.lookPath("firewall-cmd"); err == nil {
		out, _ := e.runCmd(ctx, "firewall-cmd", "--state")
		if strings.TrimSpace(out) == "running" {
			for _, p := range ports {
				spec := fmt.Sprintf("%d/tcp", p)
				// Runtime + permanent, never --reload (a reload
				// would drop other services' runtime-only rules).
				if _, err := e.runCmd(ctx, "firewall-cmd",
					"--add-port="+spec); err != nil {
					return finish(fmt.Errorf(
						"بازکردن TCP %d در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --add-port=%s && sudo firewall-cmd --permanent --add-port=%s",
						p, err, spec, spec))
				}
				if _, err := e.runCmd(ctx, "firewall-cmd",
					"--permanent", "--add-port="+spec); err != nil {
					return finish(fmt.Errorf(
						"ثبت دائمی TCP %d در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --permanent --add-port=%s",
						p, err, spec))
				}
			}
			st.Backends = append(st.Backends, "firewalld")
			return finish(nil)
		}
	}

	// No active manager: raw iptables/ip6tables when present.
	if _, err := e.lookPath("iptables"); err == nil {
		for _, tool := range []string{"iptables", "ip6tables"} {
			if _, err := e.lookPath(tool); err != nil {
				continue
			}
			for _, p := range ports {
				args := []string{"-p", "tcp", "--dport",
					fmt.Sprint(p), "-m", "comment", "--comment",
					"rmd-node-dot-doh", "-j", "ACCEPT"}
				if _, err := e.runCmd(ctx, tool,
					append([]string{"--wait", "5", "-C", "INPUT"}, args...)...); err == nil {
					continue // exact rule already there
				}
				out, err := e.runCmd(ctx, tool,
					append([]string{"--wait", "5", "-I", "INPUT", "1"}, args...)...)
				if err != nil {
					// xt_comment may be missing: retry without it.
					plain := []string{"-p", "tcp", "--dport", fmt.Sprint(p), "-j", "ACCEPT"}
					if _, err2 := e.runCmd(ctx, tool, append([]string{"--wait", "5", "-C", "INPUT"}, plain...)...); err2 == nil {
						err = nil
					} else if out2, err2 := e.runCmd(ctx, tool, append([]string{"--wait", "5", "-I", "INPUT", "1"}, plain...)...); err2 == nil {
						err = nil
					} else {
						out, err = out2, err2
					}
				}
				if err != nil {
					if tool == "ip6tables" && (strings.Contains(strings.ToLower(out), "ipv6") || strings.Contains(strings.ToLower(out), "protocol not supported") || strings.Contains(strings.ToLower(out), "address family not supported")) {
						continue
					}
					return finish(fmt.Errorf(
						"بازکردن TCP %d در iptables ناموفق بود: %v؛ دستی بزنید: sudo iptables -I INPUT 1 -p tcp --dport %d -j ACCEPT",
						p, err, p))
				}
			}
			st.Backends = append(st.Backends, tool)
		}
		return finish(nil)
	}

	// nftables-only host: add the exact rule to existing base
	// input chains; never create tables/chains or change policy.
	if _, err := e.lookPath("nft"); err == nil {
		out, err := e.runCmd(ctx, "nft", "list", "ruleset")
		if err != nil {
			return finish(fmt.Errorf(
				"خواندن قوانین nftables ناموفق بود: %v؛ پورت‌های TCP %s را در فایروال سرور باز کنید",
				err, joinPorts(ports)))
		}
		chains := nftInputChains(out)
		if len(chains) == 0 {
			// nft filters nothing inbound here; nothing to open.
			st.Backends = append(st.Backends, "nftables (no input chain)")
			return finish(nil)
		}
		for _, ch := range chains {
			for _, p := range ports {
				if nftRulePresent(out, ch, p) {
					continue
				}
				if _, err := e.runCmd(ctx, "nft", "insert", "rule",
					ch.family, ch.table, ch.chain,
					"tcp", "dport", fmt.Sprint(p),
					"accept", "comment", `"rmd-node-dot-doh"`); err != nil {
					return finish(fmt.Errorf(
						"بازکردن TCP %d در nftables ناموفق بود: %v؛ دستی بزنید: sudo nft insert rule %s %s %s tcp dport %d accept",
						p, err, ch.family, ch.table, ch.chain, p))
				}
			}
		}
		st.Backends = append(st.Backends, "nftables")
		return finish(nil)
	}

	// Inactive ufw/firewalld still record the rule for the day
	// they are enabled, but that alone does not open anything
	// now — say so honestly instead of claiming success.
	if _, err := e.lookPath("ufw"); err == nil {
		for _, p := range ports {
			_, _ = e.runCmd(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", p))
		}
		st.Backends = append(st.Backends, "ufw (inactive, rule recorded)")
		return finish(fmt.Errorf("ufw غیرفعال است و قانون فقط ثبت شد؛ ورودی TCP %s هنوز از این مسیر باز نشده است", joinPorts(ports)))
	}
	if _, err := e.lookPath("firewall-cmd"); err == nil {
		for _, p := range ports {
			_, _ = e.runCmd(ctx, "firewall-cmd", "--permanent",
				fmt.Sprintf("--add-port=%d/tcp", p))
		}
		st.Backends = append(st.Backends, "firewalld (not running, rule recorded)")
		return finish(fmt.Errorf("firewalld در حال اجرا نیست و قانون فقط ثبت شد؛ ورودی TCP %s هنوز از این مسیر باز نشده است", joinPorts(ports)))
	}

	return finish(fmt.Errorf(
		"ابزار فایروال روی این سرور پیدا نشد (ufw/firewalld/iptables/nftables نیست)؛ اگر فایروال ارائه‌دهنده فعال است ورودی TCP %s را همان‌جا باز کنید، وگرنه DoT/DoH از بیرون وصل نمی‌شود",
		joinPorts(ports)))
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

func nftRulePresent(ruleset string, ch nftChain, port int) bool {
	// Round 27: existing rules may carry counter/log or a port
	// set ({ 853, 8443 }); the exact-substring check missed them
	// and every retry inserted another duplicate rule.
	needleRe := regexp.MustCompile(fmt.Sprintf(
		`tcp dport (?:%d|\{[^}]*\b%d\b[^}]*\})[^\n]*\baccept\b`, port, port))
	inTable, inChain := false, false
	for _, line := range strings.Split(ruleset, "\n") {
		if m := nftTableRe.FindStringSubmatch(line); m != nil {
			inTable = m[1] == ch.family && m[2] == ch.table
			inChain = false
			continue
		}
		if m := nftChainRe.FindStringSubmatch(line); m != nil {
			inChain = inTable && m[1] == ch.chain
			continue
		}
		if inChain && needleRe.MatchString(line) {
			return true
		}
	}
	return false
}

// loadFirewallStatus reads the persisted outcome for heartbeat
// reporting; a missing/corrupt file reads as unknown (not ok,
// no error) so an old node never claims the firewall is open.
func (c *InstanceConfig) loadFirewallStatus() firewallStatus {
	raw, err := readStateFileBounded(c.firewallStatusPath(), 8192)
	if err != nil {
		return firewallStatus{}
	}
	var st firewallStatus
	if json.Unmarshal(raw, &st) != nil {
		return firewallStatus{}
	}
	return st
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
		retryAfter = time.Minute
	}
	if (dohOn || dotOn) &&
		(changed || time.Since(a.firewallReqAt) > retryAfter) {
		req, _ := json.Marshal(map[string]int64{
			"requested_at": time.Now().Unix()})
		if writeFileAtomic(a.cfg.firewallRequestPath(), req, 0o644) == nil {
			a.firewallReqAt = time.Now()
		}
	}
}
