package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
// exact inbound rules for the configured DoT/DoH TCP ports and
// for the plain DNS path (UDP+TCP on the DNS port, the main
// DNS Changer path — it used to depend on the operator opening
// 53 by hand while only 853/8443 were automated): no flush, no
// rule deletion, no default-policy change, no other port, no
// other service. Every backend is idempotent, and a failure is
// persisted and reported to the panel instead of a false
// "ready". When another service already owns the plain DNS
// port, the plain rules are skipped and that owner is reported
// honestly instead of opening the port for the other service.
//
// Round 48: the SNI relay ports get the same treatment. The
// node binds TCP 80/443 (HTTP/HTTPS relay) on every install
// shape and 5222/5223/2099/8393 (game chat / Riot relay)
// unless --disable-extra-ports (or a per-port -1 in the
// config) switched them off, yet the firewall automation
// never opened them: DNS answered, the relayed game traffic
// was refused by the host firewall, and nothing reported
// why. The exact configured relay ports are now opened with
// the same safety rules — a port another service provably
// owns is skipped and named, never opened for that service,
// and --disable-extra-ports still opens only 53/80/443.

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
	// PlainOK/PlainError/PlainPort: the plain UDP+TCP DNS
	// path verdict, separate from the DoT/DoH one. A status
	// written before plain rules existed has PlainPort 0 and
	// reads stale (plain opening unproven), never plain-OK.
	PlainOK    bool   `json:"plain_ok"`
	PlainError string `json:"plain_error,omitempty"`
	PlainPort  int    `json:"plain_port,omitempty"`
	// RelayOK/RelayError/RelayPorts (round 48): the SNI
	// relay verdict (TCP 80/443 always, plus the enabled
	// game relay ports), separate from plain and DoT/DoH.
	// A status written before relay rules existed has no
	// RelayPorts and reads stale (relay opening unproven),
	// never relay-OK, so the helper re-runs once after the
	// upgrade and opens them.
	RelayOK    bool     `json:"relay_ok"`
	RelayError string   `json:"relay_error,omitempty"`
	RelayPorts []int    `json:"relay_ports,omitempty"`
	Rules      []string `json:"rules,omitempty"`
}

// fwRule is one exact inbound accept: protocol + port.
type fwRule struct {
	proto string // "tcp" | "udp"
	port  int
}

func (r fwRule) spec() string { return fmt.Sprintf("%d/%s", r.port, r.proto) }
func (r fwRule) label() string {
	return strings.ToUpper(r.proto) + " " + strconv.Itoa(r.port)
}

// plainDNSPort is the node's plain DNS port (default 53).
func (c *InstanceConfig) plainDNSPort() int {
	if c != nil && c.DNSPort >= 1 && c.DNSPort <= 65535 {
		return c.DNSPort
	}
	return StandardDNSPort
}

// relayPorts is the exact TCP relay port set this node
// binds (round 48): HTTP/HTTPS SNI relay always (80/443 by
// default, also under --disable-extra-ports — that shape is
// exactly 53/80/443), plus each game relay port still
// enabled in the config. TransportsDisabled
// (--disable-extra-ports) binds no game port, so none is
// opened; a game port normalised to 0 was switched off with
// -1 and is likewise never opened. DoH/DoT panel toggles do
// not affect the relay: it binds either way.
func (c *InstanceConfig) relayPorts() []int {
	httpPort, httpsPort := StandardHTTPPort, StandardHTTPSPort
	if c != nil {
		if c.HTTPPort >= 1 && c.HTTPPort <= 65535 {
			httpPort = c.HTTPPort
		}
		if c.HTTPSPort >= 1 && c.HTTPSPort <= 65535 {
			httpsPort = c.HTTPSPort
		}
	}
	ports := []int{httpPort, httpsPort}
	if c == nil || c.TransportsDisabled {
		return ports
	}
	for _, p := range []int{
		c.GameChatXMPPPort, c.GameChatTLSPort,
		c.RiotRTMPort, c.RiotPatcherPort,
		3478, 3479, 3480, 8080,
	} {
		if p >= 1 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports
}

// firewallRules is the exact rule set: plain UDP+TCP always
// (the main subscriber path, wanted even when DoH/DoT are
// switched off), the relay TCP ports (round 48), plus the
// desired DoT/DoH TCP ports.
func (c *InstanceConfig) firewallRules(transportPorts []int) []fwRule {
	plain := c.plainDNSPort()
	rules := []fwRule{{"udp", plain}, {"tcp", plain}}
	seen := map[fwRule]bool{rules[0]: true, rules[1]: true}
	for _, p := range append(c.relayPorts(), transportPorts...) {
		r := fwRule{"tcp", p}
		if !seen[r] {
			seen[r] = true
			rules = append(rules, r)
		}
	}
	return rules
}

func joinRules(rules []fwRule) string {
	parts := make([]string, len(rules))
	for i, r := range rules {
		parts[i] = r.label()
	}
	return strings.Join(parts, " و ")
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

// loadTransportsDesired reads the persisted union desired
// state. Round 56: prepare() never applied it to the
// listeners, so a transport the admin switched off bound
// again after every restart/update until the first heartbeat
// (and its firewall rule was never removed). Missing file =
// fresh-install default both on; corrupt = error, caller
// changes nothing and reports it.
func (c *InstanceConfig) loadTransportsDesired() (transportsDesired, bool, error) {
	desired := transportsDesired{DoH: true, DoT: true}
	raw, err := readStateFileBounded(c.transportsDesiredPath(), 4096)
	switch {
	case err == nil:
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var stored transportsDesired
		if err := dec.Decode(&stored); err != nil || dec.More() {
			return desired, false, fmt.Errorf("فایل وضعیت مطلوب DoH/DoT خراب است (%s)", c.transportsDesiredPath())
		}
		return stored, true, nil
	case os.IsNotExist(err):
		return desired, false, nil
	default:
		return desired, false, fmt.Errorf("خواندن فایل وضعیت مطلوب DoH/DoT ناموفق بود (%s): %v", c.transportsDesiredPath(), err)
	}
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
	// portOwner (plain-path preflight): who owns proto/port on
	// bindIP right now, when that can be proven (ss). known=
	// false means unproven; the rules are then applied as
	// before. Nil in tests = preflight skipped.
	portOwner func(ctx context.Context, proto string, port int, bindIP string) (owner string, known bool)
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

// EnsureTransportFirewall opens the exact plain-DNS
// (UDP+TCP), relay (TCP 80/443 + enabled game ports) and
// DoT/DoH TCP ports in the host firewall and
// persists the outcome for heartbeat reporting. It must run
// as root (installer / root helper). The install command
// that reaches it is unchanged.
func EnsureTransportFirewall(ctx context.Context, cfg *InstanceConfig) error {
	e := &firewallEnsurer{
		run: defaultFirewallRunner, lookPath: exec.LookPath,
		euid: os.Geteuid, now: time.Now,
	}
	e.portOwner = e.ssPortOwner
	return e.ensure(ctx, cfg)
}

// ssPortOwner proves who listens on proto/port at bindIP via
// `ss -lntup`. Only a proven foreign owner counts: ss missing
// or unparseable is known=false and never blocks the rules.
func (e *firewallEnsurer) ssPortOwner(ctx context.Context, proto string, port int, bindIP string) (string, bool) {
	if _, err := e.lookPath("ss"); err != nil {
		return "", false
	}
	out, err := e.runCmd(ctx, "ss", "-lntup")
	if err != nil {
		return "", false
	}
	return parseSSPortOwner(out, proto, port, bindIP)
}

// ourProcessNames are the node binaries that may legitimately
// own the plain DNS port.
var ourProcessNames = map[string]bool{
	"rmd-node": true, "whiteprivatedns": true,
}

var ssUsersRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

// parseSSPortOwner finds the listening owner of proto/port on
// bindIP (or a wildcard bind covering it) in `ss -lntup`
// output. A stub resolver on 127.0.0.53 does not own a public
// bindIP and is not reported; a wildcard bindIP makes every
// owner of the port relevant.
func parseSSPortOwner(out, proto string, port int, bindIP string) (string, bool) {
	wildcardBind := bindIP == "" || bindIP == "0.0.0.0" || bindIP == "::"
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.EqualFold(fields[0], proto) {
			continue
		}
		local := fields[4]
		host, portText, err := net.SplitHostPort(local)
		if err != nil || portText != strconv.Itoa(port) {
			continue
		}
		host = strings.Trim(host, "[]")
		covers := wildcardBind || host == bindIP ||
			host == "0.0.0.0" || host == "::" || host == "*"
		if !covers {
			continue
		}
		m := ssUsersRe.FindStringSubmatch(line)
		if m == nil {
			continue // owner unproven on this line
		}
		return m[1], true
	}
	return "", false
}

func (e *firewallEnsurer) ensure(ctx context.Context, cfg *InstanceConfig) error {
	// Round 29: EVERY active backend is checked and applied
	// (ufw + firewalld + iptables/ip6tables + native nft),
	// and OK means all of them succeeded. The old shape
	// stopped at the first active manager: a host running
	// ufw AND a native nft input chain with policy drop (or
	// raw iptables rules beside firewalld) reported OK while
	// one layer still refused the ports. A detection-tool
	// failure is an explicit error, never read as "inactive".
	// The rule set is the plain UDP+TCP DNS path (always),
	// the relay TCP ports (round 48) plus the desired
	// DoT/DoH TCP ports; PlainOK and RelayOK track their
	// verdicts separately so a DoT/DoH failure never reads
	// as a plain-path or relay failure and vice versa.
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	ports, portsErr := cfg.transportPorts()
	plainPort := cfg.plainDNSPort()
	relayPorts := cfg.relayPorts()
	rules := cfg.firewallRules(ports)
	st := firewallStatus{Ports: ports, PlainPort: plainPort,
		RelayPorts: relayPorts, CheckedAt: e.now().Unix()}
	for _, r := range rules {
		st.Rules = append(st.Rules, r.spec())
	}
	var warnings []string
	plainApplied := false
	relayApplied := false
	var plainErrs, relayErrs, skippedErrs []string
	finish := func(err error) error {
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		st.Warning = strings.Join(warnings, "؛ ")
		st.PlainOK = len(plainErrs) == 0 && err == nil ||
			len(plainErrs) == 0 && plainApplied
		if len(plainErrs) > 0 {
			st.PlainOK = false
			st.PlainError = strings.Join(plainErrs, "؛ ")
		}
		st.RelayOK = len(relayErrs) == 0 && err == nil ||
			len(relayErrs) == 0 && relayApplied
		if len(relayErrs) > 0 {
			st.RelayOK = false
			st.RelayError = strings.Join(relayErrs, "؛ ")
		}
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
		plainErrs = append(plainErrs, portsErr.Error())
		relayErrs = append(relayErrs, portsErr.Error())
		return finish(portsErr)
	}
	if e.euid() != 0 {
		err := fmt.Errorf(
			"بازکردن فایروال برای %s به دسترسی root نیاز دارد؛ نصب/آپدیت/نصب مجدد نود را با sudo اجرا کنید یا همین پورت‌ها را در فایروال سرور باز کنید",
			joinRules(rules))
		plainErrs = append(plainErrs, err.Error())
		relayErrs = append(relayErrs, err.Error())
		return finish(err)
	}

	// Port-owner preflight (round 48, was plain-only): if
	// another service provably owns one of our ports at our
	// bind address, opening the firewall would open it for
	// THAT service and the node listener could not bind
	// anyway. Skip only that rule, name the owner, touch
	// nothing of theirs. This is what makes opening the
	// relay ports safe on a shared host: an nginx on 443 or
	// an ejabberd on 5222 is never exposed by us, and the
	// conflict is reported instead of a false OK.
	relaySet := map[int]bool{}
	for _, p := range relayPorts {
		relaySet[p] = true
	}
	isPlain := func(r fwRule) bool { return r.port == plainPort }
	isRelay := func(r fwRule) bool {
		return r.proto == "tcp" && relaySet[r.port] && !isPlain(r)
	}
	applyRules := rules
	if e.portOwner != nil {
		applyRules = nil
		for _, r := range rules {
			owner, known := e.portOwner(ctx, r.proto, r.port, cfg.BindIP)
			if known && !ourProcessNames[owner] {
				msg := fmt.Sprintf(
					"%s دست سرویس دیگری است (%s) و نود روی آن bind نمی‌شود؛ قانون فایروال این پورت زده نشد تا پورت برای آن سرویس باز نشود؛ آن سرویس را متوقف کنید یا BindIP/پورت نود را عوض کنید",
					r.label(), owner)
				if isPlain(r) {
					plainErrs = append(plainErrs, msg)
				}
				if isRelay(r) {
					relayErrs = append(relayErrs, msg)
				}
				if !isPlain(r) && !isRelay(r) {
					// A DoT/DoH port owned by another
					// service: overall failure below via
					// the skipped-rule error list; the
					// relay verdict itself stays clean.
					skippedErrs = append(skippedErrs, msg)
				}
				continue
			}
			applyRules = append(applyRules, r)
		}
	}
	noteFailure := func(r fwRule, err error) {
		if isPlain(r) {
			plainErrs = append(plainErrs, err.Error())
		}
		if isRelay(r) {
			relayErrs = append(relayErrs, err.Error())
		}
	}
	// noteGlobalFailure: a backend detection failure proves
	// nothing about any rule, so every verdict carries it.
	noteGlobalFailure := func(err error) {
		plainErrs = append(plainErrs, err.Error())
		relayErrs = append(relayErrs, err.Error())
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
	// Round 47: an INACTIVE manager (firewalld not running)
	// blocks nothing, exactly like inactive ufw; failing to
	// record its permanent rules is a warning when another
	// backend really opened the ports, a hard error only
	// when nothing else did. An ACTIVE backend failure stays
	// hard: its chain may still drop the packet.
	firewalldInactiveProblem := ""
	if len(applyRules) > 0 {
		if _, err := e.lookPath("ufw"); err == nil {
			opened, recorded, problem := e.ensureUFW(ctx, applyRules, &st)
			if opened {
				activeOK++
			}
			if recorded {
				recordedInactive = append(recordedInactive, "ufw")
			}
			ufwProblem = problem
		}
	}

	// --- firewalld ---
	if len(applyRules) > 0 {
		if _, err := e.lookPath("firewall-cmd"); err == nil {
			out, runErr := e.runCmd(ctx, "firewall-cmd", "--state")
			switch strings.TrimSpace(out) {
			case "running":
				ok := true
				// Round 55: --add-port without --zone only
				// touches the default zone; a public
				// interface in another zone stayed closed
				// while the helper reported OK. Apply to
				// every active zone plus the default.
				zones := []string{""}
				// Round 56: a failed --get-active-zones used to
				// fall through with only the default zone and
				// still report OK while the public interface's
				// zone stayed closed.
				zout, zerr := e.runCmd(ctx, "firewall-cmd",
					"--get-active-zones")
				if zerr != nil {
					ok = false
					ferr := fmt.Errorf("خواندن زون‌های فعال firewalld ناموفق بود: %v؛ OK اعلام نمی‌شود", zerr)
					errs = append(errs, ferr)
					noteGlobalFailure(ferr)
				}
				if zerr == nil {
					for _, line := range strings.Split(zout, "\n") {
						line = strings.TrimSpace(line)
						if line == "" || strings.Contains(line, ":") {
							continue
						}
						zones = append(zones, line)
					}
				}
				for _, r := range applyRules {
					spec := r.spec()
					// Runtime + permanent, never --reload (a reload
					// would drop other services' runtime-only rules).
					var addErr error
					for _, zone := range zones {
						args := []string{"--add-port=" + spec}
						if zone != "" {
							args = []string{"--zone=" + zone, "--add-port=" + spec}
						}
						if _, err := e.runCmd(ctx, "firewall-cmd",
							args...); err != nil {
							addErr = err
						}
					}
					if addErr != nil {
						err := addErr
						ok = false
						ferr := fmt.Errorf(
							"بازکردن %s در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --add-port=%s && sudo firewall-cmd --permanent --add-port=%s",
							r.label(), err, spec, spec)
						errs = append(errs, ferr)
						noteFailure(r, ferr)
						continue
					}
					var permErr error
					for _, zone := range zones {
						args := []string{"--permanent", "--add-port=" + spec}
						if zone != "" {
							args = []string{"--permanent", "--zone=" + zone, "--add-port=" + spec}
						}
						if _, err := e.runCmd(ctx, "firewall-cmd",
							args...); err != nil {
							permErr = err
						}
					}
					if permErr != nil {
						err := permErr
						ok = false
						ferr := fmt.Errorf(
							"ثبت دائمی %s در firewalld ناموفق بود: %v؛ دستی بزنید: sudo firewall-cmd --permanent --add-port=%s",
							r.label(), err, spec)
						errs = append(errs, ferr)
						noteFailure(r, ferr)
					}
				}
				if ok {
					st.Backends = append(st.Backends, "firewalld")
					activeOK++
				}
			case "not running":
				var failures []string
				for _, r := range applyRules {
					if _, err := e.runCmd(ctx, "firewall-cmd", "--permanent",
						"--add-port="+r.spec()); err != nil {
						failures = append(failures, fmt.Sprintf(
							"ثبت قانون دائمی %s در firewalld خاموش ناموفق بود: %v",
							r.label(), err))
					}
				}
				if len(failures) > 0 {
					firewalldInactiveProblem = strings.Join(failures, "؛ ")
				} else {
					st.Backends = append(st.Backends, "firewalld (not running, rule recorded)")
					recordedInactive = append(recordedInactive, "firewalld")
				}
			default:
				ferr := fmt.Errorf("تشخیص وضعیت firewalld ناموفق بود: %v (%s)؛ در حال اجرا بودنش مشخص نیست و OK اعلام نمی‌شود", runErr, out)
				errs = append(errs, ferr)
				noteGlobalFailure(ferr)
			}
		}
	}

	// --- raw iptables / ip6tables ---
	if len(applyRules) > 0 {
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
				ferr := fmt.Errorf(
					"خواندن زنجیره INPUT در %s ناموفق بود: %v (%s)؛ ترتیب قوانین مشخص نیست و OK اعلام نمی‌شود؛ دستی بررسی کنید: sudo %s -S INPUT",
					tool, listErr, truncateFirewallOut(listing), tool)
				errs = append(errs, ferr)
				noteGlobalFailure(ferr)
				continue
			}
			ok := true
			for _, r := range applyRules {
				if iptablesRuleOpen(listing, r) {
					continue // unrestricted ACCEPT ahead of blockers
				}
				args := []string{"-p", r.proto, "--dport",
					fmt.Sprint(r.port), "-m", "comment", "--comment",
					"rmd-node-dns", "-j", "ACCEPT"}
				out, err := e.runCmd(ctx, tool,
					append([]string{"--wait", "5", "-I", "INPUT", "1"}, args...)...)
				if err != nil {
					// xt_comment may be missing: retry without it,
					// still at the chain head (position is the fix).
					plain := []string{"-p", r.proto, "--dport", fmt.Sprint(r.port), "-j", "ACCEPT"}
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
					ferr := fmt.Errorf(
						"بازکردن %s در %s ناموفق بود: %v (%s)؛ دستی بزنید: sudo %s -I INPUT 1 -p %s --dport %d -j ACCEPT",
						r.label(), tool, err, truncateFirewallOut(out), tool, r.proto, r.port)
					errs = append(errs, ferr)
					noteFailure(r, ferr)
				}
			}
			if ok {
				st.Backends = append(st.Backends, tool)
				activeOK++
			}
		}
	}

	// --- native nftables ---
	if len(applyRules) > 0 {
		if _, err := e.lookPath("nft"); err == nil {
			out, err := e.runCmd(ctx, "nft", "list", "ruleset")
			if err != nil {
				ferr := fmt.Errorf(
					"خواندن قوانین nftables ناموفق بود: %v؛ %s را در فایروال سرور باز کنید",
					err, joinRules(applyRules))
				errs = append(errs, ferr)
				noteGlobalFailure(ferr)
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
						for _, r := range applyRules {
							if nftRulePresentProto(out, ch, r.proto, r.port) {
								continue
							}
							if _, err := e.runCmd(ctx, "nft", "insert", "rule",
								ch.family, ch.table, ch.chain,
								r.proto, "dport", fmt.Sprint(r.port),
								"accept", "comment", `"rmd-node-dns"`); err != nil {
								ok = false
								ferr := fmt.Errorf(
									"بازکردن %s در nftables ناموفق بود: %v؛ دستی بزنید: sudo nft insert rule %s %s %s %s dport %d accept",
									r.label(), err, ch.family, ch.table, ch.chain, r.proto, r.port)
								errs = append(errs, ferr)
								noteFailure(r, ferr)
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
	}

	if firewalldInactiveProblem != "" {
		if activeOK > 0 && len(errs) == 0 {
			warnings = append(warnings, firewalldInactiveProblem+
				"؛ بااین‌حال firewalld خاموش است و چیزی را نمی‌بندد و بک‌اند دیگری پورت‌ها را باز کرده، پس وضعیت OK است و این فقط هشدار است")
		} else {
			ferr := fmt.Errorf("%s", firewalldInactiveProblem)
			errs = append(errs, ferr)
			plainErrs = append(plainErrs, firewalldInactiveProblem)
			relayErrs = append(relayErrs, firewalldInactiveProblem)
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
			plainErrs = append(plainErrs, ufwProblem)
			relayErrs = append(relayErrs, ufwProblem)
		}
	}
	// The plain/relay rules really landed when at least one
	// backend opened everything asked of it and no failure
	// for that verdict was recorded; a transport-only
	// failure then keeps PlainOK/RelayOK.
	plainApplied = activeOK > 0 && len(plainErrs) == 0 &&
		len(applyRules) > 0
	relayApplied = activeOK > 0 && len(relayErrs) == 0 &&
		len(applyRules) > 0
	if len(errs) > 0 {
		return finish(errors.Join(errs...))
	}
	if len(plainErrs)+len(relayErrs)+len(skippedErrs) > 0 {
		// Owner preflight refused some rule (foreign owner)
		// while the rest applied cleanly: overall not OK,
		// with the clean verdicts still reading OK.
		all := append(append(append([]string{},
			plainErrs...), relayErrs...), skippedErrs...)
		return finish(fmt.Errorf("%s", strings.Join(all, "؛ ")))
	}
	if activeOK == 0 {
		if len(recordedInactive) > 0 {
			err := fmt.Errorf("%s غیرفعال است و قانون فقط ثبت شد؛ ورودی %s هنوز از این مسیر باز نشده است؛ اگر فایروال ارائه‌دهنده فعال است همین پورت‌ها را همان‌جا باز کنید",
				strings.Join(recordedInactive, " و "), joinRules(applyRules))
			plainErrs = append(plainErrs, err.Error())
			relayErrs = append(relayErrs, err.Error())
			return finish(err)
		}
		err := fmt.Errorf(
			"ابزار فایروال روی این سرور پیدا نشد (ufw/firewalld/iptables/nftables نیست)؛ اگر فایروال ارائه‌دهنده فعال است ورودی %s را همان‌جا باز کنید، وگرنه DNS ساده و relay و DoT/DoH از بیرون وصل نمی‌شود",
			joinRules(applyRules))
		plainErrs = append(plainErrs, err.Error())
		relayErrs = append(relayErrs, err.Error())
		return finish(err)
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
	return nftRulePresentProto(ruleset, ch, "tcp", port)
}

// nftRulePresentProto is nftRulePresent for one protocol:
// a "udp dport 53 accept" never opens TCP 53 and a
// "tcp dport 53 drop" never blocks UDP 53.
func nftRulePresentProto(ruleset string, ch nftChain, proto string, port int) bool {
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
		if nftRuleMatchesProtoPort(rule, proto, port) &&
			nftRuleVerdict(rule) == "accept" &&
			nftAcceptUnrestrictedProto(rule, proto, port) {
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
		if nftRuleBlocksProtoPort(rule, proto, port, policyDrop) {
			return false
		}
	}
	return false
}

// nftRuleBlocksProtoPort reports whether one nft rule,
// sitting ahead of an accept for proto/port, can keep it
// closed.
func nftRuleBlocksProtoPort(rule, proto string, port int, policyDrop bool) bool {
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
	if nftRuleMatchesProtoPort(rule, proto, port) {
		return true
	}
	// Generic blocker: no dport selector at all. A selector
	// for other ports or the other protocol (including
	// `tcp dport != 853 drop` and `udp dport 853 drop` for a
	// TCP rule) does not block this one.
	return !strings.Contains(bare, "dport")
}

// nftRuleMatchesProtoPort: the rule selects proto dport ==
// port (single, set member, or range containing it).
// Round 57: a negated selector (tcp dport != 22 drop)
// selects every port except 22; the regex used to miss
// "!=" entirely and the generic-blocker fallback skipped
// any rule containing "dport", so that drop ahead of our
// accept read as no blocker and 8443 stayed closed with
// firewall OK. A negated accept still never counts as
// present: nftAcceptUnrestrictedProto requires the exact
// positive form.
func nftRuleMatchesProtoPort(rule, proto string, port int) bool {
	if m := nftDportRe(proto).FindStringSubmatch(rule); m != nil {
		return nftPortSpecContains(m[1], port)
	}
	if m := nftNegDportRe(proto).FindStringSubmatch(rule); m != nil {
		return !nftPortSpecContains(m[1], port)
	}
	return false
}

var (
	nftTCPDportRe    = regexp.MustCompile(`\btcp dport (\{[^}]*\}|\d+(?:-\d+)?)(?:\s|$)`)
	nftUDPDportRe    = regexp.MustCompile(`\budp dport (\{[^}]*\}|\d+(?:-\d+)?)(?:\s|$)`)
	nftTCPnegDportRe = regexp.MustCompile(`\btcp dport != (\{[^}]*\}|\d+(?:-\d+)?)(?:\s|$)`)
	nftUDPnegDportRe = regexp.MustCompile(`\budp dport != (\{[^}]*\}|\d+(?:-\d+)?)(?:\s|$)`)
)

func nftDportRe(proto string) *regexp.Regexp {
	if proto == "udp" {
		return nftUDPDportRe
	}
	return nftTCPDportRe
}

func nftNegDportRe(proto string) *regexp.Regexp {
	if proto == "udp" {
		return nftUDPnegDportRe
	}
	return nftTCPnegDportRe
}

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

// nftAcceptUnrestrictedProto: after removing
// counter/log/comment decorations, the rule is exactly
// "<proto> dport <spec> accept". Any other match expression
// (saddr, iifname, ct state, ...) restricts it.
func nftAcceptUnrestrictedProto(rule, proto string, port int) bool {
	rule = nftCommentRe.ReplaceAllString(rule, "")
	rule = nftLogRe.ReplaceAllString(rule, "")
	rule = strings.ReplaceAll(rule, "counter", "")
	rule = strings.Join(strings.Fields(rule), " ")
	m := regexp.MustCompile(`^` + proto + ` dport (\{[^}]*\}|\d+(?:-\d+)?) accept$`).FindStringSubmatch(rule)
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
		st.PlainOK = false
		st.RelayOK = false
		st.Stale = true
		st.Error = reason
		if st.PlainError == "" {
			st.PlainError = reason
		}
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
	// A pre-plain-path status (PlainPort 0 / PlainOK false)
	// proves nothing about UDP+TCP on the DNS port: stale
	// until the helper re-runs and covers the plain rules.
	if st.PlainPort != c.plainDNSPort() || !st.PlainOK {
		st.PlainOK = false
		return stale(fmt.Sprintf("وضعیت فایروال کهنه است: آخرین OK بازبودن DNS ساده (UDP و TCP %d) را ثابت نمی‌کند و OK اعلام نمی‌شود؛ helper ریشه باید دوباره اجرا شود / firewall status is stale: the last OK does not prove plain DNS (UDP+TCP %d) is open and is not reported OK; the root helper must run again", c.plainDNSPort(), c.plainDNSPort()))
	}
	// A pre-relay status (round 48: no RelayPorts, or a
	// relay port enabled since) proves nothing about the
	// relay ports customers' game traffic needs: stale
	// until the helper re-runs and covers them.
	relayCovered := map[int]bool{}
	for _, port := range st.RelayPorts {
		relayCovered[port] = true
	}
	for _, port := range c.relayPorts() {
		if !st.RelayOK || !relayCovered[port] {
			return stale(fmt.Sprintf("وضعیت فایروال کهنه است: آخرین OK بازبودن پورت‌های relay (TCP %s) را ثابت نمی‌کند و OK اعلام نمی‌شود؛ helper ریشه باید دوباره اجرا شود / firewall status is stale: the last OK does not prove the relay ports (TCP %s) are open and is not reported OK; the root helper must run again", joinPorts(c.relayPorts()), joinPorts(c.relayPorts())))
		}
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
// (round 42). The plain DNS path is always wanted, so this
// is unconditional; it never changes the desired state
// itself and ensure() still refuses to open a transport
// port an admin switched off (a corrupt desired file
// changes nothing). The daemon itself is unprivileged and
// never touches firewall tools.
func (a *Agent) requestFirewallHelper() bool {
	if a == nil || a.cfg == nil {
		return false
	}
	// The plain UDP+TCP DNS path is always wanted, even with
	// DoH/DoT switched off or --disable-extra-ports, so the
	// helper is always requested. It cannot open a transport
	// port an admin switched off: ensure() reads the desired
	// state itself and a corrupt desired file changes
	// nothing at all.
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		// Round 57: name the cause instead of a bare false
		// retried silently on every heartbeat.
		a.transportsErr = "ساخت پوشهٔ دادهٔ نود برای درخواست helper فایروال ناموفق بود: " + err.Error()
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
		// Round 57: same silent-swallow as the write error
		// below, one step earlier -- a DataDir that cannot
		// be created (deleted, a file in the way, no
		// permission) meant the desired state never landed,
		// the helper was never asked to open 8443, and no
		// error reached the heartbeat. Surface it and do
		// not mark the state known, so the next heartbeat
		// retries.
		a.transportsErr = "ساخت پوشهٔ دادهٔ نود برای ثبت وضعیت DoH/DoT ناموفق بود: " + err.Error()
		return
	}
	if err := writeFileAtomic(a.cfg.transportsDesiredPath(), raw, 0o644); err != nil {
		// Round 56: a swallowed write error left the root
		// helper reading a stale desired file (e.g. doh=false
		// keeping 8443 closed) while loadFirewallStatus judged
		// OK against that same stale file. Surface it and do
		// not mark the state known, so the next heartbeat
		// retries the write instead of trusting it.
		a.transportsErr = "ثبت وضعیت مطلوب DoH/DoT ناموفق بود: " + err.Error()
		return
	}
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
	if changed || time.Since(a.firewallReqAt) > retryAfter {
		if a.requestFirewallHelper() {
			a.firewallReqAt = time.Now()
		}
	}
}
