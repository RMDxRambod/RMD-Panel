package nodeagent

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// EnvJoinCode carries the one-time join code without putting it in the
// process list. -join-code-file is the other supported channel; the
// -join-code flag exists for convenience and warns about visibility.
const EnvJoinCode = "WPDNS_NODE_JOIN_CODE"

// RunCLI is the `whiteprivatedns node ...` entry point:
//
//	whiteprivatedns node -config /path/node.json [-join-code-file f]
//	whiteprivatedns node check  -config /path/node.json
//	whiteprivatedns node status -config /path/node.json
//	whiteprivatedns node usage  -config /path/node.json [-tenant <name>]
//
// The run form is the long-lived node process (one per instance: own
// config, data dir, log and bind IP; gateway mode hosts several logical
// tenants in that one process, and a panels array hosts several
// independent panel connections — one per customer — behind the same
// shared ports, each joining only its own panel with its own
// join_code_file). check validates the config and proves
// the standard ports can bind on the configured IP, then exits. status
// prints the status file the running node maintains.
func RunCLI(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	sub := "run"
	if len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "run", "check", "status", "usage", "apply-staged-update", "apply-reinstall-request", "rotate-credential", "ensure-firewall", "help", "-h", "--help":
			sub = strings.ToLower(args[0])
			args = args[1:]
		}
	}
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprintln(stdout, "Usage:")
		fmt.Fprintln(stdout, "  whiteprivatedns node -config <node.json> [-join-code-file <file>]   run one node instance")
		fmt.Fprintln(stdout, "  whiteprivatedns node check  -config <node.json>                     validate config + bind preflight")
		fmt.Fprintln(stdout, "  whiteprivatedns node status -config <node.json>                     print the node's status file")
		fmt.Fprintln(stdout, "  whiteprivatedns node usage  -config <node.json> [-tenant <name>]    per-node usage (today/month/total), no subscriber data")
		fmt.Fprintln(stdout, "  whiteprivatedns node apply-staged-update -config <node.json> -unit <rmd-node-x.service>   apply a staged update (systemd oneshot)")
		fmt.Fprintln(stdout, "  whiteprivatedns node apply-reinstall-request -config <node.json> -unit <rmd-node-x.service>   run a panel-requested reinstall (root helper oneshot)")
		fmt.Fprintln(stdout, "  whiteprivatedns node ensure-firewall -config <node.json>   open inbound plain DNS, relay (80/443 + game) and DoT/DoH ports in the host firewall (root; installer/update helper)")
		fmt.Fprintln(stdout, "  whiteprivatedns node rotate-credential -config <node.json> [-panel <name>]   reinstall --new-token: fresh credential per approved panel connection (or only -panel), same identity (service must be stopped; restart it after)")
		fmt.Fprintln(stdout, "Management is outbound only (join + heartbeat); inbound is DNS 53, HTTP 80, HTTPS/SNI 443 on bind_ip.")
		return 0
	}

	fs := flag.NewFlagSet("node "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to this instance's node config JSON (required)")
	joinCodeFlag := fs.String("join-code", "", "one-time join code (visible in the process list; prefer -join-code-file or "+EnvJoinCode+")")
	joinCodeFile := fs.String("join-code-file", "", "file containing the one-time join code")
	unitFlag := fs.String("unit", "", "this instance's systemd unit (apply-staged-update)")
	tenantFlag := fs.String("tenant", "", "only this logical node (usage; tenant_id or display name)")
	panelFlag := fs.String("panel", "", "only this panel connection (rotate-credential)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "node: -config is required (each instance has its own config file)")
		return 2
	}
	cfg, err := LoadInstanceConfig(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "node:", err)
		return 1
	}

	switch sub {
	case "check":
		if err := cfg.PreflightBinds(); err != nil {
			fmt.Fprintln(stderr, "node check:", err)
			return 1
		}
		fmt.Fprintf(stdout, "node config OK: mode=%s bind_ip=%s public_ip=%s domain=%q dns=%d http=%d https=%d data_dir=%s log_file=%s\n",
			cfg.Mode, cfg.BindIP, cfg.PublicIP, cfg.Domain, cfg.DNSPort, cfg.HTTPPort, cfg.HTTPSPort, cfg.DataDir, cfg.LogFile)
		if cfg.TLSCertError != "" {
			// Round 31: check passes (plain DNS + repair paths
			// work) but the deferred transports are named.
			fmt.Fprintf(stdout, "  warning: %s\n", cfg.TLSCertError)
		}
		for _, panel := range cfg.Panels {
			fmt.Fprintf(stdout, "  panel %s: panel_url=%s data_dir=%s join_code_file=%s\n",
				panel.Name, panel.PanelURL, panel.DataDir, panel.JoinCodeFile)
		}
		return 0
	case "apply-staged-update":
		if *unitFlag == "" {
			fmt.Fprintln(stderr, "node apply-staged-update: -unit is required")
			return 2
		}
		if err := ApplyStagedUpdate(cfg, *unitFlag); err != nil {
			fmt.Fprintln(stderr, "node apply-staged-update:", err)
			return 1
		}
		fmt.Fprintln(stdout, "staged update applied or none staged")
		return 0
	case "apply-reinstall-request":
		if *unitFlag == "" {
			fmt.Fprintln(stderr, "node apply-reinstall-request: -unit is required")
			return 2
		}
		if err := ApplyReinstallRequest(cfg, *unitFlag); err != nil {
			fmt.Fprintln(stderr, "node apply-reinstall-request:", err)
			return 1
		}
		fmt.Fprintln(stdout, "panel reinstall request applied or none pending")
		return 0
	case "ensure-firewall":
		if err := EnsureTransportFirewall(context.Background(), cfg); err != nil {
			fmt.Fprintln(stderr, "node ensure-firewall:", err)
			return 1
		}
		fmt.Fprintln(stdout, "node firewall ports ensured")
		return 0
	case "rotate-credential":
		return RotateCredentialsCLI(cfg, stdout, stderr, *panelFlag)
	case "status":
		st, err := LoadStatus(cfg)
		if err != nil {
			fmt.Fprintln(stderr, "node status:", err)
			return 1
		}
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(stdout, string(data))
		return 0
	case "usage":
		st, err := LoadStatus(cfg)
		if err != nil {
			fmt.Fprintln(stderr, "مصرف نودها:", err)
			return 1
		}
		if err := printUsageReport(stdout, cfg, st, *tenantFlag, time.Now()); err != nil {
			fmt.Fprintln(stderr, "مصرف نودها:", err)
			return 1
		}
		return 0
	}

	joinCode := ""
	legacyJoinCodeFile := ""
	switch {
	case cfg.MultiPanel():
		// A single CLI/env join code must never be spent on one of
		// several customers' panels: each connection reads only its
		// own join_code_file from the panels array.
		if *joinCodeFile != "" || os.Getenv(EnvJoinCode) != "" || *joinCodeFlag != "" {
			fmt.Fprintln(stderr, "node: warning: multi-panel config: ignoring -join-code/-join-code-file/"+EnvJoinCode+"; each panel connection uses only its own join_code_file")
		}
	case *joinCodeFile != "":
		raw, err := readStateFileBounded(*joinCodeFile, 4096)
		if err != nil {
			fmt.Fprintln(stderr, "node: read join code file:", err)
			return 1
		}
		joinCode = strings.TrimSpace(string(raw))
		legacyJoinCodeFile = *joinCodeFile
	case os.Getenv(EnvJoinCode) != "":
		joinCode = strings.TrimSpace(os.Getenv(EnvJoinCode))
	case *joinCodeFlag != "":
		fmt.Fprintln(stderr, "node: warning: -join-code is visible in the process list; prefer -join-code-file or "+EnvJoinCode)
		joinCode = strings.TrimSpace(*joinCodeFlag)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	agent := NewAgent(cfg)
	agent.legacyJoinCodeFile = legacyJoinCodeFile
	if err := agent.Run(ctx, joinCode); err != nil {
		fmt.Fprintln(stderr, "node:", err)
		return 1
	}
	return 0
}

// printUsageReport is the node seller's terminal report on their own
// server: for every logical node only its name, online/offline and
// relayed usage today / this month / total. Subscriber addresses, names
// and subscription links are never printed here — the status file it
// reads does not carry them either.
func printUsageReport(stdout io.Writer, cfg *InstanceConfig, st *Status, only string, now time.Time) error {
	// A status file left behind by a stopped process must not claim the
	// node is online: require a fresh heartbeat-era update.
	freshFor := 3*cfg.HeartbeatInterval() + 30*time.Second
	fresh := st.UpdatedAt > 0 && now.Unix()-st.UpdatedAt <= int64(freshFor.Seconds())
	gatewayOnline := st.Serving && fresh

	type row struct {
		name   string
		online bool
		usage  usageSnapshot
	}
	var rows []row
	for _, t := range st.Tenants {
		if only != "" && only != t.TenantID && only != t.Name {
			continue
		}
		name := t.Name
		if name == "" {
			name = t.TenantID
		}
		rows = append(rows, row{
			name:   name,
			online: gatewayOnline && t.Online,
			usage: usageSnapshot{
				Today: t.UsageTodayBytes,
				Month: t.UsageMonthBytes,
				Total: t.UsageTotalBytes,
			},
		})
	}
	if only != "" && len(rows) == 0 {
		return fmt.Errorf("نودی با نام «%s» روی این سرور پیدا نشد", only)
	}
	if len(rows) == 0 {
		name := st.Name
		if name == "" {
			name = cfg.Name
		}
		rows = append(rows, row{name: name, online: gatewayOnline})
	}

	fmt.Fprintln(stdout, "مصرف نودها روی این سرور:")
	for _, r := range rows {
		state := "آفلاین"
		if r.online {
			state = "آنلاین"
		}
		fmt.Fprintf(stdout, "نام نود: %s\n", r.name)
		fmt.Fprintf(stdout, "  وضعیت: %s\n", state)
		fmt.Fprintf(stdout, "  مصرف امروز: %s\n", formatUsageBytes(r.usage.Today))
		fmt.Fprintf(stdout, "  مصرف این ماه: %s\n", formatUsageBytes(r.usage.Month))
		fmt.Fprintf(stdout, "  مصرف کل: %s\n", formatUsageBytes(r.usage.Total))
	}
	return nil
}

func formatUsageBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d بایت", n)
	}
	units := []string{"کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"}
	value := float64(n)
	unitName := ""
	for _, u := range units {
		value /= unit
		unitName = u
		if value < unit {
			break
		}
	}
	text := fmt.Sprintf("%.2f", value)
	text = strings.TrimRight(strings.TrimRight(text, "0"), ".")
	return text + " " + unitName
}
