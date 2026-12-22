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
//
// The run form is the long-lived node process (one per instance: own
// config, data dir, log and bind IP; gateway mode hosts several logical
// tenants in that one process). check validates the config and proves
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
		case "run", "check", "status", "apply-staged-update", "help", "-h", "--help":
			sub = strings.ToLower(args[0])
			args = args[1:]
		}
	}
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprintln(stdout, "Usage:")
		fmt.Fprintln(stdout, "  whiteprivatedns node -config <node.json> [-join-code-file <file>]   run one node instance")
		fmt.Fprintln(stdout, "  whiteprivatedns node check  -config <node.json>                     validate config + bind preflight")
		fmt.Fprintln(stdout, "  whiteprivatedns node status -config <node.json>                     print the node's status file")
		fmt.Fprintln(stdout, "  whiteprivatedns node apply-staged-update -config <node.json> -unit <rmd-node-x.service>   apply a staged update (systemd oneshot)")
		fmt.Fprintln(stdout, "Management is outbound only (join + heartbeat); inbound is DNS 53, HTTP 80, HTTPS/SNI 443 on bind_ip.")
		return 0
	}

	fs := flag.NewFlagSet("node "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to this instance's node config JSON (required)")
	joinCodeFlag := fs.String("join-code", "", "one-time join code (visible in the process list; prefer -join-code-file or "+EnvJoinCode+")")
	joinCodeFile := fs.String("join-code-file", "", "file containing the one-time join code")
	unitFlag := fs.String("unit", "", "this instance's systemd unit (apply-staged-update)")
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
	case "status":
		st, err := LoadStatus(cfg)
		if err != nil {
			fmt.Fprintln(stderr, "node status:", err)
			return 1
		}
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(stdout, string(data))
		return 0
	}

	joinCode := ""
	switch {
	case *joinCodeFile != "":
		raw, err := os.ReadFile(*joinCodeFile)
		if err != nil {
			fmt.Fprintln(stderr, "node: read join code file:", err)
			return 1
		}
		joinCode = strings.TrimSpace(string(raw))
	case os.Getenv(EnvJoinCode) != "":
		joinCode = strings.TrimSpace(os.Getenv(EnvJoinCode))
	case *joinCodeFlag != "":
		fmt.Fprintln(stderr, "node: warning: -join-code is visible in the process list; prefer -join-code-file or "+EnvJoinCode)
		joinCode = strings.TrimSpace(*joinCodeFlag)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	agent := NewAgent(cfg)
	if err := agent.Run(ctx, joinCode); err != nil {
		fmt.Fprintln(stderr, "node:", err)
		return 1
	}
	return 0
}
