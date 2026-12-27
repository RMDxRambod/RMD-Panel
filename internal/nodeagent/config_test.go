package nodeagent

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeInstanceConfig(t *testing.T, fields map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	return freeTCPPorts(t, 1)[0]
}

// freeTCPPorts holds every listener open at once so the kernel cannot
// hand the same ephemeral port twice (round 25 flake).
func freeTCPPorts(t *testing.T, n int) []int {
	t.Helper()
	var held []net.Listener
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range held {
		_ = ln.Close()
	}
	return ports
}

// labConfig is a loopback instance on ephemeral ports, explicitly marked
// non-standard the way a test/lab setup must be.
func labConfig(t *testing.T, extra map[string]any) *InstanceConfig {
	t.Helper()
	ports := freeTCPPorts(t, 3)
	dnsPort, httpPort, httpsPort := ports[0], ports[1], ports[2]
	fields := map[string]any{
		"mode":                    "gateway",
		"bind_ip":                 "127.0.0.1",
		"dns_port":                dnsPort,
		"http_port":               httpPort,
		"https_port":              httpsPort,
		"game_chat_tls_port":      -1,
		"game_chat_xmpp_port":     -1,
		"riot_rtm_port":           -1,
		"riot_patcher_port":       -1,
		"allow_nonstandard_ports": true,
		"upstreams":               []string{"127.0.0.1:9"},
		"heartbeat_interval_sec":  5,
	}
	for k, v := range extra {
		fields[k] = v
	}
	cfg, err := LoadInstanceConfig(writeInstanceConfig(t, fields))
	if err != nil {
		t.Fatalf("load lab config: %v", err)
	}
	return cfg
}

func TestInstanceConfigDefaultsStandardPorts(t *testing.T) {
	cfg, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeDedicated || cfg.DNSPort != 53 || cfg.HTTPPort != 80 || cfg.HTTPSPort != 443 {
		t.Fatalf("defaults = mode %s ports %d/%d/%d, want dedicated 53/80/443", cfg.Mode, cfg.DNSPort, cfg.HTTPPort, cfg.HTTPSPort)
	}
	if cfg.PublicIP != "203.0.113.10" {
		t.Fatalf("public_ip default = %q", cfg.PublicIP)
	}
	if !strings.HasSuffix(cfg.DataDir, filepath.Join("data")) || !strings.HasSuffix(cfg.LogFile, "node.log") {
		t.Fatalf("data/log defaults = %q %q", cfg.DataDir, cfg.LogFile)
	}
	for _, spec := range cfg.BindSpecs() {
		if !strings.HasPrefix(spec.Addr, "203.0.113.10:") {
			t.Fatalf("bind spec %v is not on the configured IP only", spec)
		}
	}
}

func TestInstanceConfigRejectsWildcardAndRandomPorts(t *testing.T) {
	if _, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{"bind_ip": "0.0.0.0"})); err == nil ||
		!strings.Contains(err.Error(), "specific") {
		t.Fatalf("wildcard bind_ip error = %v", err)
	}
	// A random DNS port must not be silently accepted: routers/consoles
	// cannot use it.
	if _, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10", "dns_port": 5353,
	})); err == nil || !strings.Contains(err.Error(), "standard") {
		t.Fatalf("random dns port error = %v", err)
	}
	if _, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10", "central_url": "https://example.invalid",
	})); err == nil {
		t.Fatal("unknown field (central_url) accepted; endpoint must not be configurable")
	}
	if _, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10", "game_chat_tls_port": 443,
	})); err == nil || !strings.Contains(err.Error(), "both claim") {
		t.Fatalf("duplicate TCP port error = %v", err)
	}
}

func TestPreflightBindConflictAndSeparateIP(t *testing.T) {
	cfg := labConfig(t, nil)
	if err := cfg.PreflightBinds(); err != nil {
		t.Fatalf("preflight on free ports: %v", err)
	}
	// Occupy the HTTPS port on the same IP: clear conflict error.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.HTTPSPort))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	err = cfg.PreflightBinds()
	if err == nil || !strings.Contains(err.Error(), "bind conflict") {
		t.Fatalf("preflight conflict error = %v", err)
	}
	// The same port on a different IP is a different instance's socket.
	other := labConfig(t, map[string]any{
		"bind_ip":    "127.0.0.2",
		"dns_port":   cfg.DNSPort,
		"http_port":  cfg.HTTPPort,
		"https_port": cfg.HTTPSPort,
	})
	if err := other.PreflightBinds(); err != nil {
		t.Fatalf("preflight on separate IP same ports: %v", err)
	}
}
