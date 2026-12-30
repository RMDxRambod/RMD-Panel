package web

// Regression tests for the installer IP mode bind bug: with no domain the
// panel used to fail closed to 127.0.0.1 even when the operator explicitly
// installed with --ip, so http://<server-IP>:<port> never answered while
// the log printed 0.0.0.0. IP mode must bind the configured address;
// no domain without IP mode must stay loopback-only.

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// secondLoopback is a loopback-range address distinct from 127.0.0.1: a
// listener bound only to 127.0.0.1 refuses it, a wildcard (0.0.0.0/[::])
// listener answers it. That is the exact bind distinction IP mode needs,
// and it stays testable on hosts whose public IP is not locally routable.
const secondLoopback = "127.0.0.2"

func startIPModePanel(t *testing.T, ipMode bool) (*WebServer, int, func()) {
	t.Helper()
	ws, _, backendCleanup := setupTestWebServer(t)
	webPort := freePort(t)
	ws.settings.WebPort = webPort
	ws.settings.BindHost = "0.0.0.0"
	ws.tlsSettings = &database.TLSSettings{Domain: "", IPMode: ipMode}
	cleanup := func() {
		ws.Stop()
		backendCleanup()
	}
	return ws, webPort, cleanup
}

func TestIPModeBindsNonLoopback(t *testing.T) {
	extIP := secondLoopback
	ws, port, cleanup := startIPModePanel(t, true)
	defer cleanup()
	// freePort races other parallel tests: another listener can claim the
	// probed port before Start binds it. Retry on a fresh port instead of
	// failing the gate for a port we never owned.
	for attempt := 0; ; attempt++ {
		err := ws.Start()
		if err == nil {
			break
		}
		if attempt >= 4 {
			t.Fatalf("Start in IP mode: %v", err)
		}
		port = freePort(t)
		ws.settings.WebPort = port
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get(fmt.Sprintf("http://%s:%d/%s/ui/", extIP, port, ws.AdminPath()))
	if err != nil {
		t.Fatalf("IP-mode panel not reachable via non-loopback %s: %v", extIP, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("IP-mode dashboard via %s returned %d, want 200", extIP, resp.StatusCode)
	}
}

func TestNoDomainWithoutIPModeStaysLoopback(t *testing.T) {
	extIP := secondLoopback
	ws, port, cleanup := startIPModePanel(t, false)
	defer cleanup()
	for attempt := 0; ; attempt++ {
		err := ws.Start()
		if err == nil {
			break
		}
		if attempt >= 4 {
			t.Fatalf("Start loopback-only: %v", err)
		}
		port = freePort(t)
		ws.settings.WebPort = port
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	if resp, err := client.Get(fmt.Sprintf("http://%s:%d/%s/ui/", extIP, port, ws.AdminPath())); err == nil {
		resp.Body.Close()
		t.Errorf("no-domain panel without IP mode answered on non-loopback %s; want loopback only", extIP)
	}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/%s/ui/", port, ws.AdminPath()))
	if err != nil {
		t.Fatalf("loopback panel not reachable via 127.0.0.1: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("loopback dashboard returned %d, want 200", resp.StatusCode)
	}
}
