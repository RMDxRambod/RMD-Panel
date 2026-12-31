package main

import (
	"strings"
	"sync"

	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/proxy"
	"whiteprivatedns/internal/database"
)

// defaultNodeEngine drives the panel's built-in node: the SNI relay
// (80/443 + game ports) and the DNS server (53 + DoT 853/DoH 8443)
// as one switch. Start binds the relay strictly first — a busy
// 80/443 fails with nothing left bound — then plain DNS; if DNS
// fails the relay is rolled back so the node is never half-up.
// Stop closes every listener, freeing the ports for a separate node
// while the web panel keeps serving.
type defaultNodeEngine struct {
	mu       sync.Mutex
	sni      *proxy.Server
	dns      *dns.Server
	// handler is the single-tenant DNS handler (round 75):
	// it must learn the relay's REAL bound ports after every
	// start/stop, like a node tenant does -- the standard
	// set (3478-3480/8080 included) read as relayable even
	// when those optional ports never bound, steering SRV
	// targets to the node IP on ports nobody listens on.
	handler  *dns.Handler
	settings *database.ServerSettings
}

// syncRelayPorts installs the relay's actually-bound port
// set on the DNS handler (empty when stopped: nothing bound
// means nothing relayable).
func (e *defaultNodeEngine) syncRelayPorts() {
	if e.handler != nil && e.sni != nil {
		e.handler.SetRelayPorts(e.sni.BoundPorts())
	}
}

// syncSecondary records the internal second-listener verdict:
// whether plain DNS really serves on the legacy second address
// — via its own listener, or via the wildcard primary listener
// when bind_host is wildcard. It is never advertised/delivered
// as a Secondary.
func (e *defaultNodeEngine) syncSecondary() {
	if e.settings == nil {
		return
	}
	sec := e.settings.GetSecondaryPublicIP()
	serving := false
	if sec != "" && e.dns != nil && e.dns.Running() {
		bind := strings.TrimSpace(e.settings.Snapshot().BindHost)
		if bind == "" || bind == "0.0.0.0" || bind == "::" {
			serving = true
		} else {
			serving = e.dns.ExtraBindServing(sec)
		}
	}
	e.settings.SetSecondaryServing(serving)
}

func (e *defaultNodeEngine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.RunningLocked() {
		e.syncRelayPorts()
		e.syncSecondary()
		return nil
	}
	e.sni.SetEnabled(true)
	if !e.sni.Running() {
		if err := e.sni.StartStrict(); err != nil {
			return err
		}
	}
	if !e.dns.Running() {
		if err := e.dns.Start(); err != nil {
			e.sni.Stop()
			e.sni.SetEnabled(false)
			e.syncRelayPorts()
			e.syncSecondary()
			return err
		}
	}
	e.syncRelayPorts()
	e.syncSecondary()
	return nil
}

func (e *defaultNodeEngine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dns.Stop()
	e.sni.Stop()
	e.sni.SetEnabled(false)
	e.syncRelayPorts()
	e.syncSecondary()
}

func (e *defaultNodeEngine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.RunningLocked()
}

func (e *defaultNodeEngine) RunningLocked() bool {
	return e.dns != nil && e.dns.Running() && e.sni != nil && e.sni.Running()
}
