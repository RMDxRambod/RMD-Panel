package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Plain DNS (UDP/TCP 53) path verdict + diagnosis.
//
// The main subscriber path is plain DNS in DNS Changer, but
// readiness used to prove only DoH/DoT from outside and the
// node firewall helper opened only 853/8443. This file is
// the panel half of the fix: the node's structured plain
// report (listener state, plain firewall outcome, unsampled
// last-query/last-REFUSED activity) is stored from heartbeat,
// the panel probes UDP+TCP 53 itself against the gateway's
// proven IP (a REFUSED answer proves the listener, since the
// panel IP is not a registered subscriber; a failed control
// leg makes the verdict inconclusive, never definite), and
// every surface says plainly whether the plain path is
// verified from outside or not. No surface may call the
// plain path ready on DoH/DoT evidence alone.

// plainDNSReport is the stored node report (heartbeat
// transports.plain_dns), sanitized in node_master.go.
type plainDNSReport struct {
	UDPListening        bool   `json:"udp_listening"`
	TCPListening        bool   `json:"tcp_listening"`
	Port                int    `json:"port"`
	BindAddress         string `json:"bind_address,omitempty"`
	BindError           string `json:"bind_error,omitempty"`
	FirewallOK          bool   `json:"firewall_ok"`
	FirewallError       string `json:"firewall_error,omitempty"`
	Scope               string `json:"scope,omitempty"`
	LastQueryAt         int64  `json:"last_query_at,omitempty"`
	LastQueryIP         string `json:"last_query_ip,omitempty"`
	LastQueryProtocol   string `json:"last_query_protocol,omitempty"`
	RefusedCount        uint64 `json:"refused_count,omitempty"`
	LastRefusedAt       int64  `json:"last_refused_at,omitempty"`
	LastRefusedIP       string `json:"last_refused_ip,omitempty"`
	LastRefusedProtocol string `json:"last_refused_protocol,omitempty"`
	ReceivedAt          int64  `json:"received_at,omitempty"`
}

// plainProbeStored is the panel's external plain-DNS probe
// verdict with round-29-style hysteresis: a definite network
// failure keeps a previously verified verdict through two
// rounds and drops it on the third; inconclusive preserves
// the streak; success resets it.
type plainProbeStored struct {
	coredns.PlainDNSProbe
	IP         string `json:"ip,omitempty"`
	FailStreak int    `json:"fail_streak,omitempty"`
}

func gatewayPlainReport(g *database.Gateway) (plainDNSReport, bool) {
	if g == nil || g.PlainDNSJSON == "" {
		return plainDNSReport{}, false
	}
	var rep plainDNSReport
	if json.Unmarshal([]byte(g.PlainDNSJSON), &rep) != nil {
		return plainDNSReport{}, false
	}
	return rep, true
}

func gatewayPlainProbe(g *database.Gateway) (plainProbeStored, bool) {
	if g == nil || g.PlainProbeJSON == "" {
		return plainProbeStored{}, false
	}
	var probe plainProbeStored
	if json.Unmarshal([]byte(g.PlainProbeJSON), &probe) != nil {
		return plainProbeStored{}, false
	}
	return probe, true
}

// plainReportMaterialKey is the part of the plain report
// whose change must save immediately (listener/firewall
// flips), as opposed to last-query telemetry that rides the
// 45s heartbeat throttle.
func plainReportMaterialKey(raw string) string {
	var rep plainDNSReport
	if raw == "" || json.Unmarshal([]byte(raw), &rep) != nil {
		return ""
	}
	return fmt.Sprintf("%t/%t/%d/%t/%s/%s", rep.UDPListening,
		rep.TCPListening, rep.Port, rep.FirewallOK,
		rep.BindError, rep.FirewallError)
}

// plainDNSVerdict resolves the honest plain-path verdict:
// verified only on a fresh external UDP+TCP success;
// inconclusive when the panel could not verify; otherwise
// not verified, with the exact reason in the status text.
func plainDNSVerdict(g *database.Gateway, now int64) (verified, inconclusive bool, status string) {
	if g == nil || isInternalGateway(g) {
		// The internal node's plain path is this server
		// itself; there is no heartbeat report or external
		// probe verdict to claim from.
		return false, false, ""
	}
	rep, hasRep := gatewayPlainReport(g)
	probe, hasProbe := gatewayPlainProbe(g)
	heartbeatFresh := gatewayHeartbeatFresh(g, now)
	probeFresh := hasProbe && probeFreshAt(probe.CheckedAt, now)
	switch {
	case probeFresh && probe.Verified():
		return true, false, fmt.Sprintf(
			"DNS ساده (UDP و TCP %d) از بیرون تأیید شده است: پنل کوئری واقعی فرستاد و هر دو مسیر جواب دادند (جواب REFUSED برای IP ثبت‌نشدهٔ پنل یعنی listener زنده است و ثبت IP را اعمال می‌کند).",
			plainPortOf(rep))
	case hasRep && heartbeatFresh && (!rep.UDPListening || !rep.TCPListening):
		down := []string{}
		if !rep.UDPListening {
			down = append(down, "UDP")
		}
		if !rep.TCPListening {
			down = append(down, "TCP")
		}
		// Raw bind error is admin diagnosis only (below),
		// never buyer/reseller status text.
		msg := fmt.Sprintf(
			"DNS ساده از بیرون تأیید نشده است: listener %s %d روی نود بالا نیست؛ ممکن است پورت دست سرویس دیگری باشد یا نود bind نشده باشد.",
			strings.Join(down, " و "), plainPortOf(rep))
		return false, false, msg
	case probeFresh && probe.Inconclusive():
		return false, true, "هشدار: DNS ساده از بیرون تأیید نشده است؛ بررسی خارجی از این پنل قطعی نبود (از این پنل قابل راستی‌آزمایی نیست، خروجی پنل به پورت 53 ظاهراً بسته است) و آماده‌بودن مسیر ساده ثابت نشده است؛ ممکن است از شبکهٔ مشتری کار کند."
	case probeFresh:
		return false, false, "DNS ساده از بیرون تأیید نشده است: تست خارجی پنل ناموفق بود؛ listener یا فایروال نود/ارائه‌دهنده برای UDP/TCP 53 باید بررسی شود."
	case hasRep && heartbeatFresh && rep.UDPListening && rep.TCPListening:
		return false, false, fmt.Sprintf(
			"DNS ساده از بیرون تأیید نشده است: نود listener UDP و TCP %d را بالا گزارش می‌دهد ولی تست خارجی تازه‌ای از این پنل موفق نشده است (در انتظار تست اتصال)؛ آماده‌بودن مسیر ساده ثابت نشده است.",
			plainPortOf(rep))
	default:
		return false, false, "DNS ساده از بیرون تأیید نشده است: گزارش تازه‌ای از نود دربارهٔ مسیر ساده (UDP/TCP 53) نیست؛ آماده‌بودن مسیر ساده ثابت نشده است."
	}
}

func plainPortOf(rep plainDNSReport) int {
	if rep.Port >= 1 && rep.Port <= 65535 {
		return rep.Port
	}
	return 53
}

// plainDNSDiagnosis is the admin diagnosis block: listener,
// plain firewall, last query, last REFUSED (exact source IP
// so "registered IP != query source IP" is visible), and the
// external verdict. Admin only — the refused/query source
// IPs are subscriber data and never reach a buyer surface
// except the buyer's own matching refusal in the
// subscription test.
func plainDNSDiagnosis(g *database.Gateway, now int64) string {
	if g == nil {
		return ""
	}
	_, _, status := plainDNSVerdict(g, now)
	parts := []string{status}
	rep, hasRep := gatewayPlainReport(g)
	if hasRep {
		parts = append(parts, fmt.Sprintf(
			"listener: UDP=%t TCP=%t port=%d bind=%s",
			rep.UDPListening, rep.TCPListening, plainPortOf(rep),
			rep.BindAddress))
		if rep.BindError != "" {
			parts = append(parts, "خطای bind: "+rep.BindError)
		}
		if probe, hasProbe := gatewayPlainProbe(g); hasProbe &&
			probe.Error != "" {
			parts = append(parts, "خطای پروب خارجی: "+probe.Error)
		}
		if rep.FirewallOK {
			parts = append(parts, "فایروال مسیر ساده: قانون UDP/TCP باز است (helper ریشه)")
		} else if rep.FirewallError != "" {
			parts = append(parts, "فایروال مسیر ساده: "+rep.FirewallError)
		} else {
			parts = append(parts, "فایروال مسیر ساده: بازبودن UDP/TCP ثابت نشده است")
		}
		if rep.LastQueryAt > 0 {
			parts = append(parts, fmt.Sprintf(
				"آخرین کوئری ساده: %s از %s (%s)",
				time.Unix(rep.LastQueryAt, 0).UTC().Format(time.RFC3339),
				rep.LastQueryIP, rep.LastQueryProtocol))
		} else {
			parts = append(parts, "آخرین کوئری ساده: هنوز کوئری‌ای دیده نشده است")
		}
		if rep.LastRefusedAt > 0 {
			parts = append(parts, fmt.Sprintf(
				"آخرین REFUSED (IP ثبت‌نشده): %s از %s (%s)، تعداد کل refused از شروع نود: %d — این IP مبدأ کوئری است؛ با IP ثبت‌شدهٔ مشتری مقایسه کنید، اگر یکی نیست ثبت IP با شبکه‌ای که کوئری از آن آمده یکی نیست",
				time.Unix(rep.LastRefusedAt, 0).UTC().Format(time.RFC3339),
				rep.LastRefusedIP, rep.LastRefusedProtocol,
				rep.RefusedCount))
		} else if rep.RefusedCount > 0 {
			parts = append(parts, fmt.Sprintf(
				"تعداد کل refused از شروع نود: %d", rep.RefusedCount))
		}
		if rep.Scope == "tenant" {
			parts = append(parts,
				"دامنهٔ گزارش فعالیت: فقط tenantهای همین پنل (نود چندپنلی است؛ IP مشتری پنل دیگر اینجا نمی‌آید)")
		}
	}
	return strings.Join(parts, "؛ ")
}

var plainProbeMu sync.Mutex
var plainProbeInFlight = map[string]bool{}

// plainProbeExchangeFn is the probe seam for tests.
var plainProbeExchangeFn = coredns.ProbePlainDNSExternal

// maybePlainDNSProbe schedules the panel-side plain probe
// after a heartbeat. Unlike the DoT/DoH probe it needs no
// hostname or certificate: the plain path is the main path
// and must be verified even on a node with no Private DNS
// domain. Only the gateway's proven public IP is dialled.
func (ws *WebServer) maybePlainDNSProbe(g *database.Gateway) {
	if ws == nil || ws.db == nil || g == nil || isInternalGateway(g) {
		return
	}
	if !g.Enabled || g.ApprovalStatus != database.GatewayApproved {
		return
	}
	ip := externalProbeFallbackIP(g)
	if ip == "" {
		return
	}
	now := time.Now().Unix()
	if probe, ok := gatewayPlainProbe(g); ok &&
		externalProbeThrottled(probe.CheckedAt, now) && probe.IP == ip {
		return
	}
	plainProbeMu.Lock()
	if plainProbeInFlight[g.ID] {
		plainProbeMu.Unlock()
		return
	}
	plainProbeInFlight[g.ID] = true
	plainProbeMu.Unlock()
	port := 53
	if rep, ok := gatewayPlainReport(g); ok {
		port = plainPortOf(rep)
	}
	go func(id, ip string, port int) {
		defer func() {
			plainProbeMu.Lock()
			delete(plainProbeInFlight, id)
			plainProbeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		probe := plainProbeExchangeFn(ctx, ip, port)
		gatewayMu.Lock()
		defer gatewayMu.Unlock()
		cur, err := ws.db.GetGateway(id)
		if err != nil || cur == nil || !cur.Enabled ||
			cur.ApprovalStatus != database.GatewayApproved ||
			!externalProbeFallbackStillProven(cur, ip) {
			return // gateway moved/disabled mid-probe: stale
		}
		applyPlainProbeVerdict(cur, probe, ip)
		if err := ws.db.SaveGateway(*cur); err != nil {
			log.Printf("[Node] plain DNS probe verdict for gateway %s could not be saved: %v", id, err)
		}
	}(g.ID, ip, port)
}

// applyPlainProbeVerdict folds one probe run into the stored
// verdict with hysteresis (see plainProbeStored).
func applyPlainProbeVerdict(cur *database.Gateway, probe coredns.PlainDNSProbe, ip string) {
	prev, _ := gatewayPlainProbe(cur)
	next := plainProbeStored{PlainDNSProbe: probe, IP: ip}
	switch {
	case probe.Verified():
		next.FailStreak = 0
	case probe.Inconclusive() && prev.Verified() && prev.IP == ip && prev.FailStreak < 2:
		// Round 66 (host parity): an inconclusive round
		// (panel egress intermittent live) dropped a
		// verified verdict instantly and the label
		// flapped. Hold the verified legs through 2
		// inconclusive rounds; the 3rd drops it.
		next.PlainDNSProbe.UDPOK = prev.UDPOK
		next.PlainDNSProbe.TCPOK = prev.TCPOK
		next.PlainDNSProbe.UDPRcode = prev.UDPRcode
		next.PlainDNSProbe.TCPRcode = prev.TCPRcode
		next.PlainDNSProbe.UDPInconclusive = false
		next.PlainDNSProbe.TCPInconclusive = false
		next.FailStreak = prev.FailStreak + 1
	case probe.Inconclusive():
		next.FailStreak = prev.FailStreak
	case prev.Verified() && prev.IP == ip && prev.FailStreak < 2:
		// Definite failure 1-2 against a verified verdict:
		// keep the verified legs, advance the streak and the
		// checked-at so freshness does not flap on one lost
		// UDP packet; the error names the failing leg.
		next.PlainDNSProbe.UDPOK = prev.UDPOK
		next.PlainDNSProbe.TCPOK = prev.TCPOK
		next.PlainDNSProbe.UDPRcode = prev.UDPRcode
		next.PlainDNSProbe.TCPRcode = prev.TCPRcode
		next.FailStreak = prev.FailStreak + 1
	default:
		next.FailStreak = prev.FailStreak + 1
		if prev.IP != ip {
			next.FailStreak = 1
		}
	}
	if raw, err := json.Marshal(next); err == nil {
		cur.PlainProbeJSON = string(raw)
	}
}

// sanitizePlainDNSReport validates the node's plain report:
// IPs must parse, protocols/scope are enums, strings capped,
// timestamps sane. A malformed report is dropped whole —
// never stored half-believed.
func sanitizePlainDNSReport(rep *plainDNSReport, now int64) *plainDNSReport {
	if rep == nil {
		return nil
	}
	out := *rep
	if out.Port < 1 || out.Port > 65535 {
		out.Port = 53
	}
	out.BindAddress = capNodeString(strings.TrimSpace(out.BindAddress), 64)
	out.BindError = capNodeString(strings.TrimSpace(out.BindError), nodeReportErrorCap)
	out.FirewallError = capNodeString(strings.TrimSpace(out.FirewallError), nodeReportErrorCap)
	if out.Scope != "gateway" && out.Scope != "tenant" {
		out.Scope = ""
	}
	cleanIP := func(v string) string {
		parsed := net.ParseIP(strings.TrimSpace(v))
		if parsed == nil {
			return ""
		}
		return parsed.String()
	}
	out.LastQueryIP = cleanIP(out.LastQueryIP)
	out.LastRefusedIP = cleanIP(out.LastRefusedIP)
	for _, p := range []*string{&out.LastQueryProtocol, &out.LastRefusedProtocol} {
		if *p != "UDP" && *p != "TCP" {
			*p = ""
		}
	}
	for _, at := range []*int64{&out.LastQueryAt, &out.LastRefusedAt} {
		if *at < 0 || *at > now+300 {
			*at = 0
		}
	}
	if out.LastQueryAt == 0 {
		out.LastQueryIP, out.LastQueryProtocol = "", ""
	}
	if out.LastRefusedAt == 0 {
		out.LastRefusedIP, out.LastRefusedProtocol = "", ""
	}
	out.ReceivedAt = now
	return &out
}
