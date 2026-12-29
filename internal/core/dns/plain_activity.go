package dns

import (
	"strings"
	"sync"
	"time"
)

// PlainDNSActivity is the structured, unsampled activity
// record for the plain UDP/TCP 53 path (the DNS Changer path
// most subscribers actually use). The query LOG samples
// REFUSED entries 1-in-128 to bound flood cost, which made
// the one refusal an operator needed to see — "the registered
// IP does not match the query source IP" — invisible 127
// times out of 128. This record is O(1) per query (one mutex,
// last writer wins), so it is never sampled: the last plain
// query and the last unregistered-source REFUSED, with the
// exact source IP, protocol and time, plus the refused count.
type PlainDNSActivity struct {
	LastQueryAt         int64  `json:"last_query_at,omitempty"`
	LastQueryIP         string `json:"last_query_ip,omitempty"`
	LastQueryProtocol   string `json:"last_query_protocol,omitempty"`
	RefusedCount        uint64 `json:"refused_count,omitempty"`
	LastRefusedAt       int64  `json:"last_refused_at,omitempty"`
	LastRefusedIP       string `json:"last_refused_ip,omitempty"`
	LastRefusedProtocol string `json:"last_refused_protocol,omitempty"`
}

// PlainActivityTracker records PlainDNSActivity. One tracker
// may be shared by every handler of a tenant (config applies
// rebuild handlers; the activity record must not reset with
// them) or owned by the gateway entry point.
type PlainActivityTracker struct {
	mu sync.Mutex
	a  PlainDNSActivity
}

func isPlainProtocol(proto string) bool {
	return proto == "UDP" || proto == "TCP"
}

// RecordQuery notes one plain-DNS query arrival. Encrypted
// transports (DoT/DoH) are not the plain path and are ignored.
func (t *PlainActivityTracker) RecordQuery(ip, proto string, at time.Time) {
	if t == nil || !isPlainProtocol(proto) {
		return
	}
	t.mu.Lock()
	t.a.LastQueryAt = at.Unix()
	t.a.LastQueryIP = strings.TrimSpace(ip)
	t.a.LastQueryProtocol = proto
	t.mu.Unlock()
}

// RecordRefused notes one plain-DNS query refused because its
// source IP is not registered. Every refusal counts; the
// last one's source IP/time/protocol is kept verbatim so an
// operator can compare it with the registered IP.
func (t *PlainActivityTracker) RecordRefused(ip, proto string, at time.Time) {
	if t == nil || !isPlainProtocol(proto) {
		return
	}
	t.mu.Lock()
	t.a.RefusedCount++
	t.a.LastRefusedAt = at.Unix()
	t.a.LastRefusedIP = strings.TrimSpace(ip)
	t.a.LastRefusedProtocol = proto
	t.mu.Unlock()
}

func (t *PlainActivityTracker) Snapshot() PlainDNSActivity {
	if t == nil {
		return PlainDNSActivity{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.a
}

// MergePlainActivity folds per-tenant records into one: the
// newest last-query and last-refused win, refused counts sum.
func MergePlainActivity(list ...PlainDNSActivity) PlainDNSActivity {
	var out PlainDNSActivity
	for _, a := range list {
		if a.LastQueryAt >= out.LastQueryAt && a.LastQueryAt > 0 {
			out.LastQueryAt = a.LastQueryAt
			out.LastQueryIP = a.LastQueryIP
			out.LastQueryProtocol = a.LastQueryProtocol
		}
		out.RefusedCount += a.RefusedCount
		if a.LastRefusedAt >= out.LastRefusedAt && a.LastRefusedAt > 0 {
			out.LastRefusedAt = a.LastRefusedAt
			out.LastRefusedIP = a.LastRefusedIP
			out.LastRefusedProtocol = a.LastRefusedProtocol
		}
	}
	return out
}

// PlainListenerStatus is the real bind/serve state of the
// plain UDP+TCP listeners: serving means the serve goroutine
// is inside ActivateAndServe right now, not merely that a
// socket was bound once.
type PlainListenerStatus struct {
	UDPListening bool   `json:"udp_listening"`
	TCPListening bool   `json:"tcp_listening"`
	Port         int    `json:"port"`
	BindAddress  string `json:"bind_address,omitempty"`
	BindError    string `json:"bind_error,omitempty"`
}
