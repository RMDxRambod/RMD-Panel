package service

import (
	"net"
	"strings"
	"time"

	"whiteprivatedns/internal/database"
)

// Last-seen query tracking for the subscription page's
// "تست اتصال DNS" (DNS connection test).
//
// Privacy/bounds: only the source IP, account name, protocol and
// time of the newest query are kept — never the queried domain.
// The maps are bounded and entries older than lastSeenTTL are
// pruned, so a flood of distinct sources cannot grow memory
// without limit. This is evidence that ONE query reached this
// resolver; it is never proof that all of a device's traffic
// uses it (VPN/browser DoH/IPv6 can still bypass it), and the UI
// says exactly that.
const (
	lastSeenMaxEntries = 4096
	lastSeenTTL        = 7 * 24 * time.Hour
)

// LastSeenQuery is the newest query observed for an IP or account.
type LastSeenQuery struct {
	ClientIP    string    `json:"client_ip"`
	AccountName string    `json:"account_name,omitempty"`
	Protocol    string    `json:"protocol"`
	At          time.Time `json:"at"`
	MatchedBy   string    `json:"matched_by"` // "ip" | "account"
}

func normalizeSeenIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	parsed := net.ParseIP(strings.Trim(ip, "[]"))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

// recordLastSeen folds one query log item into the bounded maps.
// Called from PushQueryLog, the single telemetry sink every
// transport (UDP/TCP/DoT/DoH) already reports through.
func (s *StatsService) recordLastSeen(item database.QueryLogItem) {
	ip := normalizeSeenIP(item.ClientIP)
	account := strings.TrimSpace(item.AccountName)
	if ip == "" && account == "" {
		return
	}
	at := item.Timestamp
	if at.IsZero() {
		at = time.Now()
	}
	entry := LastSeenQuery{ClientIP: ip, AccountName: account, Protocol: item.Protocol, At: at}
	s.lastSeenMu.Lock()
	defer s.lastSeenMu.Unlock()
	if s.lastSeenByIP == nil {
		s.lastSeenByIP = map[string]LastSeenQuery{}
		s.lastSeenByAccount = map[string]LastSeenQuery{}
	}
	if ip != "" {
		if old, ok := s.lastSeenByIP[ip]; !ok || at.After(old.At) {
			s.lastSeenByIP[ip] = entry
		}
	}
	// "Public" is the allow-all placeholder, not an account; keying
	// on it would attribute a stranger's query to every subscriber.
	if account != "" && account != "Public" {
		if old, ok := s.lastSeenByAccount[account]; !ok || at.After(old.At) {
			s.lastSeenByAccount[account] = entry
		}
	}
	s.pruneLastSeenLocked(at)
}

func (s *StatsService) pruneLastSeenLocked(now time.Time) {
	cutoff := now.Add(-lastSeenTTL)
	for _, m := range []map[string]LastSeenQuery{s.lastSeenByIP, s.lastSeenByAccount} {
		for k, v := range m {
			if v.At.Before(cutoff) {
				delete(m, k)
			}
		}
		for len(m) > lastSeenMaxEntries {
			oldestKey := ""
			var oldest time.Time
			for k, v := range m {
				if oldestKey == "" || v.At.Before(oldest) {
					oldestKey, oldest = k, v.At
				}
			}
			delete(m, oldestKey)
		}
	}
}

// LastSeenFor returns the newest query seen from any of ips or
// from the named account, whichever is newer. The account match is
// only honoured when the query's source is one of ips or the
// account entry's IP is empty — account names are display names,
// and a same-named account on another tenant must not be
// attributed to this subscriber. Pass the client's registered IPs
// plus the currently detected IP.
func (s *StatsService) LastSeenFor(account string, ips []string) (LastSeenQuery, bool) {
	if s == nil {
		return LastSeenQuery{}, false
	}
	allowed := map[string]bool{}
	for _, ip := range ips {
		if n := normalizeSeenIP(ip); n != "" {
			allowed[n] = true
		}
	}
	s.lastSeenMu.RLock()
	defer s.lastSeenMu.RUnlock()
	var best LastSeenQuery
	found := false
	for ip := range allowed {
		if e, ok := s.lastSeenByIP[ip]; ok && (!found || e.At.After(best.At)) {
			e.MatchedBy = "ip"
			best, found = e, true
		}
	}
	if account = strings.TrimSpace(account); account != "" && account != "Public" {
		if e, ok := s.lastSeenByAccount[account]; ok && allowed[e.ClientIP] {
			if !found || e.At.After(best.At) {
				e.MatchedBy = "account"
				best, found = e, true
			}
		}
	}
	if found && time.Since(best.At) > lastSeenTTL {
		return LastSeenQuery{}, false
	}
	return best, found
}
