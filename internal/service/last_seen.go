package service

import (
	"net"
	"sort"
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
	// lastSeenPruneInterval bounds the full-map TTL sweep
	// (round 20): recordLastSeen runs per query, so pruning both
	// maps on every query made the hot path O(entries) — up to
	// 8192 iterations per DNS query. The sweep now runs at most
	// once per interval, plus immediately whenever a map grows
	// past its cap (the bound itself never slips).
	lastSeenPruneInterval = time.Minute
)

// LastSeenQuery is the newest query observed for an IP or account.
type LastSeenQuery struct {
	ClientIP    string `json:"client_ip"`
	AccountName string `json:"account_name,omitempty"`
	Protocol    string `json:"protocol"`
	// Action is the matcher action the query got
	// (PROXY/DIRECT/BLOCK/…), round 83: the per-account
	// plain summary in client usage carries it so the
	// subscription test can say what happened, not just
	// that something arrived.
	Action    string    `json:"action,omitempty"`
	At        time.Time `json:"at"`
	MatchedBy string    `json:"matched_by"` // "ip" | "account"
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
	entry := LastSeenQuery{ClientIP: ip, AccountName: account,
		Protocol: item.Protocol, Action: item.Action, At: at}
	s.lastSeenMu.Lock()
	defer s.lastSeenMu.Unlock()
	if s.lastSeenByIP == nil {
		s.lastSeenByIP = map[string]LastSeenQuery{}
		s.lastSeenByAccount = map[string]LastSeenQuery{}
		s.lastPlainByIP = map[string]LastSeenQuery{}
		s.lastPlainByAccount = map[string]LastSeenQuery{}
	}
	record := func(byIP, byAccount map[string]LastSeenQuery) {
		if ip != "" {
			if old, ok := byIP[ip]; !ok || at.After(old.At) {
				byIP[ip] = entry
			}
		}
		// "Public" is the allow-all placeholder, not an account; keying
		// on it would attribute a stranger's query to every subscriber.
		if account != "" && account != "Public" {
			if old, ok := byAccount[account]; !ok || at.After(old.At) {
				byAccount[account] = entry
			}
		}
	}
	record(s.lastSeenByIP, s.lastSeenByAccount)
	if item.Protocol == "UDP" || item.Protocol == "TCP" {
		record(s.lastPlainByIP, s.lastPlainByAccount)
	}
	s.maybePruneLastSeenLocked(at)
}

// maybePruneLastSeenLocked is the lazy/periodic prune gate
// (round 20): a full sweep only when the interval elapsed or a
// map is over its cap.
func (s *StatsService) maybePruneLastSeenLocked(now time.Time) {
	if len(s.lastSeenByIP) <= lastSeenMaxEntries &&
		len(s.lastSeenByAccount) <= lastSeenMaxEntries &&
		len(s.lastPlainByIP) <= lastSeenMaxEntries &&
		len(s.lastPlainByAccount) <= lastSeenMaxEntries &&
		!s.lastSeenPrunedAt.IsZero() &&
		now.Sub(s.lastSeenPrunedAt) < lastSeenPruneInterval {
		return
	}
	s.lastSeenPrunedAt = now
	s.pruneLastSeenLocked(now)
}

func (s *StatsService) pruneLastSeenLocked(now time.Time) {
	cutoff := now.Add(-lastSeenTTL)
	for _, m := range []map[string]LastSeenQuery{
		s.lastSeenByIP, s.lastSeenByAccount,
		s.lastPlainByIP, s.lastPlainByAccount,
	} {
		for k, v := range m {
			if v.At.Before(cutoff) {
				delete(m, k)
			}
		}
		if len(m) > lastSeenMaxEntries {
			// Evict the oldest excess in one sorted pass
			// (the old loop rescanned the whole map per
			// evicted entry: O(n^2) under a source flood).
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				return m[keys[i]].At.Before(m[keys[j]].At)
			})
			for _, k := range keys[:len(m)-lastSeenMaxEntries] {
				delete(m, k)
			}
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
	return s.lastSeenFrom(account, ips, false)
}

// LastPlainSeenFor is LastSeenFor restricted to plain
// UDP/TCP queries (round 83): the per-account summary the
// node reports in client usage.
func (s *StatsService) LastPlainSeenFor(account string, ips []string) (LastSeenQuery, bool) {
	if s == nil {
		return LastSeenQuery{}, false
	}
	return s.lastSeenFrom(account, ips, true)
}

func (s *StatsService) lastSeenFrom(account string, ips []string, plain bool) (LastSeenQuery, bool) {
	allowed := map[string]bool{}
	for _, ip := range ips {
		if n := normalizeSeenIP(ip); n != "" {
			allowed[n] = true
		}
	}
	s.lastSeenMu.RLock()
	defer s.lastSeenMu.RUnlock()
	byIP, byAccount := s.lastSeenByIP, s.lastSeenByAccount
	if plain {
		byIP, byAccount = s.lastPlainByIP, s.lastPlainByAccount
	}
	var best LastSeenQuery
	found := false
	for ip := range allowed {
		if e, ok := byIP[ip]; ok && (!found || e.At.After(best.At)) {
			e.MatchedBy = "ip"
			best, found = e, true
		}
	}
	if account = strings.TrimSpace(account); account != "" && account != "Public" {
		if e, ok := byAccount[account]; ok && allowed[e.ClientIP] {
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
