package nodeagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// usageSnapshot is one logical node's relayed traffic for the current
// local day, current local month and all time. It deliberately carries
// no subscriber identity: the node seller's terminal report shows only
// the node name, online/offline and these three totals.
type usageSnapshot struct {
	Today uint64
	Month uint64
	Total uint64
}

type usageLedgerFile struct {
	TotalBytes uint64            `json:"total_bytes"`
	Days       map[string]uint64 `json:"days,omitempty"`
	Months     map[string]uint64 `json:"months,omitempty"`
	UpdatedAt  int64             `json:"updated_at"`
}

// tenantUsageLedger persists one logical node's actual relayed bytes,
// bucketed by the server's local day and month. Each tenant runtime owns
// exactly one ledger in its own data directory, so traffic sold to one
// customer can never be counted under another logical node sharing the
// same gateway process.
type tenantUsageLedger struct {
	mu        sync.Mutex
	path      string
	now       func() time.Time
	total     uint64
	days      map[string]uint64
	months    map[string]uint64
	pending   uint64
	lastFlush time.Time
}

func loadTenantUsageLedger(path string) (*tenantUsageLedger, error) {
	l := &tenantUsageLedger{
		path:      path,
		now:       time.Now,
		days:      map[string]uint64{},
		months:    map[string]uint64{},
		lastFlush: time.Now(),
	}
	var f usageLedgerFile
	if err := readJSONFile(path, &f); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		// A torn/corrupt ledger must not take the node offline. Keep the
		// damaged file aside for the operator and start a fresh ledger;
		// relaying (the product) continues either way.
		backup := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
		_ = os.Rename(path, backup)
		return l, fmt.Errorf("usage ledger %s was unreadable and was moved to %s: %w", path, backup, err)
	}
	l.total = f.TotalBytes
	if f.Days != nil {
		l.days = f.Days
	}
	if f.Months != nil {
		l.months = f.Months
	}
	return l, nil
}

func usageDayKey(t time.Time) string   { return t.Format("2006-01-02") }
func usageMonthKey(t time.Time) string { return t.Format("2006-01") }

// add records relayed bytes (handshake plus both directions, exactly as
// the SNI relay accounts them) under this tenant only.
func (l *tenantUsageLedger) add(delta uint64) {
	if l == nil || delta == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.total += delta
	l.days[usageDayKey(now)] += delta
	l.months[usageMonthKey(now)] += delta
	l.pending += delta
	// Flush at most every few seconds (or per megabyte) so a busy relay
	// does not rewrite the file per packet, while a crash loses only a
	// few seconds of accounting.
	if l.pending >= 1<<20 || now.Sub(l.lastFlush) >= 5*time.Second {
		_ = l.flushLocked(now)
	}
}

func (l *tenantUsageLedger) snapshot() usageSnapshot {
	if l == nil {
		return usageSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	return usageSnapshot{
		Today: l.days[usageDayKey(now)],
		Month: l.months[usageMonthKey(now)],
		Total: l.total,
	}
}

// snapshotAndFlush is used when the operator-visible status is written:
// the terminal report then reflects everything relayed so far and the
// ledger on disk is current.
func (l *tenantUsageLedger) snapshotAndFlush() usageSnapshot {
	if l == nil {
		return usageSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.pending > 0 {
		_ = l.flushLocked(now)
	}
	return usageSnapshot{
		Today: l.days[usageDayKey(now)],
		Month: l.months[usageMonthKey(now)],
		Total: l.total,
	}
}

func (l *tenantUsageLedger) flush() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending > 0 {
		_ = l.flushLocked(l.now())
	}
}

func (l *tenantUsageLedger) flushLocked(now time.Time) error {
	// Bound the file: keep roughly thirteen months of days and three
	// years of months. The all-time total is stored separately and is
	// never pruned.
	dayFloor := usageDayKey(now.AddDate(-1, -1, 0))
	for k := range l.days {
		if k < dayFloor {
			delete(l.days, k)
		}
	}
	monthFloor := usageMonthKey(now.AddDate(-3, 0, 0))
	for k := range l.months {
		if k < monthFloor {
			delete(l.months, k)
		}
	}
	data, err := json.MarshalIndent(usageLedgerFile{
		TotalBytes: l.total,
		Days:       l.days,
		Months:     l.months,
		UpdatedAt:  now.Unix(),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic0600(l.path, append(data, '\n')); err != nil {
		return err
	}
	l.pending = 0
	l.lastFlush = now
	return nil
}
