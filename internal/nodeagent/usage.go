package nodeagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	// broken: the on-disk ledger was unreadable/invalid. It is
	// preserved untouched (never overwritten with a fresh zero
	// ledger, which would reset the tenant's cap accounting);
	// in-memory counting continues for this run and the operator
	// can repair or remove the file and restart.
	broken bool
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
		l.broken = true
		return l, fmt.Errorf("usage ledger %s is unreadable and was preserved untouched (accounting continues in memory; repair or remove it and restart): %w", path, err)
	}
	if err := validateUsageLedgerFile(&f); err != nil {
		l.broken = true
		return l, fmt.Errorf("usage ledger %s is invalid and was preserved untouched: %w", path, err)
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

// validateUsageLedgerFile rejects shapes a torn write or hand edit
// produces: malformed bucket keys, a total smaller than a bucket
// it must contain, or a future timestamp.
func validateUsageLedgerFile(f *usageLedgerFile) error {
	for k, v := range f.Days {
		if _, err := time.Parse("2006-01-02", k); err != nil {
			return fmt.Errorf("day bucket %q is not a date", k)
		}
		if v > f.TotalBytes {
			return fmt.Errorf("day bucket %q exceeds the all-time total", k)
		}
	}
	for k, v := range f.Months {
		if _, err := time.Parse("2006-01", k); err != nil {
			return fmt.Errorf("month bucket %q is not a month", k)
		}
		if v > f.TotalBytes {
			return fmt.Errorf("month bucket %q exceeds the all-time total", k)
		}
	}
	if f.UpdatedAt < 0 || f.UpdatedAt > time.Now().Unix()+10*365*86400 {
		return fmt.Errorf("updated_at %d is out of range", f.UpdatedAt)
	}
	return nil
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
	addCapped := func(v uint64) uint64 {
		if math.MaxUint64-v < delta {
			return math.MaxUint64
		}
		return v + delta
	}
	l.total = addCapped(l.total)
	l.days[usageDayKey(now)] = addCapped(l.days[usageDayKey(now)])
	l.months[usageMonthKey(now)] = addCapped(l.months[usageMonthKey(now)])
	l.pending = addCapped(l.pending)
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
	if l.broken {
		// Never overwrite the preserved corrupt ledger with this
		// run's partial totals. Back off so add() does not retry
		// the write per packet.
		l.lastFlush = now
		return fmt.Errorf("usage ledger %s is corrupt and preserved; not overwriting", l.path)
	}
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
		// Back off: without this, a failing flush (full disk)
		// retries a full file write on every relayed packet.
		l.lastFlush = now
		return err
	}
	l.pending = 0
	l.lastFlush = now
	return nil
}
