package nodeagent

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
)

// Two logical nodes on one gateway: relayed bytes must land in each
// node's own ledger, survive a reload, and the seller report must show
// only node name + online/offline + today/month/total.
func TestPerNodeUsageSeparatePersistedAndPrivate(t *testing.T) {
	cfg := labConfig(t, nil)
	pool := upstream.NewUpstreamPool(cfg.Upstreams, time.Second, true, "")
	mk := func(id, name, clientName, ip string) *tenantRuntime {
		remote := RemoteTenant{
			TenantID: id, Name: name, Enabled: boolPtr(true),
			AllowedPlans: []string{"gaming"},
			Clients: []RemoteClient{{
				ID: id + "-c1", Name: clientName, AllowedIPs: []string{ip},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
				Token: "sub-secret-" + id,
			}},
		}
		tn, err := newTenantRuntime(cfg, pool, remote)
		if err != nil {
			t.Fatal(err)
		}
		if err := tn.applyRemote(pool, remote); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tn.close)
		return tn
	}
	alpha := mk("alpha", "نود آلفا", "کاربر محرمانه آلفا", "198.51.100.7")
	beta := mk("beta", "نود بتا", "کاربر محرمانه بتا", "198.51.100.8")

	alpha.addTraffic(3 << 20)
	alpha.addTraffic(1 << 20)
	beta.addTraffic(512 << 10)

	sa, sb := alpha.status(), beta.status()
	if sa.UsageTodayBytes != 4<<20 || sa.UsageMonthBytes != 4<<20 || sa.UsageTotalBytes != 4<<20 {
		t.Fatalf("alpha usage = %+v", sa)
	}
	if sb.UsageTodayBytes != 512<<10 || sb.UsageTotalBytes != 512<<10 {
		t.Fatalf("beta usage = %+v (mixed with alpha?)", sb)
	}
	if !sa.Online || sa.Name != "نود آلفا" {
		t.Fatalf("alpha status = %+v", sa)
	}

	// Persisted: a fresh ledger over the same file sees the same totals.
	reloaded, err := loadTenantUsageLedger(filepath.Join(cfg.DataDir, "tenants", "alpha", "usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.snapshot(); got.Total != 4<<20 || got.Today != 4<<20 {
		t.Fatalf("reloaded alpha usage = %+v", got)
	}

	now := time.Now()
	st := &Status{
		Name: "gw1", Serving: true, UpdatedAt: now.Unix(),
		BindIP: "203.0.113.10", PublicIP: "203.0.113.10", Domain: "node.example.com",
		Tenants: []TenantStatus{sa, sb},
	}
	var out bytes.Buffer
	if err := printUsageReport(&out, cfg, st, "", now); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"نود آلفا", "نود بتا", "آنلاین", "مصرف امروز: 4 مگابایت", "مصرف این ماه: 512 کیلوبایت", "مصرف کل:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	// Privacy: no subscriber address, name, token or subscription link,
	// and not even the server's own addresses.
	for _, banned := range []string{"198.51.100.7", "198.51.100.8", "کاربر محرمانه", "sub-secret", "/sub/", "203.0.113.10", "node.example.com"} {
		if strings.Contains(text, banned) {
			t.Fatalf("report leaks %q:\n%s", banned, text)
		}
	}

	// Stale status (stopped process) reports offline, and -tenant filters.
	st.UpdatedAt = now.Add(-time.Hour).Unix()
	out.Reset()
	if err := printUsageReport(&out, cfg, st, "beta", now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "آفلاین") || strings.Contains(out.String(), "نود آلفا") {
		t.Fatalf("filtered stale report:\n%s", out.String())
	}
}

// Day/month buckets roll over by server-local date; total never resets.
func TestUsageLedgerDayMonthRollover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	l, err := loadTenantUsageLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	day1 := time.Date(2026, 12, 31, 23, 59, 0, 0, time.Local)
	l.now = func() time.Time { return day1 }
	l.add(100)
	day2 := time.Date(2027, 1, 1, 0, 1, 0, 0, time.Local)
	l.now = func() time.Time { return day2 }
	l.add(50)
	if got := l.snapshot(); got.Today != 50 || got.Month != 50 || got.Total != 150 {
		t.Fatalf("rollover snapshot = %+v", got)
	}
	l.flush()
	reloaded, err := loadTenantUsageLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.now = func() time.Time { return day2 }
	if got := reloaded.snapshot(); got.Today != 50 || got.Total != 150 {
		t.Fatalf("reloaded rollover = %+v", got)
	}
}
