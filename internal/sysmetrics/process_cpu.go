package sysmetrics

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcessCPUPercent is this process's CPU use as a percent of
// its cgroup quota (round 23). The heartbeat used host-wide
// /proc/stat, so neighbours on a shared VPS pinned the node's
// reported CPU at 85-99% while the node process slept.
var (
	processMu      sync.Mutex
	processTicks   uint64
	processAt      time.Time
	processPct     float64
	processHavePct bool
)

func processCPUTicks() (uint64, bool) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	// comm may contain spaces/parens; fields after last ')'.
	i := strings.LastIndex(string(raw), ")")
	if i < 0 {
		return 0, false
	}
	fields := strings.Fields(string(raw)[i+1:])
	// After comm: state is field 3 overall, utime 14, stime 15,
	// so indexes 11 and 12 here.
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return utime + stime, true
}

func cpuQuotaCores() float64 {
	raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max")
	if err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 && fields[0] != "max" {
			quota, err1 := strconv.ParseFloat(fields[0], 64)
			period, err2 := strconv.ParseFloat(fields[1], 64)
			if err1 == nil && err2 == nil && quota > 0 && period > 0 {
				return quota / period
			}
		}
	}
	return 1
}

func ProcessCPUPercent() float64 {
	ticks, ok := processCPUTicks()
	if !ok {
		return Unavailable
	}
	now := time.Now()
	processMu.Lock()
	defer processMu.Unlock()
	if processAt.IsZero() {
		processTicks, processAt = ticks, now
		return 0
	}
	elapsed := now.Sub(processAt)
	if elapsed < cpuMinSampleInterval {
		if processHavePct {
			return processPct
		}
		return 0
	}
	if ticks < processTicks {
		processTicks, processAt = ticks, now
		return Unavailable
	}
	// USER_HZ is 100 on Linux architectures Go supports here.
	cpuSeconds := float64(ticks-processTicks) / 100
	pct := 100 * cpuSeconds / elapsed.Seconds() / cpuQuotaCores()
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	processTicks, processAt = ticks, now
	processPct, processHavePct = pct, true
	return pct
}
