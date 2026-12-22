//go:build !linux

package sysmetrics

// Disk is unavailable off Linux.
func Disk(path string) (usedPct, freeMB float64) {
	return Unavailable, Unavailable
}
