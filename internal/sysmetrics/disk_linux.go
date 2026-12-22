//go:build linux

package sysmetrics

import "syscall"

// Disk reports used percent and free MB for the filesystem holding
// path. Unavailable values are negative.
func Disk(path string) (usedPct, freeMB float64) {
	if path == "" {
		path = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Unavailable, Unavailable
	}
	total := float64(st.Blocks) * float64(st.Bsize)
	free := float64(st.Bavail) * float64(st.Bsize)
	if total <= 0 {
		return Unavailable, Unavailable
	}
	return (total - free) / total * 100, free / (1024 * 1024)
}
