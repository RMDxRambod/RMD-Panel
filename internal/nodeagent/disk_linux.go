//go:build linux

package nodeagent

import "syscall"

// freeDiskBytes returns available bytes on path's filesystem,
// or -1 when unknown.
func freeDiskBytes(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
