//go:build !linux

package nodeagent

// freeDiskBytes: unknown off Linux; callers skip the pre-check.
func freeDiskBytes(path string) int64 { return -1 }
