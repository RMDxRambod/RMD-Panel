//go:build windows

package update

import "os"

// Windows has no flock in syscall and self-update is Linux-only;
// the in-process guard record still applies, the cross-process
// lock is a no-op there.
func lockOperationFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

func unlockOperationFile(f *os.File) {
	_ = f.Close()
}
