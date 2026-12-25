//go:build !windows

package update

import (
	"os"
	"syscall"
)

// lockOperationFile opens (creating if needed) the guard lock
// file and takes an exclusive flock. O_NOFOLLOW: the install
// directory is service-writable, and a planted symlink must not
// redirect the lock onto another file. The lock file itself is
// never deleted -- unlinking it would let two processes lock
// two different inodes and both believe they hold the guard.
func lockOperationFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path,
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func unlockOperationFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}
