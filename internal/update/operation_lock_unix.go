//go:build !windows

package update

import (
	"fmt"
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
	// Round 15: the opened lock must be a regular file owned
	// by this user (or root) and not group/other-writable; a
	// pre-planted FIFO/device/attacker file is never the guard.
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("operation lock %s is not a regular file; refusing to use it", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			_ = f.Close()
			return nil, fmt.Errorf("operation lock %s is owned by uid %d; refusing to use it", path, st.Uid)
		}
		if info.Mode().Perm()&0o022 != 0 && int(st.Uid) == os.Geteuid() {
			_ = f.Chmod(0o600)
		}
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
