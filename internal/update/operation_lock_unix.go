//go:build !windows

package update

import (
	"fmt"
	"os"
	"syscall"
	"time"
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
	// Round 50: bounded wait. A wedged holder must not block
	// Apply/Touch/stale-recovery forever (recovery itself
	// needs this flock).
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := syscall.Flock(int(f.Fd()),
			syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK {
			_ = f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf(
				"operation lock %s busy for 30s; "+
					"another update operation is wedged",
				path)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return f, nil
}

func unlockOperationFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}
