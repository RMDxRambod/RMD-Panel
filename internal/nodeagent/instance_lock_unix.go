//go:build !windows

package nodeagent

import (
	"fmt"
	"os"
	"syscall"
)

// openInstanceLockFile opens (creating if needed) the instance
// lock without following a symlink (round 15): the lock path
// is predictable in a world-writable /run/lock, and a planted
// symlink must not redirect the root applier's lock onto
// another file or split the lock across two inodes.
func openInstanceLockFile(path string) (*os.File, error) {
	return os.OpenFile(path,
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o644)
}

// openInstanceLockProbe opens an EXISTING lock file read-only
// (never creates, never follows a symlink) so the agent can
// probe whether an operation holds it (round 17).
func openInstanceLockProbe(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// verifyInstanceLockFile proves the opened lock is a regular
// file owned by root or by this process's user, and not
// writable by group/other (a pre-planted attacker-owned lock
// file must never become the shared instance lock).
func verifyInstanceLockFile(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("instance lock %s is not a regular file; refusing to use it", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("instance lock %s ownership cannot be verified; refusing to use it", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("instance lock %s is owned by uid %d, not root; refusing to use it (remove it as root and retry)", path, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("instance lock %s is group/other-writable; refusing to use it (remove it as root and retry)", path)
		}
		if err := f.Chmod(0o644); err != nil {
			return fmt.Errorf("instance lock %s permissions cannot be tightened: %w", path, err)
		}
	}
	return nil
}

// tryLockFile takes a non-blocking exclusive flock on f (the
// same lock the node installer and root update helper hold via
// flock(1) on the same path). It fails immediately if another
// holder has it. unlockFile releases it; closing f also does.
func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// ownedByRoot reports whether info is owned by uid 0 (the
// panel-reinstall applier downloads the installer root executes
// only into a proven root-owned directory).
func ownedByRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
