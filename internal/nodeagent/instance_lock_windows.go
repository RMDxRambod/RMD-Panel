package nodeagent

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openInstanceLockFile: Windows has no O_NOFOLLOW in syscall;
// a reparse-point (symlink) lock path is refused by the
// regular-file check in verifyInstanceLockFile after open.
func openInstanceLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
}

// openInstanceLockProbe: read-only probe of an existing lock
// file (round 17); see instance_lock_unix.go.
func openInstanceLockProbe(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

func verifyInstanceLockFile(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("instance lock %s is not a regular file; refusing to use it", path)
	}
	return nil
}

// tryLockFile is the Windows equivalent of the Unix flock in
// instance_lock_unix.go: a non-blocking exclusive LockFileEx on
// the first byte of f. It fails immediately if another holder
// (including another handle in this process) has it, and the
// lock is released by unlockFile or by closing f, so a crashed
// holder never leaves a stale lock behind.
func tryLockFile(f *os.File) error {
	var overlapped windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &overlapped)
}

func unlockFile(f *os.File) {
	var overlapped windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &overlapped)
}

// ownedByRoot: no uid ownership on Windows; the panel-reinstall
// applier is a Linux/systemd path and never runs there.
func ownedByRoot(info os.FileInfo) bool { return false }
