package nodeagent

import (
	"os"

	"golang.org/x/sys/windows"
)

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
