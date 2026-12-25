//go:build !windows

package nodeagent

import (
	"os"
	"syscall"
)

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
