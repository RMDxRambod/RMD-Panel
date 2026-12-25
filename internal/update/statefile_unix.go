//go:build !windows

package update

import "syscall"

const stateFileNonblock = syscall.O_NONBLOCK
