//go:build !windows

package nodeagent

import "syscall"

const stateFileNonblock = syscall.O_NONBLOCK
