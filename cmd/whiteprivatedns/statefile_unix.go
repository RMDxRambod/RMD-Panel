//go:build !windows

package main

import "syscall"

// stateFileNonblock keeps a FIFO planted at a state path from
// blocking the open forever; readStateFileBounded then rejects
// it by fstat.
const stateFileNonblock = syscall.O_NONBLOCK
