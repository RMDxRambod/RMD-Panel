//go:build windows

package main

// Windows has no O_NONBLOCK in syscall; the fstat regular-file
// check in readStateFileBounded still rejects devices/pipes
// that open, and the size cap bounds the read.
const stateFileNonblock = 0
