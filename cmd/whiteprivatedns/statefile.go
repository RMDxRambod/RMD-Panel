package main

import (
	"fmt"
	"io"
	"os"
)

// readStateFileBounded reads a small state/marker/config file
// with a hard size cap and refuses non-regular files (round
// 15). A FIFO planted at a marker path used to block boot
// forever in os.ReadFile (open waits for a writer), and a huge
// file was loaded whole into memory. O_NONBLOCK (unix) makes
// the FIFO open itself non-blocking so the fstat check below
// can reject it; the size cap is enforced on the bytes
// actually read, not only on the stat size.
func readStateFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|stateFileNonblock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file; refusing to read it", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s is %d bytes, over the %d-byte limit; refusing to read it", path, info.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%s grew over the %d-byte limit while reading; refusing it", path, maxBytes)
	}
	return raw, nil
}
