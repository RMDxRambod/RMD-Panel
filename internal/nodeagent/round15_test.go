//go:build !windows

package nodeagent

// Round 15 regressions (node agent side):
//   - instance lock refuses symlink/FIFO, tightens mode (item 2)
//   - bounded state reads: FIFO/oversize config rejected (item 18)

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRound15InstanceLockRejectsSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, err := openInstanceLockFile(link); err == nil {
		f.Close()
		t.Fatal("symlink lock accepted")
	}
	raw, err := os.ReadFile(target)
	if err != nil || string(raw) != "keep" {
		t.Fatalf("symlink target touched: %q err=%v", raw, err)
	}

	fifo := filepath.Join(dir, "fifo.lock")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openInstanceLockFile(fifo)
		if err == nil {
			err = verifyInstanceLockFile(f, fifo)
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO lock accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO lock blocked the opener")
	}
}

func TestRound15InstanceLockTightensWritableMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lock")
	if err := os.WriteFile(path, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	f, err := openInstanceLockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := verifyInstanceLockFile(f, path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		t.Fatalf("lock mode %o still group/other-writable",
			info.Mode().Perm())
	}
}

func TestRound15BoundedNodeStateReads(t *testing.T) {
	dir := t.TempDir()
	oversize := filepath.Join(dir, "node.json")
	if err := os.WriteFile(oversize,
		[]byte(strings.Repeat("x", (1<<20)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(oversize); err == nil {
		t.Fatal("oversize node config accepted")
	}

	fifo := filepath.Join(dir, "meta.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readStateFileBounded(fifo, 4096)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO state file accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO state file blocked the reader")
	}
}
