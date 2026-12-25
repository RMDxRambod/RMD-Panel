package nodeagent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Round 4: update URL bound to tag+arch, ELF arch, grace deadline.
func TestRound4UpdateBindingAndGrace(t *testing.T) {
	arch := runtime.GOARCH
	good := "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/rmd-panel-linux-" + arch
	if err := validateUpdateURL(good, "v9.9.9"); err != nil {
		t.Fatalf("good URL rejected: %v", err)
	}
	if err := validateUpdateURL(good, "v9.9.8"); err == nil {
		t.Fatal("tag/version mismatch accepted")
	}
	other := "arm64"
	if arch == "arm64" {
		other = "amd64"
	}
	if err := validateUpdateURL("https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/rmd-panel-linux-"+other, "v9.9.9"); err == nil {
		t.Fatal("wrong-arch asset accepted")
	}
	dir := t.TempDir()
	notELF := filepath.Join(dir, "x")
	_ = os.WriteFile(notELF, []byte("not a binary at all...."), 0o755)
	if err := checkELFArch(notELF); err == nil {
		t.Fatal("non-ELF staged binary accepted")
	}
	var c panelConnection
	c.gateApproved.Store(true)
	c.gateEnabled.Store(true)
	c.gateGraceDeadline.Store(time.Now().Unix() - 1)
	if c.gateOpen() {
		t.Fatal("gate open past offline grace deadline")
	}
	c.notePanelContact(time.Now())
	if !c.gateOpen() {
		t.Fatal("gate closed inside grace after contact")
	}
}
