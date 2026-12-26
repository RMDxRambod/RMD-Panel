//go:build windows

package nodeagent

import (
	"os/exec"
	"time"
)

// prepareCommandKill: Windows has no process groups in
// SysProcAttr; the default CommandContext kill plus a bounded
// WaitDelay is the available shape (the panel-reinstall applier
// is a Linux/systemd path and never runs here).
func prepareCommandKill(cmd *exec.Cmd, grace time.Duration) {
	if grace <= 0 {
		grace = 5 * time.Second
	}
	cmd.WaitDelay = grace
}
