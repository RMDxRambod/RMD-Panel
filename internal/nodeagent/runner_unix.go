//go:build !windows

package nodeagent

import (
	"os/exec"
	"syscall"
	"time"
)

// prepareCommandKill (rounds 17+18): a timed-out child must die
// with its whole process tree, but never by instant SIGKILL.
// Round 17 killed the group with SIGKILL on context cancel: a
// panel-reinstall installer caught mid-swap (binary replaced,
// health not yet proven) died before its TERM trap could roll
// back, stranding a half-swapped node. Cancel now sends SIGTERM
// to the group first -- the installer's trap rolls back /
// restores the running set -- and WaitDelay bounds that grace:
// only a child still alive after the grace is SIGKILLed by the
// exec package. The grace is part of the caller's timeout
// accounting (unit TimeoutStartSec / TimeoutStopSec and the
// agent-side running expiry all include it).
func prepareCommandKill(cmd *exec.Cmd, grace time.Duration) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative pid = the child's whole process group.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		return nil
	}
	if grace <= 0 {
		grace = 5 * time.Second
	}
	cmd.WaitDelay = grace
}
