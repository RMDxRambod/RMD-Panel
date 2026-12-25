//go:build !windows

package nodeagent

import (
	"os/exec"
	"syscall"
	"time"
)

// prepareCommandKill (round 17): a timed-out installer must die
// with its whole process tree. exec.CommandContext's default
// cancel kills only the direct child (bash), orphaning curl /
// systemctl / the rotate binary, and Wait then hung on the
// stdout pipe those grandchildren still held — the applier
// neither finished nor wrote a result. Run the child in its own
// process group, kill the group on cancel, and bound Wait with
// WaitDelay so a pipe-holding grandchild cannot hang it either.
func prepareCommandKill(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative pid = the child's whole process group.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
}
