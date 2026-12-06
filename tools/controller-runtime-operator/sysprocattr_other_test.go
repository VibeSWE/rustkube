//go:build !linux

package operator

import (
	"errors"
	"os/exec"
	"syscall"
)

// configureChildSysProcAttr isolates the child in its own process group.
// There is no Pdeathsig outside Linux; children rely on the parent-death
// pipe instead.
func configureChildSysProcAttr(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func enableChildSubreaper() error {
	return errors.New("PR_SET_CHILD_SUBREAPER is Linux-specific")
}

func listOwnChildren() []int { return nil }
