//go:build !linux

package operator

import (
	"os/exec"
	"syscall"
)

func configureChildSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}
