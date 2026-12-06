//go:build linux

package operator

import (
	"os/exec"
	"syscall"
)

// configureChildSysProcAttr isolates the child in its own process group (so
// teardown signals reach any descendants) and asks the Linux kernel to send
// SIGTERM to the child if the parent OS thread exits unexpectedly (e.g.
// SIGKILL or `go test -timeout`). Callers must keep the spawning OS thread
// locked via runtime.LockOSThread until cmd.Wait returns so Pdeathsig never
// fires spuriously when the Go runtime retires a worker thread.
func configureChildSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
}
