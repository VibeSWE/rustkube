//go:build linux

package operator

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// configureChildSysProcAttr isolates the child in its own process group (so
// teardown signals reach any descendants) and, when pdeathsig is true, asks
// the Linux kernel to send SIGKILL to the child if the parent OS thread exits
// unexpectedly (e.g. SIGKILL or `go test -timeout`). SIGKILL is used rather
// than SIGTERM because once the parent has already exited, nothing remains to
// escalate a stalled graceful shutdown. Ordinary teardown in
// managedProcess.terminate still sends SIGTERM first and escalates to SIGKILL
// only after its grace period. Callers must keep the spawning OS thread
// locked via runtime.LockOSThread until the child is reaped so Pdeathsig
// never fires spuriously when the Go runtime retires a worker thread.
// pdeathsig=false exists only so regressions can prove the portable
// parent-death pipe works on its own.
func configureChildSysProcAttr(cmd *exec.Cmd, pdeathsig bool) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if pdeathsig {
		attr.Pdeathsig = syscall.SIGKILL
	}
	cmd.SysProcAttr = attr
}

// enableChildSubreaper marks the calling process PR_SET_CHILD_SUBREAPER so
// every orphaned descendant is reparented to (and must be reaped by) it.
func enableChildSubreaper() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

// listOwnChildren returns the PIDs of this process's current (unreaped)
// children from /proc/self/task/*/children (best effort).
func listOwnChildren() []int {
	paths, _ := filepath.Glob("/proc/self/task/*/children")
	var pids []int
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(raw)) {
			if pid, err := strconv.Atoi(f); err == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}
