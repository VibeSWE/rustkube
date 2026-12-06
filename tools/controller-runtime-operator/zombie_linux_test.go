package operator

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestProcessHandleNoPidfdFallbackSeesZombie covers the Linux ENOSYS
// (pidfd-less) fallback: an exited-but-unreaped child still answers
// kill(pid, 0) == nil, so waitExit/hasExited must also accept the /proc
// zombie state instead of timing out on zombies left by a non-reaping PID 1.
func TestProcessHandleNoPidfdFallbackSeesZombie(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "RK_HARNESS_TEST_HELPER=exit-immediately")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start exit-immediately helper: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	pid := cmd.Process.Pid

	// Simulate pidfd_open returning ENOSYS: numeric-PID fallback handle for
	// this test's own unreaped child (its PID cannot be reused before Wait).
	h := &processHandle{pid: pid, pidfd: -1}
	start := time.Now()
	if err := h.waitExit(5 * time.Second); err != nil {
		t.Fatalf("ENOSYS fallback waitExit timed out on zombie pid %d: %v", pid, err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("ENOSYS fallback took %s to notice the zombie", elapsed)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("expected unreaped zombie pid %d to still answer kill(0)==nil, got: %v", pid, err)
	}
	if !procStateTerminated(pid) {
		t.Fatalf("expected /proc/%d/stat to report a zombie", pid)
	}
	if !h.isDisarmed() {
		t.Fatalf("expected confirmed exit to disarm the fallback handle")
	}
	if fresh := (&processHandle{pid: pid, pidfd: -1}); !fresh.hasExited() || !fresh.isDisarmed() {
		t.Fatalf("ENOSYS fallback hasExited() must report the zombie as exited")
	}
}
