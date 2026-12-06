//go:build !linux

package operator

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
)

// processHandle tracks a process PID and armed/disarmed cleanup state on
// non-Linux platforms where pidfd is unavailable.
type processHandle struct {
	pid      int
	mu       sync.Mutex
	disarmed bool
	closed   bool
}

// errNoExitPoll reports that this platform has no pidfd-style exit poll or
// non-reaping wait, so exit can only be confirmed by cmd.Wait itself.
var errNoExitPoll = errors.New("pidfd exit observation unsupported on this platform")

func openProcessHandle(pid int) (*processHandle, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return nil, fmt.Errorf("pid %d does not exist: %w", pid, err)
	}
	return &processHandle{pid: pid}, nil
}

func (h *processHandle) supportsExitPoll() bool {
	return false
}

func (h *processHandle) injectPollErr(error) {}

func (h *processHandle) disarm() {
	h.mu.Lock()
	h.disarmed = true
	h.mu.Unlock()
}

func (h *processHandle) isDisarmed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.disarmed
}

func (h *processHandle) signal(sig syscall.Signal) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.disarmed || h.closed {
		return nil
	}
	err := syscall.Kill(h.pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		h.disarmed = true
	}
	return err
}

func (h *processHandle) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.disarmed = true
}

func (h *processHandle) hasExited() bool {
	if errors.Is(syscall.Kill(h.pid, 0), syscall.ESRCH) {
		h.disarm()
		return true
	}
	return false
}

func (h *processHandle) waitUntilExited() (bool, error) { return false, errNoExitPoll }

func waitChildExitNoReap(int) error { return errNoExitPoll }

func (h *processHandle) waitExit(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Kill(h.pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			h.disarm()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pid %d still alive after %s (kill(0)=%v)", h.pid, timeout, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
