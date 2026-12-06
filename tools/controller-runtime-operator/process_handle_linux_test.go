//go:build linux

package operator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// processHandle holds a Linux pidfd for identity-stable signaling and
// zombie-safe exit observation of a process this test binary itself spawned
// (the pidfd is opened by the parent before the child can be reaped). Once
// exit is observed (or disarm is called), it never sends signals again.
type processHandle struct {
	pid      int
	mu       sync.Mutex
	pidfd    int
	disarmed bool
	closed   bool
	// pollErr, when non-nil, makes waitUntilExited fail with this error
	// instead of polling (unit-test fault injection only).
	pollErr error
}

func openProcessHandle(pid int) (*processHandle, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) {
			if killErr := syscall.Kill(pid, 0); errors.Is(killErr, syscall.ESRCH) {
				return nil, fmt.Errorf("pid %d does not exist: %w", pid, killErr)
			}
			return &processHandle{pid: pid, pidfd: -1}, nil
		}
		return nil, fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}
	return &processHandle{pid: pid, pidfd: fd}, nil
}

func (h *processHandle) injectPollErr(err error) {
	h.mu.Lock()
	h.pollErr = err
	h.mu.Unlock()
}

func (h *processHandle) rawFD() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return -1
	}
	return h.pidfd
}

func (h *processHandle) supportsExitPoll() bool {
	return h.rawFD() >= 0
}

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
	if h.pidfd >= 0 {
		err := unix.PidfdSendSignal(h.pidfd, unix.Signal(sig), nil, 0)
		if errors.Is(err, unix.ESRCH) {
			h.disarmed = true
		}
		return err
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
	if h.closed {
		return
	}
	h.closed = true
	h.disarmed = true
	if h.pidfd >= 0 {
		_ = unix.Close(h.pidfd)
		h.pidfd = -1
	}
}

// procStateTerminated reports whether /proc/<pid>/stat shows the process as a
// zombie (Z) or dead (X): it has terminated but is not reaped yet, so
// kill(pid, 0) still succeeds.
func procStateTerminated(pid int) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	// Format: "<pid> (<comm>) <state> ..."; comm may contain ')' so split on
	// the last one.
	i := bytes.LastIndexByte(raw, ')')
	if i < 0 || i+2 >= len(raw) {
		return false
	}
	switch raw[i+2] {
	case 'Z', 'X':
		return true
	}
	return false
}

// exitedWithoutPidfd is the pidfd-less (ENOSYS) exit check: ESRCH, or a
// /proc zombie state for a terminated-but-unreaped process (e.g. an orphan
// under a container PID 1 that does not reap).
func (h *processHandle) exitedWithoutPidfd() bool {
	return errors.Is(syscall.Kill(h.pid, 0), syscall.ESRCH) || procStateTerminated(h.pid)
}

func (h *processHandle) hasExited() bool {
	fd := h.rawFD()
	if fd >= 0 {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			fds[0].Revents = 0
			n, err := unix.Poll(fds, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return false
			}
			if n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
				h.disarm()
				return true
			}
			return false
		}
	}
	if h.exitedWithoutPidfd() {
		h.disarm()
		return true
	}
	return false
}

// waitUntilExited blocks until the Linux pidfd becomes readable (process
// terminated, even if unreaped as a zombie). It returns exited=true ONLY on
// confirmed termination; a poll error (or POLLERR/POLLNVAL) returns
// exited=false with the error, and the caller must keep signaling armed.
// It never disarms the handle itself.
func (h *processHandle) waitUntilExited() (bool, error) {
	h.mu.Lock()
	injected := h.pollErr
	h.mu.Unlock()
	if injected != nil {
		return false, fmt.Errorf("poll pidfd for pid %d: %w", h.pid, injected)
	}
	fd := h.rawFD()
	if fd < 0 {
		return false, fmt.Errorf("pid %d: no pidfd to poll", h.pid)
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		fds[0].Revents = 0
		n, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("poll pidfd for pid %d: %w", h.pid, err)
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return false, fmt.Errorf("poll pidfd for pid %d: revents %#x", h.pid, fds[0].Revents)
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return true, nil
		}
	}
}

// waitChildExitNoReap blocks until this process's own child pid has
// terminated WITHOUT reaping it (waitid WEXITED|WNOWAIT), so its PID/PGID
// stays reserved and signaling it remains identity-safe until cmd.Wait.
func waitChildExitNoReap(pid int) error {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("waitid(WNOWAIT) pid %d: %w", pid, err)
		}
		return nil
	}
}

// waitExit waits up to timeout for the process to terminate. On Linux with a
// pidfd, poll(POLLIN) becomes readable as soon as the process terminates, even
// if it remains an unreaped zombie (e.g. under a container PID 1 that does not
// promptly reap orphans). Without a pidfd (ENOSYS) a /proc zombie state also
// counts as exited, so it never times out on an unreaped zombie. On confirmed
// exit the handle is disarmed.
func (h *processHandle) waitExit(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	fd := h.rawFD()
	if fd >= 0 {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			remaining := time.Until(deadline)
			if remaining < 0 {
				remaining = 0
			}
			timeoutMs := int(remaining.Milliseconds())
			if remaining > 0 && timeoutMs == 0 {
				timeoutMs = 1
			}
			fds[0].Revents = 0
			n, err := unix.Poll(fds, timeoutMs)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return fmt.Errorf("poll pidfd for pid %d: %w", h.pid, err)
			}
			if n > 0 {
				if fds[0].Revents&unix.POLLNVAL != 0 {
					return fmt.Errorf("poll pidfd for pid %d: POLLNVAL", h.pid)
				}
				if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
					h.disarm()
					return nil
				}
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("pid %d did not exit within %s", h.pid, timeout)
			}
		}
	}

	for {
		if h.exitedWithoutPidfd() {
			h.disarm()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pid %d still alive after %s (kill(0)=%v)", h.pid, timeout, syscall.Kill(h.pid, 0))
		}
		time.Sleep(25 * time.Millisecond)
	}
}
