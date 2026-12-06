//go:build linux

package operator

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// processHandle holds a Linux pidfd for identity-stable signaling and
// zombie-safe exit observation. Once exit is observed (or disarm is called),
// cleanup helpers will never send signals through it.
type processHandle struct {
	pid      int
	mu       sync.Mutex
	pidfd    int
	disarmed bool
	closed   bool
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

// killIfArmed sends SIGKILL via the identity-stable handle only if the handle
// has not already been disarmed by confirmed exit. Returns true if a signal
// syscall was issued.
func (h *processHandle) killIfArmed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.disarmed || h.closed {
		return false
	}
	if h.pidfd >= 0 {
		_ = unix.PidfdSendSignal(h.pidfd, unix.SIGKILL, nil, 0)
	} else {
		_ = syscall.Kill(h.pid, syscall.SIGKILL)
	}
	h.disarmed = true
	return true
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
	if errors.Is(syscall.Kill(h.pid, 0), syscall.ESRCH) {
		h.disarm()
		return true
	}
	return false
}

// waitUntilExited blocks until the Linux pidfd becomes readable (process
// terminated, even if unreaped as a zombie). Only called when supportsExitPoll
// is true and before close().
func (h *processHandle) waitUntilExited() {
	fd := h.rawFD()
	if fd < 0 {
		return
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		fds[0].Revents = 0
		n, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		if n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return
		}
	}
}

// waitExit waits up to timeout for the process to terminate. On Linux with a
// pidfd, poll(POLLIN) becomes readable as soon as the process terminates, even
// if it remains an unreaped zombie (e.g. under a container PID 1 that does not
// promptly reap orphans). On confirmed exit the handle is disarmed.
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
