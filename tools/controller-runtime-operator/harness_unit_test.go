package operator

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	widgetv1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	"rustkube.dev/tools/controller-runtime-operator/webhooks"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestMain(m *testing.M) {
	switch os.Getenv("RK_HARNESS_TEST_HELPER") {
	case "mock-server-listen":
		runMockListeningServer()
		return
	case "parent-harness-interrupt":
		runParentHarnessInterruptHelper()
		return
	case "outer-harness-interrupt":
		runOuterHarnessInterruptHelper()
		return
	case "subreaper":
		runSubreaperHelper()
		return
	case "exit-immediately":
		os.Exit(0)
		return
	}
	os.Exit(m.Run())
}

func writeReadyFile(path, payload string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(payload), 0o600); err != nil {
		return fmt.Errorf("write ready tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename ready file: %w", err)
	}
	return nil
}

// pollReadyFile waits until path holds at least minLines lines (written
// atomically by writeReadyFile), aborting early if abort is closed.
func pollReadyFile(path string, minLines int, timeout time.Duration, abort <-chan struct{}) ([]string, error) {
	deadline := time.Now().Add(timeout)
	for {
		if raw, err := os.ReadFile(path); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) >= minLines {
				return lines, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ready file %s not written within %s", path, timeout)
		}
		select {
		case <-abort:
			return nil, fmt.Errorf("process exited before writing ready file %s", path)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// takeParentDeathPipe claims the inherited read end of a parent death-watch
// pipe (ExtraFiles[0] -> fd 3) and immediately marks it close-on-exec so
// child processes spawned by this helper do not inherit it.
func takeParentDeathPipe() *os.File {
	fdStr := os.Getenv("RK_PARENT_DEATH_PIPE_FD")
	if fdStr == "" {
		return nil
	}
	fd, err := strconv.Atoi(fdStr)
	if err != nil || fd < 3 {
		return nil
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "parent-death-pipe")
}

// watchDeathPipe returns a channel closed on EOF of the parent death pipe:
// the only write end lives in the immediate parent, so the kernel closes it
// when that parent exits for ANY reason (including SIGKILL), on every OS.
// A nil pipe yields a channel that never closes.
func watchDeathPipe(pipe *os.File) <-chan struct{} {
	closed := make(chan struct{})
	if pipe == nil {
		return closed
	}
	go func() {
		defer close(closed)
		defer pipe.Close()
		_, _ = io.Copy(io.Discard, pipe)
	}()
	return closed
}

// spawnHelper starts this test binary in helperMode via
// startManagedProcessOpts (own process group, Linux Pdeathsig=SIGKILL unless
// opts.noPdeathsig, SIGINT/SIGTERM cleanup). With withDeathPipe it also
// attaches a parent-death pipe whose write end only the caller holds (it is
// O_CLOEXEC, so no other child inherits it): EOF tells the helper its
// immediate parent is gone even where Pdeathsig does not exist (Darwin).
// The caller must keep the returned write end reachable until teardown.
func spawnHelper(helperMode string, withDeathPipe bool, opts managedProcessOptions, extraEnv ...string) (*managedProcess, *os.File, error) {
	cmd := exec.Command(os.Args[0])
	env := append(os.Environ(), "RK_HARNESS_TEST_HELPER="+helperMode)
	var pipeR, pipeW *os.File
	if withDeathPipe {
		var err error
		pipeR, pipeW, err = os.Pipe()
		if err != nil {
			return nil, nil, fmt.Errorf("create death pipe: %w", err)
		}
		cmd.ExtraFiles = []*os.File{pipeR}
		env = append(env, "RK_PARENT_DEATH_PIPE_FD=3")
	} else {
		env = append(env, "RK_PARENT_DEATH_PIPE_FD=")
	}
	cmd.Env = append(env, extraEnv...)

	proc, err := startManagedProcessOpts(cmd, opts)
	if pipeR != nil {
		_ = pipeR.Close()
	}
	if err != nil {
		if pipeW != nil {
			_ = pipeW.Close()
		}
		return nil, nil, err
	}
	return proc, pipeW, nil
}

// startHelperWithDeathPipe starts a test-binary helper with the default
// managed-process options and a parent-death pipe.
func startHelperWithDeathPipe(helperMode string, extraEnv ...string) (*managedProcess, *os.File, error) {
	return spawnHelper(helperMode, true, managedProcessOptions{}, extraEnv...)
}

func boolEnv(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func mockEnv(addr, readyFile string, ignoreSIGTERM bool) []string {
	return []string{
		"RK_MOCK_BIND_ADDR=" + addr,
		"RK_MOCK_READY_FILE=" + readyFile,
		"RK_MOCK_IGNORE_SIGTERM=" + boolEnv(ignoreSIGTERM),
	}
}

func startParentHarnessHelper(addr, childReadyFile, parentReadyFile string, ignoreSIGTERM bool) (*managedProcess, *os.File, error) {
	return startHelperWithDeathPipe(
		"parent-harness-interrupt",
		"RK_MOCK_BIND_ADDR="+addr,
		"RK_MOCK_READY_FILE="+childReadyFile,
		"RK_PARENT_READY_FILE="+parentReadyFile,
		"RK_MOCK_IGNORE_SIGTERM="+boolEnv(ignoreSIGTERM),
	)
}

// runMockListeningServer stands in for the release server: it listens on
// RK_MOCK_BIND_ADDR and exits on SIGTERM/SIGINT (unless
// RK_MOCK_IGNORE_SIGTERM=1), on EOF of its parent-death pipe (immediately,
// even when ignoring SIGTERM), or after a bounded lifetime.
func runMockListeningServer() {
	parentGone := watchDeathPipe(takeParentDeathPipe())

	bindAddr := os.Getenv("RK_MOCK_BIND_ADDR")
	if bindAddr == "" {
		fmt.Fprintln(os.Stderr, "mock-server-listen: missing RK_MOCK_BIND_ADDR")
		os.Exit(2)
	}

	ignoreSIGTERM := os.Getenv("RK_MOCK_IGNORE_SIGTERM") == "1"
	var sigCh chan os.Signal
	if ignoreSIGTERM {
		// Install SIG_IGN before announcing readiness so tests can assert
		// that hard parent death kills a server stalled on/ignoring SIGTERM.
		signal.Ignore(syscall.SIGTERM)
	} else {
		sigCh = make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mock-server-listen: listen %s: %v\n", bindAddr, err)
		os.Exit(2)
	}
	defer ln.Close()

	if readyFile := os.Getenv("RK_MOCK_READY_FILE"); readyFile != "" {
		payload := fmt.Sprintf("%d\n%s\n", os.Getpid(), ln.Addr().String())
		if err := writeReadyFile(readyFile, payload); err != nil {
			fmt.Fprintf(os.Stderr, "mock-server-listen: %v\n", err)
			os.Exit(2)
		}
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	const maxMockLifetime = 2 * time.Minute
	select {
	case <-sigCh: // nil (never ready) when ignoring SIGTERM
	case <-parentGone:
	case <-time.After(maxMockLifetime):
	}
	_ = ln.Close()
	os.Exit(0)
}

// probeMockIgnoresSIGTERM is run by the mock's OWN parent (the only process
// allowed to signal it): it proves the mock ignores SIGTERM, so a case can
// only pass if Pdeathsig or the parent-death pipe ends it.
func probeMockIgnoresSIGTERM(mock *managedProcess, addr string) error {
	if err := mock.signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("probe SIGTERM to mock pid %d: %w", mock.pid, err)
	}
	select {
	case <-mock.done:
		return fmt.Errorf("stubborn mock pid %d exited on SIGTERM probe: %v", mock.pid, mock.waitErr)
	case <-time.After(75 * time.Millisecond):
	}
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return fmt.Errorf("stubborn mock stopped listening after SIGTERM probe: %w", err)
	}
	_ = conn.Close()
	return nil
}

// runParentHarnessInterruptHelper plays the harness that owns the mock
// server. It is the ONLY process that signals or reaps the mock. Knobs:
// RK_MOCK_DEATH_PIPE=0 drops the mock's parent-death pipe (so a case can
// prove Linux Pdeathsig alone); RK_MOCK_PDEATHSIG=0 drops Pdeathsig (so a
// case can prove the death pipe alone); RK_PARENT_PROBE_SIGTERM=1 probes a
// SIGTERM-ignoring mock before announcing readiness. The parent-ready file
// holds "<parent pid>\n<mock pid>\n<probe result>\n".
func runParentHarnessInterruptHelper() {
	pipeClosed := watchDeathPipe(takeParentDeathPipe())

	bindAddr := os.Getenv("RK_MOCK_BIND_ADDR")
	readyFile := os.Getenv("RK_MOCK_READY_FILE")
	parentReadyFile := os.Getenv("RK_PARENT_READY_FILE")
	ignoreSIGTERM := os.Getenv("RK_MOCK_IGNORE_SIGTERM") == "1"
	if bindAddr == "" || readyFile == "" {
		fmt.Fprintln(os.Stderr, "parent-harness-interrupt: missing RK_MOCK_BIND_ADDR or RK_MOCK_READY_FILE")
		os.Exit(2)
	}
	mockProc, mockPipeW, err := spawnHelper(
		"mock-server-listen",
		os.Getenv("RK_MOCK_DEATH_PIPE") != "0",
		managedProcessOptions{noPdeathsig: os.Getenv("RK_MOCK_PDEATHSIG") == "0"},
		append(mockEnv(bindAddr, readyFile, ignoreSIGTERM), "RK_PARENT_READY_FILE=")...,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parent-harness-interrupt: start mock: %v\n", err)
		os.Exit(2)
	}
	closeMockPipe := func() {
		if mockPipeW != nil {
			_ = mockPipeW.Close()
		}
	}
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "parent-harness-interrupt: "+format+"\n", args...)
		closeMockPipe()
		_, _ = mockProc.terminate(signalShutdownGrace)
		os.Exit(2)
	}

	mockLines, err := pollReadyFile(readyFile, 2, 10*time.Second, mockProc.done)
	if err != nil {
		fail("mock never became ready: %v", err)
	}
	probe := "no-probe"
	if ignoreSIGTERM && os.Getenv("RK_PARENT_PROBE_SIGTERM") == "1" {
		if err := probeMockIgnoresSIGTERM(mockProc, bindAddr); err != nil {
			fail("%v", err)
		}
		probe = "sigterm-probe-ok"
	}
	if parentReadyFile != "" {
		payload := fmt.Sprintf("%d\n%s\n%s\n", os.Getpid(), strings.TrimSpace(mockLines[0]), probe)
		if err := writeReadyFile(parentReadyFile, payload); err != nil {
			fail("%v", err)
		}
	}

	const maxHelperLifetime = 60 * time.Second
	timer := time.NewTimer(maxHelperLifetime)
	defer timer.Stop()

	select {
	case <-pipeClosed:
		closeMockPipe()
		_, _ = mockProc.terminate(signalShutdownGrace)
		os.Exit(0)
	case <-timer.C:
		closeMockPipe()
		_, _ = mockProc.terminate(signalShutdownGrace)
		os.Exit(1)
	case <-mockProc.done:
		closeMockPipe()
		os.Exit(0)
	}
}

func runOuterHarnessInterruptHelper() {
	pipeClosed := watchDeathPipe(takeParentDeathPipe())

	bindAddr := os.Getenv("RK_MOCK_BIND_ADDR")
	childReadyFile := os.Getenv("RK_MOCK_READY_FILE")
	parentReadyFile := os.Getenv("RK_PARENT_READY_FILE")
	ignoreSIGTERM := os.Getenv("RK_MOCK_IGNORE_SIGTERM") == "1"
	if bindAddr == "" || childReadyFile == "" || parentReadyFile == "" {
		fmt.Fprintln(os.Stderr, "outer-harness-interrupt: missing required env vars")
		os.Exit(2)
	}

	parentProc, parentPipeW, err := startParentHarnessHelper(bindAddr, childReadyFile, parentReadyFile, ignoreSIGTERM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "outer-harness-interrupt: startParentHarnessHelper: %v\n", err)
		os.Exit(2)
	}

	const maxHelperLifetime = 60 * time.Second
	timer := time.NewTimer(maxHelperLifetime)
	defer timer.Stop()

	select {
	case <-pipeClosed:
		_ = parentPipeW.Close()
		_, _ = parentProc.terminate(signalShutdownGrace)
		os.Exit(0)
	case <-timer.C:
		_ = parentPipeW.Close()
		_, _ = parentProc.terminate(signalShutdownGrace)
		os.Exit(1)
	case <-parentProc.done:
		_ = parentPipeW.Close()
		os.Exit(0)
	}
}

func describeWaitStatus(ws syscall.WaitStatus) string {
	switch {
	case ws.Exited():
		return fmt.Sprintf("exit=%d", ws.ExitStatus())
	case ws.Signaled():
		return fmt.Sprintf("signal=%d", int(ws.Signal()))
	default:
		return fmt.Sprintf("status=%#x", uint32(ws))
	}
}

// runSubreaperHelper is a short-lived, test-owned reaper. On Linux it marks
// itself PR_SET_CHILD_SUBREAPER, so every descendant orphaned by a hard kill
// is reparented to it and reaped here (zero zombies even under a container
// PID 1 that never reaps). It spawns RK_SUBREAPER_CHILD_HELPER with a
// parent-death pipe and Pdeathsig, and reaps every child until none is left
// (ECHILD), which proves the whole subtree has exited and been reaped; it
// then writes RK_SUBREAPER_REPORT ("subreaper <bool>", "child <pid>",
// "reaped <pid> <status>"..., "complete") and exits 0.
//
// Its own parent-death pipe doubles as the control channel from the test:
// "sig <n>" signals the direct child, "close-child-pipe" closes the child's
// death pipe, and EOF (test gone or cleanup) SIGKILLs the remaining subtree.
// One locked goroutine does all signaling and all reaping, so it never
// signals a PID it has already reaped, and the test never signals any
// descendant by PID.
func runSubreaperHelper() {
	goruntime.LockOSThread() // Pdeathsig of the child is tied to this thread.

	ctl := takeParentDeathPipe()
	childMode := os.Getenv("RK_SUBREAPER_CHILD_HELPER")
	reportPath := os.Getenv("RK_SUBREAPER_REPORT")
	if ctl == nil || childMode == "" || reportPath == "" {
		fmt.Fprintln(os.Stderr, "subreaper: missing control pipe, RK_SUBREAPER_CHILD_HELPER or RK_SUBREAPER_REPORT")
		os.Exit(2)
	}
	cmds := make(chan string, 8)
	go func() {
		defer close(cmds)
		defer ctl.Close()
		sc := bufio.NewScanner(ctl)
		for sc.Scan() {
			cmds <- sc.Text()
		}
	}()

	subreaperErr := enableChildSubreaper()
	sigchld := make(chan os.Signal, 8)
	signal.Notify(sigchld, syscall.SIGCHLD)

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "subreaper: create child death pipe: %v\n", err)
		os.Exit(2)
	}
	cmd := exec.Command(os.Args[0])
	cmd.ExtraFiles = []*os.File{pipeR}
	cmd.Env = append(os.Environ(),
		"RK_HARNESS_TEST_HELPER="+childMode,
		"RK_PARENT_DEATH_PIPE_FD=3",
		"RK_SUBREAPER_CHILD_HELPER=",
		"RK_SUBREAPER_REPORT=",
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	configureChildSysProcAttr(cmd, true)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "subreaper: start %s: %v\n", childMode, err)
		os.Exit(2)
	}
	_ = pipeR.Close()
	childPID := cmd.Process.Pid

	var report strings.Builder
	fmt.Fprintf(&report, "subreaper %t\nchild %d\n", subreaperErr == nil, childPID)
	childReaped, tearingDown, expired := false, false, false
	teardown := func() {
		tearingDown = true
		_ = pipeW.Close()
		if !childReaped {
			// Unreaped group leader: its PGID cannot have been reused.
			_ = syscall.Kill(-childPID, syscall.SIGKILL)
		}
		// Our own unreaped children (incl. adopted orphans): only this
		// goroutine reaps, so these PIDs are still theirs.
		for _, pid := range listOwnChildren() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}

	lifetime := time.NewTimer(60 * time.Second)
	tick := time.NewTicker(50 * time.Millisecond)
	for {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ECHILD) && childReaped {
				report.WriteString("complete\n")
				if werr := writeReadyFile(reportPath, report.String()); werr != nil {
					fmt.Fprintf(os.Stderr, "subreaper: %v\n", werr)
					os.Exit(2)
				}
				if expired {
					os.Exit(1)
				}
				os.Exit(0)
			}
			if err != nil || pid <= 0 {
				break
			}
			fmt.Fprintf(&report, "reaped %d %s\n", pid, describeWaitStatus(ws))
			if pid == childPID {
				childReaped = true
			}
		}
		select {
		case line, ok := <-cmds:
			if !ok {
				cmds = nil
				teardown()
				continue
			}
			switch {
			case line == "close-child-pipe":
				_ = pipeW.Close()
			case strings.HasPrefix(line, "sig "):
				n, err := strconv.Atoi(strings.TrimPrefix(line, "sig "))
				if err == nil && !childReaped {
					_ = syscall.Kill(childPID, syscall.Signal(n))
				}
			}
		case <-sigchld:
		case <-tick.C:
			if tearingDown {
				teardown()
			}
		case <-lifetime.C:
			expired = true
			teardown()
		}
	}
}

// subreaperTree is a helper subtree run under a test-owned subreaper. The
// test only talks to its direct child (the subreaper) and never signals,
// opens or reaps any descendant by PID.
type subreaperTree struct {
	proc   *managedProcess
	ctl    *os.File
	report string
}

type subreaperReport struct {
	subreaper bool
	childPID  int
	complete  bool
	reaped    map[int]string
	raw       string
}

func startSubreaperTree(t *testing.T, childMode string, env ...string) *subreaperTree {
	t.Helper()
	report := filepath.Join(t.TempDir(), "subreaper-report.txt")
	env = append([]string{
		"RK_SUBREAPER_CHILD_HELPER=" + childMode,
		"RK_SUBREAPER_REPORT=" + report,
	}, env...)
	proc, ctl, err := startHelperWithDeathPipe("subreaper", env...)
	if err != nil {
		t.Fatalf("start subreaper for %s: %v", childMode, err)
	}
	tree := &subreaperTree{proc: proc, ctl: ctl, report: report}
	t.Cleanup(func() {
		// EOF: the subreaper SIGKILLs and reaps whatever is left.
		_ = ctl.Close()
		select {
		case <-proc.done:
		case <-time.After(10 * time.Second):
			_, _ = proc.terminate(signalShutdownGrace)
		}
	})
	return tree
}

func (r *subreaperTree) command(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(r.ctl, line+"\n"); err != nil {
		t.Fatalf("send %q to subreaper: %v", line, err)
	}
}

func (r *subreaperTree) signalChild(t *testing.T, sig syscall.Signal) {
	t.Helper()
	r.command(t, fmt.Sprintf("sig %d", int(sig)))
}

// waitAllReaped waits until the subreaper has reaped its entire subtree
// (ECHILD) and returns its report.
func (r *subreaperTree) waitAllReaped(t *testing.T, timeout time.Duration) subreaperReport {
	t.Helper()
	select {
	case <-r.proc.done:
	case <-time.After(timeout):
		t.Fatalf("subreaper pid %d did not reap its whole subtree within %s", r.proc.pid, timeout)
	}
	raw, err := os.ReadFile(r.report)
	if err != nil {
		t.Fatalf("read subreaper report (subreaper exit: %v): %v", r.proc.waitErr, err)
	}
	rep := subreaperReport{reaped: map[int]string{}, raw: string(raw)}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 2 && f[0] == "subreaper":
			rep.subreaper = f[1] == "true"
		case len(f) == 2 && f[0] == "child":
			rep.childPID, _ = strconv.Atoi(f[1])
		case len(f) == 3 && f[0] == "reaped":
			if pid, err := strconv.Atoi(f[1]); err == nil {
				rep.reaped[pid] = f[2]
			}
		case len(f) == 1 && f[0] == "complete":
			rep.complete = true
		}
	}
	if r.proc.waitErr != nil || !rep.complete {
		t.Fatalf("subreaper did not complete cleanly (exit: %v); report:\n%s", r.proc.waitErr, rep.raw)
	}
	if _, ok := rep.reaped[rep.childPID]; !ok {
		t.Fatalf("subreaper never reaped its direct child pid %d; report:\n%s", rep.childPID, rep.raw)
	}
	return rep
}

type fakeDiscovery struct {
	list *metav1.APIResourceList
	err  error
}

func (f fakeDiscovery) ServerResourcesForGroupVersion(string) (*metav1.APIResourceList, error) {
	return f.list, f.err
}

func TestAdmissionWebhookDiscoveryPolicy(t *testing.T) {
	notFoundErr := apierrors.NewNotFound(
		schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "v1"},
		"admissionregistration.k8s.io/v1",
	)

	t.Run("BothPresent_DefaultPasses", func(t *testing.T) {
		disc := fakeDiscovery{
			list: &metav1.APIResourceList{
				GroupVersion: admissionRegistrationGV,
				APIResources: []metav1.APIResource{
					{Name: mutatingWebhookResource},
					{Name: validatingWebhookResource},
				},
			},
		}
		status, err := checkAdmissionWebhookDiscovery(disc, false)
		if err != nil {
			t.Fatalf("expected default check to pass when both resources are served, got: %v", err)
		}
		if !status.Served || status.Partial || len(status.Missing) != 0 {
			t.Fatalf("unexpected status: %+v", status)
		}
	})

	t.Run("NotFound404_DefaultFailsNamingBoth", func(t *testing.T) {
		status, err := checkAdmissionWebhookDiscovery(fakeDiscovery{err: notFoundErr}, false)
		if err == nil {
			t.Fatalf("expected default check to fail on 404 discovery")
		}
		if status.Served || status.Partial {
			t.Fatalf("expected served=false partial=false on default failure, got %+v", status)
		}
		msg := err.Error()
		for _, want := range []string{admissionRegistrationGV, mutatingWebhookResource, validatingWebhookResource} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected error %q to name %q", msg, want)
			}
		}
	})

	t.Run("MissingValidating_DefaultFailsNamingMissing", func(t *testing.T) {
		disc := fakeDiscovery{
			list: &metav1.APIResourceList{
				GroupVersion: admissionRegistrationGV,
				APIResources: []metav1.APIResource{{Name: mutatingWebhookResource}},
			},
		}
		_, err := checkAdmissionWebhookDiscovery(disc, false)
		if err == nil {
			t.Fatalf("expected default check to fail when validatingwebhookconfigurations is absent")
		}
		msg := err.Error()
		if !strings.Contains(msg, validatingWebhookResource) {
			t.Fatalf("expected error %q to name %q", msg, validatingWebhookResource)
		}
		if strings.Contains(msg, mutatingWebhookResource) {
			t.Fatalf("error %q should not claim present resource %q is missing", msg, mutatingWebhookResource)
		}
	})

	t.Run("MissingMutating_DefaultFailsNamingMissing", func(t *testing.T) {
		disc := fakeDiscovery{
			list: &metav1.APIResourceList{
				GroupVersion: admissionRegistrationGV,
				APIResources: []metav1.APIResource{{Name: validatingWebhookResource}},
			},
		}
		_, err := checkAdmissionWebhookDiscovery(disc, false)
		if err == nil {
			t.Fatalf("expected default check to fail when mutatingwebhookconfigurations is absent")
		}
		msg := err.Error()
		if !strings.Contains(msg, mutatingWebhookResource) {
			t.Fatalf("expected error %q to name %q", msg, mutatingWebhookResource)
		}
		if strings.Contains(msg, validatingWebhookResource) {
			t.Fatalf("error %q should not claim present resource %q is missing", msg, validatingWebhookResource)
		}
	})

	t.Run("EmptyResourceList_DefaultFailsNamingBoth", func(t *testing.T) {
		disc := fakeDiscovery{
			list: &metav1.APIResourceList{GroupVersion: admissionRegistrationGV},
		}
		_, err := checkAdmissionWebhookDiscovery(disc, false)
		if err == nil {
			t.Fatalf("expected default check to fail when resource list is empty")
		}
		msg := err.Error()
		for _, want := range []string{mutatingWebhookResource, validatingWebhookResource} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected error %q to name %q", msg, want)
			}
		}
	})

	t.Run("NotFound404_ExplicitPartialMarksPartialTrue", func(t *testing.T) {
		artifactsDir := t.TempDir()
		t.Setenv("RK_OPERATOR_ARTIFACTS_DIR", artifactsDir)

		status, err := checkAdmissionWebhookDiscovery(fakeDiscovery{err: notFoundErr}, true)
		if err != nil {
			t.Fatalf("expected explicit partial mode to allow 404, got: %v", err)
		}
		if status.Served || !status.Partial {
			t.Fatalf("expected served=false partial=true, got %+v", status)
		}
		if len(status.Missing) != 2 || status.Missing[0] != mutatingWebhookResource || status.Missing[1] != validatingWebhookResource {
			t.Fatalf("unexpected missing resources: %v", status.Missing)
		}

		recordGateResult(t, status)
		raw, err := os.ReadFile(filepath.Join(artifactTestDir(artifactsDir, t.Name()), "gate-result.json"))
		if err != nil {
			t.Fatalf("read gate-result.json: %v", err)
		}
		var recorded gateResult
		if err := json.Unmarshal(raw, &recorded); err != nil {
			t.Fatalf("unmarshal gate-result.json: %v", err)
		}
		if !recorded.Partial || recorded.AdmissionServed {
			t.Fatalf("expected recorded gate result partial=true admission_served=false, got %+v", recorded)
		}
		if len(recorded.Missing) != 2 {
			t.Fatalf("expected both missing resources in gate-result.json, got %+v", recorded)
		}
	})

	t.Run("MissingOne_ExplicitPartialMarksPartialTrue", func(t *testing.T) {
		disc := fakeDiscovery{
			list: &metav1.APIResourceList{
				GroupVersion: admissionRegistrationGV,
				APIResources: []metav1.APIResource{{Name: mutatingWebhookResource}},
			},
		}
		status, err := checkAdmissionWebhookDiscovery(disc, true)
		if err != nil {
			t.Fatalf("expected explicit partial mode to allow partial discovery, got: %v", err)
		}
		if status.Served || !status.Partial {
			t.Fatalf("expected served=false partial=true, got %+v", status)
		}
		if len(status.Missing) != 1 || status.Missing[0] != validatingWebhookResource {
			t.Fatalf("expected missing=[%s], got %v", validatingWebhookResource, status.Missing)
		}
	})

	t.Run("Non404DiscoveryError_FailsEvenInPartialMode", func(t *testing.T) {
		boom := apierrors.NewInternalError(errors.New("apiserver discovery backend unavailable"))
		if _, err := checkAdmissionWebhookDiscovery(fakeDiscovery{err: boom}, true); err == nil {
			t.Fatalf("expected non-404 discovery error to fail even when partial mode is enabled")
		}
	})

	t.Run("EnvOptInParsing", func(t *testing.T) {
		for _, tc := range []struct {
			val  string
			want bool
		}{
			{"", false},
			{"0", false},
			{"false", false},
			{"no", false},
			{"1", true},
			{"true", true},
			{"TRUE", true},
		} {
			t.Setenv(allowPartialNoAdmissionEnv, tc.val)
			if got := allowPartialNoAdmission(); got != tc.want {
				t.Fatalf("%s=%q: allowPartialNoAdmission()=%v, want %v", allowPartialNoAdmissionEnv, tc.val, got, tc.want)
			}
		}
	})
}

type fakeDryRunClient struct {
	client.Client
	mu       sync.Mutex
	onCreate func(obj *widgetv1.Widget, opts *client.CreateOptions) error
}

func (f *fakeDryRunClient) Create(_ context.Context, obj client.Object, opts ...client.CreateOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := obj.(*widgetv1.Widget)
	if !ok {
		return fmt.Errorf("unexpected object type %T", obj)
	}
	var co client.CreateOptions
	for _, opt := range opts {
		opt.ApplyToCreate(&co)
	}
	return f.onCreate(w, &co)
}

func TestWaitForAdmissionWebhooksReady(t *testing.T) {
	ctx := context.Background()
	forbiddenDenial := apierrors.NewForbidden(
		schema.GroupResource{Group: "example.rustkube.io", Resource: "widgets"},
		"webhook-validate-readiness-probe",
		errors.New(`admission webhook "vwidget.example.rustkube.io" denied the request: title "forbidden" is prohibited by widget validator`),
	)

	t.Run("WaitsForBothMutatingAndValidating", func(t *testing.T) {
		var mutCalls, valCalls int
		fc := &fakeDryRunClient{
			onCreate: func(w *widgetv1.Widget, opts *client.CreateOptions) error {
				if len(opts.DryRun) != 1 || opts.DryRun[0] != metav1.DryRunAll {
					return fmt.Errorf("expected DryRun=All, got %v", opts.DryRun)
				}
				if w.Spec.Title == "forbidden" {
					valCalls++
					if valCalls < 3 {
						// Validating webhook has not propagated yet.
						return nil
					}
					return forbiddenDenial
				}
				mutCalls++
				if w.Annotations == nil {
					w.Annotations = map[string]string{}
				}
				w.Annotations[webhooks.DefaultedAnnotation] = "widget-webhook"
				return nil
			},
		}
		if err := waitForAdmissionWebhooksReady(ctx, fc, "ns", 10*time.Millisecond, 2*time.Second); err != nil {
			t.Fatalf("expected readiness to succeed once both hooks propagated, got: %v", err)
		}
		if mutCalls < 3 || valCalls != 3 {
			t.Fatalf("expected readiness to wait until 3rd validating probe (mutCalls=%d, valCalls=%d)", mutCalls, valCalls)
		}
	})

	t.Run("FailsWhenValidatingNeverRejects", func(t *testing.T) {
		fc := &fakeDryRunClient{
			onCreate: func(w *widgetv1.Widget, _ *client.CreateOptions) error {
				if w.Spec.Title != "forbidden" {
					if w.Annotations == nil {
						w.Annotations = map[string]string{}
					}
					w.Annotations[webhooks.DefaultedAnnotation] = "widget-webhook"
				}
				return nil
			},
		}
		err := waitForAdmissionWebhooksReady(ctx, fc, "ns", 15*time.Millisecond, 120*time.Millisecond)
		if err == nil {
			t.Fatalf("expected readiness to fail when validating webhook never rejects forbidden probe")
		}
		if !strings.Contains(err.Error(), "validating webhook not ready") {
			t.Fatalf("expected validating webhook error, got: %v", err)
		}
	})

	t.Run("FailsWhenValidatingReturnsUnexpectedError", func(t *testing.T) {
		fc := &fakeDryRunClient{
			onCreate: func(w *widgetv1.Widget, _ *client.CreateOptions) error {
				if w.Spec.Title == "forbidden" {
					return apierrors.NewInternalError(errors.New("unrelated webhook transport error"))
				}
				if w.Annotations == nil {
					w.Annotations = map[string]string{}
				}
				w.Annotations[webhooks.DefaultedAnnotation] = "widget-webhook"
				return nil
			},
		}
		err := waitForAdmissionWebhooksReady(ctx, fc, "ns", 15*time.Millisecond, 120*time.Millisecond)
		if err == nil {
			t.Fatalf("expected readiness to fail on non-denial validating error")
		}
		if !strings.Contains(err.Error(), "validating webhook not ready") {
			t.Fatalf("expected validating webhook error, got: %v", err)
		}
	})

	t.Run("FailsWhenMutatingNeverDefaults", func(t *testing.T) {
		fc := &fakeDryRunClient{
			onCreate: func(w *widgetv1.Widget, _ *client.CreateOptions) error {
				if w.Spec.Title == "forbidden" {
					return forbiddenDenial
				}
				return nil
			},
		}
		err := waitForAdmissionWebhooksReady(ctx, fc, "ns", 15*time.Millisecond, 120*time.Millisecond)
		if err == nil {
			t.Fatalf("expected readiness to fail when mutating webhook never defaults")
		}
		if !strings.Contains(err.Error(), "mutating webhook not ready") {
			t.Fatalf("expected mutating webhook error, got: %v", err)
		}
	})
}

func waitForReadyLines(t *testing.T, readyFile string, minLines int, timeout time.Duration, desc string) []string {
	t.Helper()
	lines, err := pollReadyFile(readyFile, minLines, timeout, nil)
	if err != nil {
		t.Fatalf("%s never became ready: %v", desc, err)
	}
	return lines
}

func waitForReadyPID(t *testing.T, readyFile string, minLines int, timeout time.Duration, desc string) int {
	t.Helper()
	lines := waitForReadyLines(t, readyFile, minLines, timeout, desc)
	pid, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || pid <= 0 {
		t.Fatalf("%s wrote invalid pid line %q", desc, lines[0])
	}
	return pid
}

func assertListening(t *testing.T, addr, desc string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("expected %s to listen on %s: %v", desc, addr, err)
	}
	_ = conn.Close()
}

func waitForListenerReleased(t *testing.T, addr string, timeout time.Duration, desc string) {
	t.Helper()
	releaseDeadline := time.Now().Add(timeout)
	var lastListenErr error
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			_ = ln.Close()
			return
		}
		lastListenErr = err
		if time.Now().After(releaseDeadline) {
			t.Fatalf("listener %s was NOT released after %s: %v", addr, desc, lastListenErr)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestHarnessInterruptReleasesListener runs every interrupt / hard-kill case
// under a test-owned subreaper. The test signals only its own direct child
// (the subreaper, via pidfd) and the subreaper signals only ITS direct child;
// every other process is signaled and reaped solely by its own spawner, or
// (once orphaned) reaped by the subreaper. PIDs read from ready files are
// only compared against the subreaper's reap log, never signaled or opened.
func TestHarnessInterruptReleasesListener(t *testing.T) {
	const (
		parentMode = "parent-harness-interrupt"
		outerMode  = "outer-harness-interrupt"
	)
	cases := []struct {
		name      string
		childMode string
		// sig is sent to the subreaper's direct child; 0 instead closes that
		// child's parent-death pipe.
		sig           syscall.Signal
		ignoreSIGTERM bool
		mockDeathPipe bool
		mockPdeathsig bool
		linuxOnly     bool
		// wantMockReap is the mock's exit status as reaped by the subreaper
		// after it was orphaned ("" = reaped by its own parent; "any").
		wantMockReap      string
		wantParentOrphans bool
	}{
		{name: "SIGINT", childMode: parentMode, sig: syscall.SIGINT, mockDeathPipe: true, mockPdeathsig: true},
		{name: "SIGTERM", childMode: parentMode, sig: syscall.SIGTERM, mockDeathPipe: true, mockPdeathsig: true},
		// Kernel Pdeathsig alone (death pipe opted out) must SIGKILL a mock
		// that ignores SIGTERM when its parent is SIGKILLed.
		{name: "SIGKILL_Pdeathsig", childMode: parentMode, sig: syscall.SIGKILL, ignoreSIGTERM: true,
			mockPdeathsig: true, linuxOnly: true, wantMockReap: "signal=9"},
		// The parent-death pipe alone (no Pdeathsig, as on Darwin) must end a
		// SIGTERM-ignoring mock as soon as its immediate parent is SIGKILLed:
		// the mock exits 0 on EOF, so no signal reached it.
		{name: "SIGKILL_MockDeathPipeWithoutPdeathsig", childMode: parentMode, sig: syscall.SIGKILL, ignoreSIGTERM: true,
			mockDeathPipe: true, wantMockReap: "exit=0"},
		{name: "ParentDeathPipeEOF", childMode: parentMode, mockDeathPipe: true, mockPdeathsig: true},
		{name: "OuterSIGKILL_CleansUpParentAndMock", childMode: outerMode, sig: syscall.SIGKILL, ignoreSIGTERM: true,
			mockDeathPipe: true, mockPdeathsig: true, wantMockReap: "any", wantParentOrphans: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.linuxOnly && goruntime.GOOS != "linux" {
				t.Skip("Pdeathsig is Linux-specific")
			}

			port := pickFreePort(t, "127.0.0.1")
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			tmp := t.TempDir()
			mockReadyFile := filepath.Join(tmp, "mock-ready.txt")
			parentReadyFile := filepath.Join(tmp, "parent-ready.txt")

			tree := startSubreaperTree(t, tc.childMode,
				"RK_MOCK_BIND_ADDR="+addr,
				"RK_MOCK_READY_FILE="+mockReadyFile,
				"RK_PARENT_READY_FILE="+parentReadyFile,
				"RK_MOCK_IGNORE_SIGTERM="+boolEnv(tc.ignoreSIGTERM),
				"RK_MOCK_DEATH_PIPE="+boolEnv(tc.mockDeathPipe),
				"RK_MOCK_PDEATHSIG="+boolEnv(tc.mockPdeathsig),
				"RK_PARENT_PROBE_SIGTERM=1",
			)

			// The parent harness announces itself only after its mock listens
			// (and, if stubborn, after it proved the mock ignores SIGTERM).
			lines := waitForReadyLines(t, parentReadyFile, 3, 15*time.Second, "parent harness helper")
			parentPID, _ := strconv.Atoi(strings.TrimSpace(lines[0]))
			mockPID, _ := strconv.Atoi(strings.TrimSpace(lines[1]))
			if parentPID <= 0 || mockPID <= 0 {
				t.Fatalf("parent harness wrote invalid ready file %q", lines)
			}
			assertListening(t, addr, "mock server before interrupt")
			if tc.ignoreSIGTERM && lines[2] != "sigterm-probe-ok" {
				t.Fatalf("parent harness did not prove the mock ignores SIGTERM: %q", lines[2])
			}

			if tc.sig != 0 {
				tree.signalChild(t, tc.sig)
			} else {
				tree.command(t, "close-child-pipe")
			}

			waitForListenerReleased(t, addr, 10*time.Second,
				fmt.Sprintf("%s (parent pid %d, mock pid %d)", tc.name, parentPID, mockPID))
			rep := tree.waitAllReaped(t, 20*time.Second)

			if goruntime.GOOS != "linux" {
				return
			}
			if !rep.subreaper {
				t.Fatalf("PR_SET_CHILD_SUBREAPER failed on Linux; report:\n%s", rep.raw)
			}
			if tc.wantMockReap != "" {
				got, ok := rep.reaped[mockPID]
				if !ok {
					t.Fatalf("orphaned mock pid %d was not reaped by the test-owned subreaper; report:\n%s", mockPID, rep.raw)
				}
				if tc.wantMockReap != "any" && got != tc.wantMockReap {
					t.Fatalf("orphaned mock pid %d reaped with %s, want %s; report:\n%s", mockPID, got, tc.wantMockReap, rep.raw)
				}
			}
			if tc.wantParentOrphans {
				if _, ok := rep.reaped[parentPID]; !ok {
					t.Fatalf("orphaned parent harness pid %d was not reaped by the test-owned subreaper; report:\n%s", parentPID, rep.raw)
				}
			}
		})
	}
}

// startMockWithDeathPipe starts the mock server as a direct managed child of
// the test binary WITH a parent-death pipe, so even where Pdeathsig does not
// exist (Darwin) killing the test binary closes the pipe and the mock exits
// and frees its port immediately.
func startMockWithDeathPipe(t *testing.T, addr, readyFile string, ignoreSIGTERM bool, opts managedProcessOptions) *managedProcess {
	t.Helper()
	proc, pipeW, err := spawnHelper("mock-server-listen", true, opts, mockEnv(addr, readyFile, ignoreSIGTERM)...)
	if err != nil {
		t.Fatalf("start mock server: %v", err)
	}
	t.Cleanup(func() {
		_ = pipeW.Close()
		if !proc.exited() {
			_, _ = proc.terminate(signalShutdownGrace)
		}
	})
	return proc
}

func TestManagedProcessTerminateEscalatesAfterSIGTERM(t *testing.T) {
	t.Run("CooperativeExitsOnSIGTERM", func(t *testing.T) {
		port := pickFreePort(t, "127.0.0.1")
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		readyFile := filepath.Join(t.TempDir(), "ready.txt")

		proc := startMockWithDeathPipe(t, addr, readyFile, false, managedProcessOptions{})

		_ = waitForReadyPID(t, readyFile, 2, 10*time.Second, "cooperative mock")
		assertListening(t, addr, "cooperative mock")

		waitErr, killed := proc.terminate(2 * time.Second)
		if killed {
			t.Fatalf("expected cooperative mock to exit gracefully on SIGTERM without SIGKILL escalation")
		}
		if waitErr != nil {
			t.Fatalf("expected cooperative mock to exit 0 on SIGTERM, got: %v", waitErr)
		}
		waitForListenerReleased(t, addr, 5*time.Second, "cooperative SIGTERM teardown")
	})

	t.Run("StubbornEscalatesToSIGKILL", func(t *testing.T) {
		port := pickFreePort(t, "127.0.0.1")
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		readyFile := filepath.Join(t.TempDir(), "ready.txt")

		proc := startMockWithDeathPipe(t, addr, readyFile, true, managedProcessOptions{})

		_ = waitForReadyPID(t, readyFile, 2, 10*time.Second, "stubborn mock")
		assertListening(t, addr, "stubborn mock")

		_, killed := proc.terminate(150 * time.Millisecond)
		if !killed {
			t.Fatalf("expected stubborn mock ignoring SIGTERM to require SIGKILL escalation")
		}
		if !proc.exited() {
			t.Fatalf("expected managedProcess.exited() to be true after terminate")
		}
		waitForListenerReleased(t, addr, 5*time.Second, "stubborn SIGKILL escalation")
	})
}

// TestManagedProcessPidfdPollErrorKeepsSignalingArmed injects a pidfd poll
// failure into the pre-reap exit watch: signaling must stay armed (no
// disarm, no "reaping"), terminate() must still SIGTERM then SIGKILL the
// stubborn child, and teardown must finish (exit confirmed via waitid
// WNOWAIT before reaping) instead of hanging in an unbounded cmd.Wait.
func TestManagedProcessPidfdPollErrorKeepsSignalingArmed(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("pidfd exit polling is Linux-specific")
	}
	port := pickFreePort(t, "127.0.0.1")
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	readyFile := filepath.Join(t.TempDir(), "ready.txt")

	proc := startMockWithDeathPipe(t, addr, readyFile, true, managedProcessOptions{pollErr: syscall.EIO})
	if proc.handle == nil || !proc.handle.supportsExitPoll() {
		t.Skip("kernel does not support pidfd_open")
	}
	_ = waitForReadyPID(t, readyFile, 2, 10*time.Second, "stubborn mock")
	assertListening(t, addr, "stubborn mock")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, pollErr, _ := proc.exitWatch(); pollErr != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("injected pidfd poll error was never observed by the exit watch")
		}
		time.Sleep(10 * time.Millisecond)
	}
	via, pollErr, reaping := proc.exitWatch()
	if !errors.Is(pollErr, syscall.EIO) {
		t.Fatalf("exit watch recorded %v, want injected EIO", pollErr)
	}
	if via != "" || reaping {
		t.Fatalf("poll error must not be treated as exit (via=%q reaping=%v)", via, reaping)
	}
	if proc.handle.isDisarmed() {
		t.Fatalf("poll error disarmed the process handle")
	}
	if exited, err := proc.handle.waitUntilExited(); exited || !errors.Is(err, syscall.EIO) {
		t.Fatalf("waitUntilExited() = (%v, %v), want (false, EIO)", exited, err)
	}
	if err := proc.signal(syscall.Signal(0)); err != nil {
		t.Fatalf("signaling must stay armed after a poll error: %v", err)
	}

	type result struct {
		err    error
		killed bool
	}
	done := make(chan result, 1)
	go func() {
		err, killed := proc.terminate(150 * time.Millisecond)
		done <- result{err, killed}
	}()
	select {
	case r := <-done:
		if !r.killed {
			t.Fatalf("expected SIGKILL escalation for SIGTERM-ignoring child, got err=%v", r.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("teardown hung after pidfd poll error (signaling disarmed?)")
	}
	if via, _, _ := proc.exitWatch(); via != "waitid" {
		t.Fatalf("exit must be confirmed via waitid WNOWAIT before reaping, got %q", via)
	}
	waitForListenerReleased(t, addr, 5*time.Second, "terminate after pidfd poll error")
}

func TestProcessHandleZombieExitAndDisarmedCleanup(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("pidfd zombie exit detection is Linux-specific")
	}

	// Spawn a short-lived direct child without calling cmd.Wait yet so it
	// becomes a real unreaped zombie in the process table.
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "RK_HARNESS_TEST_HELPER=exit-immediately")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start exit-immediately helper: %v", err)
	}
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Wait()
		}
	}()

	pid := cmd.Process.Pid
	h, err := openProcessHandle(pid)
	if err != nil {
		t.Fatalf("openProcessHandle(%d): %v", pid, err)
	}
	defer h.close()
	if !h.supportsExitPoll() {
		t.Skip("kernel does not support pidfd_open")
	}

	// Open a second handle that stays armed across cmd.Wait() so we can verify
	// identity-stable pidfd_send_signal returns ESRCH after reaping.
	reapedHandle, err := openProcessHandle(pid)
	if err != nil {
		t.Fatalf("openProcessHandle(%d) second handle: %v", pid, err)
	}
	defer reapedHandle.close()

	// Wait for termination via pidfd POLLIN BEFORE reaping the child.
	if err := h.waitExit(5 * time.Second); err != nil {
		t.Fatalf("waitExit failed on unreaped zombie pid %d: %v", pid, err)
	}

	// Confirm the child is genuinely an unreaped zombie: kill(pid, 0) still
	// succeeds (which is why polling kill(pid, 0) hangs on unreaped orphans).
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("expected unreaped zombie pid %d to still answer kill(0)==nil, got: %v", pid, err)
	}

	// Confirmed exit must disarm cleanup so signal() becomes a no-op.
	if !h.isDisarmed() {
		t.Fatalf("expected processHandle to be disarmed after waitExit")
	}
	if err := h.signal(syscall.SIGKILL); err != nil || !h.isDisarmed() {
		t.Fatalf("disarmed processHandle must not signal (err=%v)", err)
	}

	// Now reap the zombie and verify pidfd_send_signal returns ESRCH (and
	// disarms the handle) rather than targeting any future reused PID.
	if err := cmd.Wait(); err != nil {
		t.Fatalf("reap exit-immediately helper: %v", err)
	}
	reaped = true

	if err := reapedHandle.signal(syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected ESRCH from pidfd_send_signal on reaped pid %d, got: %v", pid, err)
	}
	if !reapedHandle.isDisarmed() {
		t.Fatalf("expected handle to be disarmed after ESRCH")
	}
}

func TestHarnessStartupCrashRetainsArtifacts(t *testing.T) {
	if os.Getenv("RK_HARNESS_CRASH_CHILD") == "1" {
		StartShippedServer(t)
		return
	}

	artifactsDir := t.TempDir()
	fakeBin := filepath.Join(t.TempDir(), "fake-rustkube-server-single")
	script := `#!/bin/sh
audit=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --audit-log) audit="$2"; shift 2 ;;
    *) shift ;;
  esac
done
echo "fake-server stdout: boot sequence started"
echo "fake-server stderr: fatal startup crash marker" >&2
if [ -n "$audit" ]; then
  printf '{"stage":"startup","error":"simulated_crash"}\n' > "$audit"
fi
exit 42
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake crashing server script: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestHarnessStartupCrashRetainsArtifacts$")
	cmd.Env = append(os.Environ(),
		"RK_HARNESS_CRASH_CHILD=1",
		"RK_SERVER_SINGLE_BIN="+fakeBin,
		"RK_OPERATOR_ARTIFACTS_DIR="+artifactsDir,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected child test to fail on server startup crash, but it exited 0:\n%s", string(out))
	}

	dstDir := artifactTestDir(artifactsDir, "TestHarnessStartupCrashRetainsArtifacts")
	serverLog, err := os.ReadFile(filepath.Join(dstDir, "server.log"))
	if err != nil {
		t.Fatalf("expected retained server.log in %s after startup crash: %v\nsubprocess output:\n%s", dstDir, err, string(out))
	}
	for _, want := range []string{
		"fake-server stdout: boot sequence started",
		"fake-server stderr: fatal startup crash marker",
	} {
		if !strings.Contains(string(serverLog), want) {
			t.Fatalf("retained server.log missing %q; got:\n%s", want, string(serverLog))
		}
	}

	auditLog, err := os.ReadFile(filepath.Join(dstDir, "audit.log"))
	if err != nil {
		t.Fatalf("expected retained audit.log in %s after startup crash: %v", dstDir, err)
	}
	if !strings.Contains(string(auditLog), `"simulated_crash"`) {
		t.Fatalf("retained audit.log missing expected marker; got:\n%s", string(auditLog))
	}
}
