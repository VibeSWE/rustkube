package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func watchDeathPipe(pipe *os.File) <-chan struct{} {
	closed := make(chan struct{})
	if pipe == nil {
		return closed
	}
	go func() {
		defer close(closed)
		defer pipe.Close()
		var buf [1]byte
		_, _ = pipe.Read(buf[:])
	}()
	return closed
}

// startHelperWithDeathPipe starts a test-binary helper via startManagedProcess
// (Linux Pdeathsig=SIGKILL on a locked OS thread + SIGINT/SIGTERM cleanup) AND
// attaches an inherited death-watch pipe whose EOF notifies the helper if the
// caller exits or closes the pipe.
func startHelperWithDeathPipe(helperMode string, extraEnv ...string) (*managedProcess, *os.File, error) {
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("create death pipe: %w", err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.ExtraFiles = []*os.File{pipeR}
	env := append(os.Environ(),
		"RK_HARNESS_TEST_HELPER="+helperMode,
		"RK_PARENT_DEATH_PIPE_FD=3",
	)
	env = append(env, extraEnv...)
	cmd.Env = env

	proc, err := startManagedProcess(cmd)
	_ = pipeR.Close()
	if err != nil {
		_ = pipeW.Close()
		return nil, nil, err
	}
	return proc, pipeW, nil
}

func startParentHarnessHelper(addr, childReadyFile, parentReadyFile string, ignoreSIGTERM bool) (*managedProcess, *os.File, error) {
	ignoreVal := "0"
	if ignoreSIGTERM {
		ignoreVal = "1"
	}
	return startHelperWithDeathPipe(
		"parent-harness-interrupt",
		"RK_MOCK_BIND_ADDR="+addr,
		"RK_MOCK_READY_FILE="+childReadyFile,
		"RK_PARENT_READY_FILE="+parentReadyFile,
		"RK_MOCK_IGNORE_SIGTERM="+ignoreVal,
	)
}

func runMockListeningServer() {
	var bindAddr string
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "--bind-addr" && i+1 < len(os.Args) {
			bindAddr = os.Args[i+1]
			i++
		}
	}
	if bindAddr == "" {
		fmt.Fprintln(os.Stderr, "mock-server-listen: missing --bind-addr")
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
	if ignoreSIGTERM {
		time.Sleep(maxMockLifetime)
		_ = ln.Close()
		os.Exit(0)
	}

	select {
	case <-sigCh:
	case <-time.After(maxMockLifetime):
	}
	_ = ln.Close()
	os.Exit(0)
}

func runParentHarnessInterruptHelper() {
	deathPipe := takeParentDeathPipe()
	pipeClosed := watchDeathPipe(deathPipe)

	bindAddr := os.Getenv("RK_MOCK_BIND_ADDR")
	readyFile := os.Getenv("RK_MOCK_READY_FILE")
	parentReadyFile := os.Getenv("RK_PARENT_READY_FILE")
	ignoreSIGTERM := os.Getenv("RK_MOCK_IGNORE_SIGTERM")
	if bindAddr == "" || readyFile == "" {
		fmt.Fprintln(os.Stderr, "parent-harness-interrupt: missing RK_MOCK_BIND_ADDR or RK_MOCK_READY_FILE")
		os.Exit(2)
	}
	cmd := exec.Command(os.Args[0], "--bind-addr", bindAddr)
	cmd.Env = append(os.Environ(),
		"RK_HARNESS_TEST_HELPER=mock-server-listen",
		"RK_MOCK_READY_FILE="+readyFile,
		"RK_MOCK_IGNORE_SIGTERM="+ignoreSIGTERM,
		"RK_PARENT_DEATH_PIPE_FD=",
		"RK_PARENT_READY_FILE=",
	)
	mockProc, err := startManagedProcess(cmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parent-harness-interrupt: startManagedProcess: %v\n", err)
		os.Exit(2)
	}
	if parentReadyFile != "" {
		if err := writeReadyFile(parentReadyFile, fmt.Sprintf("%d\n", os.Getpid())); err != nil {
			fmt.Fprintf(os.Stderr, "parent-harness-interrupt: %v\n", err)
			_, _ = mockProc.terminate(signalShutdownGrace)
			os.Exit(2)
		}
	}

	const maxHelperLifetime = 60 * time.Second
	timer := time.NewTimer(maxHelperLifetime)
	defer timer.Stop()

	select {
	case <-pipeClosed:
		_, _ = mockProc.terminate(signalShutdownGrace)
		os.Exit(0)
	case <-timer.C:
		_, _ = mockProc.terminate(signalShutdownGrace)
		os.Exit(1)
	case <-mockProc.done:
		os.Exit(0)
	}
}

func runOuterHarnessInterruptHelper() {
	deathPipe := takeParentDeathPipe()
	pipeClosed := watchDeathPipe(deathPipe)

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

func waitForReadyPID(t *testing.T, readyFile string, minLines int, timeout time.Duration, desc string) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(readyFile)
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) >= minLines {
				pid, parseErr := strconv.Atoi(strings.TrimSpace(lines[0]))
				if parseErr == nil && pid > 0 {
					return pid
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never became ready (file %s)", desc, readyFile)
		}
		time.Sleep(25 * time.Millisecond)
	}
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

func TestHarnessInterruptReleasesListener(t *testing.T) {
	cases := []struct {
		name          string
		sig           syscall.Signal
		ignoreSIGTERM bool
		linuxOnly     bool
	}{
		{name: "SIGINT", sig: syscall.SIGINT},
		{name: "SIGTERM", sig: syscall.SIGTERM},
		{name: "SIGKILL_Pdeathsig", sig: syscall.SIGKILL, ignoreSIGTERM: true, linuxOnly: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.linuxOnly && goruntime.GOOS != "linux" {
				t.Skip("Pdeathsig is Linux-specific")
			}

			port := pickFreePort(t, "127.0.0.1")
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			readyFile := filepath.Join(t.TempDir(), "ready.txt")

			parentProc, parentPipeW, err := startParentHarnessHelper(addr, readyFile, "", tc.ignoreSIGTERM)
			if err != nil {
				t.Fatalf("start parent harness helper: %v", err)
			}

			var childHandle *processHandle
			t.Cleanup(func() {
				_ = parentPipeW.Close()
				if !parentProc.exited() {
					_, _ = parentProc.terminate(signalShutdownGrace)
				}
				if childHandle != nil {
					childHandle.killIfArmed()
					childHandle.close()
				}
			})

			// Wait for the spawned mock server to announce its PID and listen on addr.
			childPID := waitForReadyPID(t, readyFile, 2, 10*time.Second, "mock child listener")
			childHandle, err = openProcessHandle(childPID)
			if err != nil {
				t.Fatalf("open process handle for mock child pid %d: %v", childPID, err)
			}

			// Confirm the mock server is actively listening and alive before interrupting parent.
			assertListening(t, addr, "mock server before interrupt")
			if childHandle.hasExited() {
				t.Fatalf("mock child pid %d already exited before parent interrupt", childPID)
			}

			if tc.ignoreSIGTERM {
				// Prove the mock server genuinely ignores SIGTERM so this case
				// cannot pass unless Pdeathsig delivers SIGKILL.
				if err := childHandle.signal(syscall.SIGTERM); err != nil {
					t.Fatalf("probe SIGTERM to stubborn mock pid %d: %v", childPID, err)
				}
				time.Sleep(75 * time.Millisecond)
				if childHandle.hasExited() {
					t.Fatalf("stubborn mock pid %d unexpectedly exited on SIGTERM probe", childPID)
				}
				assertListening(t, addr, "stubborn mock server after SIGTERM probe")
			}

			// Interrupt the parent harness process via its identity-stable handle.
			if err := parentProc.signal(tc.sig); err != nil {
				t.Fatalf("send %v to parent harness pid %d: %v", tc.sig, parentProc.pid, err)
			}

			select {
			case <-parentProc.done:
			case <-time.After(10 * time.Second):
				t.Fatalf("parent harness pid %d did not exit after %v", parentProc.pid, tc.sig)
			}

			// Verify both that the listener port is released (re-bindable) and the
			// child process has exited (detected via pidfd POLLIN on Linux, even if
			// unreaped as a zombie; also disarms childHandle so cleanup sends no signal).
			waitForListenerReleased(t, addr, 5*time.Second, fmt.Sprintf("interrupting parent with %v (child pid %d)", tc.sig, childPID))
			if err := childHandle.waitExit(5 * time.Second); err != nil {
				t.Fatalf("mock server child pid %d did not exit after parent received %v: %v", childPID, tc.sig, err)
			}
			if !childHandle.isDisarmed() {
				t.Fatalf("expected child process handle to be disarmed after confirmed exit")
			}
		})
	}

	t.Run("ParentDeathPipeEOF", func(t *testing.T) {
		port := pickFreePort(t, "127.0.0.1")
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		readyFile := filepath.Join(t.TempDir(), "ready.txt")

		parentProc, parentPipeW, err := startParentHarnessHelper(addr, readyFile, "", false)
		if err != nil {
			t.Fatalf("start parent harness helper: %v", err)
		}

		var childHandle *processHandle
		t.Cleanup(func() {
			_ = parentPipeW.Close()
			if !parentProc.exited() {
				_, _ = parentProc.terminate(signalShutdownGrace)
			}
			if childHandle != nil {
				childHandle.killIfArmed()
				childHandle.close()
			}
		})

		childPID := waitForReadyPID(t, readyFile, 2, 10*time.Second, "mock child listener")
		childHandle, err = openProcessHandle(childPID)
		if err != nil {
			t.Fatalf("open process handle for mock child pid %d: %v", childPID, err)
		}
		assertListening(t, addr, "mock server before closing death pipe")

		// Closing the outer death pipe simulates outer test process death on
		// platforms without Pdeathsig; parent helper must tear down the mock and exit.
		if err := parentPipeW.Close(); err != nil {
			t.Fatalf("close parent death pipe: %v", err)
		}

		select {
		case <-parentProc.done:
		case <-time.After(10 * time.Second):
			t.Fatalf("parent harness pid %d did not exit after death-pipe EOF", parentProc.pid)
		}
		waitForListenerReleased(t, addr, 5*time.Second, "parent death-pipe EOF")
		if err := childHandle.waitExit(5 * time.Second); err != nil {
			t.Fatalf("mock server child pid %d did not exit after death-pipe EOF: %v", childPID, err)
		}
	})

	t.Run("OuterSIGKILL_CleansUpParentAndMock", func(t *testing.T) {
		port := pickFreePort(t, "127.0.0.1")
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tmp := t.TempDir()
		parentReadyFile := filepath.Join(tmp, "parent-ready.txt")
		childReadyFile := filepath.Join(tmp, "child-ready.txt")

		outerProc, outerPipeW, err := startHelperWithDeathPipe(
			"outer-harness-interrupt",
			"RK_MOCK_BIND_ADDR="+addr,
			"RK_PARENT_READY_FILE="+parentReadyFile,
			"RK_MOCK_READY_FILE="+childReadyFile,
			"RK_MOCK_IGNORE_SIGTERM=1",
		)
		if err != nil {
			t.Fatalf("start outer harness helper: %v", err)
		}

		var parentHandle, childHandle *processHandle
		t.Cleanup(func() {
			_ = outerPipeW.Close()
			if !outerProc.exited() {
				_, _ = outerProc.terminate(signalShutdownGrace)
			}
			if parentHandle != nil {
				parentHandle.killIfArmed()
				parentHandle.close()
			}
			if childHandle != nil {
				childHandle.killIfArmed()
				childHandle.close()
			}
		})

		parentPID := waitForReadyPID(t, parentReadyFile, 1, 10*time.Second, "intermediate parent helper")
		parentHandle, err = openProcessHandle(parentPID)
		if err != nil {
			t.Fatalf("open process handle for intermediate parent pid %d: %v", parentPID, err)
		}

		childPID := waitForReadyPID(t, childReadyFile, 2, 10*time.Second, "mock child listener")
		childHandle, err = openProcessHandle(childPID)
		if err != nil {
			t.Fatalf("open process handle for mock child pid %d: %v", childPID, err)
		}

		assertListening(t, addr, "mock server before outer SIGKILL")
		if parentHandle.hasExited() {
			t.Fatalf("intermediate parent pid %d already exited before outer SIGKILL", parentPID)
		}
		if childHandle.hasExited() {
			t.Fatalf("mock child pid %d already exited before outer SIGKILL", childPID)
		}

		// Hard-kill the outer helper (simulating SIGKILL of the outer `go test` binary).
		if err := outerProc.signal(syscall.SIGKILL); err != nil {
			t.Fatalf("send SIGKILL to outer helper pid %d: %v", outerProc.pid, err)
		}
		select {
		case <-outerProc.done:
		case <-time.After(10 * time.Second):
			t.Fatalf("outer helper pid %d did not exit after SIGKILL", outerProc.pid)
		}

		// Both the intermediate parent helper AND the SIGTERM-ignoring mock server
		// must exit and free the listening socket.
		waitForListenerReleased(t, addr, 10*time.Second, fmt.Sprintf("outer SIGKILL (parent pid %d, child pid %d)", parentPID, childPID))
		if err := parentHandle.waitExit(10 * time.Second); err != nil {
			t.Fatalf("intermediate parent pid %d did not exit after outer SIGKILL: %v", parentPID, err)
		}
		if err := childHandle.waitExit(10 * time.Second); err != nil {
			t.Fatalf("mock server child pid %d did not exit after outer SIGKILL: %v", childPID, err)
		}
		if !parentHandle.isDisarmed() || !childHandle.isDisarmed() {
			t.Fatalf("expected both handles to be disarmed after confirmed exit")
		}
	})
}

func TestManagedProcessTerminateEscalatesAfterSIGTERM(t *testing.T) {
	t.Run("CooperativeExitsOnSIGTERM", func(t *testing.T) {
		port := pickFreePort(t, "127.0.0.1")
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		readyFile := filepath.Join(t.TempDir(), "ready.txt")

		cmd := exec.Command(os.Args[0], "--bind-addr", addr)
		cmd.Env = append(os.Environ(),
			"RK_HARNESS_TEST_HELPER=mock-server-listen",
			"RK_MOCK_READY_FILE="+readyFile,
			"RK_MOCK_IGNORE_SIGTERM=0",
		)
		proc, err := startManagedProcess(cmd)
		if err != nil {
			t.Fatalf("startManagedProcess: %v", err)
		}
		t.Cleanup(func() {
			if !proc.exited() {
				_, _ = proc.terminate(signalShutdownGrace)
			}
		})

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

		cmd := exec.Command(os.Args[0], "--bind-addr", addr)
		cmd.Env = append(os.Environ(),
			"RK_HARNESS_TEST_HELPER=mock-server-listen",
			"RK_MOCK_READY_FILE="+readyFile,
			"RK_MOCK_IGNORE_SIGTERM=1",
		)
		proc, err := startManagedProcess(cmd)
		if err != nil {
			t.Fatalf("startManagedProcess: %v", err)
		}
		t.Cleanup(func() {
			if !proc.exited() {
				_, _ = proc.terminate(signalShutdownGrace)
			}
		})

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

	// Confirmed exit must disarm cleanup so killIfArmed issues zero signals.
	if !h.isDisarmed() {
		t.Fatalf("expected processHandle to be disarmed after waitExit")
	}
	if h.killIfArmed() {
		t.Fatalf("disarmed processHandle unexpectedly issued a signal in killIfArmed")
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
