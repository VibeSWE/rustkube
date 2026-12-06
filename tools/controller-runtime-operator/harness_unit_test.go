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
	}
	os.Exit(m.Run())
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
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mock-server-listen: listen %s: %v\n", bindAddr, err)
		os.Exit(2)
	}
	defer ln.Close()

	if readyFile := os.Getenv("RK_MOCK_READY_FILE"); readyFile != "" {
		tmp := readyFile + ".tmp"
		payload := fmt.Sprintf("%d\n%s\n", os.Getpid(), ln.Addr().String())
		if err := os.WriteFile(tmp, []byte(payload), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "mock-server-listen: write ready tmp: %v\n", err)
			os.Exit(2)
		}
		if err := os.Rename(tmp, readyFile); err != nil {
			fmt.Fprintf(os.Stderr, "mock-server-listen: rename ready file: %v\n", err)
			os.Exit(2)
		}
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	<-sigCh
	_ = ln.Close()
	os.Exit(0)
}

func runParentHarnessInterruptHelper() {
	bindAddr := os.Getenv("RK_MOCK_BIND_ADDR")
	readyFile := os.Getenv("RK_MOCK_READY_FILE")
	if bindAddr == "" || readyFile == "" {
		fmt.Fprintln(os.Stderr, "parent-harness-interrupt: missing RK_MOCK_BIND_ADDR or RK_MOCK_READY_FILE")
		os.Exit(2)
	}
	cmd := exec.Command(os.Args[0], "--bind-addr", bindAddr)
	cmd.Env = append(os.Environ(),
		"RK_HARNESS_TEST_HELPER=mock-server-listen",
		"RK_MOCK_READY_FILE="+readyFile,
	)
	if _, err := startManagedProcess(cmd); err != nil {
		fmt.Fprintf(os.Stderr, "parent-harness-interrupt: startManagedProcess: %v\n", err)
		os.Exit(2)
	}
	select {}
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

func TestHarnessInterruptReleasesListener(t *testing.T) {
	cases := []struct {
		name      string
		sig       syscall.Signal
		linuxOnly bool
	}{
		{name: "SIGINT", sig: syscall.SIGINT},
		{name: "SIGTERM", sig: syscall.SIGTERM},
		{name: "SIGKILL_Pdeathsig", sig: syscall.SIGKILL, linuxOnly: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.linuxOnly && goruntime.GOOS != "linux" {
				t.Skip("Pdeathsig is Linux-specific")
			}

			port := pickFreePort(t, "127.0.0.1")
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			readyFile := filepath.Join(t.TempDir(), "ready.txt")

			parentCmd := exec.Command(os.Args[0])
			parentCmd.Env = append(os.Environ(),
				"RK_HARNESS_TEST_HELPER=parent-harness-interrupt",
				"RK_MOCK_BIND_ADDR="+addr,
				"RK_MOCK_READY_FILE="+readyFile,
			)
			if err := parentCmd.Start(); err != nil {
				t.Fatalf("start parent harness helper: %v", err)
			}

			var childPID int
			t.Cleanup(func() {
				if parentCmd.Process != nil {
					_ = syscall.Kill(parentCmd.Process.Pid, syscall.SIGKILL)
				}
				if childPID > 0 {
					_ = syscall.Kill(-childPID, syscall.SIGKILL)
					_ = syscall.Kill(childPID, syscall.SIGKILL)
				}
			})

			// Wait for the spawned mock server to announce its PID and listen on addr.
			deadline := time.Now().Add(10 * time.Second)
			for {
				raw, err := os.ReadFile(readyFile)
				if err == nil {
					lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
					if len(lines) >= 2 {
						pid, parseErr := strconv.Atoi(strings.TrimSpace(lines[0]))
						if parseErr == nil && pid > 0 {
							childPID = pid
							break
						}
					}
				}
				if time.Now().After(deadline) {
					t.Fatalf("mock child listener never became ready (file %s)", readyFile)
				}
				time.Sleep(25 * time.Millisecond)
			}

			// Confirm the mock server is actively listening before interrupting parent.
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				t.Fatalf("expected mock server to listen on %s before interrupt: %v", addr, err)
			}
			_ = conn.Close()

			// Interrupt the parent harness process.
			if err := syscall.Kill(parentCmd.Process.Pid, tc.sig); err != nil {
				t.Fatalf("send %v to parent harness pid %d: %v", tc.sig, parentCmd.Process.Pid, err)
			}

			parentDone := make(chan error, 1)
			go func() { parentDone <- parentCmd.Wait() }()
			select {
			case <-parentDone:
			case <-time.After(10 * time.Second):
				t.Fatalf("parent harness pid %d did not exit after %v", parentCmd.Process.Pid, tc.sig)
			}

			// Verify both that the listener port is released (re-bindable) and the
			// child process has exited (no orphaned server left running).
			releaseDeadline := time.Now().Add(5 * time.Second)
			var lastListenErr error
			for {
				ln, err := net.Listen("tcp", addr)
				if err == nil {
					_ = ln.Close()
					break
				}
				lastListenErr = err
				if time.Now().After(releaseDeadline) {
					t.Fatalf("listener %s was NOT released after interrupting parent with %v (child pid %d): %v", addr, tc.sig, childPID, lastListenErr)
				}
				time.Sleep(25 * time.Millisecond)
			}

			exitDeadline := time.Now().Add(5 * time.Second)
			for {
				err := syscall.Kill(childPID, 0)
				if errors.Is(err, syscall.ESRCH) {
					break
				}
				if time.Now().After(exitDeadline) {
					t.Fatalf("mock server child pid %d is still alive after parent received %v (kill(0)=%v)", childPID, tc.sig, err)
				}
				time.Sleep(25 * time.Millisecond)
			}
		})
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
