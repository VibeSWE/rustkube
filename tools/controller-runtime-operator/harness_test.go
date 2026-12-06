// Package operator implements the Phase-2 RustKube build-graph test gate
// `test-controller-runtime-operator`: a real kubebuilder /
// `sigs.k8s.io/controller-runtime` Go operator and dynamic/metadata client
// suite running against the SHIPPED release `rustkube-server-single` binary
// (`server --single-node`, durable RaftStore, real HTTPS listener, persistent
// PKI and the admin mTLS kubeconfig it writes), never a test harness.
package operator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	widgetv1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	widgetv1alpha1 "rustkube.dev/tools/controller-runtime-operator/api/v1alpha1"
	"rustkube.dev/tools/controller-runtime-operator/webhooks"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

// serverBootTimeout bounds cold start of the release server (WAL probe,
// PKI generation, cluster bootstrap, RBAC sync, fake kubelet Node Ready).
const serverBootTimeout = 120 * time.Second

// serverStopTimeout bounds graceful SIGTERM shutdown of the release server.
const serverStopTimeout = 30 * time.Second

// ShippedServer is one ephemeral `rustkube-server-single server --single-node`
// process started from the release binary, reached only through the admin
// kubeconfig the server itself writes.
type ShippedServer struct {
	// URL is the HTTPS API endpoint from the server-written kubeconfig.
	URL string
	// Kubeconfig is the server-written admin kubeconfig (mTLS client cert).
	Kubeconfig string
	// CAPEM is the cluster CA the kubeconfig trusts.
	CAPEM []byte
	// Binary is the absolute path of the release binary under test.
	Binary string

	recorder *requestRecorder
}

// ObservedRequest is one request the test's REST clients sent, recorded on
// the client side of the real HTTPS connection (method, path+query, Accept
// header and response status).
type ObservedRequest struct {
	Method string
	Target string
	Accept string
	Status int
}

type requestRecorder struct {
	mu   sync.Mutex
	reqs []ObservedRequest
}

type recordingTransport struct {
	next http.RoundTripper
	rec  *requestRecorder
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.next.RoundTrip(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	rt.rec.mu.Lock()
	rt.rec.reqs = append(rt.rec.reqs, ObservedRequest{
		Method: req.Method,
		Target: req.URL.RequestURI(),
		Accept: req.Header.Get("Accept"),
		Status: status,
	})
	rt.rec.mu.Unlock()
	return resp, err
}

func resolveServerBinary(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RK_SERVER_SINGLE_BIN")
	if p == "" {
		targetDir := os.Getenv("CARGO_TARGET_DIR")
		if targetDir == "" {
			targetDir = filepath.Join("..", "..", "target")
		}
		p = filepath.Join(targetDir, "release", "rustkube-server-single")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatalf("resolve rustkube-server-single path %q: %v", p, err)
	}
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		t.Fatalf("release rustkube-server-single binary not found or not executable at %s (build with "+
			"`cargo build --release -p rustkube-server-single` or set RK_SERVER_SINGLE_BIN): %v", abs, err)
	}
	return abs
}

// logTail returns at most the last 8 KiB of the server log.
func logTail(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("<read %s: %v>", path, err)
	}
	const max = 8 * 1024
	if len(raw) > max {
		raw = raw[len(raw)-max:]
	}
	return string(raw)
}

// artifactTestDir returns the per-test artifact directory under dir,
// sanitizing path separators so subtest names cannot collide or escape dir.
func artifactTestDir(dir, testName string) string {
	safe := strings.NewReplacer("/", "_", "\\", "_").Replace(testName)
	return filepath.Join(dir, filepath.Base(safe))
}

// keepArtifacts copies the server log and JSON-lines audit log of a failed
// run into `$RK_OPERATOR_ARTIFACTS_DIR/<test>/` (no-op when unset).
func keepArtifacts(t *testing.T, paths ...string) {
	dir := os.Getenv("RK_OPERATOR_ARTIFACTS_DIR")
	if dir == "" {
		return
	}
	dst := artifactTestDir(dir, t.Name())
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Logf("keep artifacts: %v", err)
		return
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(dst, filepath.Base(p)), raw, 0o644); err != nil {
			t.Logf("keep artifact %s: %v", p, err)
		}
	}
	t.Logf("kept server artifacts in %s", dst)
}

// managedProcess tracks a spawned child process group tied to the test binary
// lifetime (via Linux Pdeathsig=SIGKILL on a locked OS thread + a
// SIGINT/SIGTERM handler that tears down active child process groups before
// exit). Only the spawning process ever signals or reaps it.
type managedProcess struct {
	pid     int
	done    chan struct{}
	waitErr error
	sigMu   sync.Mutex
	// reaping is set (under sigMu) only once termination is CONFIRMED before
	// cmd.Wait reaps (pidfd readable or waitid WNOWAIT), or after cmd.Wait
	// returned; from then on no signal is ever sent.
	reaping bool
	// reapUnconfirmed is set when cmd.Wait runs without a prior confirmed
	// exit (both pidfd poll and waitid WNOWAIT failed): signaling stays armed
	// but only through the identity-stable pidfd, never by numeric PGID.
	reapUnconfirmed bool
	// exitObservedVia records how termination was confirmed before reaping:
	// "pidfd", "waitid", or "" (unconfirmed; cmd.Wait only).
	exitObservedVia string
	// exitPollErr is the pidfd poll error that forced the waitid fallback.
	exitPollErr error
	handle      *processHandle
	termOnce    sync.Once
	killOnce    sync.Once
}

// managedProcessOptions tweaks startManagedProcessOpts for regressions.
type managedProcessOptions struct {
	// noPdeathsig spawns the child without Linux Pdeathsig so a regression can
	// prove the portable parent-death pipe works on its own.
	noPdeathsig bool
	// pollErr, when non-nil, injects a pidfd poll failure into the pre-reap
	// exit watch (unit tests only).
	pollErr error
}

const signalShutdownGrace = 5 * time.Second

var (
	processRegistryMu sync.Mutex
	activeProcesses   = map[int]*managedProcess{}
	signalHandlerOnce sync.Once
)

func installProcessSignalHandler() {
	signalHandlerOnce.Do(func() {
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			sig := <-ch
			terminateAllActiveProcesses(signalShutdownGrace)
			signal.Reset(sig)
			if s, ok := sig.(syscall.Signal); ok {
				_ = syscall.Kill(os.Getpid(), s)
			}
			os.Exit(130)
		}()
	})
}

func registerActiveProcess(p *managedProcess) {
	processRegistryMu.Lock()
	activeProcesses[p.pid] = p
	processRegistryMu.Unlock()
}

func unregisterActiveProcess(pid int) {
	processRegistryMu.Lock()
	delete(activeProcesses, pid)
	processRegistryMu.Unlock()
}

func terminateAllActiveProcesses(grace time.Duration) {
	processRegistryMu.Lock()
	procs := make([]*managedProcess, 0, len(activeProcesses))
	for _, p := range activeProcesses {
		procs = append(procs, p)
	}
	processRegistryMu.Unlock()

	var wg sync.WaitGroup
	for _, p := range procs {
		wg.Add(1)
		go func(proc *managedProcess) {
			defer wg.Done()
			_, _ = proc.terminate(grace)
		}(p)
	}
	wg.Wait()
}

func startManagedProcess(cmd *exec.Cmd) (*managedProcess, error) {
	return startManagedProcessOpts(cmd, managedProcessOptions{})
}

func startManagedProcessOpts(cmd *exec.Cmd, opts managedProcessOptions) (*managedProcess, error) {
	installProcessSignalHandler()
	configureChildSysProcAttr(cmd, !opts.noPdeathsig)

	started := make(chan error, 1)
	p := &managedProcess{done: make(chan struct{})}
	go func() {
		// Keep the OS thread that forks the child alive until cmd.Wait returns
		// so Linux PR_SET_PDEATHSIG fires only if this test binary exits.
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()

		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		pid := cmd.Process.Pid
		p.pid = pid
		// Opened by the parent before cmd.Wait, so the child cannot have been
		// reaped yet and the pidfd names exactly this process.
		if h, err := openProcessHandle(pid); err == nil {
			if opts.pollErr != nil {
				h.injectPollErr(opts.pollErr)
			}
			p.handle = h
		}
		registerActiveProcess(p)
		started <- nil

		// Confirm termination BEFORE cmd.Wait reaps the child so signaling is
		// disarmed while the PID/PGID is still guaranteed unreaped and cannot
		// be reused. Disarm ONLY on confirmed exit: if the pidfd poll fails,
		// fall back to waitid(WEXITED|WNOWAIT), keeping terminate() armed the
		// whole time so a stalled child can still be SIGTERMed / SIGKILLed.
		via := ""
		var pollErr error
		if p.handle != nil && p.handle.supportsExitPoll() {
			exited, err := p.handle.waitUntilExited()
			if exited {
				via = "pidfd"
			} else {
				pollErr = err
				p.sigMu.Lock()
				p.exitPollErr = err
				p.sigMu.Unlock()
			}
		}
		if via == "" {
			if err := waitChildExitNoReap(pid); err == nil {
				via = "waitid"
			}
		}
		p.sigMu.Lock()
		p.exitObservedVia = via
		p.exitPollErr = pollErr
		if via != "" {
			p.reaping = true
			if p.handle != nil {
				p.handle.disarm()
			}
		} else {
			p.reapUnconfirmed = true
		}
		p.sigMu.Unlock()

		err := cmd.Wait()
		p.sigMu.Lock()
		p.reaping = true
		if p.handle != nil {
			p.handle.close()
		}
		p.sigMu.Unlock()

		unregisterActiveProcess(pid)
		p.waitErr = err
		close(p.done)
	}()

	if err := <-started; err != nil {
		return nil, err
	}
	return p, nil
}

func (p *managedProcess) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *managedProcess) signal(sig syscall.Signal) error {
	p.sigMu.Lock()
	defer p.sigMu.Unlock()
	if p.reaping || p.exited() {
		return syscall.ESRCH
	}
	if p.handle != nil {
		return p.handle.signal(sig)
	}
	return syscall.Kill(p.pid, sig)
}

func (p *managedProcess) signalGroup(sig syscall.Signal) {
	p.sigMu.Lock()
	defer p.sigMu.Unlock()
	if p.reaping || p.exited() {
		return
	}
	if p.reapUnconfirmed && p.handle != nil && p.handle.supportsExitPoll() {
		// cmd.Wait may reap at any moment: a numeric PGID could be reused,
		// so only the identity-stable pidfd may be signaled.
		_ = p.handle.signal(sig)
		return
	}
	_ = syscall.Kill(-p.pid, sig)
}

// exitWatch returns how pre-reap termination was observed and the pidfd poll
// error (if any) that forced a fallback.
func (p *managedProcess) exitWatch() (via string, pollErr error, reaping bool) {
	p.sigMu.Lock()
	defer p.sigMu.Unlock()
	return p.exitObservedVia, p.exitPollErr, p.reaping
}

func (p *managedProcess) terminate(grace time.Duration) (error, bool) {
	if p.exited() {
		return p.waitErr, false
	}
	p.termOnce.Do(func() {
		p.signalGroup(syscall.SIGTERM)
	})
	select {
	case <-p.done:
		return p.waitErr, false
	case <-time.After(grace):
		p.killOnce.Do(func() {
			p.signalGroup(syscall.SIGKILL)
		})
		<-p.done
		return p.waitErr, true
	}
}

// StartShippedServer boots the release `rustkube-server-single` exactly like
// an operator would run it on a single node (the fake container runtime and
// no service proxy are the only sandbox concessions: no pods are run here),
// waits for `/readyz` through the server-written admin kubeconfig, and stops
// it with SIGTERM on cleanup, failing the test unless it exits 0.
func StartShippedServer(t *testing.T) *ShippedServer {
	t.Helper()
	bin := resolveServerBinary(t)
	work := t.TempDir()
	dataDir := filepath.Join(work, "data")
	kubeconfigPath := filepath.Join(work, "admin.kubeconfig")
	logPath := filepath.Join(work, "server.log")
	auditPath := filepath.Join(work, "audit.log")
	port := pickFreePort(t, "127.0.0.1")

	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create server log: %v", err)
	}
	args := []string{
		"server", "--single-node",
		"--fake-runtime", "--no-proxy", "--no-metrics",
		"--data-dir", dataDir,
		"--bind-addr", "127.0.0.1:" + strconv.Itoa(port),
		"--kubeconfig", kubeconfigPath,
		"--node-name", "rk-operator-node",
		"--audit-log", auditPath,
		// Small WAL geometry; `t.TempDir()` may live on tmpfs (sandboxes).
		"--wal-fdatasync", "--allow-volatile-wal",
		"--wal-segment-mib", "4", "--wal-slots", "4",
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	proc, err := startManagedProcess(cmd)
	if err != nil {
		_ = logFile.Close()
		t.Fatalf("start %s: %v", bin, err)
	}
	t.Logf("started release %s (pid %d) on https://127.0.0.1:%d, log %s", bin, proc.pid, port, logPath)

	var startupExited atomic.Bool

	t.Cleanup(func() {
		if !startupExited.Load() {
			err, killed := proc.terminate(serverStopTimeout)
			if killed {
				t.Errorf("release server ignored SIGTERM for %s and was SIGKILLed\nlog tail:\n%s", serverStopTimeout, logTail(logPath))
			} else if err != nil {
				t.Errorf("release server did not exit cleanly on SIGTERM (want status 0): %v\nlog tail:\n%s", err, logTail(logPath))
			}
		}
		_ = logFile.Close()
		if t.Failed() {
			if !startupExited.Load() {
				t.Logf("release server log tail:\n%s", logTail(logPath))
			}
			keepArtifacts(t, logPath, auditPath)
		}
	})

	srv := &ShippedServer{Kubeconfig: kubeconfigPath, Binary: bin, recorder: &requestRecorder{}}
	deadline := time.Now().Add(serverBootTimeout)
	var lastErr error
	for {
		select {
		case <-proc.done:
			startupExited.Store(true)
			t.Fatalf("release server exited during startup: %v\nlog tail:\n%s", proc.waitErr, logTail(logPath))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("release server not ready within %s (last error: %v)\nlog tail:\n%s", serverBootTimeout, lastErr, logTail(logPath))
		}
		lastErr = srv.probeReady()
		if lastErr == nil {
			break
		}
		select {
		case <-proc.done:
			startupExited.Store(true)
			t.Fatalf("release server exited during startup: %v\nlog tail:\n%s", proc.waitErr, logTail(logPath))
		case <-time.After(200 * time.Millisecond):
		}
	}
	return srv
}

// probeReady loads the server-written kubeconfig (it appears once PKI is
// ready) and requires `GET /readyz` == 200 over mTLS.
func (s *ShippedServer) probeReady() error {
	if _, err := os.Stat(s.Kubeconfig); err != nil {
		return err
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", s.Kubeconfig)
	if err != nil {
		return err
	}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return err
	}
	hc.Timeout = 5 * time.Second
	resp, err := hc.Get(cfg.Host + "/readyz")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/readyz returned %d", resp.StatusCode)
	}
	s.URL = cfg.Host
	if len(cfg.CAData) > 0 {
		s.CAPEM = cfg.CAData
	} else if cfg.CAFile != "" {
		if s.CAPEM, err = os.ReadFile(cfg.CAFile); err != nil {
			return err
		}
	}
	if len(s.CAPEM) == 0 {
		return errors.New("server-written kubeconfig carries no cluster CA")
	}
	return nil
}

// RESTConfig builds a high-throughput `*rest.Config` from the server-written
// kubeconfig whose transport records every request for wire-level checks.
func (s *ShippedServer) RESTConfig(t *testing.T) *rest.Config {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", s.Kubeconfig)
	if err != nil {
		t.Fatalf("load kubeconfig %s: %v", s.Kubeconfig, err)
	}
	cfg.QPS = 1000
	cfg.Burst = 2000
	rec := s.recorder
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &recordingTransport{next: rt, rec: rec}
	})
	return cfg
}

// ObservedRequests returns the requests the suite's REST clients sent so far.
func (s *ShippedServer) ObservedRequests() []ObservedRequest {
	s.recorder.mu.Lock()
	defer s.recorder.mu.Unlock()
	return append([]ObservedRequest(nil), s.recorder.reqs...)
}

// webhookHostIP picks the address the operator's webhook server listens on
// and the apiserver dials. The shipped server's webhook destination policy
// refuses loopback (and link-local) targets, so this is the first non-loopback
// IPv4 of an up interface — like an out-of-cluster operator registered by its
// host address. `RK_OPERATOR_WEBHOOK_HOST` overrides it.
func webhookHostIP(t *testing.T) string {
	t.Helper()
	if h := os.Getenv("RK_OPERATOR_WEBHOOK_HOST"); h != "" {
		return h
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list network interfaces: %v", err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			return ip.String()
		}
	}
	t.Fatalf("no non-loopback IPv4 address for the webhook server (the shipped server refuses loopback webhook destinations); set RK_OPERATOR_WEBHOOK_HOST")
	return ""
}

const (
	admissionRegistrationGV       = "admissionregistration.k8s.io/v1"
	mutatingWebhookResource       = "mutatingwebhookconfigurations"
	validatingWebhookResource     = "validatingwebhookconfigurations"
	allowPartialNoAdmissionEnv    = "RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION"
	forbiddenTitleDenialSubstring = `title "forbidden" is prohibited by widget validator`
)

type groupVersionResourcesGetter interface {
	ServerResourcesForGroupVersion(groupVersion string) (*metav1.APIResourceList, error)
}

type admissionDiscoveryStatus struct {
	Served  bool     `json:"served"`
	Partial bool     `json:"partial"`
	Missing []string `json:"missing,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

type gateResult struct {
	Gate            string   `json:"gate"`
	Partial         bool     `json:"partial"`
	AdmissionServed bool     `json:"admission_served"`
	Missing         []string `json:"missing,omitempty"`
	Reason          string   `json:"reason,omitempty"`
}

func (s admissionDiscoveryStatus) gateResult() gateResult {
	return gateResult{
		Gate:            "test-controller-runtime-operator",
		Partial:         s.Partial,
		AdmissionServed: s.Served,
		Missing:         append([]string(nil), s.Missing...),
		Reason:          s.Reason,
	}
}

func allowPartialNoAdmission() bool {
	v := strings.TrimSpace(os.Getenv(allowPartialNoAdmissionEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// checkAdmissionWebhookDiscovery verifies that discovery serves BOTH
// `mutatingwebhookconfigurations` and `validatingwebhookconfigurations` under
// `admissionregistration.k8s.io/v1`. In the default release gate
// (`allowPartial == false`), missing discovery (404) or either missing
// resource returns an error naming the exact missing resource(s). Only when
// `allowPartial == true` does it succeed with `Partial: true`.
func checkAdmissionWebhookDiscovery(disc groupVersionResourcesGetter, allowPartial bool) (admissionDiscoveryStatus, error) {
	list, err := disc.ServerResourcesForGroupVersion(admissionRegistrationGV)
	if err != nil {
		if apierrors.IsNotFound(err) {
			missing := []string{mutatingWebhookResource, validatingWebhookResource}
			reason := fmt.Sprintf("%s is not served (404); missing required resources: %s",
				admissionRegistrationGV, strings.Join(missing, ", "))
			if !allowPartial {
				return admissionDiscoveryStatus{
					Served:  false,
					Partial: false,
					Missing: missing,
					Reason:  reason,
				}, fmt.Errorf("%s (set %s=1 only for an explicit partial run)", reason, allowPartialNoAdmissionEnv)
			}
			return admissionDiscoveryStatus{
				Served:  false,
				Partial: true,
				Missing: missing,
				Reason:  reason,
			}, nil
		}
		return admissionDiscoveryStatus{}, fmt.Errorf("discovery of %s failed: %w", admissionRegistrationGV, err)
	}

	var hasMut, hasVal bool
	if list != nil {
		for _, r := range list.APIResources {
			hasMut = hasMut || r.Name == mutatingWebhookResource
			hasVal = hasVal || r.Name == validatingWebhookResource
		}
	}
	var missing []string
	if !hasMut {
		missing = append(missing, mutatingWebhookResource)
	}
	if !hasVal {
		missing = append(missing, validatingWebhookResource)
	}
	if len(missing) == 0 {
		return admissionDiscoveryStatus{Served: true, Partial: false}, nil
	}
	reason := fmt.Sprintf("%s discovery is missing required resource(s): %s",
		admissionRegistrationGV, strings.Join(missing, ", "))
	if !allowPartial {
		return admissionDiscoveryStatus{
			Served:  false,
			Partial: false,
			Missing: missing,
			Reason:  reason,
		}, fmt.Errorf("%s (set %s=1 only for an explicit partial run)", reason, allowPartialNoAdmissionEnv)
	}
	return admissionDiscoveryStatus{
		Served:  false,
		Partial: true,
		Missing: missing,
		Reason:  reason,
	}, nil
}

func requireAdmissionWebhooks(t *testing.T, disc groupVersionResourcesGetter) admissionDiscoveryStatus {
	t.Helper()
	status, err := checkAdmissionWebhookDiscovery(disc, allowPartialNoAdmission())
	if err != nil {
		t.Fatalf("admission webhook release-gate requirement failed: %v", err)
	}
	return status
}

func recordGateResult(t *testing.T, status admissionDiscoveryStatus) {
	t.Helper()
	res := status.gateResult()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal gate result: %v", err)
	}
	if status.Partial {
		t.Logf("PARTIAL GATE RUN (partial: true): %s", raw)
	} else {
		t.Logf("FULL GATE RUN (partial: false): %s", raw)
	}
	dir := os.Getenv("RK_OPERATOR_ARTIFACTS_DIR")
	if dir == "" {
		return
	}
	dst := artifactTestDir(dir, t.Name())
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Logf("write gate result dir: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dst, "gate-result.json"), append(raw, '\n'), 0o644); err != nil {
		t.Logf("write gate-result.json: %v", err)
	}
}

func buildOperatorScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatalf("add client-go scheme: %v", err)
	}
	if err := apiextensionsv1.AddToScheme(s); err != nil {
		t.Fatalf("add apiextensions scheme: %v", err)
	}
	if err := widgetv1.AddToScheme(s); err != nil {
		t.Fatalf("add widget v1 scheme: %v", err)
	}
	if err := widgetv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("add widget v1alpha1 scheme: %v", err)
	}
	return s
}

// generateWebhookTLS generates a self-signed webhook CA and a server
// certificate for `host`, writes tls.crt and tls.key into a temp dir, and
// returns (certDir, webhookCABundlePEM).
func generateWebhookTLS(t *testing.T, host string) (string, []byte) {
	t.Helper()
	now := time.Now().Add(-time.Minute)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate webhook CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "widget-webhook-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create webhook CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse webhook CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate webhook server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "widget-webhook"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		srvTmpl.IPAddresses = []net.IP{ip}
	} else {
		srvTmpl.DNSNames = []string{host}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create webhook server cert: %v", err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal webhook server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})

	certDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(certDir, "tls.crt"), srvPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "tls.key"), srvKeyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}
	return certDir, caPEM
}

func int64Ptr(v int64) *int64 { return &v }
func int32Ptr(v int32) *int32 { return &v }

func widgetCRD(convertURL string, caBundle []byte) *apiextensionsv1.CustomResourceDefinition {
	conditionsSchema := apiextensionsv1.JSONSchemaProps{
		Type: "array",
		Items: &apiextensionsv1.JSONSchemaPropsOrArray{
			Schema: &apiextensionsv1.JSONSchemaProps{
				Type: "object",
				Properties: map[string]apiextensionsv1.JSONSchemaProps{
					"type":               {Type: "string"},
					"status":             {Type: "string"},
					"observedGeneration": {Type: "integer", Format: "int64"},
					"lastTransitionTime": {Type: "string", Format: "date-time"},
					"reason":             {Type: "string"},
					"message":            {Type: "string"},
				},
			},
		},
	}
	statusSchema := apiextensionsv1.JSONSchemaProps{
		Type: "object",
		Properties: map[string]apiextensionsv1.JSONSchemaProps{
			"ready":              {Type: "boolean"},
			"observedGeneration": {Type: "integer", Format: "int64"},
			"replicas":           {Type: "integer", Format: "int32"},
			"childCount":         {Type: "integer", Format: "int32"},
			"phase":              {Type: "string"},
			"conditions":         conditionsSchema,
		},
	}
	v1Schema := &apiextensionsv1.CustomResourceValidation{
		OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
			Type: "object",
			Properties: map[string]apiextensionsv1.JSONSchemaProps{
				"spec": {
					Type: "object",
					Properties: map[string]apiextensionsv1.JSONSchemaProps{
						"title":    {Type: "string"},
						"replicas": {Type: "integer", Format: "int32"},
						"tier":     {Type: "string"},
						"message":  {Type: "string"},
					},
				},
				"status": statusSchema,
			},
		},
	}
	v1alpha1Schema := &apiextensionsv1.CustomResourceValidation{
		OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
			Type: "object",
			Properties: map[string]apiextensionsv1.JSONSchemaProps{
				"spec": {
					Type: "object",
					Properties: map[string]apiextensionsv1.JSONSchemaProps{
						"displayName": {Type: "string"},
						"size":        {Type: "integer", Format: "int32"},
						"tier":        {Type: "string"},
						"message":     {Type: "string"},
					},
				},
				"status": statusSchema,
			},
		},
	}
	scaleStatusPath := ".status.replicas"
	subresources := &apiextensionsv1.CustomResourceSubresources{
		Status: &apiextensionsv1.CustomResourceSubresourceStatus{},
		Scale: &apiextensionsv1.CustomResourceSubresourceScale{
			SpecReplicasPath:   ".spec.replicas",
			StatusReplicasPath: scaleStatusPath,
		},
	}
	v1Columns := []apiextensionsv1.CustomResourceColumnDefinition{
		{Name: "Title", Type: "string", JSONPath: ".spec.title"},
		{Name: "Tier", Type: "string", JSONPath: ".spec.tier"},
		{Name: "Replicas", Type: "integer", JSONPath: ".spec.replicas"},
		{Name: "Phase", Type: "string", JSONPath: ".status.phase"},
		{Name: "Ready", Type: "boolean", JSONPath: ".status.ready"},
	}
	v1alpha1Columns := []apiextensionsv1.CustomResourceColumnDefinition{
		{Name: "DisplayName", Type: "string", JSONPath: ".spec.displayName"},
		{Name: "Size", Type: "integer", JSONPath: ".spec.size"},
		{Name: "Tier", Type: "string", JSONPath: ".spec.tier"},
	}

	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "widgets.example.rustkube.io",
		},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "example.rustkube.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:     "widgets",
				Singular:   "widget",
				Kind:       "Widget",
				ListKind:   "WidgetList",
				ShortNames: []string{"wdg"},
			},
			Conversion: &apiextensionsv1.CustomResourceConversion{
				Strategy: apiextensionsv1.WebhookConverter,
				Webhook: &apiextensionsv1.WebhookConversion{
					ClientConfig: &apiextensionsv1.WebhookClientConfig{
						URL:      &convertURL,
						CABundle: caBundle,
					},
					ConversionReviewVersions: []string{"v1"},
				},
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
				{
					Name:                     "v1",
					Served:                   true,
					Storage:                  true,
					Schema:                   v1Schema,
					Subresources:             subresources,
					AdditionalPrinterColumns: v1Columns,
				},
				{
					Name:                     "v1alpha1",
					Served:                   true,
					Storage:                  false,
					Schema:                   v1alpha1Schema,
					Subresources:             &apiextensionsv1.CustomResourceSubresources{Status: &apiextensionsv1.CustomResourceSubresourceStatus{}},
					AdditionalPrinterColumns: v1alpha1Columns,
				},
			},
		},
	}
}

func widgetChildCRD() *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "widgetchildren.example.rustkube.io",
		},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "example.rustkube.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:   "widgetchildren",
				Singular: "widgetchild",
				Kind:     "WidgetChild",
				ListKind: "WidgetChildList",
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
				{
					Name:    "v1",
					Served:  true,
					Storage: true,
					Schema: &apiextensionsv1.CustomResourceValidation{
						OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
							Type: "object",
							Properties: map[string]apiextensionsv1.JSONSchemaProps{
								"spec": {
									Type: "object",
									Properties: map[string]apiextensionsv1.JSONSchemaProps{
										"parentName": {Type: "string"},
										"payload":    {Type: "string"},
									},
								},
								"status": {
									Type: "object",
									Properties: map[string]apiextensionsv1.JSONSchemaProps{
										"synced": {Type: "boolean"},
									},
								},
							},
						},
					},
					Subresources: &apiextensionsv1.CustomResourceSubresources{
						Status: &apiextensionsv1.CustomResourceSubresourceStatus{},
					},
				},
			},
		},
	}
}

func installCRDs(ctx context.Context, t *testing.T, cfg *rest.Config, convertURL string, caBundle []byte) {
	t.Helper()
	extClient, err := apiextensionsclient.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("build apiextensions client: %v", err)
	}
	crds := []*apiextensionsv1.CustomResourceDefinition{
		widgetCRD(convertURL, caBundle),
		widgetChildCRD(),
	}
	for _, crd := range crds {
		if _, err := extClient.ApiextensionsV1().CustomResourceDefinitions().Create(ctx, crd, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create CRD %s: %v", crd.Name, err)
		}
	}
	for _, crd := range crds {
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			got, err := extClient.ApiextensionsV1().CustomResourceDefinitions().Get(ctx, crd.Name, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			for _, c := range got.Status.Conditions {
				if c.Type == apiextensionsv1.Established && c.Status == apiextensionsv1.ConditionTrue {
					return true, nil
				}
			}
			return false, nil
		}); err != nil {
			t.Fatalf("wait for CRD %s Established: %v", crd.Name, err)
		}
	}
}

// installAdmissionWebhooks creates the Widget MutatingWebhookConfiguration and
// ValidatingWebhookConfiguration through the served
// `admissionregistration.k8s.io/v1` API, then runs the readiness hook: a
// server-side dry-run create of a valid probe Widget must be defaulted by the
// mutating webhook AND a server-side dry-run create of a forbidden probe
// Widget must be rejected by the validating webhook (webhook configurations
// are picked up asynchronously, exactly like upstream's informer-fed webhook
// manager), proving both hooks are live before the suite relies on them.
func installAdmissionWebhooks(ctx context.Context, t *testing.T, cs *kubernetes.Clientset, c client.Client, ns, webhookBaseURL string, caBundle []byte) {
	t.Helper()
	sideEffects := admissionregistrationv1.SideEffectClassNone
	failPolicy := admissionregistrationv1.Fail
	timeout := int32(10)
	mutateURL := webhookBaseURL + webhooks.MutatePath
	validateURL := webhookBaseURL + webhooks.ValidatePath
	rules := []admissionregistrationv1.RuleWithOperations{{
		Operations: []admissionregistrationv1.OperationType{
			admissionregistrationv1.Create,
			admissionregistrationv1.Update,
		},
		Rule: admissionregistrationv1.Rule{
			APIGroups:   []string{"example.rustkube.io"},
			APIVersions: []string{"v1"},
			Resources:   []string{"widgets"},
		},
	}}

	mutCfg := &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "widget-mutating-webhooks"},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name:                    "mwidget.example.rustkube.io",
			ClientConfig:            admissionregistrationv1.WebhookClientConfig{URL: &mutateURL, CABundle: caBundle},
			Rules:                   rules,
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             &sideEffects,
			FailurePolicy:           &failPolicy,
			TimeoutSeconds:          &timeout,
		}},
	}
	valCfg := &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "widget-validating-webhooks"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{
			Name:                    "vwidget.example.rustkube.io",
			ClientConfig:            admissionregistrationv1.WebhookClientConfig{URL: &validateURL, CABundle: caBundle},
			Rules:                   rules,
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             &sideEffects,
			FailurePolicy:           &failPolicy,
			TimeoutSeconds:          &timeout,
		}},
	}
	if _, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, mutCfg, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create MutatingWebhookConfiguration: %v", err)
	}
	if _, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Create(ctx, valCfg, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create ValidatingWebhookConfiguration: %v", err)
	}

	if err := waitForAdmissionWebhooksReady(ctx, c, ns, 100*time.Millisecond, 30*time.Second); err != nil {
		t.Fatalf("admission webhooks never became ready on the shipped server: %v", err)
	}
}

func isExpectedValidationDenial(err error) bool {
	if err == nil {
		return false
	}
	if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
		return false
	}
	return strings.Contains(err.Error(), forbiddenTitleDenialSubstring)
}

func waitForAdmissionWebhooksReady(ctx context.Context, c client.Client, ns string, interval, timeout time.Duration) error {
	var lastErr error
	err := wait.PollUntilContextTimeout(ctx, interval, timeout, true, func(ctx context.Context) (bool, error) {
		mutProbe := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: "webhook-readiness-probe", Namespace: ns},
			Spec:       widgetv1.WidgetSpec{Title: "readiness-probe"},
		}
		if err := c.Create(ctx, mutProbe, client.DryRunAll); err != nil {
			lastErr = fmt.Errorf("mutating readiness dry-run create failed: %w", err)
			return false, nil
		}
		if mutProbe.Annotations[webhooks.DefaultedAnnotation] == "" {
			lastErr = fmt.Errorf("mutating webhook not ready: dry-run probe not defaulted yet (annotations=%v)", mutProbe.Annotations)
			return false, nil
		}

		valProbe := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: "webhook-validate-readiness-probe", Namespace: ns},
			Spec:       widgetv1.WidgetSpec{Title: "forbidden"},
		}
		err := c.Create(ctx, valProbe, client.DryRunAll)
		if err == nil {
			lastErr = errors.New("validating webhook not ready: dry-run forbidden probe was unexpectedly admitted")
			return false, nil
		}
		if !isExpectedValidationDenial(err) {
			lastErr = fmt.Errorf("validating webhook not ready: expected Forbidden/Invalid denial containing %q, got: %w", forbiddenTitleDenialSubstring, err)
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return fmt.Errorf("%w (last: %v)", err, lastErr)
	}
	return nil
}

func ensureNamespace(ctx context.Context, t *testing.T, cs *kubernetes.Clientset, name string) {
	t.Helper()
	_, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func pickFreePort(t *testing.T, host string) int {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("allocate free port on %s: %v", host, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitForWebhookTCPReady(ctx context.Context, t *testing.T, host string, port int) {
	t.Helper()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if err := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false, nil
		}
		_ = conn.Close()
		return true, nil
	}); err != nil {
		t.Fatalf("webhook server on %s did not become ready: %v", addr, err)
	}
}

// newWebhookServer creates the controller-runtime webhook.Server on
// host:port and counts completed TLS handshakes (the apiserver verifies the
// serving certificate against the CRD / webhook configuration `caBundle`).
// Like a stock kube-apiserver without an admission kubeconfig, the shipped
// server presents no client certificate, so none is required; one that is
// presented must chain to the cluster CA.
func newWebhookServer(host string, port int, certDir string, clusterCAPEM []byte, handshakes *atomic.Int64) webhook.Server {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(clusterCAPEM)
	return webhook.NewServer(webhook.Options{
		Host:    host,
		Port:    port,
		CertDir: certDir,
		TLSOpts: []func(*tls.Config){
			func(tc *tls.Config) {
				tc.MinVersion = tls.VersionTLS12
				tc.ClientAuth = tls.VerifyClientCertIfGiven
				tc.ClientCAs = pool
				tc.VerifyConnection = func(tls.ConnectionState) error {
					handshakes.Add(1)
					return nil
				}
			},
		},
	})
}

func newTestManager(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, opts ctrl.Options) ctrl.Manager {
	t.Helper()
	skipNameValidation := true
	opts.Scheme = scheme
	opts.Metrics = metricsserver.Options{BindAddress: "0"}
	opts.HealthProbeBindAddress = "0"
	opts.Controller = config.Controller{
		SkipNameValidation: &skipNameValidation,
	}
	mgr, err := ctrl.NewManager(cfg, opts)
	if err != nil {
		t.Fatalf("create controller-runtime manager: %v", err)
	}
	return mgr
}
