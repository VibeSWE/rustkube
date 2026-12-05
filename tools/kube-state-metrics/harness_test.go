// Package ksm implements the Phase-2 RustKube build-graph test gate
// `test-kube-state-metrics`: the unmodified upstream `kube-state-metrics`
// binary (pinned release, `client-go` informers over every default
// built-in resource) runs against a live `rk-apiserver` harness over
// TLS/mTLS, its `/metrics` output is compared with a canonical snapshot,
// and its watch bookmarks / `410 Gone` relist behaviour is checked through
// the apiserver request log.
package ksm

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// HarnessServer manages one ephemeral live `rk-apiserver` subprocess
// (`client_go_harness`).
type HarnessServer struct {
	URL        string
	AdminURL   string
	Kubeconfig string

	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
}

type readyPayload struct {
	URL        string `json:"url"`
	AdminURL   string `json:"admin_url"`
	Kubeconfig string `json:"kubeconfig"`
}

func resolveHarnessBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("RK_APISERVER_HARNESS_BIN"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("RK_APISERVER_HARNESS_BIN=%q not accessible: %v", p, err)
		}
		return p
	}
	targetDir := os.Getenv("CARGO_TARGET_DIR")
	if targetDir == "" {
		targetDir = filepath.Join("..", "..", "target")
	}
	for _, c := range []string{
		filepath.Join(targetDir, "release", "examples", "client_go_harness"),
		filepath.Join(targetDir, "debug", "examples", "client_go_harness"),
	} {
		if abs, err := filepath.Abs(c); err == nil {
			if info, err := os.Stat(abs); err == nil && !info.IsDir() {
				return abs
			}
		}
	}
	t.Fatalf("client_go_harness not found; run tools/kube-state-metrics/run.sh or set RK_APISERVER_HARNESS_BIN")
	return ""
}

// StartHarness launches `client_go_harness` (no controllers: the seeded
// object set and its status stay exactly as written) with progress
// bookmarks every `bookmarkMs` milliseconds. Teardown fails the test if the
// harness does not exit cleanly after `POST /shutdown`.
func StartHarness(t *testing.T, bookmarkMs int) *HarnessServer {
	t.Helper()
	bin := resolveHarnessBinary(t)
	kubeconfigPath := filepath.Join(t.TempDir(), "admin.kubeconfig")
	args := []string{
		"--kubeconfig", kubeconfigPath,
		"--bookmark-interval-ms", fmt.Sprint(bookmarkMs),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("stdout pipe: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", bin, err)
	}

	var stderrBuf strings.Builder
	var stderrMu sync.Mutex
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			stderrMu.Lock()
			stderrBuf.WriteString(sc.Text())
			stderrBuf.WriteByte('\n')
			stderrMu.Unlock()
		}
	}()
	harnessStderr := func() string {
		stderrMu.Lock()
		defer stderrMu.Unlock()
		return stderrBuf.String()
	}

	readyCh := make(chan readyPayload, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if raw, ok := strings.CutPrefix(sc.Text(), "READY "); ok {
				var p readyPayload
				if err := json.Unmarshal([]byte(raw), &p); err != nil {
					errCh <- fmt.Errorf("parse READY payload %q: %w", raw, err)
					return
				}
				readyCh <- p
				// Keep draining so the harness never blocks on a full pipe.
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
		errCh <- fmt.Errorf("harness exited before printing READY (%v)", sc.Err())
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var ready readyPayload
	select {
	case ready = <-readyCh:
	case err := <-errCh:
		cancel()
		<-done
		<-stderrDone
		t.Fatalf("harness failed to start: %v\nstderr:\n%s", err, harnessStderr())
	case <-time.After(30 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for rk-apiserver harness READY line")
	}

	srv := &HarnessServer{
		URL:        ready.URL,
		AdminURL:   ready.AdminURL,
		Kubeconfig: ready.Kubeconfig,
		cmd:        cmd,
		cancel:     cancel,
		done:       done,
	}
	t.Cleanup(func() {
		shutdownClient := &http.Client{Timeout: 5 * time.Second}
		resp, err := shutdownClient.Post(srv.AdminURL+"/shutdown", "application/json", nil)
		if err != nil {
			t.Errorf("harness POST /shutdown failed: %v", err)
		} else {
			_ = resp.Body.Close()
		}
		select {
		case err := <-srv.done:
			<-stderrDone
			if err != nil {
				t.Errorf("harness did not exit cleanly after /shutdown: %v\nstderr:\n%s", err, harnessStderr())
			}
		case <-time.After(15 * time.Second):
			srv.cancel()
			<-srv.done
			t.Errorf("harness did not exit within 15s of /shutdown (SIGKILLed)\nstderr:\n%s", harnessStderr())
		}
		srv.cancel()
	})
	return srv
}

// Clientset builds a high-throughput clientset from the admin kubeconfig.
func (s *HarnessServer) Clientset(t *testing.T) *kubernetes.Clientset {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", s.Kubeconfig)
	if err != nil {
		t.Fatalf("load kubeconfig %s: %v", s.Kubeconfig, err)
	}
	cfg.QPS = 1000
	cfg.Burst = 2000
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("build clientset: %v", err)
	}
	return cs
}

// AdminResult is the JSON reply of `POST /compact-and-end-watches`.
type AdminResult struct {
	Compacted string `json:"compacted"`
	Head      string `json:"head"`
	Ended     bool   `json:"ended"`
}

func (s *HarnessServer) admin(t *testing.T, method, path string, out any) {
	t.Helper()
	req, err := http.NewRequest(method, s.AdminURL+path, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s returned %d: %s", method, path, resp.StatusCode, body)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode %s %s reply %q: %v", method, path, body, err)
		}
	}
}

// CompactAndEndWatches compacts the store to its head revision and then
// gracefully ends every in-flight watch stream.
func (s *HarnessServer) CompactAndEndWatches(t *testing.T) AdminResult {
	t.Helper()
	var r AdminResult
	s.admin(t, http.MethodPost, "/compact-and-end-watches", &r)
	if !r.Ended {
		t.Fatalf("harness did not end watches: %+v", r)
	}
	return r
}

// ObservedRequest mirrors one entry of `GET <admin_url>/requests`.
type ObservedRequest struct {
	Method         string `json:"method"`
	Target         string `json:"target"`
	Status         int    `json:"status"`
	WatchErrorCode int    `json:"watch_error_code"`
}

// Requests returns the apiserver request log snapshot.
func (s *HarnessServer) Requests(t *testing.T) []ObservedRequest {
	t.Helper()
	var out []ObservedRequest
	s.admin(t, http.MethodGet, "/requests", &out)
	return out
}

// ClearRequests empties the apiserver request log.
func (s *HarnessServer) ClearRequests(t *testing.T) {
	t.Helper()
	s.admin(t, http.MethodDelete, "/requests", nil)
}

// CollectionCall classifies one request against a cluster-wide collection
// (`/api/v1/<res>` or `/apis/<group>/<version>/<res>`).
type CollectionCall struct {
	// Resource is `group/version/resource` (`/v1/pods` for core).
	Resource string
	// Watch is true for `watch=true|1` requests.
	Watch bool
	// AllowBookmarks is `allowWatchBookmarks=true`.
	AllowBookmarks bool
	// SendInitialEvents marks a streaming-list (`WatchList`) watch.
	SendInitialEvents bool
	// ResourceVersion is the `resourceVersion` query parameter.
	ResourceVersion string
	Status          int
	// WatchErrorCode is the terminal in-stream `Status.code` (e.g. 410) when
	// a watch ended with an ERROR event (`0` otherwise).
	WatchErrorCode int
}

// ClassifyRequest returns the collection call `r` represents, if any.
func ClassifyRequest(r ObservedRequest) (CollectionCall, bool) {
	if r.Method != http.MethodGet {
		return CollectionCall{}, false
	}
	u, err := url.Parse(r.Target)
	if err != nil {
		return CollectionCall{}, false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	var gvr string
	switch {
	case len(parts) == 3 && parts[0] == "api":
		gvr = "/" + parts[1] + "/" + parts[2]
	case len(parts) == 4 && parts[0] == "apis":
		gvr = parts[1] + "/" + parts[2] + "/" + parts[3]
	default:
		return CollectionCall{}, false
	}
	q := u.Query()
	w := q.Get("watch")
	return CollectionCall{
		Resource:          gvr,
		Watch:             w == "true" || w == "1",
		AllowBookmarks:    q.Get("allowWatchBookmarks") == "true",
		SendInitialEvents: q.Get("sendInitialEvents") == "true",
		ResourceVersion:   q.Get("resourceVersion"),
		Status:            r.Status,
		WatchErrorCode:    r.WatchErrorCode,
	}, true
}

// IsRelist reports whether the call (re)builds an informer's full state:
// a LIST, or a streaming-list watch (`sendInitialEvents=true`).
func (c CollectionCall) IsRelist() bool {
	return !c.Watch || c.SendInitialEvents
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free localhost port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
