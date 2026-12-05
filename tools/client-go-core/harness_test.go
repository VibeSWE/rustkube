// Package clientgocore implements the Phase-1 RustKube build-graph test gate
// `test-client-go-core`: a real Go `k8s.io/client-go` compatibility suite
// exercising a live `rk-apiserver` binary over HTTP/2 TLS with mTLS / bearer
// token authentication (`rk-authn`) and `application/vnd.kubernetes.protobuf`.
package clientgocore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// HarnessOptions customizes the live `rk-apiserver` harness subprocess.
type HarnessOptions struct {
	BookmarkIntervalMs int
	WatchQueueCapacity int
	RingMaxEvents      int
	RingMaxBytes       int
}

// HarnessServer manages one ephemeral `rk-apiserver` HTTPS subprocess.
type HarnessServer struct {
	URL            string
	AdminURL       string
	Kubeconfig     string
	BootstrapToken string

	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
}

type readyPayload struct {
	URL            string `json:"url"`
	AdminURL       string `json:"admin_url"`
	Kubeconfig     string `json:"kubeconfig"`
	BootstrapToken string `json:"bootstrap_token"`
}

// CompactResult is returned by the harness admin endpoint `POST /compact`.
type CompactResult struct {
	Compacted string `json:"compacted"`
	Head      string `json:"head"`
}

// StoreStats mirrors `rk_mvcc_cacher::MvccStats` from `GET /stats`.
type StoreStats struct {
	Rev            string `json:"rev"`
	Compacted      string `json:"compacted"`
	LiveKeys       int    `json:"live_keys"`
	RingEvents     int    `json:"ring_events"`
	RingBytes      int    `json:"ring_bytes"`
	Watchers       int    `json:"watchers"`
	WatchOverflows uint64 `json:"watch_overflows"`
	Pins           int    `json:"pins"`
}

func resolveHarnessBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("RK_APISERVER_HARNESS_BIN"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("RK_APISERVER_HARNESS_BIN=%q not accessible: %v", p, err)
		}
		return p
	}
	candidates := []string{
		filepath.Join("..", "..", "target", "release", "examples", "client_go_harness"),
		filepath.Join("..", "..", "target", "debug", "examples", "client_go_harness"),
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			return abs
		}
	}
	t.Fatalf("could not find client_go_harness binary; build with `cargo build -p rk-apiserver --example client_go_harness` or set RK_APISERVER_HARNESS_BIN")
	return ""
}

// StartHarness launches a fresh live `rk-apiserver` TLS instance for `t`.
func StartHarness(t *testing.T, opts HarnessOptions) *HarnessServer {
	t.Helper()
	bin := resolveHarnessBinary(t)
	tmpDir := t.TempDir()
	kubeconfigPath := filepath.Join(tmpDir, "admin.kubeconfig")

	args := []string{"--kubeconfig", kubeconfigPath}
	if opts.BookmarkIntervalMs > 0 {
		args = append(args, "--bookmark-interval-ms", fmt.Sprintf("%d", opts.BookmarkIntervalMs))
	}
	if opts.WatchQueueCapacity > 0 {
		args = append(args, "--watch-queue-capacity", fmt.Sprintf("%d", opts.WatchQueueCapacity))
	}
	if opts.RingMaxEvents > 0 {
		args = append(args, "--ring-max-events", fmt.Sprintf("%d", opts.RingMaxEvents))
	}
	if opts.RingMaxBytes > 0 {
		args = append(args, "--ring-max-bytes", fmt.Sprintf("%d", opts.RingMaxBytes))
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

	readyCh := make(chan readyPayload, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if raw, ok := strings.CutPrefix(line, "READY "); ok {
				var p readyPayload
				if err := json.Unmarshal([]byte(raw), &p); err != nil {
					errCh <- fmt.Errorf("parse READY payload %q: %w", raw, err)
					return
				}
				readyCh <- p
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- fmt.Errorf("read harness stdout: %w", err)
			return
		}
		errCh <- fmt.Errorf("harness exited before printing READY")
	}()

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var ready readyPayload
	select {
	case ready = <-readyCh:
	case err := <-errCh:
		cancel()
		<-done
		<-stderrDone
		stderrMu.Lock()
		se := stderrBuf.String()
		stderrMu.Unlock()
		t.Fatalf("harness failed to start: %v\nstderr:\n%s", err, se)
	case <-time.After(15 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for rk-apiserver harness READY line")
	}

	srv := &HarnessServer{
		URL:            ready.URL,
		AdminURL:       ready.AdminURL,
		Kubeconfig:     ready.Kubeconfig,
		BootstrapToken: ready.BootstrapToken,
		cmd:            cmd,
		cancel:         cancel,
		done:           done,
	}

	t.Cleanup(func() {
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer reqCancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.AdminURL+"/shutdown", nil)
		if err == nil {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
		select {
		case <-srv.done:
		case <-time.After(3 * time.Second):
			srv.cancel()
			<-srv.done
		}
		<-stderrDone
	})

	return srv
}

// RESTConfig builds a high-throughput protobuf `*rest.Config` from the generated kubeconfig.
func (s *HarnessServer) RESTConfig(t *testing.T) *rest.Config {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", s.Kubeconfig)
	if err != nil {
		t.Fatalf("load kubeconfig %s: %v", s.Kubeconfig, err)
	}
	cfg.ContentType = runtime.ContentTypeProtobuf
	cfg.AcceptContentTypes = runtime.ContentTypeProtobuf + "," + runtime.ContentTypeJSON
	cfg.QPS = 10000
	cfg.Burst = 20000
	return cfg
}

// ProtobufClientset constructs a typed `kubernetes.Clientset` wrapped with a WireInspector.
func (s *HarnessServer) ProtobufClientset(t *testing.T) (*kubernetes.Clientset, *WireInspector) {
	t.Helper()
	cfg := s.RESTConfig(t)
	inspector := NewWireInspector()
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return inspector.Wrap(rt)
	})
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("build kubernetes.Clientset: %v", err)
	}
	return cs, inspector
}

// Compact advances the store compaction floor to the current head revision.
func (s *HarnessServer) Compact(t *testing.T) CompactResult {
	t.Helper()
	resp, err := http.Post(s.AdminURL+"/compact", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /compact: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /compact returned %d: %s", resp.StatusCode, string(b))
	}
	var out CompactResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /compact response: %v", err)
	}
	return out
}

// Stats reads current store statistics from the harness admin endpoint.
func (s *HarnessServer) Stats(t *testing.T) StoreStats {
	t.Helper()
	resp, err := http.Get(s.AdminURL + "/stats")
	if err != nil {
		t.Fatalf("GET /stats: %v", err)
	}
	defer resp.Body.Close()
	var out StoreStats
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /stats response: %v", err)
	}
	return out
}

// RawTLSClient builds an HTTP/2 client trusting the harness CA without client certificates.
func (s *HarnessServer) RawTLSClient(t *testing.T) *http.Client {
	t.Helper()
	cfg := s.RESTConfig(t)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.CAData) {
		t.Fatalf("append harness CA PEM to cert pool")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

// WireRecord captures one observed HTTP request/response exchange on the wire.
type WireRecord struct {
	Method            string
	Path              string
	RawQuery          string
	ReqContentType    string
	ReqAccept         string
	StatusCode        int
	RespContentType   string
	Proto             string
	ProtoMajor        int
	IsWatch           bool
	SendInitial       bool
	AllowBookmarks    bool
	RespBodyInspected bool
	RespProtoMagicOK  bool
	RespProtoKind     string
	RespProtoErr      string
	RespObject        runtime.Object
}

var (
	k8sProtoMagic = []byte{'k', '8', 's', 0x00}
	k8sProtoCodec = protobuf.NewSerializer(scheme.Scheme, scheme.Scheme)
)

// decodeProtobufEnvelope checks that raw bytes begin with the 4-byte Kubernetes
// protobuf magic prefix (`k8s\x00`), unmarshal cleanly as a `runtime.Unknown`
// envelope, and decode through the Kubernetes protobuf serializer into a typed
// object or `metav1.Status`.
func decodeProtobufEnvelope(raw []byte) (runtime.Object, string, error) {
	if len(raw) < len(k8sProtoMagic) || !bytes.Equal(raw[:len(k8sProtoMagic)], k8sProtoMagic) {
		prefix := raw
		if len(prefix) > 16 {
			prefix = prefix[:16]
		}
		return nil, "", fmt.Errorf("missing k8s\\x00 protobuf magic prefix (len=%d prefix=%x)", len(raw), prefix)
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(raw[len(k8sProtoMagic):]); err != nil {
		return nil, "", fmt.Errorf("unmarshal runtime.Unknown protobuf envelope: %w", err)
	}
	obj, gvk, err := k8sProtoCodec.Decode(raw, nil, nil)
	if err != nil {
		return nil, "", fmt.Errorf("decode protobuf envelope (typeMeta=%s/%s): %w", unk.APIVersion, unk.Kind, err)
	}
	if obj == nil {
		return nil, "", fmt.Errorf("decoded nil object from protobuf envelope")
	}
	kind := unk.Kind
	if gvk != nil && gvk.Kind != "" {
		if kind != "" && kind != gvk.Kind {
			return nil, "", fmt.Errorf("protobuf envelope kind mismatch: envelope=%q decoded=%q", kind, gvk.Kind)
		}
		kind = gvk.Kind
	}
	return obj, kind, nil
}

// verifyProtobufEnvelope checks that raw bytes decode as a valid Kubernetes
// protobuf envelope and returns the decoded Kind.
func verifyProtobufEnvelope(raw []byte) (string, error) {
	_, kind, err := decodeProtobufEnvelope(raw)
	return kind, err
}

// WireInspector wraps `http.RoundTripper` to record wire-level headers,
// HTTP/2 negotiation, protobuf media types, and watch/list counts.
type WireInspector struct {
	mu                 sync.Mutex
	records            []WireRecord
	writeCount         atomic.Int64
	listCount          atomic.Int64
	watchCount         atomic.Int64
	inspectProtoBodies atomic.Bool
	onWatchResp        func(resp *http.Response) *http.Response
}

// NewWireInspector allocates a thread-safe wire inspector.
func NewWireInspector() *WireInspector {
	return &WireInspector{}
}

// SetInspectProtobufBodies enables or disables raw body inspection of non-watch
// responses (verifying the `k8s\x00` protobuf magic prefix and envelope decode).
func (w *WireInspector) SetInspectProtobufBodies(enabled bool) {
	w.inspectProtoBodies.Store(enabled)
}

// Wrap returns an `http.RoundTripper` delegating to `next` while recording exchanges.
func (w *WireInspector) Wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		q := req.URL.Query()
		isWatch := q.Get("watch") == "true" || q.Get("watch") == "1"
		switch req.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			w.writeCount.Add(1)
		case http.MethodGet:
			if isWatch {
				w.watchCount.Add(1)
			} else if strings.HasPrefix(req.URL.Path, "/api") {
				w.listCount.Add(1)
			}
		}

		resp, err := next.RoundTrip(req)
		if err != nil {
			return nil, err
		}

		rec := WireRecord{
			Method:          req.Method,
			Path:            req.URL.Path,
			RawQuery:        req.URL.RawQuery,
			ReqContentType:  req.Header.Get("Content-Type"),
			ReqAccept:       req.Header.Get("Accept"),
			StatusCode:      resp.StatusCode,
			RespContentType: resp.Header.Get("Content-Type"),
			Proto:           resp.Proto,
			ProtoMajor:      resp.ProtoMajor,
			IsWatch:         isWatch,
			SendInitial:     q.Get("sendInitialEvents") == "true",
			AllowBookmarks:  q.Get("allowWatchBookmarks") == "true",
		}

		if w.inspectProtoBodies.Load() && !isWatch && resp.Body != nil {
			raw, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			rec.RespBodyInspected = true
			if readErr != nil {
				rec.RespProtoErr = fmt.Sprintf("read response body: %v", readErr)
			} else {
				obj, kind, perr := decodeProtobufEnvelope(raw)
				if perr != nil {
					rec.RespProtoErr = perr.Error()
				} else {
					rec.RespProtoMagicOK = true
					rec.RespProtoKind = kind
					rec.RespObject = obj
				}
			}
		}

		w.mu.Lock()
		w.records = append(w.records, rec)
		hook := w.onWatchResp
		w.mu.Unlock()

		if isWatch && hook != nil {
			resp = hook(resp)
		}
		return resp, nil
	})
}

// SetWatchHook installs an optional response wrapper for watch responses.
func (w *WireInspector) SetWatchHook(fn func(resp *http.Response) *http.Response) {
	w.mu.Lock()
	w.onWatchResp = fn
	w.mu.Unlock()
}

// Records returns a snapshot copy of all recorded wire exchanges.
func (w *WireInspector) Records() []WireRecord {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]WireRecord, len(w.records))
	copy(out, w.records)
	return out
}

// Reset clears recorded entries and counters.
func (w *WireInspector) Reset() {
	w.mu.Lock()
	w.records = nil
	w.mu.Unlock()
	w.writeCount.Store(0)
	w.listCount.Store(0)
	w.watchCount.Store(0)
}

// WriteCount returns the number of mutating HTTP calls (POST/PUT/PATCH/DELETE).
func (w *WireInspector) WriteCount() int64 { return w.writeCount.Load() }

// ListCount returns the number of non-watch GET calls under `/api*`.
func (w *WireInspector) ListCount() int64 { return w.listCount.Load() }

// WatchCount returns the number of `watch=true` GET calls.
func (w *WireInspector) WatchCount() int64 { return w.watchCount.Load() }

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
