package ksm

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// KSMVersion is the pinned upstream kube-state-metrics release (built
// unmodified by run.sh with `go install
// k8s.io/kube-state-metrics/v2@<KSMVersion>`).
const KSMVersion = "v2.20.0"

// bookmarkInterval is the harness progress-bookmark period.
const bookmarkInterval = 500 * time.Millisecond

const goldenPath = "testdata/expected_metrics.txt"

// defaultResource is one kube-state-metrics default collector
// (`options.DefaultResources`).
type defaultResource struct {
	// Name is the `--resources` collector name.
	Name string
	// Collection is the cluster-wide list/watch collection the collector's
	// reflector uses (ClassifyRequest form).
	Collection string
	// Type is the KSM self-metrics `resource` label (`reflect.TypeOf`).
	Type string
	// Family is the metric family stem (`kube_<family>` / `kube_<family>_*`).
	Family string
}

// DefaultResources are all 32 KSM v2.20.0 default collectors.
var DefaultResources = []defaultResource{
	{"certificatesigningrequests", "certificates.k8s.io/v1/certificatesigningrequests", "*v1.CertificateSigningRequest", "certificatesigningrequest"},
	{"configmaps", "/v1/configmaps", "*v1.ConfigMap", "configmap"},
	{"cronjobs", "batch/v1/cronjobs", "*v1.CronJob", "cronjob"},
	{"daemonsets", "apps/v1/daemonsets", "*v1.DaemonSet", "daemonset"},
	{"deployments", "apps/v1/deployments", "*v1.Deployment", "deployment"},
	{"endpointslices", "discovery.k8s.io/v1/endpointslices", "*v1.EndpointSlice", "endpointslice"},
	{"horizontalpodautoscalers", "autoscaling/v2/horizontalpodautoscalers", "*v2.HorizontalPodAutoscaler", "horizontalpodautoscaler"},
	{"ingresses", "networking.k8s.io/v1/ingresses", "*v1.Ingress", "ingress"},
	{"jobs", "batch/v1/jobs", "*v1.Job", "job"},
	{"leases", "coordination.k8s.io/v1/leases", "*v1.Lease", "lease"},
	{"limitranges", "/v1/limitranges", "*v1.LimitRange", "limitrange"},
	{"mutatingadmissionpolicies", "admissionregistration.k8s.io/v1/mutatingadmissionpolicies", "*v1.MutatingAdmissionPolicy", "mutatingadmissionpolicy"},
	{"mutatingadmissionpolicybindings", "admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings", "*v1.MutatingAdmissionPolicyBinding", "mutatingadmissionpolicybinding"},
	{"mutatingwebhookconfigurations", "admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", "*v1.MutatingWebhookConfiguration", "mutatingwebhookconfiguration"},
	{"namespaces", "/v1/namespaces", "*v1.Namespace", "namespace"},
	{"networkpolicies", "networking.k8s.io/v1/networkpolicies", "*v1.NetworkPolicy", "networkpolicy"},
	{"nodes", "/v1/nodes", "*v1.Node", "node"},
	{"persistentvolumeclaims", "/v1/persistentvolumeclaims", "*v1.PersistentVolumeClaim", "persistentvolumeclaim"},
	{"persistentvolumes", "/v1/persistentvolumes", "*v1.PersistentVolume", "persistentvolume"},
	{"poddisruptionbudgets", "policy/v1/poddisruptionbudgets", "*v1.PodDisruptionBudget", "poddisruptionbudget"},
	{"pods", "/v1/pods", "*v1.Pod", "pod"},
	{"replicasets", "apps/v1/replicasets", "*v1.ReplicaSet", "replicaset"},
	{"replicationcontrollers", "/v1/replicationcontrollers", "*v1.ReplicationController", "replicationcontroller"},
	{"resourcequotas", "/v1/resourcequotas", "*v1.ResourceQuota", "resourcequota"},
	{"secrets", "/v1/secrets", "*v1.Secret", "secret"},
	{"services", "/v1/services", "*v1.Service", "service"},
	{"statefulsets", "apps/v1/statefulsets", "*v1.StatefulSet", "statefulset"},
	{"storageclasses", "storage.k8s.io/v1/storageclasses", "*v1.StorageClass", "storageclass"},
	{"validatingadmissionpolicies", "admissionregistration.k8s.io/v1/validatingadmissionpolicies", "*v1.ValidatingAdmissionPolicy", "validatingadmissionpolicy"},
	{"validatingadmissionpolicybindings", "admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", "*v1.ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybinding"},
	{"validatingwebhookconfigurations", "admissionregistration.k8s.io/v1/validatingwebhookconfigurations", "*v1.ValidatingWebhookConfiguration", "validatingwebhookconfiguration"},
	{"volumeattachments", "storage.k8s.io/v1/volumeattachments", "*v1.VolumeAttachment", "volumeattachment"},
}

// KSM is one running upstream kube-state-metrics process.
type KSM struct {
	MetricsURL   string
	TelemetryURL string
	stderr       func() string
}

func resolveKSMBinary(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RK_KSM_BIN")
	if p == "" {
		t.Fatalf("RK_KSM_BIN unset; run tools/kube-state-metrics/run.sh (builds kube-state-metrics %s)", KSMVersion)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("RK_KSM_BIN=%q not accessible: %v", p, err)
	}
	out, err := exec.Command(p, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), KSMVersion) {
		t.Fatalf("%s version = %q (%v); want %s", p, out, err, KSMVersion)
	}
	return p
}

// StartKSM runs kube-state-metrics with its default collector set against
// `kubeconfig` and waits for its HTTP servers to answer.
func StartKSM(t *testing.T, kubeconfig string) *KSM {
	t.Helper()
	bin := resolveKSMBinary(t)
	port, tport := pickFreePort(t), pickFreePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin,
		"--kubeconfig="+kubeconfig,
		"--host=127.0.0.1", fmt.Sprintf("--port=%d", port),
		"--telemetry-host=127.0.0.1", fmt.Sprintf("--telemetry-port=%d", tport),
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatalf("stderr pipe: %v", err)
	}
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", bin, err)
	}
	var mu sync.Mutex
	var buf strings.Builder
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			mu.Lock()
			buf.WriteString(sc.Text())
			buf.WriteByte('\n')
			mu.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	k := &KSM{
		MetricsURL:   fmt.Sprintf("http://127.0.0.1:%d", port),
		TelemetryURL: fmt.Sprintf("http://127.0.0.1:%d", tport),
		stderr: func() string {
			mu.Lock()
			defer mu.Unlock()
			return buf.String()
		},
	}
	t.Cleanup(func() {
		cancel()
		<-done
		<-drained
		if t.Failed() {
			t.Logf("kube-state-metrics stderr:\n%s", k.stderr())
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("kube-state-metrics exited early: %v\nstderr:\n%s", err, k.stderr())
		default:
		}
		if code, _ := httpGet(k.MetricsURL + "/healthz"); code == http.StatusOK {
			return k
		}
		if time.Now().After(deadline) {
			t.Fatalf("kube-state-metrics did not serve /healthz within 30s\nstderr:\n%s", k.stderr())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func httpGet(u string) (int, string) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, err.Error()
	}
	// Plain Prometheus text format 0.0.4 (not OpenMetrics).
	req.Header.Set("Accept", "text/plain")
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (k *KSM) scrape(t *testing.T, base string) *Exposition {
	t.Helper()
	code, body := httpGet(base + "/metrics")
	if code != http.StatusOK {
		t.Fatalf("GET %s/metrics = %d: %s", base, code, body)
	}
	e, err := ParseExposition(body)
	if err != nil {
		t.Fatalf("parse %s/metrics: %v", base, err)
	}
	return e
}

// klogErrorRe matches klog error / fatal lines (`E1205 12:00:00.000000 ...`).
var klogErrorRe = regexp.MustCompile(`(?m)^[EF]\d{4} `)

// ErrorLines returns the klog error lines kube-state-metrics wrote so far.
func (k *KSM) ErrorLines() []string {
	var out []string
	for _, l := range strings.Split(k.stderr(), "\n") {
		if klogErrorRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// missingFamilies lists default collectors with no seeded sample.
func missingFamilies(e *Exposition) []string {
	have := map[string]bool{}
	for _, s := range e.Samples {
		if IsSeeded(s) {
			have[e.Family(s)] = true
		}
	}
	var missing []string
	for _, r := range DefaultResources {
		stem := "kube_" + r.Family
		found := false
		for f := range have {
			if f == stem || strings.HasPrefix(f, stem+"_") {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, r.Name)
		}
	}
	return missing
}

// collectionCalls groups the request log by watched collection.
func collectionCalls(reqs []ObservedRequest) map[string][]CollectionCall {
	out := map[string][]CollectionCall{}
	for _, r := range reqs {
		if c, ok := ClassifyRequest(r); ok {
			out[c.Resource] = append(out[c.Resource], c)
		}
	}
	return out
}

func parseRV(t *testing.T, rv string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(rv, 10, 64)
	if err != nil {
		t.Fatalf("resourceVersion %q is not numeric: %v", rv, err)
	}
	return n
}

// bumpRevision writes `n` PodTemplates (a kind kube-state-metrics does not
// watch), advancing the store revision without any event for a watched
// collection; returns the last written resourceVersion.
func bumpRevision(ctx context.Context, t *testing.T, cs kubernetes.Interface, tag string, n int) uint64 {
	t.Helper()
	var last string
	for i := range n {
		pt, err := cs.CoreV1().PodTemplates(SeedNamespace).Create(ctx, &corev1.PodTemplate{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("rv-bump-%s-%d", tag, i)},
			Template:   podTemplate(),
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create podtemplate: %v", err)
		}
		last = pt.ResourceVersion
	}
	return parseRV(t, last)
}

// waitAllWatching polls the request log until every default collection has
// a 200 watch for which `accept` holds; returns the final grouped log.
func waitAllWatching(t *testing.T, srv *HarnessServer, timeout time.Duration, what string, accept func(res string, calls []CollectionCall) bool) map[string][]CollectionCall {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		calls := collectionCalls(srv.Requests(t))
		var pending []string
		for _, r := range DefaultResources {
			if !accept(r.Collection, calls[r.Collection]) {
				pending = append(pending, r.Name)
			}
		}
		if len(pending) == 0 {
			return calls
		}
		if time.Now().After(deadline) {
			for _, r := range pending {
				t.Logf("%s: %+v", r, calls[collectionOf(r)])
			}
			t.Fatalf("%s: collectors not settled after %s: %v", what, timeout, pending)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func collectionOf(name string) string {
	for _, r := range DefaultResources {
		if r.Name == name {
			return r.Collection
		}
	}
	return ""
}

// relists counts successful / failed full-state (re)builds.
func relists(calls []CollectionCall) (ok, failed int) {
	for _, c := range calls {
		if c.IsRelist() {
			if c.Status == http.StatusOK {
				ok++
			} else {
				failed++
			}
		}
	}
	return ok, failed
}

// relistKinds summarizes successful relists by kind across all collectors
// (`LIST` vs streaming `sendInitialEvents` watch) for the gate log.
func relistKinds(calls map[string][]CollectionCall) string {
	lists, streams := 0, 0
	for _, r := range DefaultResources {
		for _, c := range calls[r.Collection] {
			switch {
			case c.Status != http.StatusOK || !c.IsRelist():
			case c.Watch:
				streams++
			default:
				lists++
			}
		}
	}
	return fmt.Sprintf("%d LIST + %d streaming-list", lists, streams)
}

// hasLiveWatch reports a successful watch issued after the last relist (or
// the streaming-list watch itself).
func hasLiveWatch(calls []CollectionCall) bool {
	for i := len(calls) - 1; i >= 0; i-- {
		c := calls[i]
		if c.Watch && c.Status == http.StatusOK {
			return true
		}
		if c.IsRelist() {
			return false
		}
	}
	return false
}

func assertWatchesBookmark(t *testing.T, phase string, calls map[string][]CollectionCall) {
	t.Helper()
	for _, r := range DefaultResources {
		for _, c := range calls[r.Collection] {
			if c.Watch && !c.AllowBookmarks {
				t.Errorf("%s: %s watch without allowWatchBookmarks=true: %+v", phase, r.Name, c)
			}
		}
	}
}

// assertSteady fails on any relist or new watch during `d`.
func assertSteady(t *testing.T, srv *HarnessServer, phase string, d time.Duration) {
	t.Helper()
	srv.ClearRequests(t)
	time.Sleep(d)
	calls := collectionCalls(srv.Requests(t))
	for _, r := range DefaultResources {
		if n := len(calls[r.Collection]); n != 0 {
			t.Errorf("%s: %s issued %d list/watch calls while idle (relist storm): %+v", phase, r.Name, n, calls[r.Collection])
		}
	}
}

func diffLines(got, want string) string {
	g := strings.Split(strings.TrimRight(got, "\n"), "\n")
	w := strings.Split(strings.TrimRight(want, "\n"), "\n")
	gs, ws := map[string]bool{}, map[string]bool{}
	for _, l := range g {
		gs[l] = true
	}
	for _, l := range w {
		ws[l] = true
	}
	var b strings.Builder
	for _, l := range w {
		if !gs[l] {
			fmt.Fprintf(&b, "- %s\n", l)
		}
	}
	for _, l := range g {
		if !ws[l] {
			fmt.Fprintf(&b, "+ %s\n", l)
		}
	}
	return b.String()
}

func assertGolden(t *testing.T, phase, got string) {
	t.Helper()
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: wrote %s (%d lines)", phase, goldenPath, strings.Count(got, "\n"))
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with UPDATE_GOLDEN=1)", goldenPath, err)
	}
	if got != string(want) {
		t.Fatalf("%s: /metrics does not match %s (- expected, + actual):\n%s", phase, goldenPath, diffLines(got, string(want)))
	}
}

// telemetryCount sums `name{result=<result>,resource=<typ>}`.
func telemetryCount(e *Exposition, name, result, typ string) float64 {
	var n float64
	for _, s := range e.Samples {
		if s.Name == name && s.Get("result") == result && s.Get("resource") == typ {
			v, _ := strconv.ParseFloat(s.Value, 64)
			n += v
		}
	}
	return n
}

// TestKubeStateMetrics is the `test-kube-state-metrics` gate.
func TestKubeStateMetrics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	srv := StartHarness(t, int(bookmarkInterval/time.Millisecond))
	cs := srv.Clientset(t)
	SeedObjects(ctx, t, cs)

	// Every failed (non-200) LIST/streaming-list attempt over the run; KSM's
	// `list_total{result="error"}` must account for exactly these.
	failedLists := map[string]int{}
	tally := func(calls map[string][]CollectionCall) {
		for _, r := range DefaultResources {
			for _, c := range calls[r.Collection] {
				if !c.Watch && c.Status != http.StatusOK {
					failedLists[r.Type]++
				}
			}
		}
	}

	srv.ClearRequests(t)
	k := StartKSM(t, srv.Kubeconfig)

	// --- Phase 1: every default collector lists, watches and is reported.
	calls := waitAllWatching(t, srv, 60*time.Second, "sync", func(_ string, c []CollectionCall) bool {
		ok, _ := relists(c)
		return ok >= 1 && hasLiveWatch(c)
	})
	tally(calls)
	assertWatchesBookmark(t, "sync", calls)
	for _, r := range DefaultResources {
		if ok, failed := relists(calls[r.Collection]); ok != 1 || failed != 0 {
			t.Errorf("sync: %s relisted %d times (%d failed), want exactly one initial list: %+v", r.Name, ok, failed, calls[r.Collection])
		}
	}
	if code, body := httpGet(k.MetricsURL + "/livez"); code != http.StatusOK {
		t.Fatalf("kube-state-metrics /livez = %d: %s", code, body)
	}
	if code, body := httpGet(k.TelemetryURL + "/readyz"); code != http.StatusOK {
		t.Fatalf("kube-state-metrics /readyz = %d: %s", code, body)
	}
	var synced []string
	tele := k.scrape(t, k.TelemetryURL)
	for _, r := range DefaultResources {
		watched := telemetryCount(tele, "kube_state_metrics_watch_total", "success", r.Type)
		listed := telemetryCount(tele, "kube_state_metrics_list_total", "success", r.Type)
		if watched < 1 && listed < 1 {
			t.Errorf("sync: kube-state-metrics self-metrics report no list/watch for %s (%s)", r.Name, r.Type)
			continue
		}
		synced = append(synced, r.Name)
	}
	t.Logf("synced collectors (%d, initial relists: %s): %s", len(synced), relistKinds(calls), strings.Join(synced, ","))

	e := k.scrape(t, k.MetricsURL)
	if m := missingFamilies(e); len(m) != 0 {
		t.Fatalf("no seeded samples for collectors %v", m)
	}
	golden := Canonical(e)
	assertGolden(t, "snapshot", golden)
	if t.Failed() {
		return
	}

	// --- Phase 2: idle → no list/watch traffic at all.
	assertSteady(t, srv, "steady", 3*time.Second)

	// --- Phase 3: bookmarks advance every watcher's RV, so a compaction to
	// the head followed by a graceful end of every watch stream resumes all
	// watches from the bookmarked RV with zero relists.
	head := bumpRevision(ctx, t, cs, "bm", 20)
	time.Sleep(4 * bookmarkInterval)
	srv.ClearRequests(t)
	res := srv.CompactAndEndWatches(t)
	floor := parseRV(t, res.Compacted)
	if floor < head {
		t.Fatalf("compacted to %d, below written head %d", floor, head)
	}
	waitAllWatching(t, srv, 30*time.Second, "bookmark-resume", func(_ string, c []CollectionCall) bool {
		return hasLiveWatch(c)
	})
	// A re-watch below the floor would fail with an in-stream 410 and relist
	// after the reflector backoff: give that time to show up.
	time.Sleep(2 * time.Second)
	calls = collectionCalls(srv.Requests(t))
	tally(calls)
	assertWatchesBookmark(t, "bookmark-resume", calls)
	for _, r := range DefaultResources {
		c := calls[r.Collection]
		if ok, failed := relists(c); ok+failed != 0 {
			t.Errorf("bookmark-resume: %s relisted (%d ok, %d failed) after a graceful watch end: %+v", r.Name, ok, failed, c)
			continue
		}
		if rv := parseRV(t, c[0].ResourceVersion); rv < head {
			t.Errorf("bookmark-resume: %s re-watched from RV %d < head %d (bookmarks did not advance it)", r.Name, rv, head)
		}
	}
	t.Logf("bookmark-resume: all %d collectors re-watched from RV >= %d (compacted %d) without relisting", len(DefaultResources), head, floor)

	// --- Phase 4: compaction past the last bookmark → `410 Gone` on the
	// re-watch → exactly one clean relist per affected collector.
	srv.ClearRequests(t)
	bumpRevision(ctx, t, cs, "gone", 20)
	res = srv.CompactAndEndWatches(t)
	floor = parseRV(t, res.Compacted)
	waitAllWatching(t, srv, 30*time.Second, "410-relist", func(_ string, c []CollectionCall) bool {
		if len(c) == 0 || !c[0].Watch || c[0].SendInitialEvents {
			return len(c) > 0 && hasLiveWatch(c)
		}
		if parseRV(t, c[0].ResourceVersion) >= floor {
			return hasLiveWatch(c)
		}
		ok, _ := relists(c)
		return ok >= 1 && hasLiveWatch(c)
	})
	// Let any (unwanted) relist storm show up.
	time.Sleep(2 * time.Second)
	calls = collectionCalls(srv.Requests(t))
	tally(calls)
	assertWatchesBookmark(t, "410-relist", calls)
	var relisted []string
	for _, r := range DefaultResources {
		c := calls[r.Collection]
		if len(c) == 0 || !c[0].Watch {
			t.Errorf("410-relist: %s did not first re-watch: %+v", r.Name, c)
			continue
		}
		ok, failed := relists(c)
		if parseRV(t, c[0].ResourceVersion) >= floor {
			if ok+failed != 0 {
				t.Errorf("410-relist: %s resumed at RV %s >= floor %d yet relisted: %+v", r.Name, c[0].ResourceVersion, floor, c)
			}
			continue
		}
		if ok != 1 || failed != 0 {
			t.Errorf("410-relist: %s: want exactly one clean relist after 410, got %d ok / %d failed: %+v", r.Name, ok, failed, c)
		}
		relisted = append(relisted, r.Name)
	}
	if len(relisted) == 0 {
		t.Fatalf("410-relist: compaction to %d expired no watcher (no 410 exercised)", floor)
	}
	t.Logf("410-relist: compacted to %d; %d collectors relisted exactly once (%s, 0 failed) after 410 Gone: %s", floor, len(relisted), relistKinds(calls), strings.Join(relisted, ","))

	assertSteady(t, srv, "steady-after-relist", 3*time.Second)

	// The relisted state is identical to the original snapshot.
	if got := Canonical(k.scrape(t, k.MetricsURL)); got != golden {
		t.Fatalf("after relist /metrics changed (- before, + after):\n%s", diffLines(got, golden))
	}

	// Self-metrics: list errors are exactly the failed LISTs the apiserver
	// saw, and KSM logged no error.
	tele = k.scrape(t, k.TelemetryURL)
	for _, r := range DefaultResources {
		if got, want := telemetryCount(tele, "kube_state_metrics_list_total", "error", r.Type), float64(failedLists[r.Type]); got != want {
			t.Errorf("%s: kube_state_metrics_list_total{result=error} = %v, apiserver saw %v failed lists", r.Name, got, want)
		}
	}
	if errs := k.ErrorLines(); len(errs) != 0 {
		t.Errorf("kube-state-metrics logged %d errors:\n%s", len(errs), strings.Join(errs, "\n"))
	}
}

// TestReferenceComparison is the optional comparison hook: with
// RK_KSM_REFERENCE_KUBECONFIG pointing at a reference (upstream) cluster,
// the same object set is seeded there (namespace `ksm-e2e` and cluster
// objects `ksm-*`, removed afterwards; the run refuses to start if they
// already exist) and the seeded metric families / label-name sets reported
// by the same kube-state-metrics binary must match the RustKube golden
// snapshot. Values are not compared: reference-cluster controllers mutate
// status.
func TestReferenceComparison(t *testing.T) {
	kc := os.Getenv("RK_KSM_REFERENCE_KUBECONFIG")
	if kc == "" {
		t.Skip("RK_KSM_REFERENCE_KUBECONFIG not set")
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	ge, err := ParseExposition(string(want))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cs := referenceClientset(t, kc)
	if _, err := cs.CoreV1().Namespaces().Get(ctx, SeedNamespace, metav1.GetOptions{}); err == nil {
		t.Fatalf("reference cluster already has namespace %s; refusing to touch it", SeedNamespace)
	}
	t.Cleanup(func() { CleanupSeed(context.Background(), t, cs) })
	SeedObjects(ctx, t, cs)
	k := StartKSM(t, kc)
	deadline := time.Now().Add(90 * time.Second)
	var e *Exposition
	for {
		e = k.scrape(t, k.MetricsURL)
		if len(missingFamilies(e)) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if d := DiffShapes(Shape(ge), Shape(e)); len(d) != 0 {
		sort.Strings(d)
		t.Errorf("RustKube vs reference family / label-set differences:\n%s", strings.Join(d, "\n"))
	}
}

func referenceClientset(t *testing.T, kubeconfig string) *kubernetes.Clientset {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		t.Fatalf("load reference kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("reference clientset: %v", err)
	}
	return cs
}

// CleanupSeed deletes everything SeedObjects created (best effort).
func CleanupSeed(ctx context.Context, t *testing.T, cs kubernetes.Interface) {
	t.Helper()
	del := metav1.DeleteOptions{}
	errs := []error{
		cs.CoreV1().Namespaces().Delete(ctx, SeedNamespace, del),
		cs.CoreV1().Nodes().Delete(ctx, "ksm-node-1", del),
		cs.CoreV1().PersistentVolumes().Delete(ctx, "ksm-pv-1", del),
		cs.StorageV1().StorageClasses().Delete(ctx, "ksm-fast", del),
		cs.StorageV1().VolumeAttachments().Delete(ctx, "ksm-va-1", del),
		cs.CertificatesV1().CertificateSigningRequests().Delete(ctx, "ksm-csr-1", del),
		cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Delete(ctx, "ksm-vwc", del),
		cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Delete(ctx, "ksm-mwc", del),
		cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, "ksm-vapb", del),
		cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, "ksm-vap", del),
		cs.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().Delete(ctx, "ksm-mapb", del),
		cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Delete(ctx, "ksm-map", del),
	}
	for _, err := range errs {
		if err != nil {
			t.Logf("cleanup: %v", err)
		}
	}
}
