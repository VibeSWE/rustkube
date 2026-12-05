package ksm

// Prometheus text-format (0.0.4) parsing and the canonical snapshot form the
// golden `testdata/expected_metrics.txt` is written in.
//
// Canonical form (one line per kept sample, sorted, preceded by the family's
// `# TYPE` line):
//   - only samples that carry a label value equal to the seed namespace or
//     starting with `ksm-` are kept (the seeded object set; built-in
//     bootstrap objects such as `default` / `kube-system` are ignored);
//   - label pairs are sorted by name;
//   - UIDs (any label named `uid` / `*_uid`, or any RFC 4122 shaped value)
//     become `<uid>`;
//   - values of server-assigned, wall-clock dependent families
//     (`*_created`, `*_metadata_resource_version`,
//     `kube_cronjob_next_schedule_time`) become `<normalized>`.

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Sample is one parsed exposition sample.
type Sample struct {
	Name   string
	Labels []Label
	Value  string
}

// Label is one `name="value"` pair (value unescaped).
type Label struct{ Name, Value string }

// Exposition is a parsed `/metrics` payload.
type Exposition struct {
	// Types maps family name → `# TYPE` (counter, gauge, ...).
	Types   map[string]string
	Samples []Sample
}

// ParseExposition parses Prometheus text format 0.0.4.
func ParseExposition(text string) (*Exposition, error) {
	e := &Exposition{Types: map[string]string{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			f := strings.Fields(rest)
			if len(f) != 2 {
				return nil, fmt.Errorf("line %d: malformed TYPE %q", ln, line)
			}
			e.Types[f[0]] = f[1]
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseSample(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", ln, err)
		}
		e.Samples = append(e.Samples, s)
	}
	return e, sc.Err()
}

func parseSample(line string) (Sample, error) {
	var s Sample
	i := strings.IndexAny(line, "{ ")
	if i <= 0 {
		return s, fmt.Errorf("malformed sample %q", line)
	}
	s.Name = line[:i]
	rest := line[i:]
	if rest[0] == '{' {
		rest = rest[1:]
		for {
			rest = strings.TrimLeft(rest, " ,")
			if strings.HasPrefix(rest, "}") {
				rest = rest[1:]
				break
			}
			eq := strings.Index(rest, "=\"")
			if eq <= 0 {
				return s, fmt.Errorf("malformed labels in %q", line)
			}
			name := rest[:eq]
			rest = rest[eq+2:]
			var b strings.Builder
			closed := false
			for j := 0; j < len(rest); j++ {
				c := rest[j]
				if c == '\\' && j+1 < len(rest) {
					j++
					switch rest[j] {
					case 'n':
						b.WriteByte('\n')
					default:
						b.WriteByte(rest[j])
					}
					continue
				}
				if c == '"' {
					rest = rest[j+1:]
					closed = true
					break
				}
				b.WriteByte(c)
			}
			if !closed {
				return s, fmt.Errorf("unterminated label value in %q", line)
			}
			s.Labels = append(s.Labels, Label{name, b.String()})
		}
	}
	f := strings.Fields(rest)
	if len(f) < 1 || len(f) > 2 {
		return s, fmt.Errorf("malformed value in %q", line)
	}
	s.Value = f[0]
	return s, nil
}

// Family returns the family a sample belongs to (strips histogram / summary
// suffixes when the base name has a TYPE).
func (e *Exposition) Family(s Sample) string {
	if _, ok := e.Types[s.Name]; ok {
		return s.Name
	}
	for _, suf := range []string{"_bucket", "_sum", "_count", "_total"} {
		if base, ok := strings.CutSuffix(s.Name, suf); ok {
			if _, ok := e.Types[base]; ok {
				return base
			}
		}
	}
	return s.Name
}

// Get returns the value of label `name`.
func (s Sample) Get(name string) string {
	for _, l := range s.Labels {
		if l.Name == name {
			return l.Value
		}
	}
	return ""
}

var (
	uuidRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	volatileFams = regexp.MustCompile(`(_created|_metadata_resource_version|^kube_cronjob_next_schedule_time)$`)
)

// IsSeeded reports whether the sample describes a seeded object under the
// default SeedConfig.
func IsSeeded(s Sample) bool {
	return IsSeededFor(s, DefaultSeedConfig())
}

// IsSeededFor reports whether the sample describes a seeded object belonging
// to `cfg`.
func IsSeededFor(s Sample, cfg SeedConfig) bool {
	for _, l := range s.Labels {
		if l.Value == cfg.Namespace || strings.HasPrefix(l.Value, cfg.Prefix) {
			return true
		}
	}
	return false
}

func normalizeLabelFor(l Label, cfg SeedConfig) Label {
	if l.Name == "uid" || strings.HasSuffix(l.Name, "_uid") || uuidRe.MatchString(l.Value) {
		if l.Value != "" {
			l.Value = "<uid>"
		}
	}
	if cfg.Namespace != SeedNamespace && l.Value == cfg.Namespace {
		l.Value = SeedNamespace
	}
	if cfg.Prefix != SeedPrefix && strings.Contains(l.Value, cfg.Prefix) {
		l.Value = strings.ReplaceAll(l.Value, cfg.Prefix, SeedPrefix)
	}
	return l
}

func escapeLabelValue(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// CanonicalLine renders a normalized sample for the default SeedConfig.
func CanonicalLine(s Sample) string {
	return CanonicalLineFor(s, DefaultSeedConfig())
}

// CanonicalLineFor renders a normalized sample, mapping run-unique reference
// names back to the canonical golden names.
func CanonicalLineFor(s Sample, cfg SeedConfig) string {
	ls := make([]Label, 0, len(s.Labels))
	for _, l := range s.Labels {
		ls = append(ls, normalizeLabelFor(l, cfg))
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Name < ls[j].Name })
	var b strings.Builder
	b.WriteString(s.Name)
	if len(ls) > 0 {
		b.WriteByte('{')
		for i, l := range ls {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%s=\"%s\"", l.Name, escapeLabelValue(l.Value))
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	if volatileFams.MatchString(s.Name) {
		b.WriteString("<normalized>")
	} else {
		b.WriteString(s.Value)
	}
	return b.String()
}

// Canonical renders the seeded subset of `e` in canonical snapshot form.
func Canonical(e *Exposition) string {
	return CanonicalFor(e, DefaultSeedConfig())
}

// CanonicalFor renders the seeded subset of `e` matching `cfg` in canonical
// snapshot form (with run-unique names mapped back to golden names).
func CanonicalFor(e *Exposition, cfg SeedConfig) string {
	byFamily := map[string][]string{}
	for _, s := range e.Samples {
		if !IsSeededFor(s, cfg) {
			continue
		}
		f := e.Family(s)
		byFamily[f] = append(byFamily[f], CanonicalLineFor(s, cfg))
	}
	fams := make([]string, 0, len(byFamily))
	for f := range byFamily {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	var b strings.Builder
	for _, f := range fams {
		typ := e.Types[f]
		if typ == "" {
			typ = "untyped"
		}
		fmt.Fprintf(&b, "# TYPE %s %s\n", f, typ)
		lines := byFamily[f]
		sort.Strings(lines)
		for _, l := range lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// referenceControllerMutatedFamilies lists the explicit metric families
// mutated by upstream admission plugins / controllers (not present in the
// admission-free `client_go_harness` golden):
//   - `kube_node_spec_taint`: upstream `TaintNodesByCondition` admission adds
//     `node.kubernetes.io/not-ready:NoSchedule` on Node create.
//   - `kube_pod_tolerations`: upstream `DefaultTolerationSeconds` admission
//     adds `not-ready` / `unreachable` 300s tolerations on Pod create.
//   - `kube_pod_status_scheduled_time`: wall-clock timestamp when controllers
//     schedule a Pod.
var referenceControllerMutatedFamilies = map[string]bool{
	"kube_node_spec_taint":           true,
	"kube_pod_tolerations":           true,
	"kube_pod_status_scheduled_time": true,
}

// CompareReference compares the RustKube golden exposition against a live
// reference-cluster exposition (`refCfg`) across BOTH family/label-set shapes
// AND exact canonical metric values + deterministic label values.
// Only volatile timestamps/RVs/UIDs (handled by CanonicalFor) and explicit
// `referenceControllerMutatedFamilies` are excluded from comparison.
func CompareReference(golden, ref *Exposition, refCfg SeedConfig) []string {
	shapeOf := func(e *Exposition, cfg SeedConfig) map[string][]string {
		s := ShapeFor(e, cfg)
		for f := range referenceControllerMutatedFamilies {
			delete(s, f)
		}
		return s
	}
	diffs := DiffShapes(shapeOf(golden, DefaultSeedConfig()), shapeOf(ref, refCfg))
	filter := func(e *Exposition, cfg SeedConfig) map[string]bool {
		out := map[string]bool{}
		for _, s := range e.Samples {
			if !IsSeededFor(s, cfg) {
				continue
			}
			f := e.Family(s)
			if referenceControllerMutatedFamilies[f] {
				continue
			}
			out[CanonicalLineFor(s, cfg)] = true
		}
		return out
	}
	wantLines := filter(golden, DefaultSeedConfig())
	gotLines := filter(ref, refCfg)
	for l := range wantLines {
		if !gotLines[l] {
			diffs = append(diffs, "- golden: "+l)
		}
	}
	for l := range gotLines {
		if !wantLines[l] {
			diffs = append(diffs, "+ reference: "+l)
		}
	}
	sort.Strings(diffs)
	return diffs
}

// Shape maps every seeded family to the sorted, de-duplicated set of label
// name lists its samples carry.
func Shape(e *Exposition) map[string][]string {
	return ShapeFor(e, DefaultSeedConfig())
}

// ShapeFor maps every seeded family matching `cfg` to its sorted label-name sets.
func ShapeFor(e *Exposition, cfg SeedConfig) map[string][]string {
	sets := map[string]map[string]bool{}
	for _, s := range e.Samples {
		if !IsSeededFor(s, cfg) {
			continue
		}
		names := make([]string, 0, len(s.Labels))
		for _, l := range s.Labels {
			names = append(names, l.Name)
		}
		sort.Strings(names)
		f := e.Family(s)
		if sets[f] == nil {
			sets[f] = map[string]bool{}
		}
		sets[f][strings.Join(names, ",")] = true
	}
	out := map[string][]string{}
	for f, set := range sets {
		for k := range set {
			out[f] = append(out[f], k)
		}
		sort.Strings(out[f])
	}
	return out
}

// DiffShapes lists the family / label-set differences between `got` and
// `want`, one human-readable line each (empty: identical).
func DiffShapes(got, want map[string][]string) []string {
	var diffs []string
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, f := range sorted {
		g, gok := got[f]
		w, wok := want[f]
		switch {
		case !gok:
			diffs = append(diffs, fmt.Sprintf("family %s missing (reference has label sets %v)", f, w))
		case !wok:
			diffs = append(diffs, fmt.Sprintf("family %s unexpected (label sets %v)", f, g))
		case strings.Join(g, " | ") != strings.Join(w, " | "):
			diffs = append(diffs, fmt.Sprintf("family %s label sets %v, reference %v", f, g, w))
		}
	}
	return diffs
}

func TestParseAndCanonicalize(t *testing.T) {
	text := `# HELP kube_pod_info Information about pod.
# TYPE kube_pod_info gauge
kube_pod_info{namespace="ksm-e2e",pod="web-0",uid="6f1c2a8e-1111-4a6b-9c1d-0123456789ab",node="ksm-node-1"} 1
kube_pod_info{namespace="default",pod="other",uid="x",node=""} 1
# TYPE kube_pod_created gauge
kube_pod_created{namespace="ksm-e2e",pod="web-0"} 1.767323045e+09
# TYPE kube_configmap_metadata_resource_version gauge
kube_configmap_metadata_resource_version{namespace="ksm-e2e",configmap="app-config"} 42
# TYPE kube_node_labels gauge
kube_node_labels{node="ksm-node-1",label_note="a \"quoted\" \\ value"} 1
# TYPE kube_state_metrics_list_total counter
kube_state_metrics_list_total{resource="*v1.Pod",result="success"} 3
`
	e, err := ParseExposition(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Samples) != 6 {
		t.Fatalf("parsed %d samples, want 6", len(e.Samples))
	}
	if got := e.Samples[4].Get("label_note"); got != `a "quoted" \ value` {
		t.Fatalf("unescape: %q", got)
	}
	want := `# TYPE kube_configmap_metadata_resource_version gauge
kube_configmap_metadata_resource_version{configmap="app-config",namespace="ksm-e2e"} <normalized>
# TYPE kube_node_labels gauge
kube_node_labels{label_note="a \"quoted\" \\ value",node="ksm-node-1"} 1
# TYPE kube_pod_created gauge
kube_pod_created{namespace="ksm-e2e",pod="web-0"} <normalized>
# TYPE kube_pod_info gauge
kube_pod_info{namespace="ksm-e2e",node="ksm-node-1",pod="web-0",uid="<uid>"} 1
`
	if got := Canonical(e); got != want {
		t.Fatalf("canonical mismatch:\n%s\nwant:\n%s", got, want)
	}
	if fam := e.Family(Sample{Name: "kube_state_metrics_list_total"}); fam != "kube_state_metrics_list_total" {
		t.Fatalf("family %q", fam)
	}
}

func TestShapeDiff(t *testing.T) {
	a, err := ParseExposition("kube_pod_info{namespace=\"ksm-e2e\",pod=\"a\"} 1\nkube_pod_owner{namespace=\"ksm-e2e\",owner_kind=\"x\"} 1\n")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseExposition("kube_pod_info{namespace=\"ksm-e2e\",pod=\"b\"} 1\nkube_pod_created{namespace=\"ksm-e2e\"} 2\n")
	if err != nil {
		t.Fatal(err)
	}
	if d := DiffShapes(Shape(a), Shape(a)); len(d) != 0 {
		t.Fatalf("self diff: %v", d)
	}
	d := DiffShapes(Shape(a), Shape(b))
	if len(d) != 2 || !strings.Contains(d[0], "kube_pod_created missing") || !strings.Contains(d[1], "kube_pod_owner unexpected") {
		t.Fatalf("diff: %v", d)
	}
}

func TestClassifyRequest(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   CollectionCall
		ok     bool
	}{
		{"/api/v1/pods?limit=500&resourceVersion=0", CollectionCall{Resource: "/v1/pods", ResourceVersion: "0", Status: 200}, true},
		{"/apis/batch/v1/jobs?allowWatchBookmarks=true&resourceVersion=12&watch=true", CollectionCall{Resource: "batch/v1/jobs", Watch: true, AllowBookmarks: true, ResourceVersion: "12", Status: 200}, true},
		{"/apis/apps/v1/watch/deployments", CollectionCall{}, false},
		{"/api/v1/namespaces/ksm-e2e/pods", CollectionCall{}, false},
	} {
		got, ok := ClassifyRequest(ObservedRequest{Method: "GET", Target: tc.target, Status: 200})
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("%s: got %+v,%v want %+v,%v", tc.target, got, ok, tc.want, tc.ok)
		}
	}
	if (CollectionCall{Watch: true}).IsRelist() || !(CollectionCall{}).IsRelist() || !(CollectionCall{Watch: true, SendInitialEvents: true}).IsRelist() {
		t.Fatal("IsRelist classification")
	}
}

func TestCompareReferenceChecksValuesAndLabelValues(t *testing.T) {
	golden, err := ParseExposition(`# TYPE kube_deployment_spec_replicas gauge
kube_deployment_spec_replicas{deployment="web",namespace="ksm-e2e"} 2
# TYPE kube_node_info gauge
kube_node_info{node="ksm-node-1",os_image="RustKube Test OS"} 1
`)
	if err != nil {
		t.Fatal(err)
	}
	refCfg := SeedConfig{Namespace: "ksm-ref-deadbeef", Prefix: "ksm-ref-deadbeef-"}
	// Exact match after remapping run-unique namespace/prefix.
	same, err := ParseExposition(`# TYPE kube_deployment_spec_replicas gauge
kube_deployment_spec_replicas{deployment="web",namespace="ksm-ref-deadbeef"} 2
# TYPE kube_node_info gauge
kube_node_info{node="ksm-ref-deadbeef-node-1",os_image="RustKube Test OS"} 1
`)
	if err != nil {
		t.Fatal(err)
	}
	if d := CompareReference(golden, same, refCfg); len(d) != 0 {
		t.Fatalf("expected clean match, got %v", d)
	}
	// Metric value mismatch must fail even though shape is identical.
	badVal, err := ParseExposition(`# TYPE kube_deployment_spec_replicas gauge
kube_deployment_spec_replicas{deployment="web",namespace="ksm-ref-deadbeef"} 99
# TYPE kube_node_info gauge
kube_node_info{node="ksm-ref-deadbeef-node-1",os_image="RustKube Test OS"} 1
`)
	if err != nil {
		t.Fatal(err)
	}
	if d := CompareReference(golden, badVal, refCfg); len(d) == 0 {
		t.Fatal("expected value mismatch diff, got none")
	}
	// Label value mismatch must fail even though shape is identical.
	badLabel, err := ParseExposition(`# TYPE kube_deployment_spec_replicas gauge
kube_deployment_spec_replicas{deployment="web",namespace="ksm-ref-deadbeef"} 2
# TYPE kube_node_info gauge
kube_node_info{node="ksm-ref-deadbeef-node-1",os_image="Different OS"} 1
`)
	if err != nil {
		t.Fatal(err)
	}
	if d := CompareReference(golden, badLabel, refCfg); len(d) == 0 {
		t.Fatal("expected label-value mismatch diff, got none")
	}
}

func TestRegisterUIDCleanupPreconditions(t *testing.T) {
	var gotOpts []metav1.DeleteOptions
	t.Run("sub", func(st *testing.T) {
		registerUIDCleanup(st, "ns/test", types.UID("uid-123"), func(_ context.Context, o metav1.DeleteOptions) error {
			gotOpts = append(gotOpts, o)
			return nil
		})
	})
	if len(gotOpts) != 1 {
		t.Fatalf("expected 1 cleanup delete, got %d", len(gotOpts))
	}
	if gotOpts[0].Preconditions == nil || gotOpts[0].Preconditions.UID == nil || *gotOpts[0].Preconditions.UID != types.UID("uid-123") {
		t.Fatalf("expected UID precondition uid-123, got %+v", gotOpts[0].Preconditions)
	}
}
