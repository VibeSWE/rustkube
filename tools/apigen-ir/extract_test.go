package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// newTestExtractor is an extractor with no groups: enough for customOf,
// typeRef and classify on ad-hoc types.
func newTestExtractor() *extractor {
	x := &extractor{
		byKey:      map[string]*groupState{},
		byPkg:      map[string]*groupState{},
		msgs:       map[reflect.Type]*msgState{},
		wk:         map[reflect.Type]wellKnown{},
		unions:     jsonUnionTypes(),
		srcs:       map[string]*pkgSource{},
		srcDirs:    map[string]string{},
		quirksSeen: map[string]bool{},
	}
	for _, w := range wellKnownTypes() {
		x.wk[w.t] = w
	}
	return x
}

// gogoInner carries a hand-written gogo codec method; gogoOuter inherits it
// through an unexported embedded field.
type gogoInner struct{ A string }

func (*gogoInner) Marshal() ([]byte, error) { return nil, nil }

type gogoOuter struct {
	gogoInner
	B string `json:"b"`
}

// embedsPod inherits the generated gogo codec of corev1.Pod, which would
// encode only the embedded Pod.
type embedsPod struct {
	corev1.Pod
	Extra string `json:"extra"`
}

// myBytes is a []byte with a custom JSON codec.
type myBytes []byte

func (myBytes) MarshalJSON() ([]byte, error) { return []byte(`""`), nil }

type plainValue string

func containsPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func TestCustomOfSeesInheritedGogoMarshal(t *testing.T) {
	x := newTestExtractor()
	for _, typ := range []reflect.Type{reflect.TypeOf(gogoOuter{}), reflect.TypeOf(embedsPod{})} {
		got, err := x.customOf(typ)
		if err != nil {
			t.Fatal(err)
		}
		if !containsPrefix(got, "Marshal@promoted") {
			t.Errorf("%v: inherited gogo Marshal not detected: %v", typ, got)
		}
		if err := x.checkCustom(typ); err == nil {
			t.Errorf("%v: checkCustom accepted an inherited codec", typ)
		}
	}
}

func TestCustomOfAcceptsGeneratedAndFlagsWellKnown(t *testing.T) {
	x := newTestExtractor()
	got, err := x.customOf(reflect.TypeOf(corev1.Pod{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("corev1.Pod has only generated gogo methods, got %v", got)
	}
	got, err = x.customOf(reflect.TypeOf(metav1.Time{}))
	if err != nil {
		t.Fatal(err)
	}
	if !containsPrefix(got, "json.Marshaler") {
		t.Errorf("metav1.Time custom JSON codec not detected: %v", got)
	}
}

func TestTypeRefRejectsCustomMapValuesAndBytes(t *testing.T) {
	x := newTestExtractor()
	for _, typ := range []reflect.Type{
		reflect.TypeOf(map[string]json.RawMessage{}),
		reflect.TypeOf(map[string]myBytes{}),
		reflect.TypeOf(myBytes{}),
		reflect.TypeOf([]json.RawMessage{}),
		reflect.TypeOf(map[string][]myBytes{}),
	} {
		if _, _, _, err := x.typeRef(typ); err == nil {
			t.Errorf("%v: custom-marshaled bytes accepted", typ)
		}
	}
	for _, typ := range []reflect.Type{
		reflect.TypeOf([]byte{}),
		reflect.TypeOf(map[string][]byte{}),
		reflect.TypeOf(map[string]plainValue{}),
		reflect.TypeOf(map[string][]string{}),
		reflect.TypeOf(metav1.Time{}),
	} {
		if _, _, _, err := x.typeRef(typ); err != nil {
			t.Errorf("%v: %v", typ, err)
		}
	}
}

type extraValue []string

type nullableHolder struct {
	Data       map[string][]byte     `json:"data,omitempty"`
	Labels     map[string]string     `json:"labels,omitempty"`
	Extra      map[string]extraValue `json:"extra,omitempty"`
	Items      []string              `json:"items"`
	Omitted    []string              `json:"omitted,omitempty"`
	StringData map[string]string     `json:"stringData"`
	CABundle   []byte                `json:"caBundle,omitempty"`
	RawBytes   []byte                `json:"rawBytes"`
}

func TestClassifyNullableMapsAndValues(t *testing.T) {
	x := newTestExtractor()
	want := map[string][2]bool{ // Go field -> {nullable, nullable_value}
		"Data":       {true, true},
		"Labels":     {true, false},
		"Extra":      {true, true},
		"Items":      {true, false},
		"Omitted":    {false, false},
		"StringData": {true, false},
		"CABundle":   {true, false},
		"RawBytes":   {true, false},
	}
	typ := reflect.TypeOf(nullableHolder{})
	for i := 0; i < typ.NumField(); i++ {
		sf := typ.Field(i)
		f, _, _, err := x.classify(sf, false)
		if err != nil {
			t.Fatalf("%s: %v", sf.Name, err)
		}
		w := want[sf.Name]
		if f.Nullable != w[0] || f.NullableValue != w[1] {
			t.Errorf("%s: nullable=%v nullable_value=%v, want %v", sf.Name, f.Nullable, f.NullableValue, w)
		}
	}
}

func TestCheckOATypeRejectsTypeMismatch(t *testing.T) {
	prop := func(s string) map[string]json.RawMessage {
		var p map[string]json.RawMessage
		if err := json.Unmarshal([]byte(s), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	boolT := irType{Shape: "value", Kind: "bool"}
	if err := checkOAType(boolT, "", prop(`{"type":"boolean"}`)); err != nil {
		t.Errorf("PodSpec.hostNetwork boolean: %v", err)
	}
	if err := checkOAType(boolT, "", prop(`{"type":"string"}`)); err == nil {
		t.Error("PodSpec.hostNetwork: boolean -> string accepted")
	}
	i64 := irType{Shape: "ptr", Kind: "i64"}
	if err := checkOAType(i64, "", prop(`{"type":"integer","format":"int32"}`)); err == nil {
		t.Error("int64 field with format int32 accepted")
	}
	meta := "io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"
	msgT := irType{Shape: "value", Kind: "msg", Msg: "meta/v1.ObjectMeta"}
	ok := `{"allOf":[{"$ref":"#/components/schemas/` + meta + `"}],"default":{}}`
	if err := checkOAType(msgT, meta, prop(ok)); err != nil {
		t.Errorf("ObjectMeta ref: %v", err)
	}
	bad := `{"allOf":[{"$ref":"#/components/schemas/io.k8s.api.core.v1.ObjectMeta"}]}`
	if err := checkOAType(msgT, meta, prop(bad)); err == nil {
		t.Error("ObjectMeta ref to another package accepted")
	}
	listT := irType{Shape: "list", Kind: "str"}
	if err := checkOAType(listT, "", prop(`{"type":"array","items":{"type":"integer","format":"int32"}}`)); err == nil {
		t.Error("[]string with integer items accepted")
	}
	mapT := irType{Shape: "map", Kind: "quantity"}
	q := `{"type":"object","additionalProperties":{"$ref":"#/components/schemas/io.k8s.apimachinery.pkg.api.resource.Quantity"}}`
	if err := checkOAType(mapT, "", prop(q)); err != nil {
		t.Errorf("ResourceList: %v", err)
	}
	if err := checkOAType(mapT, "", prop(`{"type":"object","additionalProperties":{"type":"string"}}`)); err == nil {
		t.Error("ResourceList with string values accepted")
	}
}

func TestProtoTypeMatchesRequiresPackage(t *testing.T) {
	meta := "k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta"
	core := "k8s.io.api.core.v1"
	for _, c := range []struct {
		got, want, cur string
		ok             bool
	}{
		{meta, meta, core, true},
		{"." + meta, meta, core, true},
		{"k8s.io.api.core.v1.ObjectMeta", meta, core, false},
		{"ObjectMeta", meta, core, false},
		{"ObjectMeta", meta, "k8s.io.apimachinery.pkg.apis.meta.v1", true},
		{"PodSpec", core + ".PodSpec", core, true},
		{"string", "string", core, true},
		{"bytes", "string", core, false},
	} {
		if got := protoTypeMatches(c.got, c.want, c.cur); got != c.ok {
			t.Errorf("protoTypeMatches(%q, %q, %q) = %v, want %v", c.got, c.want, c.cur, got, c.ok)
		}
	}
}

func TestCheckProtoFieldRejectsPackageMismatch(t *testing.T) {
	x := newTestExtractor()
	metaG := &groupState{spec: groupSpec{key: "meta/v1"}, proto: &protoFile{pkg: "k8s.io.apimachinery.pkg.apis.meta.v1", msgs: map[string]*protoMsg{}}}
	coreG := &groupState{spec: groupSpec{key: "core/v1"}, proto: &protoFile{pkg: "k8s.io.api.core.v1", msgs: map[string]*protoMsg{}}}
	x.byKey["meta/v1"], x.byKey["core/v1"] = metaG, coreG
	f := &irField{Go: "ObjectMeta", JSON: "metadata", Tag: 1, Type: irType{Shape: "value", Kind: "msg", Msg: "meta/v1.ObjectMeta"}}
	m := &msgState{g: coreG, ir: &irMsg{Name: "Pod", Fields: []*irField{f}}, namedList: []bool{false}}
	good := &protoField{label: "optional", typ: "k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta", name: "metadata", num: 1}
	if err := x.checkProtoField(coreG, m, 0, good); err != nil {
		t.Fatalf("correct package rejected: %v", err)
	}
	bad := &protoField{label: "optional", typ: "k8s.io.api.core.v1.ObjectMeta", name: "metadata", num: 1}
	if err := x.checkProtoField(coreG, m, 0, bad); err == nil {
		t.Error("Pod.metadata with the wrong proto package accepted")
	}
	unq := &protoField{label: "optional", typ: "ObjectMeta", name: "metadata", num: 1}
	if err := x.checkProtoField(coreG, m, 0, unq); err == nil {
		t.Error("unqualified ObjectMeta in package core/v1 accepted")
	}
}

func TestParseProtoRejectsUnterminatedMessage(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := write("ok.proto", "package a.b;\nmessage X {\n  optional string a = 1;\n}\n")
	if _, err := parseProto(ok); err != nil {
		t.Fatalf("valid proto: %v", err)
	}
	bad := write("bad.proto", "package a.b;\nmessage X {\n  optional string a = 1;\n")
	if _, err := parseProto(bad); err == nil || !strings.Contains(err.Error(), "unterminated") {
		t.Errorf("unterminated final message: err = %v", err)
	}
}

func TestCanonicalJSONRejectsTrailingData(t *testing.T) {
	for _, s := range []string{`1 2`, `{} x`, `"a"]`, `true false`, `{}{}`} {
		if _, err := canonicalJSON(s); err == nil {
			t.Errorf("canonicalJSON(%q) accepted trailing data", s)
		}
	}
	for in, want := range map[string]string{` 1 `: `1`, `"a<b"`: `"a<b"`, `{ }`: `{}`} {
		got, err := canonicalJSON(in)
		if err != nil || got != want {
			t.Errorf("canonicalJSON(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestCheckDefaultValueIntegers(t *testing.T) {
	field := func(shape, kind string) *irField {
		return &irField{Go: "F", JSON: "f", Type: irType{Shape: shape, Kind: kind}}
	}
	bad := []struct{ kind, v string }{
		{"i32", "1.5"}, {"i32", "2147483648"}, {"i32", "1e3"}, {"i64", "9223372036854775808"},
		{"u32", "-1"}, {"u64", "-1"}, {"u32", "4294967296"}, {"i32", `"1"`}, {"i32", "1 2"},
		{"int_or_string", "1.5"}, {"int_or_string", "2147483648"}, {"bool", "1"},
	}
	for _, c := range bad {
		if err := checkDefaultValue(field("ptr", c.kind), "set_if_nil", c.v); err == nil {
			t.Errorf("%s default %s accepted", c.kind, c.v)
		}
		if err := checkDefaultValue(field("value", c.kind), "computed", c.v); err == nil {
			t.Errorf("computed %s default %s accepted", c.kind, c.v)
		}
	}
	good := []struct{ kind, v string }{
		{"i32", "10"}, {"i32", "-2147483648"}, {"i64", "9223372036854775807"}, {"u32", "4294967295"},
		{"u64", "18446744073709551615"}, {"f64", "1.5"}, {"int_or_string", `"25%"`}, {"int_or_string", "1"},
	}
	for _, c := range good {
		if err := checkDefaultValue(field("ptr", c.kind), "set_if_nil", c.v); err != nil {
			t.Errorf("%s default %s: %v", c.kind, c.v, err)
		}
	}
	// Type-level computed rules (SetDefaults_ResourceList) are checked too.
	if err := checkDefaultValue(field("map", "quantity"), "computed", ""); err != nil {
		t.Errorf("computed rule without a literal: %v", err)
	}
	if err := checkDefaultValue(field("map", "quantity"), "set_if_empty", `{}`); err == nil {
		t.Error("set_if_empty on a map accepted")
	}
}

func TestCheckGate(t *testing.T) {
	for _, g := range []string{"", "PodLevelResources", "PodLevelResources,!PodLevelResourcesFixDefaulting"} {
		if err := checkGate(g); err != nil {
			t.Errorf("checkGate(%q): %v", g, err)
		}
	}
	for _, g := range []string{"podLevel", "A,,B", "A,!A", "!", "A B", "A,"} {
		if err := checkGate(g); err == nil {
			t.Errorf("checkGate(%q) accepted", g)
		}
	}
}

func TestPodLevelResourcesGateMatchesUpstream(t *testing.T) {
	for _, d := range curatedDefaults {
		if d.rule == "pod.podLevelResources" {
			if d.gate != "PodLevelResources,!PodLevelResourcesFixDefaulting" {
				t.Errorf("pod.podLevelResources gate %q", d.gate)
			}
			return
		}
	}
	t.Error("pod.podLevelResources default missing")
}

func TestPhase1RootsIncludeScaleTopologyAndApplyOptions(t *testing.T) {
	var keys []string
	for _, g := range phase1Groups {
		keys = append(keys, g.key)
	}
	if !strings.Contains(strings.Join(keys, " "), "autoscaling/v1") {
		t.Errorf("autoscaling/v1 missing from %v", keys)
	}
	names := map[string]bool{}
	for _, r := range append(metaRoots(), extraRoots("core/v1")...) {
		names[r.Name()] = true
	}
	for _, n := range []string{"ApplyOptions", "RootPaths", "TopologySelectorTerm", "TopologySelectorLabelRequirement"} {
		if !names[n] {
			t.Errorf("reflection root %s missing", n)
		}
	}
}

func TestCheckDefaultValueContainerShapes(t *testing.T) {
	field := func(shape, kind string) *irField {
		return &irField{Go: "F", JSON: "f", Type: irType{Shape: shape, Kind: kind}}
	}
	bad := []struct{ shape, kind, v string }{
		// A scalar is not a ResourceList (map of Quantity) default.
		{"map", "quantity", "9"},
		{"map", "quantity", `"9"`},
		{"map", "quantity", `["1"]`},
		{"map", "quantity", `{"cpu":1}`},
		{"map", "str", `{"a":null}`},
		{"list", "str", "9"},
		{"list", "str", `"a"`},
		{"list", "str", `{"a":"b"}`},
		{"list", "str", `[1]`},
		{"list", "i32", `[1.5]`},
		{"map_list", "str", `{"a":"b"}`},
		{"map_list", "str", `["a"]`},
		{"map_list", "str", `{"a":[1]}`},
		// ... and a container is not a scalar default.
		{"value", "str", `["a"]`},
		{"ptr", "i32", `{"a":1}`},
	}
	for _, c := range bad {
		if err := checkDefaultValue(field(c.shape, c.kind), "computed", c.v); err == nil {
			t.Errorf("computed %s %s default %s accepted", c.shape, c.kind, c.v)
		}
	}
	good := []struct{ shape, kind, v string }{
		{"map", "quantity", `{"cpu":"100m","memory":"1Gi"}`},
		{"map", "quantity", `{}`},
		{"map", "str", `{"a":"b"}`},
		{"list", "str", `["a","b"]`},
		{"list", "i32", `[1,-2]`},
		{"list", "msg", `[{}]`},
		{"map_list", "str", `{"a":["b"]}`},
		{"value", "str", `"a"`},
	}
	for _, c := range good {
		if err := checkDefaultValue(field(c.shape, c.kind), "computed", c.v); err != nil {
			t.Errorf("computed %s %s default %s: %v", c.shape, c.kind, c.v, err)
		}
	}
}

// podSchema is the upstream OpenAPI v3 io.k8s.api.core.v1.Pod definition
// (properties only) with the `kind` property's type replaced by kindType.
func podSchema(t *testing.T, kindType string) *oaSchema {
	t.Helper()
	ref := func(def string) string {
		return `{"allOf":[{"$ref":"#/components/schemas/` + def + `"}],"default":{}}`
	}
	raw := `{"properties":{` +
		`"apiVersion":{"type":"string"},` +
		`"kind":{"type":"` + kindType + `"},` +
		`"metadata":` + ref("io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta") + `,` +
		`"spec":` + ref("io.k8s.api.core.v1.PodSpec") + `,` +
		`"status":` + ref("io.k8s.api.core.v1.PodStatus") + `}}`
	var s oaSchema
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

// The OpenAPI type of members flattened from inline structs (Pod.kind and
// Pod.apiVersion come from the inline metav1.TypeMeta, which has no OpenAPI
// definition of its own) is cross-checked like any other field.
func TestCheckOpenAPIMsgChecksFlattenedInlineFieldTypes(t *testing.T) {
	x, err := newExtractor()
	if err != nil {
		t.Fatal(err)
	}
	if err := x.collect(); err != nil {
		t.Fatal(err)
	}
	pod := x.byKey["core/v1"].byName["Pod"]
	if pod == nil {
		t.Fatal("core/v1.Pod not collected")
	}
	inline := false
	for _, f := range pod.ir.Fields {
		inline = inline || f.Inline
	}
	if !inline {
		t.Fatal("Pod has no inline field (TypeMeta)")
	}
	if err := x.checkOpenAPIMsg(pod, podSchema(t, "string"), map[string]string{}); err != nil {
		t.Fatalf("upstream Pod schema rejected: %v", err)
	}
	err = x.checkOpenAPIMsg(pod, podSchema(t, "integer"), map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("flattened Pod.kind string -> integer accepted (err %v)", err)
	}
}

// refreshSandbox lays out a throwaway repository holding a copy of
// refresh.sh and go.mod under tools/apigen-ir and returns its root.
func refreshSandbox(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "repo")
	tools := filepath.Join(root, "tools", "apigen-ir")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"refresh.sh", "go.mod"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tools, f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// victimIR is a directory outside the sandbox repository that looks like an
// IR tree (`<dir>/ir/v1.37.3/{index.json,keep.json}`); refresh.sh must never
// delete or rewrite it through a symlink.
func victimIR(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	tagDir := filepath.Join(dir, "ir", "v1.37.3")
	if err := os.MkdirAll(tagDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range []string{"index.json", "keep.json"} {
		p := filepath.Join(tagDir, f)
		if err := os.WriteFile(p, []byte(`{"victim":true}`), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	return dir, files
}

func runRefresh(t *testing.T, root string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(root, "tools", "apigen-ir", "refresh.sh"))
	cmd.Env = append(os.Environ(), "K8S_TAG=v1.37.3", "OPENAPI_DIR="+filepath.Join(root, "no-openapi"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRefreshRefusesSymlinkedIRDirs(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cases := []struct {
		name string
		// link creates the symlink(s) in the sandbox repository root.
		link func(root, victim string) error
	}{
		{"apigen", func(root, victim string) error {
			return os.Symlink(victim, filepath.Join(root, "apigen"))
		}},
		{"apigen/ir", func(root, victim string) error {
			if err := os.MkdirAll(filepath.Join(root, "apigen"), 0o755); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(victim, "ir"), filepath.Join(root, "apigen", "ir"))
		}},
		{"apigen/ir/v1.37.3", func(root, victim string) error {
			if err := os.MkdirAll(filepath.Join(root, "apigen", "ir"), 0o755); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(victim, "ir", "v1.37.3"), filepath.Join(root, "apigen", "ir", "v1.37.3"))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := refreshSandbox(t)
			victim, files := victimIR(t)
			if err := c.link(root, victim); err != nil {
				t.Fatal(err)
			}
			out, err := runRefresh(t, root)
			if err == nil {
				t.Fatalf("refresh.sh accepted a symlinked %s:\n%s", c.name, out)
			}
			if !strings.Contains(out, "is a symlink") {
				t.Fatalf("refresh.sh failed for another reason:\n%s", out)
			}
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil || string(b) != `{"victim":true}` {
					t.Errorf("%s was deleted or rewritten through the symlink (%v)", f, err)
				}
			}
			entries, err := os.ReadDir(filepath.Join(victim, "ir", "v1.37.3"))
			if err != nil || len(entries) != len(files) {
				t.Errorf("victim IR dir changed: %d entries (%v)", len(entries), err)
			}
		})
	}
	// Control: with real directories the confinement check passes and the
	// script fails later only because the sandbox has no OpenAPI documents.
	root := refreshSandbox(t)
	if err := os.MkdirAll(filepath.Join(root, "apigen", "ir"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, _ := runRefresh(t, root)
	if strings.Contains(out, "symlink") || strings.Contains(out, "refusing") {
		t.Fatalf("real directories refused:\n%s", out)
	}
}
