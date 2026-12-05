package main

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type groupState struct {
	spec     groupSpec
	roots    []reflect.Type
	known    map[string]reflect.Type // served kind name -> Go type (scheme)
	msgs     []*msgState
	byName   map[string]*msgState
	proto    *protoFile
	kinds    []irKind
	defaults []irDefault
}

type msgState struct {
	t   reflect.Type
	g   *groupState
	ir  *irMsg
	sfs []reflect.StructField // parallel to ir.Fields
	// elems holds the message type each field references (nil if none).
	elems []reflect.Type
	// namedList marks fields whose Go type (or map value type) is a named slice.
	namedList []bool
}

type extractor struct {
	groups  []*groupState
	byKey   map[string]*groupState
	byPkg   map[string]*groupState
	msgs       map[reflect.Type]*msgState
	wk         map[reflect.Type]wellKnown
	unions     map[reflect.Type]string
	srcs       map[string]*pkgSource
	srcDirs    map[string]string
	// quirksSeen records the knownLabelQuirks entries actually hit.
	quirksSeen map[string]bool
}

func newExtractor() (*extractor, error) {
	x := &extractor{
		byKey:  map[string]*groupState{},
		byPkg:  map[string]*groupState{},
		msgs:   map[reflect.Type]*msgState{},
		wk:     map[reflect.Type]wellKnown{},
		unions: jsonUnionTypes(),
		srcs:   map[string]*pkgSource{},

		quirksSeen: map[string]bool{},
	}
	pkgs := []string{resourcePkg, intstrPkg, runtimePkg, "k8s.io/apimachinery/pkg/types"}
	for _, spec := range phase1Groups {
		g := &groupState{spec: spec, byName: map[string]*msgState{}, known: map[string]reflect.Type{}}
		x.groups = append(x.groups, g)
		x.byKey[spec.key] = g
		x.byPkg[spec.pkg] = g
		pkgs = append(pkgs, spec.pkg)
	}
	for _, w := range wellKnownTypes() {
		x.wk[w.t] = w
	}
	dirs, err := packageDirs(pkgs)
	if err != nil {
		return nil, err
	}
	x.srcDirs = dirs
	return x, nil
}

// source parses (once) the Go package declaring pkg.
func (x *extractor) source(pkg string) (*pkgSource, error) {
	if s := x.srcs[pkg]; s != nil {
		return s, nil
	}
	dir := x.srcDirs[pkg]
	if dir == "" {
		dirs, err := packageDirs([]string{pkg})
		if err != nil {
			return nil, err
		}
		dir = dirs[pkg]
		x.srcDirs[pkg] = dir
	}
	s, err := parsePackage(dir)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", pkg, err)
	}
	x.srcs[pkg] = s
	return s, nil
}

func (x *extractor) collect() error {
	for _, g := range x.groups {
		if g.spec.addToScheme == nil {
			g.roots = metaRoots()
			continue
		}
		s := runtime.NewScheme()
		if err := g.spec.addToScheme(s); err != nil {
			return err
		}
		gv := schema.GroupVersion{Group: g.spec.group, Version: g.spec.version}
		for kind, t := range s.KnownTypes(gv) {
			if t.PkgPath() != g.spec.pkg {
				continue // meta/v1 options and WatchEvent registered into every group
			}
			g.known[kind] = t
			g.roots = append(g.roots, t)
		}
		for _, t := range extraRoots(g.spec.key) {
			if t.PkgPath() != g.spec.pkg {
				return fmt.Errorf("%s: extra root %v is not in the group package", g.spec.key, t)
			}
			g.roots = append(g.roots, t)
		}
		sort.Slice(g.roots, func(i, j int) bool { return g.roots[i].Name() < g.roots[j].Name() })
	}
	for _, g := range x.groups {
		for _, r := range g.roots {
			if err := x.visit(r); err != nil {
				return err
			}
		}
	}
	for _, g := range x.groups {
		sort.Slice(g.msgs, func(i, j int) bool { return g.msgs[i].ir.Name < g.msgs[j].ir.Name })
	}
	return nil
}

func msgRef(t reflect.Type, g *groupState) string { return g.spec.key + "." + t.Name() }

func (x *extractor) ref(t reflect.Type) string {
	return msgRef(t, x.byPkg[t.PkgPath()])
}

func (x *extractor) visit(t reflect.Type) error {
	if x.msgs[t] != nil {
		return nil
	}
	g := x.byPkg[t.PkgPath()]
	if g == nil {
		return fmt.Errorf("type %s.%s is reachable but its package is not a Phase-1 group (add the group or a well-known kind)", t.PkgPath(), t.Name())
	}
	if t.Kind() != reflect.Struct || t.Name() == "" {
		return fmt.Errorf("message %v is not a named struct", t)
	}
	if prev := g.byName[t.Name()]; prev != nil {
		return fmt.Errorf("%s: duplicate message name %s", g.spec.key, t.Name())
	}
	unionKind := x.unions[t]
	if unionKind == "" {
		if err := x.checkCustom(t); err != nil {
			return err
		}
	}
	m := &msgState{t: t, g: g, ir: &irMsg{Name: t.Name(), JSONUnion: unionKind, Fields: []*irField{}}}
	x.msgs[t] = m
	g.byName[t.Name()] = m
	g.msgs = append(g.msgs, m)
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		f, elem, named, err := x.classify(sf, unionKind != "")
		if err != nil {
			return fmt.Errorf("%s.%s: %w", t.Name(), sf.Name, err)
		}
		if f == nil {
			continue
		}
		if f.Inline && elem == reflect.TypeOf(struct{}{}) {
			return fmt.Errorf("%s.%s: bad inline", t.Name(), sf.Name)
		}
		if f.Inline && elem != nil && elem.PkgPath() == metaPkg && elem.Name() == "TypeMeta" {
			m.ir.Object = true
		}
		m.ir.Fields = append(m.ir.Fields, f)
		m.sfs = append(m.sfs, sf)
		m.elems = append(m.elems, elem)
		m.namedList = append(m.namedList, named)
	}
	for _, e := range m.elems {
		if e != nil {
			if err := x.visit(e); err != nil {
				return err
			}
		}
	}
	return nil
}

var (
	jsonMarshaler   = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	jsonUnmarshaler = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textMarshaler   = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

// gogoMethods are the gogo-protobuf codec methods. They are expected on every
// protobuf message, but only when go-to-protobuf generated them directly on the
// type itself (in a generated*.pb.go file of the type's own package).
var gogoMethods = map[string]bool{"Marshal": true, "MarshalTo": true, "MarshalToSizedBuffer": true, "Unmarshal": true}

// customOf reports the custom marshaling methods of a named type.
//
// Both method sets (t and *t) are inspected through reflection, which also
// sees methods promoted from embedded fields (exported or unexported embedded
// types alike). Every marshaling method found that way must be declared
// directly on t in its own package's Go source; a gogo codec method counts as
// generated (not custom) only when that declaration sits in a generated*.pb.go
// file. A method that reflection sees but the type does not declare itself is
// inherited from an embedded type and is always reported ("Name@promoted"):
// an inherited codec would encode only the embedded part of the struct.
func (x *extractor) customOf(t reflect.Type) ([]string, error) {
	var out []string
	pt := reflect.PointerTo(t)
	for _, c := range []struct {
		name string
		it   reflect.Type
	}{{"json.Marshaler", jsonMarshaler}, {"json.Unmarshaler", jsonUnmarshaler},
		{"encoding.TextMarshaler", textMarshaler}, {"encoding.TextUnmarshaler", textUnmarshaler}} {
		if t.Implements(c.it) || pt.Implements(c.it) {
			out = append(out, c.name)
		}
	}
	var declared map[string]string
	if t.Name() != "" && t.PkgPath() != "" {
		src, err := x.source(t.PkgPath())
		if err != nil {
			return nil, err
		}
		if ts := src.types[t.Name()]; ts != nil {
			declared = ts.methods
		}
	}
	names := make([]string, 0, len(marshalMethods))
	for name := range marshalMethods {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		_, onT := t.MethodByName(name)
		_, onP := pt.MethodByName(name)
		file, decl := declared[name]
		switch {
		case !onT && !onP && !decl:
			continue
		case decl && gogoMethods[name] && isGeneratedProtoFile(file):
			continue // generated gogo codec declared on t itself
		case decl:
			out = append(out, name+"@"+file)
		default:
			out = append(out, name+"@promoted")
		}
	}
	sort.Strings(out)
	return dedup(out), nil
}

func dedup(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// checkCustom fails closed: a named type with any custom marshaler must be a
// registered well-known kind (which never reaches this function).
func (x *extractor) checkCustom(t reflect.Type) error {
	if t.Name() == "" {
		return nil
	}
	c, err := x.customOf(t)
	if err != nil {
		return err
	}
	if len(c) > 0 {
		return fmt.Errorf("unmapped custom marshaler on %s.%s (%s): map it to an explicit well-known Kind in groups.go and hand-write its Rust codec", t.PkgPath(), t.Name(), strings.Join(c, ", "))
	}
	return nil
}

// scalarOrMsg maps a non-container Go type to an IR kind.
func (x *extractor) scalarOrMsg(t reflect.Type) (string, reflect.Type, error) {
	if w, ok := x.wk[t]; ok {
		if w.kind == "unknown" {
			return "", nil, fmt.Errorf("runtime.Unknown is an envelope, not a field type")
		}
		return w.kind, nil, nil
	}
	if _, ok := x.unions[t]; ok {
		return "msg", t, nil
	}
	if err := x.checkCustom(t); err != nil {
		return "", nil, err
	}
	switch t.Kind() {
	case reflect.Bool:
		return "bool", nil, nil
	case reflect.Int32:
		return "i32", nil, nil
	case reflect.Int64:
		return "i64", nil, nil
	case reflect.Uint32:
		return "u32", nil, nil
	case reflect.Uint64:
		return "u64", nil, nil
	case reflect.Float64:
		return "f64", nil, nil
	case reflect.String:
		return "str", nil, nil
	case reflect.Struct:
		return "msg", t, nil
	case reflect.Interface:
		if t.NumMethod() == 0 {
			return "any", nil, nil
		}
	}
	return "", nil, fmt.Errorf("unsupported Go type %v (kind %v)", t, t.Kind())
}

func isContainer(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Slice, reflect.Map, reflect.Ptr, reflect.Array:
		return true
	}
	return false
}

func isBytes(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8
}

// checkCustomUnlessWellKnown applies checkCustom to every named type that is
// not in the well-known registry (registered types have hand-written codecs).
func (x *extractor) checkCustomUnlessWellKnown(t reflect.Type) error {
	if _, ok := x.wk[t]; ok {
		return nil
	}
	if _, ok := x.unions[t]; ok {
		return nil
	}
	return x.checkCustom(t)
}

// typeRef maps a field's Go type to (shape, kind). named reports a named slice
// (candidate for protobuf list wrapping). Custom marshalers are checked on the
// field type, the map key and value types and the element types before any
// shape shortcut (a `[]byte`-shaped json.RawMessage is not plain bytes).
func (x *extractor) typeRef(t reflect.Type) (irType, reflect.Type, bool, error) {
	if err := x.checkCustomUnlessWellKnown(t); err != nil {
		return irType{}, nil, false, err
	}
	switch {
	case t.Kind() == reflect.Ptr:
		e := t.Elem()
		if isContainer(e) {
			return irType{}, nil, false, fmt.Errorf("unsupported pointer to container %v", t)
		}
		k, m, err := x.scalarOrMsg(e)
		return irType{Shape: "ptr", Kind: k}, m, false, err
	case isBytes(t):
		if err := x.checkCustomUnlessWellKnown(t.Elem()); err != nil {
			return irType{}, nil, false, err
		}
		return irType{Shape: "value", Kind: "bytes"}, nil, false, nil
	case t.Kind() == reflect.Slice:
		e := t.Elem()
		if isContainer(e) {
			return irType{}, nil, false, fmt.Errorf("unsupported nested container %v", t)
		}
		k, m, err := x.scalarOrMsg(e)
		return irType{Shape: "list", Kind: k}, m, t.Name() != "", err
	case t.Kind() == reflect.Map:
		if t.Key().Kind() != reflect.String {
			return irType{}, nil, false, fmt.Errorf("unsupported map key %v", t.Key())
		}
		if err := x.checkCustomUnlessWellKnown(t.Key()); err != nil {
			return irType{}, nil, false, err
		}
		v := t.Elem()
		if err := x.checkCustomUnlessWellKnown(v); err != nil {
			return irType{}, nil, false, err
		}
		switch {
		case isBytes(v):
			if err := x.checkCustomUnlessWellKnown(v.Elem()); err != nil {
				return irType{}, nil, false, err
			}
			return irType{Shape: "map", Kind: "bytes"}, nil, false, nil
		case v.Kind() == reflect.Slice:
			if isContainer(v.Elem()) {
				return irType{}, nil, false, fmt.Errorf("unsupported map value %v", v)
			}
			k, m, err := x.scalarOrMsg(v.Elem())
			return irType{Shape: "map_list", Kind: k}, m, v.Name() != "", err
		case isContainer(v):
			return irType{}, nil, false, fmt.Errorf("unsupported map value %v", v)
		}
		k, m, err := x.scalarOrMsg(v)
		return irType{Shape: "map", Kind: k}, m, false, err
	case t.Kind() == reflect.Array:
		return irType{}, nil, false, fmt.Errorf("unsupported array %v", t)
	}
	k, m, err := x.scalarOrMsg(t)
	return irType{Shape: "value", Kind: k}, m, false, err
}

// classify maps one exported struct field; nil means `json:"-"`.
func (x *extractor) classify(sf reflect.StructField, isJSONUnion bool) (*irField, reflect.Type, bool, error) {
	jtag, hasJSON := sf.Tag.Lookup("json")
	ptag := sf.Tag.Get("protobuf")
	if jtag == "-" {
		if ptag != "" {
			return nil, nil, false, fmt.Errorf(`json:"-" field with a protobuf tag`)
		}
		return nil, nil, false, nil
	}
	parts := strings.Split(jtag, ",")
	f := &irField{Go: sf.Name, JSON: parts[0], GoType: sf.Type.String()}
	for _, o := range parts[1:] {
		switch o {
		case "omitempty":
			f.OmitEmpty = true
		case "omitzero":
			f.OmitZero = true
		case "inline":
			f.Inline = true
		default:
			return nil, nil, false, fmt.Errorf("unsupported json option %q", o)
		}
	}
	if f.JSON == "" {
		if sf.Anonymous {
			f.Inline = true
		} else if isJSONUnion {
			// Union structs carry a custom JSON marshaler and omit `json:` tags.
			// Keeping the Go name lets Rust snake_case turn `JSONSchemas` into
			// `json_schemas` (rather than `j_son_schemas`).
			f.JSON = sf.Name
			f.OmitEmpty = true
		} else if !hasJSON {
			return nil, nil, false, fmt.Errorf("exported field without a json tag")
		} else {
			f.JSON = sf.Name
		}
	}
	if f.Inline {
		f.JSON = ""
	}
	if ptag != "" {
		ps := strings.Split(ptag, ",")
		if len(ps) < 3 {
			return nil, nil, false, fmt.Errorf("bad protobuf tag %q", ptag)
		}
		n, err := strconv.Atoi(ps[1])
		if err != nil || n <= 0 {
			return nil, nil, false, fmt.Errorf("bad protobuf tag %q", ptag)
		}
		f.Tag = n
		for _, p := range ps[2:] {
			if v, ok := strings.CutPrefix(p, "name="); ok {
				f.ProtoName = v
			}
		}
		if f.ProtoName == "" {
			// go-to-protobuf names an unnamed (embedded) field after the
			// lowerCamel Go field name (EphemeralContainer.EphemeralContainerCommon).
			if !sf.Anonymous {
				return nil, nil, false, fmt.Errorf("protobuf tag %q without name=", ptag)
			}
			f.ProtoName = strings.ToLower(sf.Name[:1]) + sf.Name[1:]
		}
	}
	typ, elem, named, err := x.typeRef(sf.Type)
	if err != nil {
		return nil, nil, false, err
	}
	if elem != nil {
		typ.Msg = msgRef(elem, x.groupOf(elem))
	}
	f.Type = typ
	// Nullable: Go nil and empty are observably different, so the Rust storage
	// is Option<_>. A slice without omitempty marshals nil as `null` and empty
	// as `[]`. A `[]byte` field is ALWAYS nullable regardless of JSON omitempty
	// because gogo protobuf marshals nil by omitting the field and non-nil empty
	// `[]byte{}` as a zero-length bytes field (`tag 00`), e.g.
	// `admissionregistration/v1.WebhookClientConfig.CABundle` (`if m.CABundle != nil`).
	// A map is always nullable: besides `null` vs `{}` on the wire, decoding `{}`
	// yields an empty non-nil map, which defaulting observes
	// (SetDefaults_NodeStatus copies capacity only when allocatable == nil;
	// ConfigMap.data is allocated only when nil).
	switch typ.Shape {
	case "list":
		f.Nullable = !f.OmitEmpty
	case "map", "map_list":
		f.Nullable = true
	case "value":
		if typ.Kind == "bytes" {
			f.Nullable = true
		}
	}
	// NullableValue: the map value is itself a slice ([]byte, []string), so a
	// member can be JSON `null` (nil) or `""` / `[]` (empty):
	// Secret.data {"a": null, "b": ""}, UserInfo.extra {"a": null, "b": []}.
	f.NullableValue = typ.Shape == "map_list" || (typ.Shape == "map" && typ.Kind == "bytes")
	if f.Inline && (typ.Shape != "value" || typ.Kind != "msg") {
		return nil, nil, false, fmt.Errorf("inline field must be a non-pointer struct")
	}
	return f, elem, named, nil
}

func (x *extractor) groupOf(t reflect.Type) *groupState {
	if g := x.byPkg[t.PkgPath()]; g != nil {
		return g
	}
	// Unknown packages are rejected by visit(); give a stable placeholder.
	return &groupState{spec: groupSpec{key: "?" + t.PkgPath()}}
}

// flatJSON lists the JSON member names of a message with inline structs
// flattened, the way encoding/json sees them.
func (x *extractor) flatJSON(m *msgState) []string {
	var out []string
	for i, f := range m.ir.Fields {
		if f.Inline {
			out = append(out, x.flatJSON(x.msgs[m.elems[i]])...)
			continue
		}
		out = append(out, f.JSON)
	}
	return out
}

// protoLabel is the opt/rep/req label of a gogo struct tag ("opt" when the
// generator omitted it, as for metav1.CreateOptions.FieldManager).
func protoLabel(ptag string) string {
	for _, p := range strings.Split(ptag, ",")[2:] {
		switch p {
		case "opt", "rep", "req":
			return p
		}
	}
	return "opt"
}
