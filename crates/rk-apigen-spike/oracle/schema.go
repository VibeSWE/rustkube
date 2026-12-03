package main

import (
	"fmt"
	"reflect"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

const (
	metaPkg     = "k8s.io/apimachinery/pkg/apis/meta/v1"
	resourcePkg = "k8s.io/apimachinery/pkg/api/resource"
	intstrPkg   = "k8s.io/apimachinery/pkg/util/intstr"
	runtimePkg  = "k8s.io/apimachinery/pkg/runtime"
)

// gfield is one Go struct field classified into a codec Kind.
type gfield struct {
	goName    string
	json      string
	omitEmpty bool
	omitZero  bool
	inline    bool
	tag       int
	kind      string       // Rust `Kind` variant
	nullable  bool         // list/map without omitempty: nil and empty differ on the JSON wire
	elem      reflect.Type // message type for Msg / OptMsg / MsgList
	rust      string       // Rust field identifier
	goType    string
}

// gmsg is one generated message (Go struct).
type gmsg struct {
	t      reflect.Type
	name   string
	fields []gfield
	object bool // embeds metav1.TypeMeta inline -> top-level API object
}

// roots are the API objects the spike generates (Pod for single GETs, PodList for LIST).
func roots() []reflect.Type {
	return []reflect.Type{reflect.TypeOf(corev1.Pod{}), reflect.TypeOf(corev1.PodList{})}
}

func apiVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "k8s.io/api" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func isType(t reflect.Type, pkg, name string) bool { return t.PkgPath() == pkg && t.Name() == name }

func collect() []*gmsg {
	var msgs []*gmsg
	index := map[reflect.Type]*gmsg{}
	names := map[string]reflect.Type{}
	var visit func(t reflect.Type)
	visit = func(t reflect.Type) {
		if index[t] != nil {
			return
		}
		if prev, ok := names[t.Name()]; ok && prev != t {
			panic(fmt.Sprintf("type name collision: %s vs %s", prev, t))
		}
		names[t.Name()] = t
		m := &gmsg{t: t, name: t.Name()}
		index[t] = m
		msgs = append(msgs, m)
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			f, ok := classify(sf)
			if !ok {
				continue
			}
			if f.inline && isType(f.elem, metaPkg, "TypeMeta") {
				m.object = true
			}
			m.fields = append(m.fields, f)
		}
		for _, f := range m.fields {
			if f.elem != nil {
				visit(f.elem)
			}
		}
	}
	for _, r := range roots() {
		visit(r)
	}
	for _, m := range msgs {
		checkMessage(m, index)
	}
	return msgs
}

// Limits baked into the Rust tables (see src/schema.rs and src/json/de.rs):
//   - TAG_LUT / PROTO_ORDER store field indexes as u8 with 255 as the "unknown tag"
//     sentinel, and MessageDesc.n_fields is a u8, so a message has at most 255 fields;
//   - the decoder's per-object duplicate bitset has one slot per flattened JSON name and
//     its lookup path (`Loc.path: [u8; 4]`) holds at most 4 field indexes, i.e. a leaf
//     may sit under at most 3 inline structs.
const (
	maxFields      = 255
	maxInlineDepth = 4
)

// checkMessage rejects duplicate proto tags and duplicate (flattened) JSON names, and
// enforces the table limits above.
func checkMessage(m *gmsg, index map[reflect.Type]*gmsg) {
	if len(m.fields) > maxFields {
		panic(fmt.Sprintf("%s: %d fields; the u8 field index tables hold at most %d (255 is the TAG_LUT sentinel)", m.name, len(m.fields), maxFields))
	}
	tags := map[int]string{}
	for _, f := range m.fields {
		if f.tag == 0 {
			continue
		}
		if prev, ok := tags[f.tag]; ok {
			panic(fmt.Sprintf("%s: proto tag %d used by %s and %s", m.name, f.tag, prev, f.goName))
		}
		tags[f.tag] = f.goName
	}
	seen := map[string]bool{}
	// depth = number of field indexes on the lookup path to a leaf (inline hops + the leaf).
	var walk func(g *gmsg, depth int)
	walk = func(g *gmsg, depth int) {
		for _, f := range g.fields {
			if f.inline {
				walk(index[f.elem], depth+1)
				continue
			}
			if depth > maxInlineDepth {
				panic(fmt.Sprintf("%s: JSON field %q is nested %d levels deep through inline structs (max %d)", m.name, f.json, depth, maxInlineDepth))
			}
			if seen[f.json] {
				panic(fmt.Sprintf("%s: duplicate JSON name %q after inlining", m.name, f.json))
			}
			seen[f.json] = true
		}
	}
	walk(m, 1)
	if len(seen) > maxFields {
		panic(fmt.Sprintf("%s: %d flattened JSON fields; at most %d fit the u8 slot/index tables", m.name, len(seen), maxFields))
	}
}

func classify(sf reflect.StructField) (gfield, bool) {
	jtag := sf.Tag.Get("json")
	if jtag == "-" {
		return gfield{}, false
	}
	parts := strings.Split(jtag, ",")
	f := gfield{goName: sf.Name, json: parts[0], goType: sf.Type.String()}
	for _, o := range parts[1:] {
		switch o {
		case "omitempty":
			f.omitEmpty = true
		case "omitzero":
			f.omitZero = true
		case "inline":
			f.inline = true
		default:
			panic("unsupported json option " + o + " on " + sf.Name)
		}
	}
	if f.json == "" {
		if sf.Anonymous {
			f.inline = true
		} else {
			f.json = sf.Name
		}
	}
	if p := sf.Tag.Get("protobuf"); p != "" {
		ps := strings.Split(p, ",")
		n, err := strconv.Atoi(ps[1])
		if err != nil {
			panic(err)
		}
		f.tag = n
	}
	t := sf.Type
	ptr := false
	if t.Kind() == reflect.Ptr {
		ptr = true
		t = t.Elem()
	}
	opt := func(base string) string {
		if ptr {
			return "Opt" + base
		}
		return base
	}
	switch {
	case isType(t, metaPkg, "Time"):
		f.kind = opt("Time")
	case isType(t, resourcePkg, "Quantity"):
		f.kind = opt("Qty")
	case isType(t, intstrPkg, "IntOrString"):
		f.kind = opt("IntStr")
	case isType(t, metaPkg, "FieldsV1"):
		if !ptr {
			panic("non-pointer FieldsV1")
		}
		f.kind = "OptFields"
	case isType(t, metaPkg, "MicroTime"), isType(t, runtimePkg, "RawExtension"):
		panic("unsupported special type " + t.String())
	case t.Kind() == reflect.String:
		f.kind = opt("Str")
	case t.Kind() == reflect.Bool:
		f.kind = opt("Bool")
	case t.Kind() == reflect.Int32:
		f.kind = opt("I32")
	case t.Kind() == reflect.Int64:
		f.kind = opt("I64")
	case t.Kind() == reflect.Struct:
		f.kind = opt("Msg")
		f.elem = t
	case t.Kind() == reflect.Slice && !ptr:
		e := t.Elem()
		switch {
		case e.Kind() == reflect.String:
			f.kind = "StrList"
		case e.Kind() == reflect.Int32:
			f.kind = "I32List"
		case e.Kind() == reflect.Int64:
			f.kind = "I64List"
		case e.Kind() == reflect.Struct:
			if isType(e, metaPkg, "Time") || isType(e, resourcePkg, "Quantity") || isType(e, intstrPkg, "IntOrString") {
				panic("unsupported slice of special type " + e.String())
			}
			f.kind = "MsgList"
			f.elem = e
		default:
			panic("unsupported slice " + t.String())
		}
		f.nullable = !f.omitEmpty
	case t.Kind() == reflect.Map && !ptr:
		if t.Key().Kind() != reflect.String {
			panic("unsupported map key " + t.String())
		}
		switch {
		case t.Elem().Kind() == reflect.String:
			f.kind = "StrMap"
		case isType(t.Elem(), resourcePkg, "Quantity"):
			f.kind = "QtyMap"
		default:
			panic("unsupported map " + t.String())
		}
		f.nullable = !f.omitEmpty
	default:
		panic("unsupported field type " + sf.Type.String() + " on " + sf.Name)
	}
	if f.inline && (f.kind != "Msg" || f.elem == nil) {
		panic("inline field must be a non-pointer struct: " + sf.Name)
	}
	if f.omitZero && !strings.HasSuffix(f.kind, "Time") && !strings.HasPrefix(f.kind, "Opt") {
		panic("omitzero only supported on Time and pointer fields: " + sf.Name)
	}
	if f.inline {
		f.rust = rustIdent(snake(sf.Name))
	} else {
		f.rust = rustIdent(snake(f.json))
	}
	return f, true
}

// snake converts lowerCamel / UpperCamel JSON names to snake_case, keeping
// acronyms together ("podIPs" -> "pod_ips", "hostIPC" -> "host_ipc").
func snake(s string) string {
	r := []rune(s)
	isUp := func(c rune) bool { return c >= 'A' && c <= 'Z' }
	isLo := func(c rune) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	var b strings.Builder
	for i, c := range r {
		if isUp(c) && i > 0 {
			prev := r[i-1]
			switch {
			case isLo(prev):
				b.WriteByte('_')
			case isUp(prev) && i+1 < len(r) && isLo(r[i+1]):
				plural := r[i+1] == 's' && (i+2 == len(r) || isUp(r[i+2]))
				if !plural {
					b.WriteByte('_')
				}
			}
		}
		if isUp(c) {
			c = c - 'A' + 'a'
		}
		b.WriteRune(c)
	}
	return b.String()
}

var rustKeywords = map[string]bool{
	"as": true, "break": true, "const": true, "continue": true, "crate": true, "else": true, "enum": true,
	"extern": true, "false": true, "fn": true, "for": true, "if": true, "impl": true, "in": true, "let": true,
	"loop": true, "match": true, "mod": true, "move": true, "mut": true, "pub": true, "ref": true,
	"return": true, "self": true, "static": true, "struct": true, "super": true, "trait": true, "true": true,
	"type": true, "unsafe": true, "use": true, "where": true, "while": true, "async": true, "await": true,
	"dyn": true, "abstract": true, "become": true, "box": true, "do": true, "final": true, "macro": true,
	"override": true, "priv": true, "typeof": true, "unsized": true, "virtual": true, "yield": true, "try": true, "gen": true,
}

func rustIdent(s string) string {
	if rustKeywords[s] {
		return s + "_"
	}
	return s
}

// protoOrder returns field indices sorted by proto tag (tag 0 = JSON-only fields are dropped).
func protoOrder(m *gmsg) []int {
	var idx []int
	for i, f := range m.fields {
		if f.tag != 0 {
			idx = append(idx, i)
		}
	}
	sort.Slice(idx, func(a, b int) bool { return m.fields[idx[a]].tag < m.fields[idx[b]].tag })
	return idx
}
