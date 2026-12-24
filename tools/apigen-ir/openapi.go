package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// openAPIReport records which upstream OpenAPI v3 documents the IR was
// cross-checked against and how much of the IR they covered.
type openAPIReport struct {
	files    []irDigest
	messages int
	fields   int
	kinds    int
}

type oaDoc struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

type oaSchema struct {
	MapType    string                                `json:"x-kubernetes-map-type"`
	Properties map[string]map[string]json.RawMessage `json:"properties"`
}

type oaOp struct {
	GVK *struct {
		Group   string `json:"group"`
		Version string `json:"version"`
		Kind    string `json:"kind"`
	} `json:"x-kubernetes-group-version-kind"`
}

// openAPIName maps a Go package + type to its OpenAPI definition name
// ("k8s.io/api/core/v1" + "Pod" -> "io.k8s.api.core.v1.Pod").
// Kubernetes 1.38 moved the CRD types to k8s.io/apiextensions-api but kept
// publishing them under the k8s.io/apiextensions-apiserver definition names.
func openAPIName(pkg, name string) string {
	if rest, ok := strings.CutPrefix(pkg, "k8s.io/apiextensions-api/"); ok {
		pkg = "k8s.io/apiextensions-apiserver/" + rest
	}
	parts := strings.Split(pkg, "/")
	dom := strings.Split(parts[0], ".")
	slices.Reverse(dom)
	return strings.Join(append(append(dom, parts[1:]...), name), ".")
}

// checkOpenAPI cross-checks the reflected IR against the upstream OpenAPI v3
// documents: flattened JSON member names, patch strategy / merge key, list
// type / list-map keys, map type, non-zero `default`s, and (from the paths)
// every KindEntry's plural, scope, subresources and GVK.
func (x *extractor) checkOpenAPI(dir string) (*openAPIReport, error) {
	rep := &openAPIReport{}
	// A meta/v1 definition appears in every document with a document-specific
	// GVK list; the IR is checked against each copy.
	defs := map[string][]json.RawMessage{}
	docs := map[string]*oaDoc{}
	for _, g := range x.groups {
		if g.spec.openapi == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, g.spec.openapi))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		rep.files = append(rep.files, irDigest{File: g.spec.openapi, SHA256: hex.EncodeToString(sum[:])})
		var d oaDoc
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, fmt.Errorf("%s: %w", g.spec.openapi, err)
		}
		docs[g.spec.key] = &d
		for k, v := range d.Components.Schemas {
			defs[k] = append(defs[k], v)
		}
	}
	sort.Slice(rep.files, func(i, j int) bool { return rep.files[i].File < rep.files[j].File })

	markerDefaults := map[string]string{}
	for _, g := range x.groups {
		for _, d := range g.defaults {
			if d.Source == "marker" {
				markerDefaults[d.Msg+"#"+d.Field] = d.Value
			}
		}
	}
	served := x.servedClosure()
	for _, g := range x.groups {
		for _, m := range g.msgs {
			ref := msgRef(m.t, g)
			raws, ok := defs[openAPIName(g.spec.pkg, m.ir.Name)]
			if !ok {
				if served[ref] {
					return nil, fmt.Errorf("OpenAPI: no definition for %s (reachable from a served kind)", ref)
				}
				continue
			}
			for _, raw := range raws {
				var s oaSchema
				if err := json.Unmarshal(raw, &s); err != nil {
					return nil, fmt.Errorf("OpenAPI %s: %w", ref, err)
				}
				if err := x.checkOpenAPIMsg(m, &s, markerDefaults); err != nil {
					return nil, fmt.Errorf("OpenAPI vs IR %s: %w", ref, err)
				}
			}
			rep.messages++
			for _, f := range m.ir.Fields {
				if !f.Inline {
					rep.fields++
				}
			}
		}
		if d := docs[g.spec.key]; d != nil {
			if err := checkPaths(g, d); err != nil {
				return nil, fmt.Errorf("OpenAPI paths vs KindEntry %s: %w", g.spec.key, err)
			}
			rep.kinds += len(g.kinds)
		}
	}
	return rep, nil
}

// servedClosure is every message reachable from a served kind or its list
// through non-inline fields (inline-only structs such as TypeMeta have no
// OpenAPI definition of their own: their members are flattened).
func (x *extractor) servedClosure() map[string]bool {
	seen := map[string]bool{}
	visited := map[*msgState]bool{}
	var walk func(m *msgState, viaInline bool)
	walk = func(m *msgState, viaInline bool) {
		if !viaInline {
			seen[msgRef(m.t, m.g)] = true
		}
		if visited[m] {
			return
		}
		visited[m] = true
		for i, e := range m.elems {
			if e != nil {
				walk(x.msgs[e], m.ir.Fields[i].Inline)
			}
		}
	}
	for _, g := range x.groups {
		for _, k := range g.kinds {
			walk(x.msgByRef(k.Msg), false)
			if k.ListMsg != "" {
				walk(x.msgByRef(k.ListMsg), false)
			}
		}
	}
	return seen
}

func rawString(r json.RawMessage) string {
	if r == nil {
		return ""
	}
	var s string
	if json.Unmarshal(r, &s) != nil {
		return "<non-string " + string(r) + ">"
	}
	return s
}

func rawStrings(r json.RawMessage) []string {
	if r == nil {
		return nil
	}
	var s []string
	if json.Unmarshal(r, &s) != nil {
		return []string{"<bad " + string(r) + ">"}
	}
	return s
}

func isZeroJSON(v string) bool {
	switch v {
	case `{}`, `""`, `0`, `false`, `[]`:
		return true
	}
	return false
}

func (x *extractor) checkOpenAPIMsg(m *msgState, s *oaSchema, markerDefaults map[string]string) error {
	if m.ir.JSONUnion != "" {
		if len(s.Properties) != 0 {
			return fmt.Errorf("JSON union %s expected opaque OpenAPI schema, got properties %v", m.ir.JSONUnion, s.Properties)
		}
		return nil
	}
	flat := x.flatJSON(m)
	var props []string
	for p := range s.Properties {
		props = append(props, p)
	}
	sort.Strings(props)
	fl := slices.Clone(flat)
	sort.Strings(fl)
	if !slices.Equal(fl, props) {
		return fmt.Errorf("flattened JSON members %v != OpenAPI properties %v", fl, props)
	}
	if s.MapType != m.ir.StructType {
		return fmt.Errorf("x-kubernetes-map-type %q != +structType %q", s.MapType, m.ir.StructType)
	}
	// Every flattened member is checked against the property it becomes,
	// including members of inline structs (TypeMeta's kind / apiVersion,
	// ListMeta, ...): inline-only structs have no OpenAPI definition of their
	// own, so this is the only place their types are cross-checked.
	for _, ff := range x.flatFields(m) {
		f := ff.owner.ir.Fields[ff.i]
		p := s.Properties[f.JSON]
		if err := x.checkOAFieldType(f, ff.owner.elems[ff.i], p); err != nil {
			return fmt.Errorf("%s: %w", f.JSON, err)
		}
		checks := []struct {
			what     string
			oa, mine string
		}{
			{"x-kubernetes-patch-strategy", rawString(p["x-kubernetes-patch-strategy"]), f.PatchStrategy},
			{"x-kubernetes-patch-merge-key", rawString(p["x-kubernetes-patch-merge-key"]), f.PatchMergeKey},
			{"x-kubernetes-list-type", rawString(p["x-kubernetes-list-type"]), f.ListType},
			{"x-kubernetes-map-type", rawString(p["x-kubernetes-map-type"]), f.MapType},
			{"x-kubernetes-list-map-keys", strings.Join(rawStrings(p["x-kubernetes-list-map-keys"]), ","), strings.Join(f.ListMapKeys, ",")},
		}
		for _, c := range checks {
			if c.oa != c.mine {
				return fmt.Errorf("%s: %s %q != IR %q", f.JSON, c.what, c.oa, c.mine)
			}
		}
		// +default markers are keyed by the struct that declares the field.
		mine, hasMine := markerDefaults[msgRef(ff.owner.t, ff.owner.g)+"#"+f.JSON]
		if raw, ok := p["default"]; ok {
			oa, err := canonicalJSON(string(raw))
			if err != nil {
				return err
			}
			if hasMine && oa != mine {
				return fmt.Errorf("%s: OpenAPI default %s != +default %s", f.JSON, oa, mine)
			}
			if !hasMine && !isZeroJSON(oa) {
				return fmt.Errorf("%s: OpenAPI default %s has no +default marker", f.JSON, oa)
			}
		} else if hasMine {
			return fmt.Errorf("%s: +default %s missing from OpenAPI", f.JSON, mine)
		}
	}
	return nil
}

// flatField is one flattened JSON member: field i of owner, where owner is
// the message itself or a struct reached through inline fields.
type flatField struct {
	owner *msgState
	i     int
}

// flatFields lists the flattened JSON members of m in the order flatJSON
// names them, descending into inline structs.
func (x *extractor) flatFields(m *msgState) []flatField {
	var out []flatField
	for i, f := range m.ir.Fields {
		if f.Inline {
			out = append(out, x.flatFields(x.msgs[m.elems[i]])...)
			continue
		}
		out = append(out, flatField{owner: m, i: i})
	}
	return out
}

// oaComponentPrefix prefixes every `$ref` into the document's schemas.
const oaComponentPrefix = "#/components/schemas/"

// oaWellKnownDefs maps well-known IR kinds to their OpenAPI definition.
var oaWellKnownDefs = map[string]string{
	"time":          "io.k8s.apimachinery.pkg.apis.meta.v1.Time",
	"micro_time":    "io.k8s.apimachinery.pkg.apis.meta.v1.MicroTime",
	"duration":      "io.k8s.apimachinery.pkg.apis.meta.v1.Duration",
	"fields_v1":     "io.k8s.apimachinery.pkg.apis.meta.v1.FieldsV1",
	"quantity":      "io.k8s.apimachinery.pkg.api.resource.Quantity",
	"int_or_string": "io.k8s.apimachinery.pkg.util.intstr.IntOrString",
	"raw_extension": "io.k8s.apimachinery.pkg.runtime.RawExtension",
	"json":          "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSON",
}

// oaScalarTypes is the OpenAPI `type` / `format` of every scalar IR kind
// (openapi-gen's mapping of the Go kinds; "*" = any format except "byte").
var oaScalarTypes = map[string][2]string{
	"bool":  {"boolean", ""},
	"i32":   {"integer", "int32"},
	"i64":   {"integer", "int64"},
	"u32":   {"integer", "int32"},
	"u64":   {"integer", "int64"},
	"f64":   {"number", "double"},
	"str":   {"string", "*"},
	"bytes": {"string", "byte"},
	"any":   {"object", ""},
}

// oaRef is the definition a schema references: `$ref` itself or the single
// `allOf: [{$ref}]` wrapper openapi-gen v3 uses to attach siblings.
func oaRef(p map[string]json.RawMessage) (string, bool) {
	if r, ok := p["$ref"]; ok {
		return strings.TrimPrefix(rawString(r), oaComponentPrefix), true
	}
	all, ok := p["allOf"]
	if !ok {
		return "", false
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(all, &items) != nil || len(items) != 1 {
		return "<bad allOf " + string(all) + ">", true
	}
	r, ok := items[0]["$ref"]
	if !ok {
		return "<allOf without $ref>", true
	}
	return strings.TrimPrefix(rawString(r), oaComponentPrefix), true
}

// subSchema decodes a nested schema (`items`, `additionalProperties`).
func subSchema(p map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	raw, ok := p[key]
	if !ok {
		return nil, fmt.Errorf("OpenAPI schema has no %s", key)
	}
	var sub map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sub); err != nil {
		return nil, fmt.Errorf("OpenAPI %s is not a schema: %w", key, err)
	}
	return sub, nil
}

// checkOAElem verifies that an OpenAPI (sub)schema describes the IR element
// kind: the scalar type / format, the well-known definition, or (kind msg)
// the definition of the referenced Go struct (elemDef).
func checkOAElem(kind, elemDef string, p map[string]json.RawMessage) error {
	ref, isRef := oaRef(p)
	typ, format := rawString(p["type"]), rawString(p["format"])
	want := elemDef
	if kind != "msg" {
		want = oaWellKnownDefs[kind]
	}
	if want != "" {
		if !isRef || ref != want {
			return fmt.Errorf("OpenAPI type %q $ref %q, Go kind %s wants $ref %q", typ, ref, kind, want)
		}
		return nil
	}
	st, ok := oaScalarTypes[kind]
	if !ok {
		return fmt.Errorf("Go kind %s has no OpenAPI mapping", kind)
	}
	if isRef {
		return fmt.Errorf("OpenAPI $ref %q, Go kind %s wants type %q", ref, kind, st[0])
	}
	if typ != st[0] {
		return fmt.Errorf("OpenAPI type %q, Go kind %s wants %q", typ, kind, st[0])
	}
	switch st[1] {
	case "*":
		if format == "byte" {
			return fmt.Errorf("OpenAPI format byte on Go kind %s", kind)
		}
	default:
		if format != st[1] {
			return fmt.Errorf("OpenAPI type %s format %q, Go kind %s wants format %q", typ, format, kind, st[1])
		}
	}
	return nil
}

// checkOAType verifies an OpenAPI property schema against an IR field type:
// container shape (array / object with additionalProperties / array values)
// and element kind. elemDef names the element message's OpenAPI definition.
func checkOAType(t irType, elemDef string, p map[string]json.RawMessage) error {
	if p == nil {
		return fmt.Errorf("no OpenAPI property")
	}
	typ := rawString(p["type"])
	switch t.Shape {
	case "value", "ptr":
		return checkOAElem(t.Kind, elemDef, p)
	case "list":
		if typ != "array" {
			return fmt.Errorf("OpenAPI type %q, Go list wants \"array\"", typ)
		}
		items, err := subSchema(p, "items")
		if err != nil {
			return err
		}
		return checkOAElem(t.Kind, elemDef, items)
	case "map", "map_list":
		if typ != "object" {
			return fmt.Errorf("OpenAPI type %q, Go map wants \"object\"", typ)
		}
		vals, err := subSchema(p, "additionalProperties")
		if err != nil {
			return err
		}
		if t.Shape == "map" {
			return checkOAElem(t.Kind, elemDef, vals)
		}
		if vt := rawString(vals["type"]); vt != "array" {
			return fmt.Errorf("OpenAPI map value type %q, Go map of slices wants \"array\"", vt)
		}
		items, err := subSchema(vals, "items")
		if err != nil {
			return err
		}
		return checkOAElem(t.Kind, elemDef, items)
	}
	return fmt.Errorf("unknown shape %s", t.Shape)
}

func (x *extractor) checkOAFieldType(f *irField, elem reflect.Type, p map[string]json.RawMessage) error {
	elemDef := ""
	if elem != nil {
		elemDef = openAPIName(elem.PkgPath(), elem.Name())
	}
	return checkOAType(f.Type, elemDef, p)
}

var pathRe = regexp.MustCompile(`^/(?:api/v1|apis/[^/]+/[^/]+)/(.*)$`)

type pathRes struct {
	namespaced bool
	subs       map[string]bool
	kinds      map[string]bool
}

// checkPaths derives (plural, scope, subresources, kind) from the REST paths
// and compares them with the curated KindEntry rows.
func checkPaths(g *groupState, d *oaDoc) error {
	res := map[string]*pathRes{}
	for p, ops := range d.Paths {
		if strings.Contains(p, "/watch/") {
			continue
		}
		m := pathRe.FindStringSubmatch(p)
		if m == nil {
			continue
		}
		rest := m[1]
		ns := false
		if r, ok := strings.CutPrefix(rest, "namespaces/{namespace}/"); ok {
			ns, rest = true, r
		}
		parts := strings.Split(rest, "/")
		if parts[0] == "" {
			continue
		}
		r := res[parts[0]]
		if r == nil {
			r = &pathRes{subs: map[string]bool{}, kinds: map[string]bool{}}
			res[parts[0]] = r
		}
		r.namespaced = r.namespaced || ns
		if len(parts) >= 3 {
			r.subs[parts[2]] = true
			continue
		}
		for _, raw := range ops {
			var op oaOp
			if json.Unmarshal(raw, &op) == nil && op.GVK != nil {
				if op.GVK.Group != g.spec.group || op.GVK.Version != g.spec.version {
					return fmt.Errorf("path %s serves %s/%s, not this group", p, op.GVK.Group, op.GVK.Version)
				}
				r.kinds[op.GVK.Kind] = true
			}
		}
	}
	var got, want []string
	for p := range res {
		got = append(got, p)
	}
	for _, k := range g.kinds {
		want = append(want, k.Plural)
		r := res[k.Plural]
		if r == nil {
			continue
		}
		if r.namespaced != k.Namespaced {
			return fmt.Errorf("%s: namespaced=%v in OpenAPI paths, %v in KindEntry", k.Plural, r.namespaced, k.Namespaced)
		}
		var subs []string
		for s := range r.subs {
			subs = append(subs, s)
		}
		sort.Strings(subs)
		if !slices.Equal(subs, k.Subresources) {
			return fmt.Errorf("%s: subresources %v in OpenAPI paths, %v in KindEntry", k.Plural, subs, k.Subresources)
		}
		if len(r.kinds) != 1 || !r.kinds[k.Kind] {
			return fmt.Errorf("%s: OpenAPI GVK kinds %v, KindEntry %s", k.Plural, r.kinds, k.Kind)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("resources %v in OpenAPI paths, %v in KindEntry", got, want)
	}
	return nil
}
