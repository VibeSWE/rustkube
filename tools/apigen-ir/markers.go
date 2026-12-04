package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// applyMarkers folds the Go-source markers and struct tags into the IR:
// strategic-merge-patch / SSA metadata, +structType, +optional, and the
// `+default=` markers. Struct-tag and marker values that disagree abort.
func (x *extractor) applyMarkers() error {
	for _, g := range x.groups {
		src, err := x.source(g.spec.pkg)
		if err != nil {
			return err
		}
		for _, m := range g.msgs {
			ts := src.types[m.ir.Name]
			if ts == nil {
				return fmt.Errorf("%s.%s: type declaration not found in Go source", g.spec.key, m.ir.Name)
			}
			if ts.defPkg != "" {
				// `type List metav1.List`: fields (and their markers) live on
				// the defining struct; type-level markers on this declaration.
				dsrc, err := x.source(ts.defPkg)
				if err != nil {
					return err
				}
				def := dsrc.types[ts.defName]
				if def == nil {
					return fmt.Errorf("%s.%s: defining type %s.%s not found", g.spec.key, m.ir.Name, ts.defPkg, ts.defName)
				}
				ts = &typeSource{markers: ts.markers, fields: def.fields, methods: ts.methods}
			}
			st, err := ts.markers.one("structType")
			if err != nil {
				return fmt.Errorf("%s.%s: %w", g.spec.key, m.ir.Name, err)
			}
			m.ir.StructType = st
			for i, f := range m.ir.Fields {
				fm := ts.fields[f.Go]
				if fm == nil {
					return fmt.Errorf("%s.%s.%s: field not found in Go source", g.spec.key, m.ir.Name, f.Go)
				}
				if err := x.applyFieldMarkers(g, src, m, i, fm); err != nil {
					return fmt.Errorf("%s.%s.%s: %w", g.spec.key, m.ir.Name, f.Go, err)
				}
			}
		}
	}
	return nil
}

func tagOrMarker(tag, marker, what string) (string, error) {
	if tag != "" && marker != "" && tag != marker {
		return "", fmt.Errorf("%s struct tag %q disagrees with +%s marker %q", what, tag, what, marker)
	}
	if tag != "" {
		return tag, nil
	}
	return marker, nil
}

func (x *extractor) applyFieldMarkers(g *groupState, src *pkgSource, m *msgState, i int, fm markers) error {
	f := m.ir.Fields[i]
	sf := m.sfs[i]
	var err error
	ps, err := fm.one("patchStrategy")
	if err != nil {
		return err
	}
	if f.PatchStrategy, err = tagOrMarker(sf.Tag.Get("patchStrategy"), ps, "patchStrategy"); err != nil {
		return err
	}
	pk, err := fm.one("patchMergeKey")
	if err != nil {
		return err
	}
	if f.PatchMergeKey, err = tagOrMarker(sf.Tag.Get("patchMergeKey"), pk, "patchMergeKey"); err != nil {
		return err
	}
	if f.ListType, err = fm.one("listType"); err != nil {
		return err
	}
	f.ListMapKeys = fm["listMapKey"]
	mt, err := fm.one("mapType")
	if err != nil {
		return err
	}
	fst, err := fm.one("structType")
	if err != nil {
		return err
	}
	if mt != "" && fst != "" {
		return fmt.Errorf("both +mapType and +structType on one field")
	}
	f.MapType = mt + fst
	_, f.Optional = fm["optional"]

	for _, s := range strings.Split(f.PatchStrategy, ",") {
		switch s {
		case "", "merge", "retainKeys", "replace":
		default:
			return fmt.Errorf("unknown patchStrategy %q", s)
		}
	}
	switch f.MapType {
	case "", "atomic", "granular":
	default:
		return fmt.Errorf("unknown map/struct type %q", f.MapType)
	}
	isList := f.Type.Shape == "list"
	isBytesSlice := f.Type.Shape == "value" && f.Type.Kind == "bytes"
	switch f.ListType {
	case "":
	case "atomic", "set":
		if !isList && !(f.ListType == "atomic" && isBytesSlice) {
			id := g.spec.key + "." + m.ir.Name + "." + f.Go
			// Upstream k8s.io/api v0.37.3 typo: stray +listType=atomic comment on
			// deprecated ValidatingWebhook.SideEffects (*SideEffectClass string ptr).
			if id == "admissionregistration/v1beta1.ValidatingWebhook.SideEffects" && f.ListType == "atomic" {
				f.ListType = ""
			} else {
				return fmt.Errorf("+listType=%s on a non-list field", f.ListType)
			}
		}
	case "map":
		if !isList || f.Type.Kind != "msg" || len(f.ListMapKeys) == 0 {
			return fmt.Errorf("+listType=map needs a list of structs and +listMapKey")
		}
	default:
		return fmt.Errorf("unknown +listType %q", f.ListType)
	}
	if len(f.ListMapKeys) > 0 && f.ListType != "map" {
		return fmt.Errorf("+listMapKey without +listType=map")
	}
	if f.PatchMergeKey != "" || len(f.ListMapKeys) > 0 {
		if f.Type.Kind != "msg" || m.elems[i] == nil {
			return fmt.Errorf("merge/list-map key on a field whose element is not a struct")
		}
		names := x.flatJSON(x.msgs[m.elems[i]])
		for _, k := range append(slices.Clone(f.ListMapKeys), f.PatchMergeKey) {
			if k != "" && !slices.Contains(names, k) {
				return fmt.Errorf("key %q is not a JSON field of %s", k, f.Type.Msg)
			}
		}
	}
	if vals := fm["default"]; len(vals) > 0 {
		if len(vals) > 1 {
			return fmt.Errorf("+default given %d times", len(vals))
		}
		v, err := src.resolveDefault(vals[0])
		if err != nil {
			return err
		}
		op := "set_if_nil"
		if f.Type.Shape == "value" && f.Type.Kind != "msg" && f.Type.Kind != "bytes" {
			op = "set_if_empty"
		}
		if err := checkDefaultValue(f, op, v); err != nil {
			return err
		}
		g.defaults = append(g.defaults, irDefault{
			Msg: msgRef(m.t, g), Field: fieldKey(f), Op: op, Value: v,
			Source: "marker", Func: "+default",
		})
	}
	return nil
}

func fieldKey(f *irField) string {
	if f.Inline {
		return f.Go
	}
	return f.JSON
}

// canonicalJSON re-encodes a JSON literal without HTML escaping. Exactly one
// JSON value is accepted: anything after it (`1 2`, `{} x`, `"a"]`) is an
// error, checked by requiring a second Decode to hit io.EOF.
func canonicalJSON(s string) (string, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("default value %q is not JSON: %w", s, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", fmt.Errorf("default value %q has trailing data after the first JSON value", s)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// decodeOne decodes exactly one JSON value (numbers as json.Number).
func decodeOne(v string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(v))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("default %q is not JSON: %w", v, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("default %q has trailing data", v)
	}
	return val, nil
}

// checkScalarFits reports whether a decoded JSON default literal fits an IR
// element kind exactly: integers must be integral and in range for the Go
// type (no `1.5`, no `-1` for unsigned, no `1e3`, nothing beyond int32 for
// i32 / IntOrString).
func checkScalarFits(kind string, val any) bool {
	num := func(bits int, unsigned bool) bool {
		n, ok := val.(json.Number)
		if !ok {
			return false
		}
		if unsigned {
			_, err := strconv.ParseUint(n.String(), 10, bits)
			return err == nil
		}
		_, err := strconv.ParseInt(n.String(), 10, bits)
		return err == nil
	}
	switch kind {
	case "str":
		_, ok := val.(string)
		return ok
	case "bool":
		_, ok := val.(bool)
		return ok
	case "i32":
		return num(32, false)
	case "i64":
		return num(64, false)
	case "u32":
		return num(32, true)
	case "u64":
		return num(64, true)
	case "f64":
		n, ok := val.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Float64()
		return err == nil
	case "int_or_string":
		if _, ok := val.(string); ok {
			return true
		}
		return num(32, false)
	case "quantity":
		_, ok := val.(string)
		return ok
	case "msg":
		_, ok := val.(map[string]any)
		return ok
	}
	return false
}

// checkLiteralFits reports whether a decoded JSON default literal fits an IR
// field type by shape first, then element kind: a list needs a JSON array
// whose every element fits, a map a JSON object whose every value fits, and a
// map of slices an object of arrays. A scalar is never a container default
// (`9` is not a ResourceList), and a container is never a scalar default.
func checkLiteralFits(t irType, val any) bool {
	elems := func(v any) bool {
		arr, ok := v.([]any)
		if !ok {
			return false
		}
		for _, e := range arr {
			if !checkScalarFits(t.Kind, e) {
				return false
			}
		}
		return true
	}
	switch t.Shape {
	case "value", "ptr":
		return checkScalarFits(t.Kind, val)
	case "list":
		return elems(val)
	case "map", "map_list":
		obj, ok := val.(map[string]any)
		if !ok {
			return false
		}
		for _, v := range obj {
			if t.Shape == "map" && !checkScalarFits(t.Kind, v) {
				return false
			}
			if t.Shape == "map_list" && !elems(v) {
				return false
			}
		}
		return true
	}
	return false
}

// checkDefaultValue rejects defaults whose op or JSON literal cannot apply to
// the field's shape and kind. Computed defaults may omit the literal; when
// they carry one (the typical result), it must fit the field's shape (JSON
// array for a list, JSON object for a map) and element kind too.
func checkDefaultValue(f *irField, op, v string) error {
	switch op {
	case "computed":
		if v == "" {
			return nil
		}
		val, err := decodeOne(v)
		if err != nil {
			return err
		}
		if !checkLiteralFits(f.Type, val) {
			return fmt.Errorf("computed default %s does not fit %s %s", v, f.Type.Shape, f.Type.Kind)
		}
		return nil
	case "allocate_if_nil":
		want := "{}"
		if f.Type.Shape == "list" {
			want = "[]"
		}
		ok := (f.Type.Shape == "ptr" && f.Type.Kind == "msg") || ((f.Type.Shape == "map" || f.Type.Shape == "map_list" || f.Type.Shape == "list") && f.Nullable)
		if !ok || v != want {
			return fmt.Errorf("allocate_if_nil %s on %s %s", v, f.Type.Shape, f.Type.Kind)
		}
		return nil
	case "set_if_empty":
		if f.Type.Shape != "value" {
			return fmt.Errorf("set_if_empty on a %s field (use set_if_nil)", f.Type.Shape)
		}
	case "set_if_nil":
		if f.Type.Shape != "ptr" {
			return fmt.Errorf("set_if_nil on a %s field (use set_if_empty)", f.Type.Shape)
		}
	default:
		return fmt.Errorf("unknown default op %q", op)
	}
	val, err := decodeOne(v)
	if err != nil {
		return err
	}
	if !checkLiteralFits(f.Type, val) {
		return fmt.Errorf("default %s does not fit %s %s", v, f.Type.Shape, f.Type.Kind)
	}
	return nil
}
