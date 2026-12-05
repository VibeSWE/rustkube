package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
)

func marshal(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err) // IR values are plain data; encoding cannot fail
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// writeGroup renders one group file: one line per field / kind / default so
// that upstream bumps produce readable diffs.
func writeGroup(g *irGroup) []byte {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("{\n")
	w(" \"schema\": %s,\n \"key\": %s,\n \"group\": %s,\n \"version\": %s,\n", marshal(g.Schema), marshal(g.Key), marshal(g.Group), marshal(g.Version))
	w(" \"go_package\": %s,\n \"proto_package\": %s,\n", marshal(g.GoPackage), marshal(g.ProtoPackage))
	w(" \"messages\": [")
	for i, m := range g.Messages {
		if i > 0 {
			w(",")
		}
		hdr := *m
		hdr.Fields = nil
		h := marshal(hdr)
		h = strings.TrimSuffix(h, `,"fields":null}`)
		w("\n  %s,\"fields\": [", h)
		for j, f := range m.Fields {
			if j > 0 {
				w(",")
			}
			w("\n   %s", marshal(f))
		}
		if len(m.Fields) > 0 {
			w("\n  ")
		}
		w("]}")
	}
	w("\n ],\n \"kinds\": [")
	for i, k := range g.Kinds {
		if i > 0 {
			w(",")
		}
		w("\n  %s", marshal(k))
	}
	if len(g.Kinds) > 0 {
		w("\n ")
	}
	w("],\n \"defaults\": [")
	for i, d := range g.Defaults {
		if i > 0 {
			w(",")
		}
		w("\n  %s", marshal(d))
	}
	if len(g.Defaults) > 0 {
		w("\n ")
	}
	w("]\n}\n")
	return []byte(b.String())
}

func moduleInfo(path string) (irModule, error) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return irModule{}, fmt.Errorf("no build info")
	}
	for _, d := range bi.Deps {
		if d.Path == path {
			if d.Replace != nil {
				return irModule{}, fmt.Errorf("%s is replaced; the IR must come from the pinned upstream module", path)
			}
			return irModule{Path: d.Path, Version: d.Version, Sum: d.Sum}, nil
		}
	}
	return irModule{}, fmt.Errorf("module %s not in build info", path)
}

func (x *extractor) emit(out string, oa *openAPIReport) (string, error) {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return "", err
	}
	idx := irIndex{Schema: irSchema, OpenAPIV3: []irDigest{}}
	for _, p := range []string{
		"k8s.io/api",
		"k8s.io/apimachinery",
		"k8s.io/apiextensions-apiserver",
		"k8s.io/kube-aggregator",
	} {
		mi, err := moduleInfo(p)
		if err != nil {
			return "", err
		}
		idx.Modules = append(idx.Modules, mi)
	}
	idx.Kubernetes = "v1" + strings.TrimPrefix(idx.Modules[0].Version, "v0")
	if oa != nil {
		idx.OpenAPIV3 = oa.files
	}
	for _, w := range wellKnownTypes() {
		methods, err := x.customOf(w.t)
		if err != nil {
			return "", err
		}
		if len(methods) == 0 {
			return "", fmt.Errorf("well-known %s has no custom marshaler: drop it from the registry", w.t)
		}
		idx.WellKnown = append(idx.WellKnown, irWellKnown{Kind: w.kind, Go: w.t.PkgPath() + "." + w.t.Name(), Proto: w.proto, JSON: w.json, Methods: methods})
	}
	totalMsgs, totalFields, totalDefaults, totalKinds, totalSMP := 0, 0, 0, 0, 0
	for _, g := range x.groups {
		ig := &irGroup{
			Schema: irSchema, Key: g.spec.key, Group: g.spec.group, Version: g.spec.version,
			GoPackage: g.spec.pkg, ProtoPackage: g.proto.pkg, Kinds: g.kinds, Defaults: g.defaults,
		}
		if ig.Kinds == nil {
			ig.Kinds = []irKind{}
		}
		if ig.Defaults == nil {
			ig.Defaults = []irDefault{}
		}
		nf := 0
		for _, m := range g.msgs {
			ig.Messages = append(ig.Messages, m.ir)
			nf += len(m.ir.Fields)
			for _, f := range m.ir.Fields {
				if f.PatchStrategy != "" || f.PatchMergeKey != "" || f.ListType != "" || f.MapType != "" {
					totalSMP++
				}
			}
		}
		data := writeGroup(ig)
		var check irGroup
		if err := json.Unmarshal(data, &check); err != nil {
			return "", fmt.Errorf("internal: %s IR is not valid JSON: %w", g.spec.key, err)
		}
		file := g.spec.file + ".json"
		if err := os.WriteFile(filepath.Join(out, file), data, 0o644); err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		idx.Groups = append(idx.Groups, irGroupRef{Key: g.spec.key, File: file, SHA256: hex.EncodeToString(sum[:]), Messages: len(g.msgs), Fields: nf})
		totalMsgs += len(g.msgs)
		totalFields += nf
		totalDefaults += len(g.defaults)
		totalKinds += len(g.kinds)
	}
	sort.SliceStable(idx.WellKnown, func(i, j int) bool { return idx.WellKnown[i].Kind < idx.WellKnown[j].Kind })
	data, err := json.MarshalIndent(idx, "", " ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(out, "index.json"), append(data, '\n'), 0o644); err != nil {
		return "", err
	}
	s := fmt.Sprintf("apigen-ir: %s: %d groups, %d messages, %d fields, %d SMP-annotated fields, %d defaults, %d kinds",
		idx.Kubernetes, len(x.groups), totalMsgs, totalFields, totalSMP, totalDefaults, totalKinds)
	if oa != nil {
		s += fmt.Sprintf("; OpenAPI v3 cross-check: %d documents, %d messages, %d fields, %d kinds", len(oa.files), oa.messages, oa.fields, oa.kinds)
	} else {
		s += "; OpenAPI v3 cross-check SKIPPED"
	}
	return s, nil
}
