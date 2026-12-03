package main

import (
	"fmt"
	"os"
	"strings"
)

const (
	flagOmitEmpty = 1
	flagOmitZero  = 2
	flagInline    = 4
	flagNullable  = 8
)

func rustType(f gfield) string {
	var t string
	switch f.kind {
	case "Str":
		t = "String"
	case "OptStr":
		t = "Option<String>"
	case "Bool":
		t = "bool"
	case "OptBool":
		t = "Option<bool>"
	case "I32":
		t = "i32"
	case "OptI32":
		t = "Option<i32>"
	case "I64":
		t = "i64"
	case "OptI64":
		t = "Option<i64>"
	case "Time":
		t = "Time"
	case "OptTime":
		t = "Option<Time>"
	case "Qty":
		t = "Quantity"
	case "OptQty":
		t = "Option<Quantity>"
	case "IntStr":
		t = "IntOrString"
	case "OptIntStr":
		t = "Option<IntOrString>"
	case "OptFields":
		t = "Option<FieldsV1>"
	case "Msg":
		t = f.elem.Name()
	case "OptMsg":
		t = "Option<Box<" + f.elem.Name() + ">>"
	case "StrList":
		t = "Vec<String>"
	case "I32List":
		t = "Vec<i32>"
	case "I64List":
		t = "Vec<i64>"
	case "MsgList":
		t = "Vec<" + f.elem.Name() + ">"
	case "StrMap":
		t = "BTreeMap<String, String>"
	case "QtyMap":
		t = "BTreeMap<String, Quantity>"
	default:
		panic(f.kind)
	}
	if f.nullable {
		t = "Option<" + t + ">"
	}
	return t
}

func refExpr(f gfield) string {
	x := "self." + f.rust
	switch f.kind {
	case "Str", "Time", "Qty", "IntStr", "Msg":
		return fmt.Sprintf("FieldRef::%s(&%s)", f.kind, x)
	case "OptStr":
		return fmt.Sprintf("FieldRef::OptStr(%s.as_deref())", x)
	case "Bool", "OptBool", "I32", "OptI32", "I64", "OptI64":
		return fmt.Sprintf("FieldRef::%s(%s)", f.kind, x)
	case "OptTime", "OptQty", "OptIntStr", "OptFields":
		return fmt.Sprintf("FieldRef::%s(%s.as_ref())", f.kind, x)
	case "OptMsg":
		return fmt.Sprintf("FieldRef::OptMsg(opt_msg(&%s))", x)
	case "StrList", "I32List", "I64List":
		if f.nullable {
			return fmt.Sprintf("FieldRef::%s(%s.as_deref())", f.kind, x)
		}
		return fmt.Sprintf("FieldRef::%s(Some(&%s))", f.kind, x)
	case "MsgList":
		if f.nullable {
			return fmt.Sprintf("FieldRef::MsgList(opt_seq(&%s))", x)
		}
		return fmt.Sprintf("FieldRef::MsgList(Some(&%s))", x)
	case "StrMap", "QtyMap":
		if f.nullable {
			return fmt.Sprintf("FieldRef::%s(%s.as_ref())", f.kind, x)
		}
		return fmt.Sprintf("FieldRef::%s(Some(&%s))", f.kind, x)
	}
	panic(f.kind)
}

func mutExpr(f gfield) string {
	x := "&mut self." + f.rust
	switch f.kind {
	case "StrList", "I32List", "I64List", "StrMap", "QtyMap":
		if f.nullable {
			return fmt.Sprintf("FieldMut::%s(Slot::Nullable(%s))", f.kind, x)
		}
		return fmt.Sprintf("FieldMut::%s(Slot::Plain(%s))", f.kind, x)
	}
	return fmt.Sprintf("FieldMut::%s(%s)", f.kind, x)
}

func fieldDoc(f gfield) string {
	var parts []string
	if f.inline {
		parts = append(parts, "inline (JSON-flattened)")
	} else {
		opts := ""
		if f.omitEmpty {
			opts += ",omitempty"
		}
		if f.omitZero {
			opts += ",omitzero"
		}
		parts = append(parts, fmt.Sprintf("JSON `%s%s`", f.json, opts))
	}
	if f.tag != 0 {
		parts = append(parts, fmt.Sprintf("proto %d", f.tag))
	} else {
		parts = append(parts, "JSON-only")
	}
	parts = append(parts, "Go `"+f.goType+"`")
	return strings.Join(parts, " · ")
}

type nameBlob struct {
	buf []byte
	off map[string]int
}

func (n *nameBlob) add(s string) (int, int) {
	if o, ok := n.off[s]; ok {
		return o, len(s)
	}
	if idx := strings.Index(string(n.buf), s); idx >= 0 {
		n.off[s] = idx
		return idx, len(s)
	}
	o := len(n.buf)
	n.buf = append(n.buf, s...)
	n.off[s] = o
	return o, len(s)
}

func genRust(out string) error {
	msgs := collect()
	ids := map[string]int{}
	for i, m := range msgs {
		ids[m.name] = i
	}
	names := &nameBlob{off: map[string]int{}}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	nFields := 0
	for _, m := range msgs {
		nFields += len(m.fields)
	}

	// Tables.
	var fieldsTab, msgTab, orderTab, lutTab strings.Builder
	var nOrder, nLut int
	first := 0
	for _, m := range msgs {
		no, nl := names.add(m.name)
		order := protoOrder(m)
		maxTag := 0
		for _, f := range m.fields {
			if f.tag > maxTag {
				maxTag = f.tag
			}
		}
		fmt.Fprintf(&msgTab, "    MessageDesc::new(%d, %d, %d, %d, %d, %d, %d, %d), // %d %s\n",
			no, nl, first, len(m.fields), nOrder, len(order), nLut, maxTag, ids[m.name], m.name)
		fmt.Fprintf(&fieldsTab, "    // %s\n", m.name)
		for _, f := range m.fields {
			flags := 0
			if f.omitEmpty {
				flags |= flagOmitEmpty
			}
			if f.omitZero {
				flags |= flagOmitZero
			}
			if f.inline {
				flags |= flagInline
			}
			if f.nullable {
				flags |= flagNullable
			}
			jo, jl := 0, 0
			if !f.inline {
				jo, jl = names.add(f.json)
			}
			fmt.Fprintf(&fieldsTab, "    FieldDesc::new(%d, %d, %d, Kind::%s, %d),\n", f.tag, jo, jl, f.kind, flags)
		}
		fmt.Fprintf(&orderTab, "    ")
		for _, i := range order {
			fmt.Fprintf(&orderTab, "%d, ", i)
		}
		fmt.Fprintf(&orderTab, "// %s\n", m.name)
		nOrder += len(order)
		lut := make([]int, maxTag+1)
		for i := range lut {
			lut[i] = 255
		}
		for i, f := range m.fields {
			if f.tag != 0 {
				lut[f.tag] = i
			}
		}
		fmt.Fprintf(&lutTab, "    ")
		for _, v := range lut {
			fmt.Fprintf(&lutTab, "%d, ", v)
		}
		fmt.Fprintf(&lutTab, "// %s\n", m.name)
		nLut += len(lut)
		first += len(m.fields)
	}

	w("// @generated by `crates/rk-apigen-spike/oracle gen-rust` from k8s.io/api %s. DO NOT EDIT.\n", apiVersion())
	w("//\n// Regenerate: see crates/rk-apigen-spike/README.md (runs in a gboat sandbox).\n\n")
	w("//! Generated `core/v1` `Pod`/`PodList` + `meta/v1` types (%d messages, %d fields) and their\n", len(msgs), nFields)
	w("//! relocation-free, offset-indexed descriptor tables.\n//!\n")
	w("//! Every table below is plain integers (`.rodata`, no `.data.rel.ro` relocations): field\n")
	w("//! names are `(offset, len)` pairs into [`NAMES`], messages index into [`FIELDS`],\n")
	w("//! [`PROTO_ORDER`] and [`TAG_LUT`]. Field access goes through the per-type\n")
	w("//! [`Message::field`] / [`Message::field_mut`] accessor `match`es, so the codec engine in\n")
	w("//! [`crate::json`] / [`crate::proto`] is compiled exactly once (no per-type monomorphization).\n\n")
	w("use std::collections::BTreeMap;\n\n")
	w("use crate::model::{FieldMut, FieldRef, FieldsV1, IntOrString, Message, Object, Quantity, Slot, Time, opt_msg, opt_seq};\n")
	w("use crate::schema::{FieldDesc, Kind, MessageDesc, Schema};\n\n")

	w("/// Every JSON field name and Go type name, concatenated (no separators, deduplicated).\n")
	w("pub static NAMES: [u8; %d] = *b\"", len(names.buf))
	for i := 0; i < len(names.buf); i += 96 {
		end := i + 96
		if end > len(names.buf) {
			end = len(names.buf)
		}
		if i > 0 {
			w("\\\n    ")
		}
		w("%s", names.buf[i:end])
	}
	w("\";\n\n")
	w("/// Message descriptors, indexed by each type's `MSG` constant.\n")
	w("pub static MESSAGES: [MessageDesc; %d] = [\n%s];\n\n", len(msgs), msgTab.String())
	w("/// Field descriptors in Go struct declaration order (= JSON emission order).\n")
	w("pub static FIELDS: [FieldDesc; %d] = [\n%s];\n\n", nFields, fieldsTab.String())
	w("/// Per-message field indices sorted by protobuf tag (= protobuf emission order).\n")
	w("pub static PROTO_ORDER: [u8; %d] = [\n%s];\n\n", nOrder, orderTab.String())
	w("/// Per-message dense `tag -> field index` lookup (`255` = unknown tag).\n")
	w("pub static TAG_LUT: [u8; %d] = [\n%s];\n\n", nLut, lutTab.String())
	w("/// Number of generated messages.\npub const MESSAGE_COUNT: u16 = %d;\n\n", len(msgs))
	w("/// Resolves the [`Schema`] view of generated message `id` (no allocation, no relocation).\n")
	w("#[inline]\npub fn schema(id: u16) -> Schema {\n    Schema::from_tables(&MESSAGES[id as usize], &NAMES, &FIELDS, &PROTO_ORDER, &TAG_LUT)\n}\n\n")

	for _, m := range msgs {
		w("/// `%s.%s`.\n", m.t.PkgPath(), m.name)
		w("#[derive(Clone, Debug, Default, PartialEq)]\npub struct %s {\n", m.name)
		for _, f := range m.fields {
			w("    /// %s\n    pub %s: %s,\n", fieldDoc(f), f.rust, rustType(f))
		}
		w("}\n\n")
		w("impl %s {\n    /// Index of this type's descriptor in [`MESSAGES`].\n    pub const MSG: u16 = %d;\n}\n\n", m.name, ids[m.name])
		w("impl Message for %s {\n", m.name)
		w("    fn schema(&self) -> Schema {\n        schema(Self::MSG)\n    }\n\n")
		w("    fn field(&self, i: usize) -> FieldRef<'_> {\n        match i {\n")
		for i, f := range m.fields {
			w("            %d => %s,\n", i, refExpr(f))
		}
		w("            _ => FieldRef::Absent,\n        }\n    }\n\n")
		w("    fn field_mut(&mut self, i: usize) -> FieldMut<'_> {\n        match i {\n")
		for i, f := range m.fields {
			w("            %d => %s,\n", i, mutExpr(f))
		}
		w("            _ => FieldMut::Absent,\n        }\n    }\n}\n\n")
		if m.object {
			tm := ""
			for _, f := range m.fields {
				if f.inline && isType(f.elem, metaPkg, "TypeMeta") {
					tm = f.rust
				}
			}
			w("impl Object for %s {\n", m.name)
			w("    fn type_meta(&self) -> &TypeMeta {\n        &self.%s\n    }\n\n", tm)
			w("    fn type_meta_mut(&mut self) -> &mut TypeMeta {\n        &mut self.%s\n    }\n\n", tm)
			w("    fn as_message(&self) -> &dyn Message {\n        self\n    }\n\n")
			w("    fn as_message_mut(&mut self) -> &mut dyn Message {\n        self\n    }\n}\n\n")
		}
	}

	w("/// Test-only factory: a default instance of generated message `id`.\n#[cfg(test)]\n")
	w("pub(crate) fn new_message(id: u16) -> Box<dyn Message> {\n    match id {\n")
	for _, m := range msgs {
		w("        %d => Box::<%s>::default(),\n", ids[m.name], m.name)
	}
	w("        _ => panic!(\"unknown message id {id}\"),\n    }\n}\n")
	return os.WriteFile(out, []byte(b.String()), 0o644)
}
