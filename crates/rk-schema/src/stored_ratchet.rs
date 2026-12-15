//! F-320 audit2 R7-1: a write never destroys persisted data that its request
//! left unchanged.
//!
//! A write's body (a PUT body, or a patch applied to the stored object) is
//! decoded with [`PruneMode::Stored`], which keeps the whole value of a key
//! under a boolean `additionalProperties`, as rc16 did.
//! [`CompiledSchema::ratchet_stored`] then applies the request half: wherever
//! upstream `pruning.Prune` (`algorithm.go:69-75,85-88`) removes something
//! that stored-mode pruning kept, the value stays only if the stored object
//! holds an equal value at the same path. Anything else the request brought
//! there is pruned upstream's way and reported as an unknown field, like
//! every other request-body pruning. Objects are correlated by key and array
//! elements by position.

use rk_dyndoc::{DynDoc, DynNode, NodeId, ValueRef};

use crate::compile::CompiledSchema;
use crate::error::{DiagnosticKind, FieldDiagnostic, SchemaError, SchemaErrorKind, schema_err};
use crate::prune::FieldValidation;
use crate::pruning::{PruneMode, PruneState, field_state, item_state};

/// Maximum nesting depth of the walk (as for in-memory pruning).
const MAX_RATCHET_DEPTH: usize = 128;
/// Maximum number of unknown-field diagnostics collected.
const MAX_DIAGNOSTICS: usize = 128;
/// Maximum aggregate byte size of the diagnostic paths (16 KiB).
const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;

/// Output of [`CompiledSchema::ratchet_stored`].
#[derive(Clone, Debug, PartialEq)]
pub struct Ratcheted {
    /// The write's object, pruned for the request.
    pub doc: DynDoc,
    /// Unknown fields the request brought where upstream prunes (none
    /// under [`FieldValidation::Ignore`]).
    pub unknown: Vec<FieldDiagnostic>,
}

struct Walk<'a> {
    schema: &'a CompiledSchema,
    new: &'a DynDoc,
    old: &'a DynDoc,
    dst: DynDoc,
    record: bool,
    path: String,
    unknown: Vec<FieldDiagnostic>,
    bytes: usize,
}

fn arena(e: &rk_dyndoc::Error) -> SchemaError {
    let kind = if e.kind() == rk_dyndoc::ErrorKind::DepthLimitExceeded {
        SchemaErrorKind::DepthLimitExceeded
    } else {
        SchemaErrorKind::ArenaOverflow
    };
    schema_err(
        kind,
        "",
        format!("arena error during stored-data ratchet: {e}"),
    )
}

/// The signed integer token written by Go's `encoding/json` for `stored`, if
/// its shortest round-trip spelling is a bare signed integer.
pub(crate) fn wire_integer(stored: f64) -> Option<i64> {
    rk_api_meta::with_json_float(stored, |token| {
        core::str::from_utf8(token)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
    })
}

/// A legacy float can be served as a signed integer token whose final
/// digits differ from the exact mathematical integer held in binary64.
/// Compare that token exactly. Casting the submitted integer to f64
/// would also admit edits to neighboring integers above 2^53.
pub(crate) fn same_wire_integer(submitted: i64, stored: f64) -> bool {
    wire_integer(stored) == Some(submitted)
}

/// Reverse direction (F-347-A2-3): an incoming float matches an exact stored
/// signed integer only when both its exact mathematical value and its
/// persisted Go JSON token equal `stored` (excluding `-0.0` against `0`,
/// which Go would write as `-0`).
pub(crate) fn float_persists_as_stored_int(submitted: f64, stored: i64) -> bool {
    if !submitted.is_finite()
        || submitted.fract().to_bits() != 0
        || submitted.to_bits() == (-0.0f64).to_bits()
    {
        return false;
    }
    const MIN_I64_F64: f64 = f64::from_bits(0xc3e0_0000_0000_0000);
    const MAX_I64_EXCL_F64: f64 = f64::from_bits(0x43e0_0000_0000_0000);
    if !(MIN_I64_F64..MAX_I64_EXCL_F64).contains(&submitted) {
        return false;
    }
    #[allow(clippy::cast_possible_truncation)]
    let exact = submitted as i64;
    exact == stored && same_wire_integer(stored, submitted)
}

impl Walk<'_> {
    fn note_unknown(&mut self, key: &str) {
        if !self.record || self.unknown.len() >= MAX_DIAGNOSTICS {
            return;
        }
        let mut path =
            String::with_capacity(self.path.len().saturating_add(1).saturating_add(key.len()));
        path.push_str(&self.path);
        path.push('.');
        path.push_str(key);
        let next = self.bytes.saturating_add(path.len());
        if !self.unknown.is_empty() && next > MAX_DIAGNOSTIC_BYTES {
            return;
        }
        self.bytes = next;
        self.unknown.push(FieldDiagnostic {
            kind: DiagnosticKind::UnknownField,
            path,
        });
    }

    fn keep(&mut self, id: NodeId) -> Result<NodeId, SchemaError> {
        self.dst
            .clone_subtree_from(self.new, id)
            .map_err(|e| arena(&e))
    }

    /// The value `new[id]` (stored object counterpart `old`), whose
    /// stored-mode state is `s` and request state `u`.
    fn node(
        &mut self,
        id: NodeId,
        old: Option<NodeId>,
        (s, u): (PruneState, PruneState),
        depth: usize,
    ) -> Result<NodeId, SchemaError> {
        if depth > MAX_RATCHET_DEPTH {
            return Err(schema_err(
                SchemaErrorKind::DepthLimitExceeded,
                "",
                format!("stored-data ratchet nesting depth exceeds limit {MAX_RATCHET_DEPTH}"),
            ));
        }
        if s == PruneState::Keep && u == PruneState::Keep {
            return self.keep(id);
        }
        let new = self.new;
        let Some(val) = new.get(id) else {
            return Err(schema_err(
                SchemaErrorKind::ArenaOverflow,
                "",
                "invalid NodeId during stored-data ratchet",
            ));
        };
        match val.raw() {
            DynNode::Array(_) => self.array(val, old, (s, u), depth),
            DynNode::Object(_) => self.object(val, old, (s, u), depth),
            _ => self.keep(id),
        }
    }

    fn array(
        &mut self,
        val: ValueRef<'_>,
        old: Option<NodeId>,
        (s, u): (PruneState, PruneState),
        depth: usize,
    ) -> Result<NodeId, SchemaError> {
        let states = (item_state(self.schema, s), item_state(self.schema, u));
        let old_val = old.and_then(|o| self.old.get(o));
        let mut elems = Vec::with_capacity(val.len());
        for (i, elem) in val.array_iter().enumerate() {
            let oe = old_val.and_then(|o| o.index(i)).map(ValueRef::node_id);
            let mark = self.path.len();
            if self.record {
                use std::fmt::Write as _;
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(self.path, "[{i}]");
            }
            let r = self.node(elem.node_id(), oe, states, depth + 1);
            self.path.truncate(mark);
            elems.push(r?);
        }
        self.dst.alloc_array(&elems).map_err(|e| arena(&e))
    }

    fn object(
        &mut self,
        val: ValueRef<'_>,
        old: Option<NodeId>,
        (s, u): (PruneState, PruneState),
        depth: usize,
    ) -> Result<NodeId, SchemaError> {
        let (new, old_doc) = (self.new, self.old);
        let old_val = old.and_then(|o| old_doc.get(o));
        let mut entries: Vec<(&str, NodeId)> = Vec::with_capacity(val.len());
        for (k, child) in val.object_entries() {
            // Removed in stored mode too: the decode already did.
            let Some(sk) = field_state(self.schema, s, k, PruneMode::Stored) else {
                continue;
            };
            let uk = field_state(self.schema, u, k, PruneMode::Request);
            let oc = old_val.and_then(|o| o.field(k)).map(ValueRef::node_id);
            let unchanged = || {
                oc.is_some_and(|o| {
                    new.subtree_eq_with_int_float(
                        child.node_id(),
                        old_doc,
                        o,
                        same_wire_integer,
                        float_persists_as_stored_int,
                    )
                })
            };
            let next = match uk {
                Some(uk) if uk == sk => Some(uk),
                _ if unchanged() => {
                    entries.push((k, self.keep(child.node_id())?));
                    continue;
                }
                other => other,
            };
            let Some(uk) = next else {
                // `additionalProperties: false` refuses the key in
                // validation, so what lies below it is not reported.
                if u != (PruneState::Nil { quiet: true }) {
                    self.note_unknown(k);
                }
                continue;
            };
            let mark = self.path.len();
            if self.record {
                self.path.push('.');
                self.path.push_str(k);
            }
            let r = self.node(child.node_id(), oc, (sk, uk), depth + 1);
            self.path.truncate(mark);
            entries.push((k, r?));
        }
        self.dst.alloc_object(&entries).map_err(|e| arena(&e))
    }
}

impl CompiledSchema {
    /// The request half of pruning a write's object `new`, decoded with
    /// [`PruneMode::Stored`], against the stored object `old`: where
    /// upstream pruning removes a value that stored-mode pruning kept, the
    /// value stays only when `old` holds an equal one at the same path (see
    /// the module documentation).
    ///
    /// # Errors
    /// Nesting deeper than the safety bound, or an arena failure.
    pub fn ratchet_stored(
        &self,
        new: &DynDoc,
        old: &DynDoc,
        mode: FieldValidation,
    ) -> Result<Ratcheted, SchemaError> {
        let mut walk = Walk {
            schema: self,
            new,
            old,
            dst: DynDoc::null(),
            record: mode != FieldValidation::Ignore,
            path: String::new(),
            unknown: Vec::new(),
            bytes: 0,
        };
        let root = PruneState::at(self.root(), self.crd_root);
        let id = walk.node(new.root(), Some(old.root()), (root, root), 0)?;
        walk.dst.set_at_path("", id).map_err(|e| arena(&e))?;
        Ok(Ratcheted {
            doc: walk.dst.compact(),
            unknown: walk.unknown,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = r#"{"type": "object", "properties": {
        "spec": {"type": "object", "properties": {
            "m": {"type": "object", "additionalProperties": true},
            "f": {"type": "object", "x-kubernetes-preserve-unknown-fields": true,
                  "additionalProperties": false},
            "l": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
            "s": {"type": "string"}
        }},
        "status": {"type": "object", "properties": {"ready": {"type": "boolean"}}}
    }}"#;

    fn doc(s: &str) -> DynDoc {
        DynDoc::parse_str(s).expect("doc")
    }

    /// rc16 bytes: the nested map payload under `additionalProperties`.
    const STORED: &str = r#"{"spec": {"m": {"k": {"count": 7}, "j": {"x": 1}},
        "f": {"k": {"extra": 1}}, "l": [{"k": {"count": 7}}], "s": "a"}}"#;

    #[test]
    fn f347_a2_2_only_the_served_integer_token_preserves_a_legacy_float() {
        let s = CompiledSchema::from_json_str(SCHEMA).expect("compile");
        let map = |n: &str| {
            doc(&format!(
                r#"{{"spec":{{"m":{{"k":{{"a":[{{"n":{n}}}]}}}}}}}}"#
            ))
        };
        for sign in ["", "-"] {
            let old = map(&format!("{sign}1.0000000000000001e+18"));
            let wire = map(&format!("{sign}1000000000000000100"));
            let edit = map(&format!("{sign}1000000000000000101"));
            let exact = map(&format!("{sign}1000000000000000128"));
            // JSON Schema equality still compares mathematical values.
            assert!(!wire.subtree_eq_json_numeric(wire.root(), &old, old.root()));
            assert!(exact.subtree_eq_json_numeric(exact.root(), &old, old.root()));
            for (before, after, keep) in [
                (&old, &wire, true),
                (&old, &old, true),
                (&old, &edit, false),
                (&old, &exact, false),
                (&exact, &old, false),
                (&wire, &old, false),
                (&wire, &edit, false),
                (&edit, &wire, false),
            ] {
                let result = s
                    .ratchet_stored(after, before, FieldValidation::Warn)
                    .expect("prune");
                assert_eq!(result.unknown.is_empty(), keep);
                if keep {
                    assert_eq!(&result.doc, after);
                } else {
                    assert_eq!(result.doc, doc(r#"{"spec":{"m":{"k":{}}}}"#));
                }
            }
        }
    }

    #[test]
    fn f347_a2_3_reverse_float_cannot_alter_exact_stored_integer() {
        let s = CompiledSchema::from_json_str(SCHEMA).expect("compile");
        let map = |n: &str| {
            doc(&format!(
                r#"{{"spec":{{"m":{{"k":{{"a":[{{"n":{n}}}]}}}}}}}}"#
            ))
        };
        for sign in ["", "-"] {
            let exact = map(&format!("{sign}1000000000000000128"));
            let float_dot0 = map(&format!("{sign}1000000000000000100.0"));
            let float_exp = map(&format!("{sign}1.0000000000000001e+18"));
            let wire_int = map(&format!("{sign}1000000000000000100"));
            // Normal JSON Schema numeric equality stays mathematical.
            assert!(float_dot0.subtree_eq_json_numeric(float_dot0.root(), &exact, exact.root()));
            assert!(float_exp.subtree_eq_json_numeric(float_exp.root(), &exact, exact.root()));
            for (after, keep) in [
                (&exact, true),
                (&float_dot0, false),
                (&float_exp, false),
                (&wire_int, false),
            ] {
                let result = s
                    .ratchet_stored(after, &exact, FieldValidation::Warn)
                    .expect("prune");
                assert_eq!(result.unknown.is_empty(), keep, "sign={sign:?}");
                if keep {
                    assert_eq!(&result.doc, after);
                } else {
                    assert_eq!(result.doc, doc(r#"{"spec":{"m":{"k":{}}}}"#));
                }
            }
        }
        // Genuinely equivalent representations persist as the identical signed token.
        for (stored, incoming, keep) in [
            ("7", "7.0", true),
            ("-7", "-7.0", true),
            ("0", "0.0", true),
            ("0", "-0.0", false),
            ("-9223372036854775808", "-9223372036854775808.0", false),
        ] {
            let before = map(stored);
            let after = map(incoming);
            let result = s
                .ratchet_stored(&after, &before, FieldValidation::Warn)
                .expect("prune");
            assert_eq!(
                result.unknown.is_empty(),
                keep,
                "stored={stored} incoming={incoming}"
            );
        }
    }

    /// F-320 audit2 R7-1: stored-mode pruning keeps what rc16 kept, while
    /// request pruning stays upstream's.
    #[test]
    fn f320_r7_1_stored_mode_keeps_rc16_payload() {
        let s = CompiledSchema::from_json_str(SCHEMA).expect("compile");
        assert!(s.has_stored_relaxation());
        let stored = s
            .prune_stored(&doc(STORED))
            .expect("stored")
            .to_canonical_json();
        assert_eq!(
            stored,
            r#"{"spec":{"f":{"k":{"extra":1}},"l":[{"k":{"count":7}}],"m":{"j":{"x":1},"k":{"count":7}},"s":"a"}}"#
        );
        let decoded = s
            .decode_and_prune_stored(STORED.as_bytes(), FieldValidation::Strict)
            .expect("decode")
            .doc
            .to_canonical_json();
        assert_eq!(decoded, stored);
        let request = s
            .prune_doc(&doc(STORED))
            .expect("request")
            .to_canonical_json();
        assert_eq!(
            request,
            r#"{"spec":{"f":{"k":{}},"l":[{"k":{}}],"m":{"j":{},"k":{}},"s":"a"}}"#
        );
        let plain = CompiledSchema::from_json_str(
            r#"{"type":"object","properties":{"a":{"type":"string"}}}"#,
        )
        .expect("plain");
        assert!(!plain.has_stored_relaxation());
    }

    /// F-320 audit2 R7-1: a write that leaves the stored payload unchanged
    /// keeps it; what the request adds or changes there is pruned upstream's
    /// way and reported.
    #[test]
    fn f320_r7_1_ratchet_keeps_unchanged_stored_payload() {
        let s = CompiledSchema::from_json_str(SCHEMA).expect("compile");
        let old = s.prune_stored(&doc(STORED)).expect("old");
        // A status / label write: the spec comes back as it was read.
        let body = r#"{"spec": {"m": {"k": {"count": 7}, "j": {"x": 1}},
            "f": {"k": {"extra": 1}}, "l": [{"k": {"count": 7}}], "s": "b"},
            "status": {"ready": true}}"#;
        let new = s
            .decode_and_prune_stored(body.as_bytes(), FieldValidation::Strict)
            .expect("decode")
            .doc;
        let r = s
            .ratchet_stored(&new, &old, FieldValidation::Strict)
            .expect("ratchet");
        assert_eq!(
            r.doc.to_canonical_json(),
            r#"{"spec":{"f":{"k":{"extra":1}},"l":[{"k":{"count":7}}],"m":{"j":{"x":1},"k":{"count":7}},"s":"b"},"status":{"ready":true}}"#
        );
        assert!(r.unknown.is_empty(), "{:?}", r.unknown);

        // The request changes `m.k` and adds `m.n`: both pruned against nil
        // as upstream prunes a request body; `m.j` stays.
        let body = r#"{"spec": {"m": {"k": {"count": 8}, "j": {"x": 1}, "n": {"y": 2}},
            "l": [{"k": {"count": 7}}, {"k": {"z": 1}}]}}"#;
        let new = s
            .decode_and_prune_stored(body.as_bytes(), FieldValidation::Warn)
            .expect("decode")
            .doc;
        let r = s
            .ratchet_stored(&new, &old, FieldValidation::Warn)
            .expect("ratchet");
        assert_eq!(
            r.doc.to_canonical_json(),
            r#"{"spec":{"l":[{"k":{"count":7}},{"k":{}}],"m":{"j":{"x":1},"k":{},"n":{}}}}"#
        );
        let paths: Vec<&str> = r.unknown.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(paths, [".spec.l[1].k.z", ".spec.m.k.count", ".spec.m.n.y"]);
        let quiet = s
            .ratchet_stored(&new, &old, FieldValidation::Ignore)
            .expect("ignore");
        assert!(quiet.unknown.is_empty());
        assert_eq!(quiet.doc, r.doc);

        // Without a stored counterpart (a new object) it is upstream pruning.
        let none = s
            .ratchet_stored(&new, &doc("{}"), FieldValidation::Warn)
            .expect("new");
        assert_eq!(
            none.doc.to_canonical_json(),
            s.prune_doc(&doc(body))
                .expect("request")
                .to_canonical_json()
        );
    }
}
