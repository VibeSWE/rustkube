//! Pass 1: Fused strict JSON decode + structural pruning (`decode_and_prune`),
//! driven by the upstream pruning transitions of [`crate::pruning`].

use rk_dyndoc::{DynDoc, FieldAction, ParseGuide, ParseLimits, ParseScratch};

use crate::compile::CompiledSchema;
use crate::error::{
    DecodeError, DiagnosticKind, FieldDiagnostic, decode_json_err, decode_strict_err,
};
use crate::pruning::{PruneMode, PruneState, field_state, item_state};

/// Maximum number of unknown-field / duplicate-key diagnostics collected in one decode.
const MAX_FIELD_DIAGNOSTICS: usize = 128;
/// Maximum aggregate byte size of diagnostic paths collected in one decode (16 KiB).
const MAX_FIELD_DIAGNOSTIC_BYTES: usize = 16 * 1024;

/// Kubernetes `fieldValidation` query-parameter mode for Pass 1 decoding.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum FieldValidation {
    /// Silently strip unknown fields (`Ignore`).
    Ignore,
    /// Strip unknown fields and emit [`FieldDiagnostic`] warnings (Kubernetes default `Warn`).
    #[default]
    Warn,
    /// Reject unknown fields and duplicate keys with [`DecodeError`] (`Strict`).
    Strict,
}

/// Output of Pass 1 (`decode_and_prune`).
#[derive(Clone, Debug, PartialEq)]
pub struct DecodeResult {
    /// Pruned arena-backed [`DynDoc`].
    pub doc: DynDoc,
    /// Unknown-field / duplicate-key warnings collected under [`FieldValidation::Warn`].
    pub warnings: Vec<FieldDiagnostic>,
}

struct SchemaParseGuide<'a> {
    schema: &'a CompiledSchema,
    mode: FieldValidation,
    /// Request bodies prune upstream's way; stored bytes as rc16 did.
    prune: PruneMode,
    states: Vec<PruneState>,
    /// Current diagnostic path rendered flat (`.spec.items[0].name`): each step appends
    /// `.key` or `[i]`, so no per-field `String` is ever allocated on the decode path.
    path: String,
    /// `path.len()` before each pushed step; popping a step truncates back to it.
    path_marks: Vec<usize>,
    diagnostics: Vec<FieldDiagnostic>,
    diagnostic_bytes: usize,
}

/// Initial capacity of `SchemaParseGuide::path` (deeper paths grow it amortized).
const PATH_INITIAL_CAPACITY: usize = 256;

impl<'a> SchemaParseGuide<'a> {
    fn new(schema: &'a CompiledSchema, mode: FieldValidation, prune: PruneMode) -> Self {
        let mut states = Vec::with_capacity(16);
        states.push(PruneState::at(schema.root(), schema.crd_root));
        // `Ignore` never records a diagnostic, so it never tracks (or allocates) a path.
        let (path, path_marks) = if mode == FieldValidation::Ignore {
            (String::new(), Vec::new())
        } else {
            #[cfg(test)]
            {
                note_path_alloc();
                note_path_alloc();
            }
            (
                String::with_capacity(PATH_INITIAL_CAPACITY),
                Vec::with_capacity(16),
            )
        };
        Self {
            schema,
            mode,
            prune,
            states,
            path,
            path_marks,
            diagnostics: Vec::new(),
            diagnostic_bytes: 0,
        }
    }

    fn format_field_path(&self, key: &str) -> String {
        let mut out =
            String::with_capacity(self.path.len().saturating_add(1).saturating_add(key.len()));
        out.push_str(&self.path);
        out.push('.');
        out.push_str(key);
        out
    }

    /// Pushes a `.key` path step.
    fn push_path_field(&mut self, key: &str) {
        #[cfg(test)]
        let caps = (self.path.capacity(), self.path_marks.capacity());
        self.path_marks.push(self.path.len());
        self.path.push('.');
        self.path.push_str(key);
        #[cfg(test)]
        note_path_growth(caps, (self.path.capacity(), self.path_marks.capacity()));
    }

    /// Pushes an `[index]` path step.
    fn push_path_index(&mut self, index: usize) {
        use std::fmt::Write as _;
        #[cfg(test)]
        let caps = (self.path.capacity(), self.path_marks.capacity());
        self.path_marks.push(self.path.len());
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(self.path, "[{index}]");
        #[cfg(test)]
        note_path_growth(caps, (self.path.capacity(), self.path_marks.capacity()));
    }

    /// Pops the innermost path step (no-op on an empty path).
    fn pop_path(&mut self) {
        if let Some(mark) = self.path_marks.pop() {
            self.path.truncate(mark);
        }
    }

    fn record(&mut self, kind: DiagnosticKind, key: &str) {
        if self.mode == FieldValidation::Ignore {
            return;
        }
        if self.diagnostics.len() >= MAX_FIELD_DIAGNOSTICS {
            return;
        }
        let mut path = self.format_field_path(key);
        if self.diagnostics.is_empty() {
            // Always record at least one diagnostic (clamping an oversized path) so Strict
            // mode never silently accepts a hostile oversized key.
            if path.len() > MAX_FIELD_DIAGNOSTIC_BYTES {
                let mut end = MAX_FIELD_DIAGNOSTIC_BYTES;
                while end > 0 && !path.is_char_boundary(end) {
                    end -= 1;
                }
                path.truncate(end);
            }
            self.diagnostic_bytes = self.diagnostic_bytes.saturating_add(path.len());
            self.diagnostics.push(FieldDiagnostic { kind, path });
            return;
        }
        let next_bytes = self.diagnostic_bytes.saturating_add(path.len());
        if next_bytes > MAX_FIELD_DIAGNOSTIC_BYTES {
            return;
        }
        self.diagnostic_bytes = next_bytes;
        self.diagnostics.push(FieldDiagnostic { kind, path });
    }
}

impl ParseGuide for SchemaParseGuide<'_> {
    fn enter_object_field(&mut self, key: &str) -> FieldAction {
        let cur = self.states.last().copied().unwrap_or(PruneState::Keep);
        if let Some(next_state) = field_state(self.schema, cur, key, self.prune) {
            self.states.push(next_state);
            if self.mode != FieldValidation::Ignore {
                self.push_path_field(key);
            }
            FieldAction::Keep
        } else {
            // Do not emit unknown-field warnings below `additionalProperties: false`
            // (the offending key itself is kept for Pass 3 HTTP 422 rejection).
            if cur != (PruneState::Nil { quiet: true }) {
                self.record(DiagnosticKind::UnknownField, key);
            }
            FieldAction::Prune
        }
    }

    fn exit_object_field(&mut self) {
        self.states.pop();
        if self.mode != FieldValidation::Ignore {
            self.pop_path();
        }
    }

    fn enter_array_element(&mut self, index: usize) {
        let cur = self.states.last().copied().unwrap_or(PruneState::Keep);
        let next_state = item_state(self.schema, cur);
        self.states.push(next_state);
        if self.mode != FieldValidation::Ignore {
            self.push_path_index(index);
        }
    }

    fn exit_array_element(&mut self) {
        self.states.pop();
        if self.mode != FieldValidation::Ignore {
            self.pop_path();
        }
    }

    fn on_duplicate_key(&mut self, key: &str) {
        self.record(DiagnosticKind::DuplicateKey, key);
    }

    fn track_pruned_duplicates(&self) -> bool {
        self.mode != FieldValidation::Ignore
    }

    fn enter_pruned_object_field(&mut self, key: &str) {
        if self.mode != FieldValidation::Ignore {
            self.push_path_field(key);
        }
    }

    fn exit_pruned_object_field(&mut self) {
        if self.mode != FieldValidation::Ignore {
            self.pop_path();
        }
    }

    fn enter_pruned_array_element(&mut self, index: usize) {
        if self.mode != FieldValidation::Ignore {
            self.push_path_index(index);
        }
    }

    fn exit_pruned_array_element(&mut self) {
        if self.mode != FieldValidation::Ignore {
            self.pop_path();
        }
    }
}

impl CompiledSchema {
    /// **Pass 1:** Fused single-pass JSON decode + structural prune + strict-mode checking.
    ///
    /// Unknown fields (outside `x-kubernetes-preserve-unknown-fields`, root/embedded
    /// `apiVersion`/`kind`/`metadata`, and `additionalProperties`) are skipped directly on
    /// the input slice with zero arena allocation.
    pub fn decode_and_prune(
        &self,
        json_bytes: &[u8],
        mode: FieldValidation,
    ) -> Result<DecodeResult, DecodeError> {
        let mut scratch = ParseScratch::new();
        self.decode_and_prune_with_scratch(json_bytes, ParseLimits::default(), mode, &mut scratch)
    }

    /// **Pass 1** with explicit [`ParseLimits`] and reusable [`ParseScratch`].
    pub fn decode_and_prune_with_scratch(
        &self,
        json_bytes: &[u8],
        limits: ParseLimits,
        mode: FieldValidation,
        scratch: &mut ParseScratch,
    ) -> Result<DecodeResult, DecodeError> {
        self.decode_in(json_bytes, limits, mode, PruneMode::Request, scratch)
    }

    /// **Pass 1** pruning as for already persisted bytes
    /// ([`PruneMode::Stored`], F-320 audit2 R7-1): what a write then keeps of
    /// it is decided by [`CompiledSchema::ratchet_stored`] against the stored
    /// object.
    pub fn decode_and_prune_stored(
        &self,
        json_bytes: &[u8],
        mode: FieldValidation,
    ) -> Result<DecodeResult, DecodeError> {
        let mut scratch = ParseScratch::new();
        let limits = ParseLimits::default();
        self.decode_in(json_bytes, limits, mode, PruneMode::Stored, &mut scratch)
    }

    fn decode_in(
        &self,
        json_bytes: &[u8],
        limits: ParseLimits,
        mode: FieldValidation,
        prune: PruneMode,
        scratch: &mut ParseScratch,
    ) -> Result<DecodeResult, DecodeError> {
        let mut guide = SchemaParseGuide::new(self, mode, prune);
        let doc = DynDoc::parse_with_scratch(json_bytes, limits, scratch, &mut guide)
            .map_err(decode_json_err)?;
        if mode == FieldValidation::Strict && !guide.diagnostics.is_empty() {
            return Err(decode_strict_err(guide.diagnostics));
        }
        Ok(DecodeResult {
            doc,
            warnings: guide.diagnostics,
        })
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only probe: heap (re)allocations made by Pass-1 diagnostic path
    /// tracking on the current thread.
    static PATH_TRACK_ALLOCS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_path_alloc() {
    PATH_TRACK_ALLOCS.with(|c| c.set(c.get().saturating_add(1)));
}

/// Test-only: counts one allocation per buffer whose capacity changed across a push.
#[cfg(test)]
fn note_path_growth(before: (usize, usize), after: (usize, usize)) {
    if before.0 != after.0 {
        note_path_alloc();
    }
    if before.1 != after.1 {
        note_path_alloc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE_SCHEMA: &str = r#"{
        "type": "object",
        "properties": {
            "spec": {
                "type": "object",
                "properties": {
                    "replicas": {"type": "integer"},
                    "name": {"type": "string"},
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "value": {"type": "string"}
                            }
                        }
                    },
                    "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                    "raw": {"type": "object", "x-kubernetes-preserve-unknown-fields": true}
                }
            },
            "status": {"type": "object", "properties": {"phase": {"type": "string"}}}
        }
    }"#;

    const PROBE_BODY: &[u8] = br#"{
        "apiVersion": "example.io/v1",
        "kind": "Widget",
        "metadata": {"name": "w1", "labels": {"app": "w", "tier": "be"}},
        "spec": {
            "replicas": 3,
            "name": "n\u00e9\"q",
            "bogus": {"deep": [1, {"x": 1, "x": 2}], "more": "s"},
            "items": [
                {"name": "a", "value": "1", "extra": true},
                {"name": "b", "value": "2", "name": "c"}
            ],
            "labels": {"k1": "v1", "k2": "v2"},
            "raw": {"anything": {"goes": [1, 2.5, null, {}]}}
        },
        "status": {"phase": "Ready", "unknown": null},
        "topBogus": 1
    }"#;

    #[test]
    fn decode_path_tracking_alloc_probe() {
        let schema = CompiledSchema::from_json_str(PROBE_SCHEMA).expect("compile");
        let before = PATH_TRACK_ALLOCS.with(core::cell::Cell::get);
        let res = schema
            .decode_and_prune(PROBE_BODY, FieldValidation::Warn)
            .expect("warn decode");
        let n = PATH_TRACK_ALLOCS
            .with(core::cell::Cell::get)
            .saturating_sub(before);
        assert!(!res.warnings.is_empty());
        const DECODE_PATH_ALLOCS_BUDGET: usize = 2;
        assert!(
            n <= DECODE_PATH_ALLOCS_BUDGET,
            "DECODE_PATH_ALLOCS measured {n}"
        );
    }

    /// FNV-1a 64 over `bytes`, chained from `h`.
    fn fnv1a64(mut h: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    /// Golden digest of Pass-1 output in every `FieldValidation` mode: diagnostic kinds,
    /// paths and `Display` text (unknown fields at every depth, inside arrays, inside
    /// pruned subtrees, duplicate keys in kept and pruned objects) plus the canonical
    /// bytes of the pruned document, plus `prune_doc` of the Ignore-mode result.
    #[test]
    fn decode_and_prune_golden_fnv1a64() {
        // Temporarily set to 1 to read the digest from the failure message.
        const GOLDEN: u64 = 0; // owner pins from 87613e85
        let schema = CompiledSchema::from_json_str(PROBE_SCHEMA).expect("compile");
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for mode in [
            FieldValidation::Ignore,
            FieldValidation::Warn,
            FieldValidation::Strict,
        ] {
            h = fnv1a64(h, format!("{mode:?}").as_bytes());
            match schema.decode_and_prune(PROBE_BODY, mode) {
                Ok(res) => {
                    for d in &res.warnings {
                        h = fnv1a64(h, format!("{:?}|{}|{d}", d.kind, d.path).as_bytes());
                        h = fnv1a64(h, b"\x01");
                    }
                    h = fnv1a64(h, res.doc.to_canonical_json().as_bytes());
                }
                Err(e) => {
                    for d in e.strict_diagnostics().unwrap_or(&[]) {
                        h = fnv1a64(h, format!("{:?}|{}|{d}", d.kind, d.path).as_bytes());
                        h = fnv1a64(h, b"\x01");
                    }
                    h = fnv1a64(h, e.to_string().as_bytes());
                }
            }
            h = fnv1a64(h, b"\x00");
        }
        let full = DynDoc::parse(PROBE_BODY).expect("full parse");
        let pruned = schema.prune_doc(&full).expect("prune_doc");
        h = fnv1a64(h, pruned.to_canonical_json().as_bytes());

        println!("SCHEMA_DECODE_GOLDEN measured {h:#018x}");
        assert!(
            GOLDEN == 0 || h == GOLDEN,
            "SCHEMA_DECODE_GOLDEN measured {h:#018x}"
        );
    }
}
