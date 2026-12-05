//! `fieldValidation` (`Ignore` / `Warn` / `Strict`) parity with
//! `k8s.io/apiserver/pkg/endpoints/handlers/patch.go`.
//!
//! Under `Warn` and `Strict` the apiserver first decodes the raw patch body
//! with `sigs.k8s.io/json.UnmarshalStrict` into the engine's Go shape
//! (`[]jsonPatchOp` for JSON patch, `map[string]interface{}` for merge and
//! strategic merge patch):
//!
//! * a *type* error there is fatal: **400** `error decoding patch: ...` (JSON
//!   and merge patch; strategic merge patch reports the bare decode error);
//! * *strict* errors (duplicate fields, and for JSON patch unknown operation
//!   members) are collected, the patch is applied, and only then are they
//!   surfaced: as warnings under `Warn`, as `422 Invalid`
//!   (`strict decoding error: ...`) under `Strict`. Apply failures win over
//!   strict errors.
//!
//! `Ignore` skips the strict decode entirely, so e.g. a top-level array merge
//! patch reaches `jsonpatch.MergePatch` (which replaces the document) and a
//! non-string JSON-patch `path` only fails at apply time (**422**).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use rk_dyndoc::{DynDoc, FieldAction, NodeId, ParseGuide, ParseLimits};

use crate::error::{PatchError, decode_error, strict_invalid};
use crate::gofmt::go_quote;

/// The `fieldValidation` query parameter of a PATCH request.
///
/// `kube-apiserver` defaults an absent / empty parameter to
/// [`FieldValidation::Warn`], which is also this type's [`Default`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FieldValidation {
    /// No strict decode: malformed shapes surface only when the patch is
    /// applied (and silently-dropped fields are never reported).
    Ignore,
    /// Strict decode; type errors are **400**, strict errors (duplicate /
    /// unknown fields) become [`crate::Patched::warnings`].
    #[default]
    Warn,
    /// Like [`FieldValidation::Warn`], but strict errors fail the request with
    /// **422** `Invalid` (`strict decoding error: ...`) after a successful apply.
    Strict,
}

impl FieldValidation {
    /// Parses the query value (`""` defaults to `Warn`); `None` for anything
    /// the apiserver rejects.
    #[must_use]
    pub fn from_query(v: &str) -> Option<Self> {
        match v {
            "" | "Warn" => Some(Self::Warn),
            "Ignore" => Some(Self::Ignore),
            "Strict" => Some(Self::Strict),
            _ => None,
        }
    }

    /// `true` for `Warn` / `Strict` (the strict decode runs).
    #[must_use]
    pub const fn is_checked(self) -> bool {
        !matches!(self, Self::Ignore)
    }
}

/// A successfully patched document plus the strict-decoding warnings the
/// apiserver would attach (`Warning:` headers) under [`FieldValidation::Warn`].
#[derive(Clone, Debug)]
pub struct Patched {
    /// The patched document.
    pub doc: DynDoc,
    /// Strict decoding errors rendered as warnings (empty unless `Warn`).
    pub warnings: Vec<String>,
}

/// Upper bound on retained strict-decoding diagnostics (`sigs.k8s.io/json`
/// `kubernetes_patch.go` `saveStrictError`: `len(d.savedStrictErrors) >= 100`
/// stops accumulating), across duplicate *and* unknown fields.
pub const MAX_STRICT_ERRORS: usize = 100;

/// Position of a strict diagnostic in the patch document: the arena
/// [`NodeId`] index of the value the offending key introduces (node ids are
/// allocated in document order), so duplicate- and unknown-field diagnostics
/// interleave exactly as `sigs.k8s.io/json` encounters them.
pub(crate) type DocPos = u64;

/// Strict-decoding diagnostics in document encounter order, deduplicated by
/// message (= error kind + field path, like upstream's `seenStrictErrors`)
/// and capped at [`MAX_STRICT_ERRORS`] so a body repeating one duplicate
/// member cannot amplify memory or warning headers.
///
/// Diagnostics may *arrive* out of document order (the parser reports
/// duplicates when an object closes, inner objects first; unknown JSON-patch
/// members are found after the parse), so the set retains the
/// [`MAX_STRICT_ERRORS`] distinct messages with the smallest first
/// [`DocPos`]: exactly upstream's "first 100 distinct errors in encounter
/// order". Once full, a candidate positioned after every retained one is
/// dropped in O(1) *before* its message is formatted.
#[derive(Debug, Default)]
pub(crate) struct StrictErrors {
    /// Retained messages by (position, arrival tie-break).
    kept: BTreeMap<(DocPos, u32), String>,
    /// Retained message -> its key in `kept`.
    by_msg: HashMap<String, (DocPos, u32)>,
    arrivals: u32,
    /// Messages formatted so far (regression guard for formatting work).
    #[cfg(test)]
    formatted: usize,
    /// A JSON-patch operation object repeated an `op` / `path` / `from`
    /// member: the parse collapsed the occurrences, so the type check must
    /// re-scan the raw body (see `json_patch`).
    pub(crate) dup_op_member: bool,
    /// Repeated unknown JSON-patch operation members: retained (last) value
    /// [`NodeId`] index -> the first occurrence's, the position upstream
    /// reports the unknown field at (see [`StrictErrors::member_pos`]).
    first_pos: HashMap<u32, u32>,
}

impl StrictErrors {
    /// `true` when a diagnostic at `pos` can never be retained: the cap is
    /// reached and `pos` lies after every retained diagnostic.
    pub(crate) fn would_drop(&self, pos: DocPos) -> bool {
        self.kept.len() >= MAX_STRICT_ERRORS
            && self
                .kept
                .last_key_value()
                .is_some_and(|(&(last, _), _)| pos > last)
    }

    /// Document position of an object member whose retained value is
    /// `value`: its *first* occurrence when the member was repeated.
    pub(crate) fn member_pos(&self, value: NodeId) -> DocPos {
        let i = value.index();
        DocPos::from(self.first_pos.get(&i).copied().unwrap_or(i))
    }

    /// Records `msg()` found at `pos`. The message is never formatted when the
    /// cap is reached and `pos` lies after every retained diagnostic; a
    /// message already retained keeps its earliest position.
    pub(crate) fn push_at(&mut self, pos: DocPos, msg: impl FnOnce() -> String) {
        if self.would_drop(pos) {
            return;
        }
        let key = (pos, self.arrivals);
        self.arrivals = self.arrivals.wrapping_add(1);
        let m = msg();
        #[cfg(test)]
        {
            self.formatted += 1;
        }
        if let Some(old) = self.by_msg.get_mut(&m) {
            if *old <= key {
                return;
            }
            let prev = core::mem::replace(old, key);
            self.kept.remove(&prev);
            self.kept.insert(key, m);
            return;
        }
        self.by_msg.insert(m.clone(), key);
        self.kept.insert(key, m);
        if self.kept.len() > MAX_STRICT_ERRORS {
            if let Some((_, evicted)) = self.kept.pop_last() {
                self.by_msg.remove(&evicted);
            }
        }
    }

    /// Retained diagnostics in document encounter order.
    pub(crate) fn into_vec(self) -> Vec<String> {
        self.kept.into_values().collect()
    }
}

/// Upper bound on interned [`PathTrie`] nodes. Reaching it resets the trie
/// (every cached frame id is dropped and re-interned on demand), so its memory
/// stays bounded independently of the document, while a reset costs no more
/// than the interning work that filled it.
pub(crate) const MAX_PATH_NODES: usize = 1 << 16;

/// One segment of a strict field path: an object key or an array position.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SegRef<'a> {
    Key(&'a str),
    Index(usize),
}

/// Owned [`SegRef`] stored in a [`PathTrie`] node.
#[derive(Debug)]
enum Seg {
    Key(Box<str>),
    Index(usize),
}

impl Seg {
    fn is(&self, s: SegRef<'_>) -> bool {
        match (self, s) {
            (Self::Key(a), SegRef::Key(b)) => &**a == b,
            (Self::Index(a), SegRef::Index(b)) => *a == b,
            _ => false,
        }
    }
}

/// Interned id of a strict field path (`PathNodeId`): equal ids mean equal
/// paths, whichever object of the document they were met in.
type PathNodeId = u32;

/// Parent id of top-level segments.
const TRIE_ROOT: PathNodeId = PathNodeId::MAX;

#[derive(Debug)]
struct TrieNode {
    parent: PathNodeId,
    seg: Seg,
    /// A duplicate of exactly this path was already reported.
    dup_seen: bool,
}

/// Path trie interning `(parent, segment) -> PathNodeId` on demand, so a
/// duplicate member under a path that was already reported (e.g. thousands
/// of sibling objects sharing one long parent path) is recognised in
/// O(|segments not yet interned|) — never by formatting the path again.
#[derive(Debug)]
struct PathTrie {
    /// Node cap ([`MAX_PATH_NODES`]; lowered by tests to exercise resets).
    cap: usize,
    nodes: Vec<TrieNode>,
    /// `(parent, segment hash) -> node`; the node's own segment is compared
    /// on lookup, and a (never expected) hash collision just disables the
    /// shortcut for that path (formatting + `by_msg` dedup stay correct).
    index: HashMap<(PathNodeId, u64), PathNodeId>,
    hasher: std::hash::RandomState,
}

impl Default for PathTrie {
    fn default() -> Self {
        Self {
            cap: MAX_PATH_NODES,
            nodes: Vec::new(),
            index: HashMap::new(),
            hasher: std::hash::RandomState::new(),
        }
    }
}

impl PathTrie {
    fn is_full(&self) -> bool {
        self.nodes.len() >= self.cap
    }

    fn clear(&mut self) {
        self.nodes.clear();
        self.index.clear();
    }

    fn intern(&mut self, parent: PathNodeId, seg: SegRef<'_>) -> Option<PathNodeId> {
        use std::hash::BuildHasher as _;
        let h = self.hasher.hash_one((parent, seg));
        if let Some(&id) = self.index.get(&(parent, h)) {
            let node = self.nodes.get(id as usize)?;
            return (node.parent == parent && node.seg.is(seg)).then_some(id);
        }
        if self.is_full() {
            return None;
        }
        let id = PathNodeId::try_from(self.nodes.len()).ok()?;
        self.nodes.push(TrieNode {
            parent,
            seg: match seg {
                SegRef::Key(k) => Seg::Key(k.into()),
                SegRef::Index(i) => Seg::Index(i),
            },
            dup_seen: false,
        });
        self.index.insert((parent, h), id);
        Some(id)
    }

    /// Marks `id` reported; `true` if it already was.
    fn test_and_set_seen(&mut self, id: PathNodeId) -> bool {
        self.nodes
            .get_mut(id as usize)
            .is_some_and(|n| core::mem::replace(&mut n.dup_seen, true))
    }
}

/// One level of the strict field stack.
struct Frame {
    /// `path.len()` before this level's segment was appended.
    mark: usize,
    /// `Some(i)` for array element `i`, `None` for an object field.
    index: Option<usize>,
    /// Lazily interned [`PathNodeId`] of the path up to this level. Interned
    /// frames always form a prefix of the stack.
    node: Option<PathNodeId>,
}

/// [`ParseGuide`] recording `duplicate field "a.b[1].c"` strict errors (the
/// `sigs.k8s.io/json` strict field stack: dotted object keys, `[i]` array
/// positions).
///
/// The rendered path is only materialised (`go_quote`d) for the first
/// duplicate of each distinct path: every report first resolves its path to
/// a [`PathNodeId`] through the lazily interned [`PathTrie`], so repeats —
/// within one object or across separate objects at the same path — are
/// dropped in O(|key| + |segments entered since the last report|).
struct DupGuide<'s> {
    path: String,
    frames: Vec<Frame>,
    trie: PathTrie,
    prefix: &'static str,
    out: &'s mut StrictErrors,
}

impl DupGuide<'_> {
    fn push_frame(&mut self, index: Option<usize>) {
        self.frames.push(Frame {
            mark: self.path.len(),
            index,
            node: None,
        });
    }

    fn pop_frame(&mut self) {
        if let Some(f) = self.frames.pop() {
            self.path.truncate(f.mark);
        }
    }

    /// Positioned directly in a top-level array element object (a JSON patch
    /// operation; only consulted by the JSON-patch engine).
    fn at_operation(&self) -> bool {
        self.frames.len() == 1 && self.frames.first().is_some_and(|f| f.index.is_some())
    }

    /// Interns the current path plus `key`; `None` when the trie cannot
    /// (hash collision, or deeper than [`MAX_PATH_NODES`]).
    fn dup_node(&mut self, key: &str) -> Option<PathNodeId> {
        for _ in 0..2 {
            if let Some(id) = self.try_dup_node(key) {
                return Some(id);
            }
            if !self.trie.is_full() {
                return None;
            }
            self.trie.clear();
            for f in &mut self.frames {
                f.node = None;
            }
        }
        None
    }

    fn try_dup_node(&mut self, key: &str) -> Option<PathNodeId> {
        let (frames, path, trie) = (&mut self.frames, &self.path, &mut self.trie);
        let mut start = frames.len();
        while start > 0 && frames.get(start - 1).is_some_and(|f| f.node.is_none()) {
            start -= 1;
        }
        let mut parent = match start.checked_sub(1) {
            None => TRIE_ROOT,
            Some(i) => frames.get(i)?.node?,
        };
        for i in start..frames.len() {
            let end = frames.get(i + 1).map_or(path.len(), |f| f.mark);
            let f = frames.get_mut(i)?;
            let seg = match f.index {
                Some(ix) => SegRef::Index(ix),
                // Skip the `.` separator appended to a non-empty path.
                None => SegRef::Key(path.get(f.mark + usize::from(f.mark > 0)..end)?),
            };
            parent = trie.intern(parent, seg)?;
            f.node = Some(parent);
        }
        trie.intern(parent, SegRef::Key(key))
    }

    fn report(&mut self, key: &str, pos: DocPos) {
        if self.at_operation() && matches!(key, "op" | "path" | "from") {
            self.out.dup_op_member = true;
        }
        // O(1): past the cap's last retained position nothing can be kept,
        // now or later (the retained maximum only decreases).
        if self.out.would_drop(pos) {
            return;
        }
        // Reports of one path arrive in increasing position (objects close
        // in document order, occurrences of a key in order), so a path seen
        // before can never beat its earlier message.
        if let Some(id) = self.dup_node(key) {
            if self.trie.test_and_set_seen(id) {
                return;
            }
        }
        let (path, prefix) = (&self.path, self.prefix);
        self.out.push_at(pos, || {
            let full = if path.is_empty() {
                go_quote(key)
            } else {
                go_quote(&format!("{path}.{key}"))
            };
            format!("{prefix}duplicate field {full}")
        });
    }
}

impl ParseGuide for DupGuide<'_> {
    fn enter_object_field(&mut self, key: &str) -> FieldAction {
        self.push_frame(None);
        if !self.path.is_empty() {
            self.path.push('.');
        }
        self.path.push_str(key);
        FieldAction::Keep
    }

    fn exit_object_field(&mut self) {
        self.pop_frame();
    }

    fn enter_array_element(&mut self, index: usize) {
        self.push_frame(Some(index));
        self.path.push('[');
        if write!(self.path, "{index}").is_err() {
            self.path.push('?');
        }
        self.path.push(']');
    }

    fn exit_array_element(&mut self) {
        self.pop_frame();
    }

    #[cold]
    fn on_duplicate_key(&mut self, key: &str) {
        // Only reached for pruned fields, which this guide never produces.
        self.report(key, DocPos::MAX);
    }

    #[cold]
    fn on_duplicate_key_at(&mut self, key: &str, value: NodeId) {
        self.report(key, DocPos::from(value.index()));
    }

    #[cold]
    fn on_duplicate_key_span(&mut self, key: &str, first: NodeId, kept: NodeId) {
        // A repeated JSON-patch operation member that is not a field of
        // `jsonPatchOp`: `sigs.k8s.io/json` reports it as unknown where it
        // *first* meets it, but the document only retains the last value.
        if self.at_operation()
            && !matches!(key, "op" | "path" | "from" | "value")
            && !self.out.would_drop(DocPos::from(first.index()))
        {
            self.out.first_pos.insert(kept.index(), first.index());
        }
    }
}

/// How an undecodable patch body is reported (oversized bodies are always 413).
#[derive(Clone, Copy, Debug)]
pub(crate) enum DecodeMsg {
    /// 400 carrying the parser detail verbatim.
    Detail,
    /// 400 with a fixed upstream message (`Invalid JSON Patch`).
    Fixed(&'static str),
    /// 400 `error decoding patch: <detail>` (the `Warn` / `Strict` pre-decode).
    ErrorDecodingPatch,
}

/// Decodes a patch body. Under `Warn` / `Strict` duplicate members are
/// recorded into `strict` (each prefixed with `prefix`, e.g. `"json patch "`).
pub(crate) fn parse(
    patch: &[u8],
    limits: ParseLimits,
    fv: FieldValidation,
    prefix: &'static str,
    msg: DecodeMsg,
    strict: &mut StrictErrors,
) -> Result<DynDoc, PatchError> {
    let res = if fv.is_checked() {
        let mut guide = DupGuide {
            path: String::new(),
            frames: Vec::new(),
            trie: PathTrie::default(),
            prefix,
            out: strict,
        };
        DynDoc::parse_with_guide(patch, limits, &mut guide)
    } else {
        DynDoc::parse_with_limits(patch, limits)
    };
    res.map_err(|e| body_error(&e, msg))
}

#[cold]
#[inline(never)]
fn body_error(e: &rk_dyndoc::Error, msg: DecodeMsg) -> PatchError {
    match msg {
        DecodeMsg::Detail => decode_error(e, ""),
        DecodeMsg::Fixed(m) => decode_error(e, m),
        DecodeMsg::ErrorDecodingPatch => match e.kind() {
            rk_dyndoc::ErrorKind::ByteLimitExceeded | rk_dyndoc::ErrorKind::NodeLimitExceeded => {
                decode_error(e, "")
            }
            _ => crate::error::bad_request(format!("error decoding patch: {e}")),
        },
    }
}

/// Applies the `fieldValidation` policy to the strict errors of a patch
/// whose application already succeeded.
pub(crate) fn conclude(
    doc: DynDoc,
    strict: StrictErrors,
    fv: FieldValidation,
) -> Result<Patched, PatchError> {
    let strict = strict.into_vec();
    match fv {
        FieldValidation::Ignore => Ok(Patched {
            doc,
            warnings: Vec::new(),
        }),
        FieldValidation::Warn => Ok(Patched {
            doc,
            warnings: strict,
        }),
        FieldValidation::Strict if strict.is_empty() => Ok(Patched {
            doc,
            warnings: Vec::new(),
        }),
        FieldValidation::Strict => Err(strict_invalid(format!(
            "strict decoding error: {}",
            strict.join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn decode(body: &str) -> StrictErrors {
        let mut strict = StrictErrors::default();
        parse(
            body.as_bytes(),
            ParseLimits::default(),
            FieldValidation::Warn,
            "",
            DecodeMsg::Detail,
            &mut strict,
        )
        .unwrap();
        strict
    }

    /// [`decode`] with a [`PathTrie`] capped at `cap` nodes; also returns
    /// the trie's final node count.
    fn decode_capped(body: &str, cap: usize) -> (StrictErrors, usize) {
        let mut strict = StrictErrors::default();
        let mut guide = DupGuide {
            path: String::new(),
            frames: Vec::new(),
            trie: PathTrie {
                cap,
                ..PathTrie::default()
            },
            prefix: "",
            out: &mut strict,
        };
        DynDoc::parse_with_guide(body.as_bytes(), ParseLimits::default(), &mut guide).unwrap();
        let nodes = guide.trie.nodes.len();
        (strict, nodes)
    }

    /// `{"<long>":{"a":{"x":1,"x":1},"a":{"x":1,"x":1},...}}`: `n` separate
    /// sibling objects under one long parent path, each repeating `x`.
    fn sibling_dups(n: usize, key_len: usize) -> (String, String) {
        let long = "k".repeat(key_len);
        let mut body = format!(r#"{{"{long}":{{"#);
        for i in 0..n {
            if i > 0 {
                body.push(',');
            }
            body.push_str(r#""a":{"x":1,"x":2}"#);
        }
        body.push_str("}}");
        (body, long)
    }

    #[test]
    fn same_path_in_separate_objects_is_formatted_once() {
        let (body, long) = sibling_dups(5_000, 4_096);
        let strict = decode(&body);
        // `<long>.a.x` once (first `a` object) and `<long>.a` once (the
        // outer object's 4 999 repeats), not once per sibling object.
        assert_eq!(strict.formatted, 2);
        assert_eq!(
            strict.into_vec(),
            [
                format!(r#"duplicate field "{long}.a.x""#),
                format!(r#"duplicate field "{long}.a""#),
            ]
        );
        // Array siblings are distinct paths and stay distinct diagnostics;
        // repeats inside an element, and the same `l[0].x` path met again in
        // the repeated `l` array, are skipped unformatted.
        let strict = decode(r#"{"l":[{"x":1,"x":2,"x":3},{"x":1,"x":2}],"l":[{"x":1,"x":1}]}"#);
        assert_eq!(strict.formatted, 3);
        assert_eq!(
            strict.into_vec(),
            [
                r#"duplicate field "l[0].x""#,
                r#"duplicate field "l[1].x""#,
                r#"duplicate field "l""#,
            ]
        );
    }

    #[test]
    fn path_trie_stays_bounded_and_resets_transparently() {
        // Distinct duplicate paths (`[i].x`) plus repeated sibling paths.
        let mut body = String::from("[");
        for i in 0..40 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(r#"{"o":{"x":1,"x":1},"o":{"x":1,"x":1},"o":{"x":1,"x":1}}"#);
        }
        body.push(']');
        let (want, full) = decode_capped(&body, MAX_PATH_NODES);
        let want = want.into_vec();
        assert_eq!(want.len(), 80);
        assert!(full <= 4 * 40, "{full}");
        for cap in [1, 2, 3, 5, 16] {
            let (got, nodes) = decode_capped(&body, cap);
            assert!(nodes <= cap, "cap {cap}: {nodes}");
            assert_eq!(got.into_vec(), want, "cap {cap}");
        }
    }

    #[test]
    fn repeated_key_in_one_object_is_formatted_once() {
        let mut body = String::from(r#"{"a":{"b":{"#);
        for i in 0..10_000 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(r#""x":1,"y":2"#);
        }
        body.push_str("}}}");
        let strict = decode(&body);
        // One format per distinct duplicated key, not per repetition.
        assert_eq!(strict.formatted, 2);
        assert_eq!(
            strict.into_vec(),
            [r#"duplicate field "a.b.x""#, r#"duplicate field "a.b.y""#]
        );
        // The same key duplicated in *different* objects is still reported
        // per object (distinct paths).
        let strict = decode(r#"[{"x":1,"x":2,"x":3},{"x":1,"x":2}]"#);
        assert_eq!(strict.formatted, 2);
        assert_eq!(
            strict.into_vec(),
            [r#"duplicate field "[0].x""#, r#"duplicate field "[1].x""#]
        );
    }

    #[test]
    fn cap_keeps_the_earliest_positions_and_skips_later_ones_unformatted() {
        let mut s = StrictErrors::default();
        // Arrive in reverse document order.
        for pos in (0..150u64).rev() {
            s.push_at(pos, || format!("m{pos}"));
        }
        assert_eq!(s.formatted, 150);
        // Full with positions 0..100: anything later is dropped unformatted.
        s.push_at(100, || "late".to_owned());
        s.push_at(u64::MAX, || "late".to_owned());
        assert_eq!(s.formatted, 150);
        // A repeated message keeps its earliest position (ties keep arrival
        // order).
        s.push_at(5, || "m99".to_owned());
        let v = s.into_vec();
        assert_eq!(v.len(), MAX_STRICT_ERRORS);
        assert_eq!(v.first().map(String::as_str), Some("m0"));
        assert_eq!(v.get(5).map(String::as_str), Some("m5"));
        assert_eq!(v.get(6).map(String::as_str), Some("m99"));
        assert!(!v.iter().any(|m| m == "late"));
        assert_eq!(v.last().map(String::as_str), Some("m98"));
        let mut u = v.clone();
        u.sort();
        u.dedup();
        assert_eq!(u.len(), v.len());
    }
}
