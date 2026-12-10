//! JSON Patch (`application/json-patch+json`) with the semantics of
//! `gopkg.in/evanphx/json-patch.v4`, applied atomically over a copy-on-write
//! overlay.
//!
//! Status mapping follows `k8s.io/apiserver` `jsonPatcher.applyJSPatch`
//! (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/patch.go:400-427`
//! at v1.37.3):
//!
//! * body that is not a JSON array of objects (`DecodePatch`) -> **400**;
//! * more than [`PatchLimits::max_ops`] operations -> **413**;
//! * any apply failure (unknown or missing `op`, missing `path` / `from`,
//!   absent target, out-of-range or malformed index, failed `test`,
//!   accumulated `copy` size above
//!   [`PatchLimits::max_copy_bytes`], result deeper than
//!   [`PatchLimits::max_depth`]) -> generic **422**.
//!
//! Under [`FieldValidation::Warn`] (the apiserver default) and
//! [`FieldValidation::Strict`] the body is first strictly decoded as
//! `[]jsonPatchOp` (see [`crate::validation`]): a non-array body, a non-object
//! element or a non-string `op` / `path` / `from` is **400**
//! `error decoding patch: ...`, and unknown / duplicate operation members are
//! strict errors (`json patch unknown field "x"`). Under
//! [`FieldValidation::Ignore`] those shapes only fail at apply time (**422**).
//!
//! Pointer, index and value rules follow `gopkg.in/evanphx/json-patch.v4`
//! v4.13.0 (`vendor/gopkg.in/evanphx/json-patch.v4/patch.go` at Kubernetes
//! v1.37.3), not strict RFC 6902, because real clients depend on its quirks:
//!
//! * pointers (`findObject`, `patch.go:342-381`): the text is split on `/`
//!   and the first segment is dropped whatever it is, so `"x/data"` means
//!   `/data` and a pointer without any `/` (`"data"`) addresses nothing;
//!   tokens are unescaped by one left-to-right `strings.Replacer` pass (`~1`
//!   -> `/`, `~0` -> `~`, so `~01` -> `~1`) and any other `~` is literal
//!   (`decodePatchKey`, `patch.go:842-850`);
//! * an intermediate token must reach an object or array: `null`, a scalar,
//!   an absent member or a bad index is "doc is missing path";
//! * array indexes are `strconv.Atoi` with negative indexes counted from the
//!   end (see [`crate::ov::parse_index`]); `-` only appends on `add`;
//! * `partialDoc.get` never fails (`patch.go:393-395`), so `replace` of an
//!   absent object member adds it, `copy` from an absent member writes
//!   `null`, and `test` of an absent member against `null` passes;
//! * a missing `value` (`Operation.value`, `patch.go:299-305`) is a nil node
//!   that encodes as `null` for `add` / `replace`; `test` treats a missing
//!   or `null` value and a missing or `null` target alike (`patch.go:653-703`);
//! * `move` removes `from` before resolving `path` (`patch.go:612-651`), so
//!   moving into its own child fails because the destination is gone;
//! * `test` equality (`lazyNode.equal`, `patch.go:182-247`) is structural
//!   for objects and arrays and compares scalars by their compact JSON
//!   bytes: the original object's bytes come from Go's encoder (an integral
//!   `float64` below `1e21` is written without fraction or exponent) and the
//!   patch's are the client's literal, so `1` tests equal to a stored `1`
//!   but `1.0` does not. Strings compare decoded, which matches clients
//!   that escape like Go's encoder (`kubectl`, client-go); v4 alone also
//!   fails a `test` whose literal spells `&`, `<` or `>` unescaped.
//!
//! Matching `evanphx/json-patch.v4`, the empty root pointer `""` is rejected
//! (422) by `add`, `remove`, `move`, and `copy` (`findObject` requires a
//! leading `'/'`), accepted by `replace` only for object or array values
//! (`patch.go:570-591`), and accepted by `test` (`patch.go:659-676`). Where
//! v4 panics for a `replace` or `test` of `""` without `value` (the
//! connection aborts upstream), this returns 422.

use std::borrow::Cow;
use std::sync::LazyLock;

use rk_dyndoc::{DynDoc, DynNode, ValueKind, ValueRef};

use crate::PatchLimits;
use crate::error::{PatchError, PatchErrorKind, bad_request, err_cold, invalid};
use crate::gofmt::{go_quote, json_kind};
use crate::ov::{Key, Ov, View, finish, map_position, parse_index};
use crate::validation::{DecodeMsg, FieldValidation, Patched, StrictErrors, conclude, parse};

/// JSON-patch operation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Add,
    Remove,
    Replace,
    Move,
    Copy,
    Test,
}

/// One decoded operation (fields are validated lazily, like v4).
struct Op<'a> {
    op: Option<&'a str>,
    path: Option<&'a str>,
    from: Option<&'a str>,
    value: Option<ValueRef<'a>>,
}

/// Mutable application state.
struct State<'l> {
    limits: &'l PatchLimits,
    copied: usize,
    scratch: Vec<u8>,
}

/// Prefix of JSON-patch strict errors (`fmt.Errorf("json patch %v", e)`).
const STRICT_PREFIX: &str = "json patch ";

/// Parses `patch` and applies it to `original` under the apiserver default
/// [`FieldValidation::Warn`] (strict-decoding warnings are dropped).
pub fn apply(original: &DynDoc, patch: &[u8], limits: &PatchLimits) -> Result<DynDoc, PatchError> {
    apply_with_validation(original, patch, FieldValidation::default(), limits).map(|p| p.doc)
}

/// Parses `patch` and applies it to `original` under `fv`.
pub fn apply_with_validation(
    original: &DynDoc,
    patch: &[u8],
    fv: FieldValidation,
    limits: &PatchLimits,
) -> Result<Patched, PatchError> {
    let mut strict = StrictErrors::default();
    let msg = if fv.is_checked() {
        DecodeMsg::ErrorDecodingPatch
    } else {
        DecodeMsg::Detail
    };
    let doc = parse(patch, limits.parse, fv, STRICT_PREFIX, msg, &mut strict)?;
    if strict.dup_op_member {
        // The parse kept only one occurrence of a repeated `op` / `path` /
        // `from`; `encoding/json` type-checks *every* occurrence, so a
        // shadowed `"path":123` is still a fatal 400 under Warn and Strict.
        if let Some(e) = raw_type_error(patch) {
            return Err(bad_request(format!("error decoding patch: {e}")));
        }
    }
    run(original, &doc, fv, limits, strict)
}

/// Applies an already-parsed JSON patch document to `original` under
/// [`FieldValidation::Warn`].
pub fn apply_doc(
    original: &DynDoc,
    patch: &DynDoc,
    limits: &PatchLimits,
) -> Result<DynDoc, PatchError> {
    apply_doc_with_validation(original, patch, FieldValidation::default(), limits).map(|p| p.doc)
}

/// Applies an already-parsed JSON patch document under `fv`. Duplicate
/// members were already collapsed by the parse, so only unknown-member strict
/// errors are reported.
pub fn apply_doc_with_validation(
    original: &DynDoc,
    patch: &DynDoc,
    fv: FieldValidation,
    limits: &PatchLimits,
) -> Result<Patched, PatchError> {
    run(original, patch, fv, limits, StrictErrors::default())
}

fn run(
    original: &DynDoc,
    patch: &DynDoc,
    fv: FieldValidation,
    limits: &PatchLimits,
    mut strict: StrictErrors,
) -> Result<Patched, PatchError> {
    if fv.is_checked() {
        strict_decode(patch.root_ref(), &mut strict)?;
    }
    let ops = decode(patch.root_ref(), limits)?;
    let mut root = Ov::Ref(original.root_ref());
    let mut st = State {
        limits,
        copied: 0,
        scratch: Vec::new(),
    };
    for op in &ops {
        apply_op(&mut root, op, &mut st)?;
    }
    // Bound the result as a whole (bounded recursion), not just the values an
    // operation wrote: untouched (or `[]` / `null` patch) parts of a
    // pre-parsed original may already be nested beyond `max_depth`, and
    // `finish` must never hand such a document on.
    check_depth(&[], &root, limits)?;
    conclude(finish(&root)?, strict, fv)
}

/// `kjson.UnmarshalStrict(patch, &[]jsonPatchOp{})`: type errors are a 400
/// (the first one in document order, like `encoding/json`); unknown members
/// are strict errors (`json patch unknown field "[1].x"`, with the operation's
/// array index like the `sigs.k8s.io/json` strict field stack).
fn strict_decode(root: ValueRef<'_>, strict: &mut StrictErrors) -> Result<(), PatchError> {
    match root.kind() {
        ValueKind::Array | ValueKind::Null => {}
        k => {
            return Err(bad_request(format!(
                "error decoding patch: json: cannot unmarshal {} into Go value of type []handlers.jsonPatchOp",
                json_kind(k)
            )));
        }
    }
    let mut first: Option<String> = None;
    for (i, o) in root.array_iter().enumerate() {
        match o.kind() {
            ValueKind::Object => {
                for (k, v) in o.object_entries() {
                    match k {
                        "op" | "path" | "from" => {
                            if !matches!(v.kind(), ValueKind::String | ValueKind::Null) {
                                first.get_or_insert_with(|| {
                                    format!(
                                        "json: cannot unmarshal {} into Go struct field jsonPatchOp.{k} of type string",
                                        json_kind(v.kind())
                                    )
                                });
                            }
                        }
                        "value" => {}
                        // Positioned at the member's (first occurrence's)
                        // value, like the duplicates the parse recorded, so
                        // both kinds merge in document encounter order before
                        // the 100-diagnostic cap.
                        _ => strict.push_at(strict.member_pos(v.node_id()), || {
                            format!(
                                "{STRICT_PREFIX}unknown field {}",
                                go_quote(&format!("[{i}].{k}"))
                            )
                        }),
                    }
                }
            }
            ValueKind::Null => {}
            k => {
                first.get_or_insert_with(|| {
                    format!(
                        "json: cannot unmarshal {} into Go value of type handlers.jsonPatchOp",
                        json_kind(k)
                    )
                });
            }
        }
    }
    match first {
        Some(e) => Err(bad_request(format!("error decoding patch: {e}"))),
        None => Ok(()),
    }
}

fn decode<'a>(root: ValueRef<'a>, limits: &PatchLimits) -> Result<Vec<Op<'a>>, PatchError> {
    match root.kind() {
        ValueKind::Array => {}
        ValueKind::Null => return Ok(Vec::new()),
        k => {
            return Err(bad_request(format!(
                "json: cannot unmarshal {} into Go value of type jsonpatch.Patch",
                json_kind(k)
            )));
        }
    }
    if root.len() > limits.max_ops {
        return Err(err_cold(
            PatchErrorKind::RequestEntityTooLarge,
            format!(
                "The allowed maximum operations in a JSON patch is {}, got {}",
                limits.max_ops,
                root.len()
            ),
        ));
    }
    root.array_iter()
        .map(|o| match o.kind() {
            ValueKind::Object | ValueKind::Null => Ok(Op {
                op: o.field("op").and_then(ValueRef::as_str),
                path: o.field("path").and_then(ValueRef::as_str),
                from: o.field("from").and_then(ValueRef::as_str),
                value: o.field("value"),
            }),
            k => Err(bad_request(format!(
                "json: cannot unmarshal {} into Go value of type jsonpatch.Operation",
                json_kind(k)
            ))),
        })
        .collect()
}

fn op_kind(op: Option<&str>) -> Result<OpKind, PatchError> {
    Ok(match op {
        Some("add") => OpKind::Add,
        Some("remove") => OpKind::Remove,
        Some("replace") => OpKind::Replace,
        Some("move") => OpKind::Move,
        Some("copy") => OpKind::Copy,
        Some("test") => OpKind::Test,
        other => {
            return Err(invalid(format!(
                "Unexpected kind: {}",
                other.unwrap_or("unknown")
            )));
        }
    })
}

/// JSON pointer -> unescaped reference tokens, as v4 `findObject`
/// (`patch.go:342-381`) splits it: `""` is the whole document (each
/// operation decides what that means), a pointer without any `/` addresses
/// nothing, and otherwise the first segment is dropped whatever it holds
/// (`"x/a"` is `/a`).
fn parse_pointer(p: &str) -> Result<Vec<Key<'_>>, PatchError> {
    if p.is_empty() {
        return Ok(Vec::new());
    }
    let mut segments = p.split('/');
    segments.next();
    let toks: Vec<Key<'_>> = segments.map(unescape).collect();
    if toks.is_empty() {
        return Err(invalid(format!("doc is missing path: {p:?}")));
    }
    Ok(toks)
}

/// `decodePatchKey` (`patch.go:842-850`): one left-to-right
/// `strings.NewReplacer("~1", "/", "~0", "~")` pass (`~01` -> `~1`); any
/// other `~` (`~2`, a trailing `~`) stays literal.
fn unescape(tok: &str) -> Key<'_> {
    if !tok.contains('~') {
        return Cow::Borrowed(tok);
    }
    let mut out = String::with_capacity(tok.len());
    let mut chars = tok.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('~', Some('1')) => {
                out.push('/');
                chars.next();
            }
            ('~', Some('0')) => {
                out.push('~');
                chars.next();
            }
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// JSON `null`: v4 stores a nil `*lazyNode` for an `add` / `replace` without
/// `value` (`Operation.value`, `patch.go:299-305`) and for a `copy` of an
/// absent object member (`deepCopy(nil)`, `patch.go:84-96`); it encodes as
/// `null`.
fn null_ov<'a>() -> Ov<'a> {
    static NULL: LazyLock<DynDoc> = LazyLock::new(DynDoc::null);
    Ov::Ref(NULL.root_ref())
}

fn required<'a>(field: Option<&'a str>, name: &str, kind: OpKind) -> Result<&'a str, PatchError> {
    field.ok_or_else(|| invalid(format!("{kind:?} operation missing {name:?}")))
}

fn apply_op<'a>(root: &mut Ov<'a>, op: &Op<'a>, st: &mut State<'_>) -> Result<(), PatchError> {
    let kind = op_kind(op.op)?;
    let path = parse_pointer(required(op.path, "path", kind)?)?;
    let value = || op.value.map_or_else(null_ov, Ov::Ref);
    match kind {
        OpKind::Add => {
            let v = value();
            check_depth(&path, &v, st.limits)?;
            add(root, &path, v)
        }
        OpKind::Remove => remove(root, &path).map(drop),
        OpKind::Replace => {
            let v = value();
            check_depth(&path, &v, st.limits)?;
            replace(root, &path, v)
        }
        OpKind::Test => test(root, &path, op.value),
        OpKind::Move => {
            let from = parse_pointer(required(op.from, "from", kind)?)?;
            move_op(root, &from, &path, st.limits)
        }
        OpKind::Copy => {
            let from = parse_pointer(required(op.from, "from", kind)?)?;
            copy_op(root, &from, &path, st)
        }
    }
}

fn check_depth(path: &[Key<'_>], v: &Ov<'_>, limits: &PatchLimits) -> Result<(), PatchError> {
    let budget = limits.max_depth.saturating_sub(path.len());
    match crate::ov::depth_within(v, budget) {
        Some(_) => Ok(()),
        None => Err(depth_error(limits)),
    }
}

#[cold]
#[inline(never)]
fn depth_error(limits: &PatchLimits) -> PatchError {
    invalid(format!(
        "patched document would exceed the maximum nesting depth {}",
        limits.max_depth
    ))
}

fn missing(path: &[Key<'_>]) -> PatchError {
    if path.is_empty() {
        invalid("doc is missing path: \"\"")
    } else {
        invalid(format!("doc is missing path: \"/{}\"", path.join("/")))
    }
}

/// Walks to the container addressed by `toks`, expanding along the way.
fn container_mut<'s, 'a>(
    root: &'s mut Ov<'a>,
    toks: &[Key<'a>],
) -> Result<&'s mut Ov<'a>, PatchError> {
    let mut cur = root;
    for (i, t) in toks.iter().enumerate() {
        cur.expand();
        cur = child_mut(cur, t).ok_or_else(|| missing(toks.get(..=i).unwrap_or(toks)))?;
    }
    cur.expand();
    Ok(cur)
}

/// Expanded child `tok` of `cur` (consumes the borrow, returns a reborrow).
fn child_mut<'s, 'a>(cur: &'s mut Ov<'a>, tok: &str) -> Option<&'s mut Ov<'a>> {
    match cur {
        Ov::Obj(m) => m.iter_mut().find(|(k, _)| k == tok).map(|(_, v)| v),
        Ov::Arr(a) => {
            let len = a.len();
            parse_index(tok, len, false).and_then(|idx| a.get_mut(idx))
        }
        Ov::Ref(_) | Ov::Pruned(_) => None,
    }
}

fn add<'a>(root: &mut Ov<'a>, path: &[Key<'a>], v: Ov<'a>) -> Result<(), PatchError> {
    let Some((last, parent)) = path.split_last() else {
        return Err(invalid(
            "add operation does not apply: doc is missing path: \"\"",
        ));
    };
    match container_mut(root, parent)? {
        Ov::Obj(m) => match map_position(m, last) {
            Some(i) => {
                if let Some(slot) = m.get_mut(i) {
                    slot.1 = v;
                }
            }
            None => m.push((last.clone(), v)),
        },
        Ov::Arr(a) => {
            let idx = parse_index(last, a.len(), true).ok_or_else(|| {
                invalid(format!(
                    "add operation index {last:?} out of bounds (len {})",
                    a.len()
                ))
            })?;
            a.insert(idx, v);
        }
        Ov::Ref(_) | Ov::Pruned(_) => return Err(missing(path)),
    }
    Ok(())
}

fn remove<'a>(root: &mut Ov<'a>, path: &[Key<'a>]) -> Result<Ov<'a>, PatchError> {
    let Some((last, parent)) = path.split_last() else {
        return Err(invalid(
            "remove operation does not apply: cannot remove the whole document",
        ));
    };
    match container_mut(root, parent)? {
        Ov::Obj(m) => map_position(m, last)
            .map(|i| m.swap_remove(i).1)
            .ok_or_else(|| missing(path)),
        Ov::Arr(a) => {
            let idx = parse_index(last, a.len(), false).ok_or_else(|| missing(path))?;
            Ok(a.remove(idx))
        }
        Ov::Ref(_) | Ov::Pruned(_) => Err(missing(path)),
    }
}

fn replace<'a>(root: &mut Ov<'a>, path: &[Key<'a>], v: Ov<'a>) -> Result<(), PatchError> {
    let Some((last, parent)) = path.split_last() else {
        if !matches!(v.kind(), ValueKind::Object | ValueKind::Array) {
            return Err(invalid("replace operation value must be object or array"));
        }
        *root = v;
        return Ok(());
    };
    let slot = match container_mut(root, parent)? {
        // `partialDoc.get` never fails, so v4 `replace` of an absent member
        // adds it (`patch.go:595-603`).
        Ov::Obj(m) => match map_position(m, last) {
            Some(i) => m.get_mut(i).map(|(_, s)| s),
            None => {
                m.push((last.clone(), v));
                return Ok(());
            }
        },
        Ov::Arr(a) => {
            let len = a.len();
            parse_index(last, len, false).and_then(|i| a.get_mut(i))
        }
        Ov::Ref(_) | Ov::Pruned(_) => None,
    };
    *slot.ok_or_else(|| missing(path))? = v;
    Ok(())
}

fn get<'s, 'a>(root: &'s Ov<'a>, toks: &[Key<'_>]) -> Option<View<'s, 'a>> {
    toks.iter().try_fold(View::Ov(root), |cur, t| cur.child(t))
}

/// v4 `findObject` + `container.get` for a read (`test`, `copy` source):
/// the parent must be an object or array, an absent object member is
/// `Ok(None)` (`partialDoc.get`), and a bad array index is an error
/// (`partialArray.get`). `""` is the whole document.
fn lookup<'s, 'a>(root: &'s Ov<'a>, path: &[Key<'_>]) -> Result<Option<View<'s, 'a>>, PatchError> {
    let Some((last, parent)) = path.split_last() else {
        return Ok(Some(View::Ov(root)));
    };
    let container = get(root, parent).ok_or_else(|| missing(path))?;
    match container.kind() {
        ValueKind::Object => Ok(container.field(last)),
        ValueKind::Array => container.child(last).map(Some).ok_or_else(|| {
            invalid(format!(
                "error for path: '/{}': Unable to access invalid index: {last}",
                path.join("/")
            ))
        }),
        _ => Err(missing(path)),
    }
}

fn test<'a>(
    root: &Ov<'a>,
    path: &[Key<'a>],
    value: Option<ValueRef<'a>>,
) -> Result<(), PatchError> {
    // v4 decodes a JSON `null` member or element into a nil `*lazyNode`,
    // exactly like an absent one, and an absent or `null` `value` is a nil
    // node or raw: `val == nil` passes only against those (`patch.go:684-692`).
    let target = lookup(root, path)?.filter(|t| t.kind() != ValueKind::Null);
    let value = value.filter(|v| !v.is_null());
    match (target, value) {
        (None, None) => Ok(()),
        (Some(t), Some(v)) if view_eq(t, v) => Ok(()),
        _ => Err(invalid(format!("testing value /{} failed", path.join("/")))),
    }
}

/// `lazyNode.equal` (`patch.go:182-247`) between an overlay view (`a`, the
/// document) and a patch value (`b`): objects ignore member order, arrays
/// compare element-wise and scalars as [`scalar_eq`].
fn view_eq(a: View<'_, '_>, b: ValueRef<'_>) -> bool {
    match a {
        View::Val(v, pruned) => val_eq(v, pruned, b),
        View::Ov(Ov::Ref(v)) => val_eq(*v, false, b),
        View::Ov(Ov::Pruned(v)) => val_eq(*v, true, b),
        View::Ov(Ov::Arr(items)) => {
            b.kind() == ValueKind::Array
                && b.len() == items.len()
                && items
                    .iter()
                    .zip(b.array_iter())
                    .all(|(x, y)| view_eq(View::Ov(x), y))
        }
        View::Ov(Ov::Obj(m)) => {
            b.kind() == ValueKind::Object
                && b.len() == m.len()
                && m.iter()
                    .all(|(k, x)| b.field(k).is_some_and(|y| view_eq(View::Ov(x), y)))
        }
    }
}

/// [`view_eq`] over two arena subtrees, iteratively (the walk only descends
/// while both sides match, but a pre-parsed patch may be arbitrarily deep).
fn val_eq(a: ValueRef<'_>, pruned: bool, b: ValueRef<'_>) -> bool {
    let mut stack = vec![(a, b)];
    while let Some((a, b)) = stack.pop() {
        match (a.kind(), b.kind()) {
            (ValueKind::Object, ValueKind::Object) => {
                let live = |c: &ValueRef<'_>| !(pruned && c.is_null());
                if a.object_entries().filter(|(_, c)| live(c)).count() != b.len() {
                    return false;
                }
                let all = a
                    .object_entries()
                    .filter(|(_, c)| live(c))
                    .try_for_each(|(k, c)| {
                        let y = b.field(k)?;
                        stack.push((c, y));
                        Some(())
                    });
                if all.is_none() {
                    return false;
                }
            }
            (ValueKind::Array, ValueKind::Array) => {
                if a.len() != b.len() {
                    return false;
                }
                stack.extend(a.array_iter().zip(b.array_iter()));
            }
            _ => {
                if !scalar_eq(a, b) {
                    return false;
                }
            }
        }
    }
    true
}

/// v4 compares scalars by their compact JSON bytes (`lazyNode.compact`).
/// A document scalar that an earlier operation copied in from the patch
/// still carries the client's literal, so it compares like for like; one
/// from the original object was written by Go's `encoding/json`, which
/// spells an integral `float64` below `1e21` as a bare integer, so it equals
/// an integer literal of the same value and never a literal with a fraction
/// or exponent (`1` vs `1.0`). Strings compare decoded (see the module docs).
fn scalar_eq(a: ValueRef<'_>, b: ValueRef<'_>) -> bool {
    let literal = std::ptr::eq(a.doc(), b.doc());
    match (a.raw(), b.raw()) {
        (DynNode::Null, DynNode::Null) => true,
        (DynNode::Bool(x), DynNode::Bool(y)) => x == y,
        (DynNode::String(_), DynNode::String(_)) => a.as_str() == b.as_str(),
        (DynNode::Int(x), DynNode::Int(y)) => x == y,
        (DynNode::Uint(x), DynNode::Uint(y)) => x == y,
        (DynNode::Float(x), DynNode::Float(y)) => {
            x.total_cmp(&y).is_eq() && (literal || !go_integral(x))
        }
        (DynNode::Float(x), DynNode::Int(y)) if !literal => {
            go_integral(x) && float_is_int(x, i128::from(y))
        }
        (DynNode::Float(x), DynNode::Uint(y)) if !literal => {
            go_integral(x) && float_is_int(x, i128::from(y))
        }
        _ => false,
    }
}

/// Go's `encoding/json` writes `x` without fraction or exponent: integral
/// and `|x| < 1e21` (`floatEncoder` switches to `'e'` format at `1e21`).
fn go_integral(x: f64) -> bool {
    x.trunc().total_cmp(&x).is_eq() && x.abs() < 1e21
}

/// Exact `x == y` for an integral `|x| < 1e21` (fits `i128` exactly).
#[allow(clippy::cast_possible_truncation)]
fn float_is_int(x: f64, y: i128) -> bool {
    x as i128 == y
}

fn move_op<'a>(
    root: &mut Ov<'a>,
    from: &[Key<'a>],
    path: &[Key<'a>],
    limits: &PatchLimits,
) -> Result<(), PatchError> {
    if from.is_empty() {
        return Err(invalid(
            "move operation does not apply: doc is missing from path: \"\"",
        ));
    }
    if path.is_empty() {
        return Err(invalid(
            "move operation does not apply: doc is missing destination path: \"\"",
        ));
    }
    if from == path {
        return get(root, from).map(drop).ok_or_else(|| missing(from));
    }
    // v4 removes `from` before it resolves `path` (`patch.go:612-651`), so a
    // move into its own child fails on the vanished destination.
    let v = remove(root, from)?;
    check_depth(path, &v, limits)?;
    add(root, path, v)
}

fn copy_op<'a>(
    root: &mut Ov<'a>,
    from: &[Key<'a>],
    path: &[Key<'a>],
    st: &mut State<'_>,
) -> Result<(), PatchError> {
    if from.is_empty() {
        return Err(invalid(
            "copy operation does not apply: doc is missing from path: \"\"",
        ));
    }
    if path.is_empty() {
        return Err(invalid(
            "copy operation does not apply: doc is missing destination path: \"\"",
        ));
    }
    // `partialDoc.get` of an absent (or `null`) member is a nil node, which v4
    // copies as `null` with a zero-byte `deepCopy` (`patch.go:705-750`).
    let Some(src) = lookup(root, from)?.filter(|v| v.kind() != ValueKind::Null) else {
        return add(root, path, null_ov());
    };
    // Meter the exact encoded size against the remaining budget *before*
    // cloning anything; the walk stops as soon as the budget is exceeded.
    // The walk also carries the nesting budget left at the destination, so a
    // pre-parsed source nested arbitrarily deep is rejected after at most
    // `max_depth` frames instead of overflowing the stack.
    let mut meter = Meter {
        used: st.copied,
        limit: st.limits.max_copy_bytes,
        too_deep: false,
        scratch: &mut st.scratch,
    };
    let metered = meter.view(src, st.limits.max_depth.saturating_sub(path.len()));
    let (used, too_deep) = (meter.used, meter.too_deep);
    if st.scratch.capacity() > 64 * 1024 {
        st.scratch = Vec::new();
    }
    if too_deep {
        return Err(depth_error(st.limits));
    }
    if metered.is_none() {
        return Err(invalid(format!(
            "Unable to complete the copy, the accumulated size increase of copy is {used}, exceeding the limit {}",
            st.limits.max_copy_bytes
        )));
    }
    st.copied = used;
    // The metered walk visited the whole subtree within the destination's
    // depth budget, so no separate `check_depth` walk is needed.
    add(root, path, src.to_ov())
}

/// Incremental compact-JSON byte meter (`len(*valCopy.raw)` in v4) that
/// charges exactly what [`DynDoc::encode_node_canonical`] would emit
/// (RFC 8259 escapes included) and gives up (`None`) the moment `used`
/// exceeds `limit`, so a copy bomb is rejected after O(limit) work and
/// without materializing or serializing the subtree.
///
/// Every walk also takes the remaining nesting `budget` (the
/// [`crate::ov::depth_within`] accounting): a container reached with no
/// budget left sets `too_deep` and stops, so recursion depth is bounded by
/// [`PatchLimits::max_depth`] whatever the source document's depth.
struct Meter<'s> {
    used: usize,
    limit: usize,
    too_deep: bool,
    scratch: &'s mut Vec<u8>,
}

impl Meter<'_> {
    fn charge(&mut self, n: usize) -> Option<()> {
        self.used = self.used.saturating_add(n);
        (self.used <= self.limit).then_some(())
    }

    /// Charges the quoted, RFC 8259-escaped length of `s`: the raw quoted
    /// length first (O(1), rejects an oversized string without touching its
    /// bytes), then the escape expansion, scanning only while the extra bytes
    /// still fit the remaining budget.
    fn charge_str(&mut self, s: &str) -> Option<()> {
        self.charge(s.len().saturating_add(2))?;
        let allowance = self.limit.saturating_sub(self.used);
        match escape_extra_within(s.as_bytes(), allowance) {
            Ok(extra) => self.charge(extra),
            // Over budget mid-string: account the overshoot seen so far.
            Err(_) => self.charge(allowance.saturating_add(1)),
        }
    }

    /// Nesting budget for the children of a container, or `None` (with
    /// `too_deep` set) when the container itself does not fit.
    fn enter(&mut self, budget: usize) -> Option<usize> {
        let inner = budget.checked_sub(1);
        self.too_deep |= inner.is_none();
        inner
    }

    fn view(&mut self, v: View<'_, '_>, budget: usize) -> Option<()> {
        match v {
            View::Ov(o) => self.ov(o, budget),
            View::Val(r, pruned) => self.val(r, pruned, budget),
        }
    }

    fn ov(&mut self, v: &Ov<'_>, budget: usize) -> Option<()> {
        match v {
            Ov::Ref(r) => self.val(*r, false, budget),
            Ov::Pruned(r) => self.val(*r, true, budget),
            Ov::Arr(items) => {
                let inner = self.enter(budget)?;
                self.charge(2 + items.len().saturating_sub(1))?;
                items.iter().try_for_each(|c| self.ov(c, inner))
            }
            Ov::Obj(m) => {
                let inner = self.enter(budget)?;
                self.charge(2 + m.len().saturating_sub(1))?;
                m.iter().try_for_each(|(k, c)| {
                    self.charge_str(k)?;
                    self.charge(1)?;
                    self.ov(c, inner)
                })
            }
        }
    }

    fn val(&mut self, v: ValueRef<'_>, pruned: bool, budget: usize) -> Option<()> {
        match v.raw() {
            DynNode::Null => self.charge(4),
            DynNode::Bool(b) => self.charge(if b { 4 } else { 5 }),
            DynNode::Int(i) => self.charge(int_len(i)),
            DynNode::Uint(u) => self.charge(digits(u)),
            DynNode::Float(_) => {
                // Bounded (< 32 B): reuse the encoder for the exact float text.
                self.scratch.clear();
                v.doc().encode_node_canonical(v.node_id(), self.scratch);
                let n = self.scratch.len();
                self.charge(n)
            }
            DynNode::String(_) => self.charge_str(v.as_str().unwrap_or("")),
            DynNode::Array(_) => {
                let inner = self.enter(budget)?;
                self.charge(2 + v.len().saturating_sub(1))?;
                v.array_iter().try_for_each(|c| self.val(c, pruned, inner))
            }
            DynNode::Object(_) => {
                let inner = self.enter(budget)?;
                let live = if pruned {
                    v.object_entries().filter(|(_, c)| !c.is_null()).count()
                } else {
                    v.len()
                };
                self.charge(2 + live.saturating_sub(1))?;
                v.object_entries()
                    .filter(|(_, c)| !(pruned && c.is_null()))
                    .try_for_each(|(k, c)| {
                        self.charge_str(k)?;
                        self.charge(1)?;
                        self.val(c, pruned, inner)
                    })
            }
        }
    }
}

/// Bytes the canonical encoder adds to `s` beyond its raw length when
/// escaping (`\"` `\\` `\b` `\f` `\n` `\r` `\t` add 1, other control
/// characters `\u00XX` add 5). Stops at the first byte that pushes the extra
/// above `allowance`, returning `Err(bytes scanned)`.
fn escape_extra_within(s: &[u8], allowance: usize) -> Result<usize, usize> {
    let mut extra = 0usize;
    for (i, &b) in s.iter().enumerate() {
        extra += match b {
            b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 1,
            0x00..=0x1f => 5,
            _ => continue,
        };
        if extra > allowance {
            return Err(i + 1);
        }
    }
    Ok(extra)
}

/// First `encoding/json` type error of `[]jsonPatchOp` in document order,
/// scanning the raw (already validated) body so that *every* occurrence of a
/// repeated `op` / `path` / `from` member is checked, not just the one the
/// arena parse kept. Iterative (no recursion on nesting depth).
fn raw_type_error(body: &[u8]) -> Option<String> {
    let mut sc = RawScan { b: body, i: 0 };
    sc.ws();
    if sc.peek()? != b'[' {
        return None;
    }
    sc.i += 1;
    loop {
        sc.ws();
        match sc.peek()? {
            b']' => return None,
            b',' => {
                sc.i += 1;
                continue;
            }
            b'{' => {
                sc.i += 1;
                if let Some(e) = sc.op_object() {
                    return Some(e);
                }
            }
            b'n' => sc.skip_value()?,
            c => {
                return Some(format!(
                    "json: cannot unmarshal {} into Go value of type handlers.jsonPatchOp",
                    raw_kind(c)
                ));
            }
        }
    }
}

/// Byte cursor over a syntactically valid JSON body.
struct RawScan<'b> {
    b: &'b [u8],
    i: usize,
}

impl<'b> RawScan<'b> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    /// Members of an operation object (cursor just past `{`, left past `}`):
    /// the first `op` / `path` / `from` occurrence that is not a string or
    /// `null`, as a type error.
    fn op_object(&mut self) -> Option<String> {
        loop {
            self.ws();
            match self.peek()? {
                b'}' => {
                    self.i += 1;
                    return None;
                }
                b',' => self.i += 1,
                b'"' => {
                    let key = self.string()?;
                    self.ws();
                    // `:`
                    self.i += 1;
                    self.ws();
                    let first = self.peek()?;
                    if let Some(name) = op_member(key) {
                        if !matches!(first, b'"' | b'n') {
                            return Some(format!(
                                "json: cannot unmarshal {} into Go struct field jsonPatchOp.{name} of type string",
                                raw_kind(first)
                            ));
                        }
                    }
                    self.skip_value()?;
                }
                _ => {
                    // Unreachable for a validated body; end the scan.
                    self.i = self.b.len();
                    return None;
                }
            }
        }
    }

    /// Raw contents of the string at the cursor (left past the closing quote).
    fn string(&mut self) -> Option<&'b [u8]> {
        let start = self.i + 1;
        let mut j = start;
        loop {
            match self.b.get(j)? {
                b'\\' => j += 2,
                b'"' => break,
                _ => j += 1,
            }
        }
        self.i = j + 1;
        self.b.get(start..j)
    }

    /// Skips one value (containers iteratively, by bracket counting).
    fn skip_value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => self.string().map(drop),
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    match self.peek()? {
                        b'"' => {
                            self.string()?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                self.i += 1;
                                return Some(());
                            }
                        }
                        _ => {}
                    }
                    self.i += 1;
                }
            }
            _ => {
                while !matches!(
                    self.peek(),
                    None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                ) {
                    self.i += 1;
                }
                Some(())
            }
        }
    }
}

/// `encoding/json` kind name of the value starting with byte `c`.
const fn raw_kind(c: u8) -> &'static str {
    match c {
        b'{' => "object",
        b'[' => "array",
        b'"' => "string",
        b't' | b'f' => "bool",
        b'n' => "null",
        _ => "number",
    }
}

/// `Some("op" | "path" | "from")` when the raw (possibly escaped) key
/// decodes to one of the type-checked `jsonPatchOp` members.
fn op_member(raw: &[u8]) -> Option<&'static str> {
    let mut buf = [0u8; 4];
    let mut n = 0usize;
    let mut j = 0usize;
    while let Some(&c) = raw.get(j) {
        let ch = if c == b'\\' {
            match *raw.get(j + 1)? {
                b'u' => {
                    let hex = std::str::from_utf8(raw.get(j + 2..j + 6)?).ok()?;
                    j += 6;
                    u8::try_from(u32::from_str_radix(hex, 16).ok()?).ok()?
                }
                e @ (b'"' | b'\\' | b'/') => {
                    j += 2;
                    e
                }
                _ => return None,
            }
        } else {
            j += 1;
            c
        };
        *buf.get_mut(n)? = ch;
        n += 1;
    }
    match buf.get(..n)? {
        b"op" => Some("op"),
        b"path" => Some("path"),
        b"from" => Some("from"),
        _ => None,
    }
}

fn digits(mut u: u64) -> usize {
    let mut n = 1;
    while u >= 10 {
        u /= 10;
        n += 1;
    }
    n
}

fn int_len(i: i64) -> usize {
    usize::from(i < 0) + digits(i.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::{Meter, escape_extra_within, raw_type_error};

    #[test]
    fn escape_scan_stops_at_the_first_byte_over_budget() {
        // 1 MiB of quotes: each adds one escape byte; with an allowance of 10
        // the scan gives up on the 11th byte instead of walking the string.
        let s = vec![b'"'; 1 << 20];
        assert_eq!(escape_extra_within(&s, 10), Err(11));
        // Control characters add 5 each.
        assert_eq!(escape_extra_within(b"\x01\x01", 9), Err(2));
        assert_eq!(escape_extra_within(b"a\"\x01\n", 7), Ok(7));
    }

    #[test]
    fn copy_meter_charges_raw_length_before_scanning() {
        let mut scratch = Vec::new();
        // Raw quoted length alone (1 MiB + 2) is over the 100-byte budget:
        // rejected in O(1) with only the raw length charged.
        let huge = "\"".repeat(1 << 20);
        let mut m = Meter {
            used: 0,
            limit: 100,
            too_deep: false,
            scratch: &mut scratch,
        };
        assert!(m.charge_str(&huge).is_none());
        assert_eq!(m.used, (1 << 20) + 2);
        // 60 quotes: raw 62 fits, escapes push it to 122 > 100, so the scan
        // stops after the 39th escape (62 + 39 = 101).
        let mut m = Meter {
            used: 0,
            limit: 100,
            too_deep: false,
            scratch: &mut scratch,
        };
        assert!(m.charge_str(&"\"".repeat(60)).is_none());
        assert_eq!(m.used, 101);
        // Exactly at the budget is fine.
        let mut m = Meter {
            used: 0,
            limit: 122,
            too_deep: false,
            scratch: &mut scratch,
        };
        assert!(m.charge_str(&"\"".repeat(60)).is_some());
        assert_eq!(m.used, 122);
    }

    #[test]
    fn raw_scan_checks_every_op_member_occurrence() {
        let e = |b: &str| raw_type_error(b.as_bytes());
        assert_eq!(
            e(r#"[{"op":"add","path":123,"path":"/a","value":1}]"#).as_deref(),
            Some(
                "json: cannot unmarshal number into Go struct field jsonPatchOp.path of type string"
            )
        );
        // Escaped keys decode before matching; values are skipped intact.
        assert_eq!(
            e(r#" [ {"value":{"path":1,"x":["]",{}]},"p\u0061th":[1],"path":"/a"} ] "#).as_deref(),
            Some(
                "json: cannot unmarshal array into Go struct field jsonPatchOp.path of type string"
            )
        );
        assert_eq!(
            e(r#"[null,{"op":"add","path":"/a"},7]"#).as_deref(),
            Some("json: cannot unmarshal number into Go value of type handlers.jsonPatchOp")
        );
        assert_eq!(
            e(r#"[{"op":"add","op":null,"from":"/x","path":"/a"}]"#),
            None
        );
        assert_eq!(e("null"), None);
        assert_eq!(e("{}"), None);
    }
}
