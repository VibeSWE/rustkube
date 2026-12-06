//! Schema-directed walkers over [`Value`]s: `ToFieldSet` (with the typed
//! validation of an apply configuration), `Merge` (keep-RHS), `Compare`,
//! `RemoveItems` and `EnsureNamedFieldsAreMembers` of
//! `sigs.k8s.io/structured-merge-diff/v6/typed`.

use std::collections::{BTreeMap, BTreeSet};

use super::fieldset::{FieldSet, Path, PathElement};
use super::schema::{
    ListRel, NodeShape, Scalar, Ty, dyn_declared, dyn_elem, dyn_key_default, dyn_keys, dyn_member,
    key_default, shape, struct_field,
};
use super::value::{Value, equals};
use crate::registry::Registry;

/// Maximum walk depth (the apiserver bounds documents far below this).
const MAX_DEPTH: usize = 512;

/// The schema of a map member `key` of `ty`; `None` for an undeclared
/// struct field.
fn member_ty(reg: &Registry, ty: Ty, key: &str) -> Option<Ty> {
    match ty {
        Ty::Struct { msg, .. } => struct_field(reg, msg, key),
        Ty::Map { elem, .. } => Some(elem.ty(reg)),
        Ty::Dyn(idx) => dyn_member(reg, idx, key),
        _ => Some(Ty::Deduced),
    }
}

/// `true` when `key` is a declared field of struct type `ty`.
fn is_declared(reg: &Registry, ty: Ty, key: &str) -> bool {
    match ty {
        Ty::Struct { msg, .. } => struct_field(reg, msg, key).is_some(),
        Ty::Dyn(idx) => dyn_declared(reg, idx, key),
        _ => false,
    }
}

/// The element type of a list type.
fn elem_ty(reg: &Registry, ty: Ty) -> Ty {
    match ty {
        Ty::List { elem, .. } => elem.ty(reg),
        Ty::Dyn(idx) => dyn_elem(reg, idx),
        _ => Ty::Deduced,
    }
}

/// Granular map-like (struct / map / deduced map value).
fn granular_map(reg: &Registry, ty: Ty, v: Option<&Value>) -> bool {
    match shape(reg, ty) {
        NodeShape::Map => true,
        NodeShape::Deduced => matches!(v, Some(Value::Map(_))),
        _ => false,
    }
}

/// Non-atomic list.
fn granular_list(reg: &Registry, ty: Ty) -> Option<ListRel> {
    match shape(reg, ty) {
        NodeShape::List(rel) => Some(rel),
        _ => None,
    }
}

/// `listItemToPathElement`.
pub(crate) fn item_pe(reg: &Registry, rel: ListRel, item: &Value) -> Result<PathElement, String> {
    match rel {
        ListRel::Map(keys) => {
            let Value::Map(m) = item else {
                return Err("associative list with keys may not have non-map elements".to_owned());
            };
            let mut kv: Vec<(String, Value)> = Vec::new();
            for name in keys.names() {
                match m.get(name) {
                    Some(v) => kv.push((name.to_owned(), v.clone())),
                    None => match key_default(reg, keys, name) {
                        Some(d) => kv.push((name.to_owned(), d)),
                        None => {
                            return Err(format!(
                                "associative list with keys has an element that omits key field {} (and doesn't have default value)",
                                crate::gofmt::go_quote(name)
                            ));
                        }
                    },
                }
            }
            kv.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(PathElement::Key(kv))
        }
        ListRel::DynMap(idx) => {
            let Value::Map(m) = item else {
                return Err("associative list with keys may not have non-map elements".to_owned());
            };
            let mut kv: Vec<(String, Value)> = Vec::new();
            for name in dyn_keys(reg, idx) {
                match m.get(name) {
                    Some(v) => kv.push((name.clone(), v.clone())),
                    None => match dyn_key_default(reg, idx, name) {
                        Some(d) => kv.push((name.clone(), d)),
                        None => {
                            return Err(format!(
                                "associative list with keys has an element that omits key field {} (and doesn't have default value)",
                                crate::gofmt::go_quote(name)
                            ));
                        }
                    },
                }
            }
            kv.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(PathElement::Key(kv))
        }
        ListRel::Set => match item {
            Value::Map(_) | Value::List(_) => {
                Err("associative list without keys has an element that's a map type".to_owned())
            }
            v => Ok(PathElement::Value(v.clone())),
        },
        ListRel::Atomic => Err("atomic list".to_owned()),
    }
}

fn scalar_ok(s: Scalar, v: &Value) -> Result<(), String> {
    let ok = matches!(
        (s, v),
        (_, Value::Null)
            | (Scalar::Numeric, Value::Int(_) | Value::Float(_))
            | (Scalar::Str, Value::Str(_))
            | (Scalar::Bool, Value::Bool(_))
            | (
                Scalar::Untyped,
                Value::Int(_) | Value::Float(_) | Value::Str(_) | Value::Bool(_)
            )
    );
    if ok {
        return Ok(());
    }
    Err(match s {
        Scalar::Numeric => format!("expected numeric (int or float), got {}", v.go_type()),
        Scalar::Str => format!("expected string, got {}", v.go_type()),
        Scalar::Bool => format!("expected boolean, got {}", v.go_type()),
        Scalar::Untyped => format!("expected any scalar, got {}", v.go_type()),
    })
}

/// `TypedValue.ToFieldSet` (+ `Validate` when `errs` is collected for an
/// apply configuration: undeclared fields, wrong value shapes, duplicate or
/// key-less associative-list elements).
///
/// Ownership stops at an atomic struct / map / list, but validation does
/// not (`validate.go` descends into every child): a misspelled field inside
/// `Deployment.spec.selector` is still rejected while the configuration
/// owns only `.spec.selector`.
pub(crate) struct ToSet<'a> {
    pub(crate) reg: &'a Registry,
    pub(crate) errs: Vec<String>,
    pub(crate) set: FieldSet,
    /// Validate the children of atomic values (apply configurations).
    validate: bool,
    /// Record paths into `set` (off while validating atomic children).
    track: bool,
}

impl<'a> ToSet<'a> {
    /// A validating walker (an apply configuration).
    pub(crate) fn new(reg: &'a Registry) -> Self {
        Self {
            reg,
            errs: Vec::new(),
            set: FieldSet::new(),
            validate: true,
            track: true,
        }
    }

    /// A strict validating walker that skips building a [`FieldSet`]
    /// (used when only schema/key-uniqueness validation of a live object is
    /// needed).
    pub(crate) fn validate_only(reg: &'a Registry) -> Self {
        Self {
            track: false,
            ..Self::new(reg)
        }
    }

    /// A walker of a trusted (stored) value: atomic children are not
    /// re-validated.
    fn trusted(reg: &'a Registry) -> Self {
        Self {
            validate: false,
            ..Self::new(reg)
        }
    }

    fn err(&mut self, path: &[PathElement], msg: impl Into<String>) {
        self.errs
            .push(format!("{}: {}", Path(path.to_vec()), msg.into()));
    }

    fn mark(&mut self, path: &[PathElement]) {
        if self.track {
            self.set.insert(path);
        }
    }

    /// Validates the children of an atomic value without owning them.
    fn validate_atomic(&mut self, ty: Ty, v: &Value, path: &mut Vec<PathElement>) {
        if !self.validate {
            return;
        }
        let track = core::mem::replace(&mut self.track, false);
        match (shape(self.reg, ty), v) {
            (NodeShape::AtomicMap | NodeShape::Map, Value::Map(m)) => {
                // Member types do not depend on the container's atomicity.
                self.map_items(ty, m, path);
            }
            (NodeShape::AtomicList | NodeShape::List(_), Value::List(items)) => {
                let ety = elem_ty(self.reg, ty);
                for (i, item) in items.iter().enumerate() {
                    path.push(PathElement::Index(i64::try_from(i).unwrap_or(i64::MAX)));
                    self.walk(ety, item, path);
                    path.pop();
                }
            }
            _ => {}
        }
        self.track = track;
    }

    pub(crate) fn walk(&mut self, ty: Ty, v: &Value, path: &mut Vec<PathElement>) {
        if path.len() > MAX_DEPTH {
            self.err(path, "max depth exceeded");
            return;
        }
        match shape(self.reg, ty) {
            NodeShape::Scalar(s) => {
                if let Err(e) = scalar_ok(s, v) {
                    self.err(path, e);
                }
                self.mark(path);
            }
            NodeShape::UntypedAtomic => self.mark(path),
            NodeShape::AtomicMap => {
                if matches!(v, Value::Map(_) | Value::Null) {
                    self.validate_atomic(ty, v, path);
                } else {
                    self.err(path, format!("expected map, got {}", v.go_type()));
                }
                self.mark(path);
            }
            NodeShape::AtomicList => {
                if matches!(v, Value::List(_) | Value::Null) {
                    self.validate_atomic(ty, v, path);
                } else {
                    self.err(path, format!("expected list, got {}", v.go_type()));
                }
                self.mark(path);
            }
            NodeShape::Map => match v {
                Value::Map(m) => self.map_items(ty, m, path),
                Value::Null => {}
                other => self.err(path, format!("expected map, got {}", other.go_type())),
            },
            NodeShape::List(rel) => match v {
                Value::List(items) => self.list_items(ty, rel, items, path),
                Value::Null => {}
                other => self.err(path, format!("expected list, got {}", other.go_type())),
            },
            NodeShape::Deduced => match v {
                Value::Map(m) => self.map_items(ty, m, path),
                _ => self.mark(path),
            },
        }
    }

    fn map_items(&mut self, ty: Ty, m: &BTreeMap<String, Value>, path: &mut Vec<PathElement>) {
        for (k, val) in m {
            let Some(cty) = member_ty(self.reg, ty, k) else {
                path.push(PathElement::field(k));
                self.err(path, "field not declared in schema");
                path.pop();
                continue;
            };
            path.push(PathElement::field(k));
            self.walk(cty, val, path);
            let empty_map = matches!(val, Value::Map(x) if x.is_empty());
            if val.is_null() || empty_map || !is_declared(self.reg, ty, k) {
                self.mark(path);
            }
            path.pop();
        }
    }

    /// `visitListItems`: a keyed element is owned with its children; a key
    /// shared by several (live) elements is owned only as the element
    /// itself (`tofieldset.go`), and is an error in an apply configuration.
    fn list_items(&mut self, ty: Ty, rel: ListRel, items: &[Value], path: &mut Vec<PathElement>) {
        let ety = elem_ty(self.reg, ty);
        let mut pes: Vec<Option<PathElement>> = Vec::with_capacity(items.len());
        let mut counts: BTreeMap<PathElement, usize> = BTreeMap::new();
        for (i, item) in items.iter().enumerate() {
            match item_pe(self.reg, rel, item) {
                Ok(pe) => {
                    let n = counts.entry(pe.clone()).or_insert(0);
                    *n += 1;
                    if *n > 1 {
                        self.err(path, format!("duplicate entries for key {}", pe.render()));
                    }
                    pes.push(Some(pe));
                }
                Err(e) => {
                    self.err(path, format!("element {i}: {e}"));
                    pes.push(None);
                }
            }
        }
        for (item, pe) in items.iter().zip(pes) {
            let Some(pe) = pe else {
                continue;
            };
            let dup = counts.get(&pe).is_some_and(|&n| n > 1);
            path.push(pe);
            if !dup {
                self.walk(ety, item, path);
            }
            self.mark(path);
            path.pop();
        }
    }
}

/// `ToFieldSet` of a trusted value (errors ignored).
pub(crate) fn to_field_set(reg: &Registry, ty: Ty, v: &Value) -> FieldSet {
    let mut w = ToSet::trusted(reg);
    w.walk(ty, v, &mut Vec::new());
    w.set
}

/// The items of one distinct path element (more than one only for a live
/// object carrying duplicates).
#[derive(Debug)]
struct Group {
    first: usize,
    more: Vec<usize>,
}

impl Group {
    fn is_dup(&self) -> bool {
        !self.more.is_empty()
    }

    fn items<'v>(&self, items: &'v [Value]) -> impl Iterator<Item = &'v Value> {
        core::iter::once(self.first)
            .chain(self.more.iter().copied())
            .filter_map(move |i| items.get(i))
    }
}

/// Keyed index of list items: every keyed item in list order plus an
/// `O(log n)` lookup of the [`Group`] of each distinct path element (the
/// walkers never scan the list per element).
struct ListIndex {
    /// `(element, item index)` in list order (duplicates repeated).
    order: Vec<(PathElement, usize)>,
    groups: BTreeMap<PathElement, Group>,
}

impl ListIndex {
    fn new(reg: &Registry, rel: ListRel, items: &[Value]) -> Self {
        let mut order = Vec::with_capacity(items.len());
        let mut groups: BTreeMap<PathElement, Group> = BTreeMap::new();
        for (i, item) in items.iter().enumerate() {
            let Ok(pe) = item_pe(reg, rel, item) else {
                continue;
            };
            match groups.get_mut(&pe) {
                Some(g) => g.more.push(i),
                None => {
                    groups.insert(
                        pe.clone(),
                        Group {
                            first: i,
                            more: Vec::new(),
                        },
                    );
                }
            }
            order.push((pe, i));
        }
        Self { order, groups }
    }

    fn get(&self, pe: &PathElement) -> Option<&Group> {
        self.groups.get(pe)
    }

    fn contains(&self, pe: &PathElement) -> bool {
        self.groups.contains_key(pe)
    }

    /// `true` when `(pe, pos)` is the first item of its element.
    fn is_first(&self, pe: &PathElement, pos: usize) -> bool {
        self.groups.get(pe).is_some_and(|g| g.first == pos)
    }
}

/// `TypedValue.Merge` with the keep-RHS rule (`lhs` = live, `rhs` = config).
pub(crate) fn merge(
    reg: &Registry,
    ty: Ty,
    lhs: Option<&Value>,
    rhs: Option<&Value>,
) -> Option<Value> {
    let (l, r) = match (lhs, rhs) {
        (l, None) => return l.cloned(),
        (None, r) => return r.cloned(),
        (Some(l), Some(r)) => (l, r),
    };
    if granular_map(reg, ty, Some(r)) {
        let lm = l.as_map();
        let rm = r.as_map();
        if lm.is_none_or(BTreeMap::is_empty) && rm.is_none_or(BTreeMap::is_empty) {
            return Some(r.clone());
        }
        let Some(rm) = rm else {
            return Some(l.clone());
        };
        let mut out = lm.cloned().unwrap_or_default();
        for (k, rv) in rm {
            let cty = member_ty(reg, ty, k).unwrap_or(Ty::Deduced);
            if let Some(v) = merge(reg, cty, out.get(k), Some(rv)) {
                out.insert(k.clone(), v);
            }
        }
        return Some(Value::Map(out));
    }
    if let Some(rel) = granular_list(reg, ty) {
        let li = l.as_list().unwrap_or(&[]);
        let ri = match r {
            Value::List(x) => x.as_slice(),
            Value::Null if !li.is_empty() => return Some(l.clone()),
            _ => &[],
        };
        if li.is_empty() && ri.is_empty() {
            return Some(r.clone());
        }
        return Some(Value::List(merge_list(reg, ty, rel, li, ri)));
    }
    Some(r.clone())
}

/// Merges the configuration item `r` of element `pe` onto the live
/// side: a live duplicate group is replaced by the configuration item as a
/// whole (no field is inherited from an arbitrary duplicate).
fn merge_item(
    reg: &Registry,
    ety: Ty,
    lidx: &ListIndex,
    li: &[Value],
    pe: &PathElement,
    r: Option<&Value>,
) -> Option<Value> {
    let l = match lidx.get(pe) {
        Some(g) if !g.is_dup() => li.get(g.first),
        _ => None,
    };
    merge(reg, ety, l, r)
}

/// `mergingWalker.visitListItems` ordering (`merge.go`): live order, with
/// the configuration's shared items following the configuration order and
/// new items inserted where the configuration puts them. Live items the
/// configuration does not mention (duplicates included) are kept as they
/// are; a live item the configuration already merged (e.g. the rest of a
/// replaced duplicate group) is consumed in the same step the next
/// configuration item is taken, exactly like upstream, so `[A, A, B]`
/// merged with `[A, C, D]` is `[A, C, B, D]`.
fn merge_list(reg: &Registry, ty: Ty, rel: ListRel, li: &[Value], ri: &[Value]) -> Vec<Value> {
    let ety = elem_ty(reg, ty);
    let lidx = ListIndex::new(reg, rel, li);
    let ridx = ListIndex::new(reg, rel, ri);
    let mut shared = ridx
        .order
        .iter()
        .filter(|(p, pos)| ridx.is_first(p, *pos) && lidx.contains(p))
        .map(|(p, _)| p);
    let mut next_shared = shared.next();
    let mut merged_r: BTreeSet<&PathElement> = BTreeSet::new();
    let mut out = Vec::with_capacity(li.len().max(ri.len()));
    let (mut a, mut b) = (0, 0);
    while a < lidx.order.len() || b < ridx.order.len() {
        if let (Some((lpe, _)), Some((rpe, rpos))) = (lidx.order.get(a), ridx.order.get(b)) {
            if lpe == rpe {
                if merged_r.insert(rpe) {
                    if let Some(v) = merge_item(reg, ety, &lidx, li, rpe, ri.get(*rpos)) {
                        out.push(v);
                    }
                }
                a += 1;
                b += 1;
                if next_shared.is_some_and(|n| n == rpe) {
                    next_shared = shared.next();
                }
                continue;
            }
            if ridx.contains(lpe) && next_shared.is_some_and(|n| n != lpe) {
                // A shared item, but not the one this round wants.
                a += 1;
                continue;
            }
        }
        if let Some((lpe, lpos)) = lidx.order.get(a) {
            if !ridx.contains(lpe) {
                if let Some(v) = li.get(*lpos) {
                    out.push(v.clone());
                }
                a += 1;
                continue;
            }
            if merged_r.contains(lpe) {
                // Already merged with the configuration: skip it (and still
                // take the next configuration item below).
                a += 1;
            }
        }
        if let Some((rpe, rpos)) = ridx.order.get(b) {
            if merged_r.insert(rpe) {
                if let Some(v) = merge_item(reg, ety, &lidx, li, rpe, ri.get(*rpos)) {
                    out.push(v);
                }
            }
            b += 1;
            if next_shared.is_some_and(|n| n == rpe) {
                next_shared = shared.next();
            }
        }
    }
    out
}

/// `Comparison` of two objects.
#[derive(Debug, Default)]
pub(crate) struct Comparison {
    pub(crate) added: FieldSet,
    pub(crate) modified: FieldSet,
    pub(crate) removed: FieldSet,
}

impl Comparison {
    pub(crate) fn changed(&self) -> FieldSet {
        self.modified.union(&self.added)
    }
}

/// `TypedValue.Compare`.
pub(crate) fn compare(reg: &Registry, ty: Ty, lhs: &Value, rhs: &Value) -> Comparison {
    let mut c = Comparison::default();
    cmp_node(reg, ty, Some(lhs), Some(rhs), &mut Vec::new(), &mut c);
    c
}

fn cmp_leaf(lhs: Option<&Value>, rhs: Option<&Value>, path: &[PathElement], c: &mut Comparison) {
    match (lhs, rhs) {
        (None, Some(_)) => c.added.insert(path),
        (Some(_), None) => c.removed.insert(path),
        (Some(l), Some(r)) if !equals(l, r) => c.modified.insert(path),
        _ => {}
    }
}

fn cmp_node(
    reg: &Registry,
    ty: Ty,
    lhs: Option<&Value>,
    rhs: Option<&Value>,
    path: &mut Vec<PathElement>,
    c: &mut Comparison,
) {
    if path.len() > MAX_DEPTH {
        return;
    }
    let shape_of = rhs.or(lhs);
    if granular_map(reg, ty, shape_of) {
        let lm = lhs.and_then(Value::as_map);
        let rm = rhs.and_then(Value::as_map);
        if lm.is_none_or(BTreeMap::is_empty) && rm.is_none_or(BTreeMap::is_empty) {
            cmp_leaf(lhs, rhs, path, c);
            return;
        }
        let mut keys: Vec<&String> = lm.map(|m| m.keys().collect()).unwrap_or_default();
        if let Some(rm) = rm {
            for k in rm.keys() {
                if lm.is_none_or(|m| !m.contains_key(k)) {
                    keys.push(k);
                }
            }
        }
        for k in keys {
            let cty = member_ty(reg, ty, k).unwrap_or(Ty::Deduced);
            path.push(PathElement::field(k));
            cmp_node(
                reg,
                cty,
                lm.and_then(|m| m.get(k)),
                rm.and_then(|m| m.get(k)),
                path,
                c,
            );
            path.pop();
        }
        post_item(lhs, rhs, path, c);
        return;
    }
    if let Some(rel) = granular_list(reg, ty) {
        let li = lhs.and_then(Value::as_list).unwrap_or(&[]);
        let ri = rhs.and_then(Value::as_list).unwrap_or(&[]);
        if li.is_empty() && ri.is_empty() {
            cmp_leaf(lhs, rhs, path, c);
            return;
        }
        let ety = elem_ty(reg, ty);
        let lidx = ListIndex::new(reg, rel, li);
        let ridx = ListIndex::new(reg, rel, ri);
        for (pe, pos) in &lidx.order {
            if lidx.is_first(pe, *pos) {
                cmp_group(
                    reg,
                    ety,
                    pe,
                    (lidx.get(pe), li),
                    (ridx.get(pe), ri),
                    path,
                    c,
                );
            }
        }
        for (pe, pos) in &ridx.order {
            if ridx.is_first(pe, *pos) && !lidx.contains(pe) {
                cmp_group(reg, ety, pe, (None, li), (ridx.get(pe), ri), path, c);
            }
        }
        post_item(lhs, rhs, path, c);
        return;
    }
    cmp_leaf(lhs, rhs, path, c);
}

/// One side of a list element comparison: its group and the list.
type Side<'g, 'v> = (Option<&'g Group>, &'v [Value]);

/// `compare.go` `visitListItems` for one distinct element: one-to-one items
/// recurse; a duplicate group is compared as an ordered unit (an unchanged
/// group is no change at all), and a group turning into (or out of)
/// duplicates is an added (removed) element.
fn cmp_group(
    reg: &Registry,
    ety: Ty,
    pe: &PathElement,
    (lg, li): Side<'_, '_>,
    (rg, ri): Side<'_, '_>,
    path: &mut Vec<PathElement>,
    c: &mut Comparison,
) {
    fn one<'v>(g: Option<&Group>, items: &'v [Value]) -> Option<&'v Value> {
        g.and_then(|g| items.get(g.first))
    }
    let l_dup = lg.is_some_and(Group::is_dup);
    let r_dup = rg.is_some_and(Group::is_dup);
    path.push(pe.clone());
    match (l_dup, r_dup) {
        (false, false) => {
            cmp_node(reg, ety, one(lg, li), one(rg, ri), path, c);
        }
        (true, true) => {
            let same = match (lg, rg) {
                (Some(l), Some(r)) => {
                    l.more.len() == r.more.len()
                        && l.items(li).zip(r.items(ri)).all(|(x, y)| equals(x, y))
                }
                _ => false,
            };
            if !same {
                c.modified.insert(path);
            }
        }
        // Duplicates before, not anymore (`compare.go`): the duplicate
        // group is removed (so nobody takes ownership of an absent item)
        // and a remaining single item is added.
        (true, false) => {
            if let Some(r) = one(rg, ri) {
                cmp_node(reg, ety, None, Some(r), path, c);
            }
            c.removed.insert(path);
        }
        (false, true) => {
            if let Some(l) = one(lg, li) {
                cmp_node(reg, ety, Some(l), None, path, c);
            }
            c.added.insert(path);
        }
    }
    path.pop();
}

/// The post-item hook of `Compare` for a non-leaf node.
fn post_item(lhs: Option<&Value>, rhs: Option<&Value>, path: &[PathElement], c: &mut Comparison) {
    if path.is_empty() {
        return;
    }
    match (lhs, rhs) {
        (None, Some(_)) => c.added.insert(path),
        (Some(_), None) => c.removed.insert(path),
        _ => {}
    }
}

/// `TypedValue.RemoveItems`: drops the subtree of every member of `set`.
pub(crate) fn remove_items(reg: &Registry, ty: Ty, v: &Value, set: &FieldSet) -> Value {
    if granular_map(reg, ty, Some(v)) {
        if let Value::Map(m) = v {
            let mut out = BTreeMap::new();
            for (k, val) in m {
                let pe = PathElement::field(k);
                if set.has_member(&pe) {
                    continue;
                }
                let nv = match set.child(&pe) {
                    Some(sub) => {
                        let cty = member_ty(reg, ty, k).unwrap_or(Ty::Deduced);
                        remove_items(reg, cty, val, sub)
                    }
                    None => val.clone(),
                };
                out.insert(k.clone(), nv);
            }
            return Value::Map(out);
        }
    }
    if let (Some(rel), Value::List(items)) = (granular_list(reg, ty), v) {
        let ety = elem_ty(reg, ty);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Ok(pe) = item_pe(reg, rel, item) else {
                out.push(item.clone());
                continue;
            };
            if set.has_member(&pe) {
                continue;
            }
            out.push(match set.child(&pe) {
                Some(sub) => remove_items(reg, ety, item, sub),
                None => item.clone(),
            });
        }
        return Value::List(out);
    }
    v.clone()
}

/// `Set.EnsureNamedFieldsAreMembers`: declared struct fields with children
/// become members too.
pub(crate) fn ensure_named(reg: &Registry, ty: Ty, set: &FieldSet) -> FieldSet {
    let mut out = FieldSet::new();
    for m in set.members() {
        out.insert_member(m.clone());
    }
    for (pe, child) in set.children() {
        let cty = match pe {
            PathElement::Field(name) => {
                if is_declared(reg, ty, name) {
                    out.insert_member(pe.clone());
                }
                member_ty(reg, ty, name).unwrap_or(Ty::Deduced)
            }
            _ => elem_ty(reg, ty),
        };
        out.set_child(pe.clone(), ensure_named(reg, cty, child));
    }
    out
}
