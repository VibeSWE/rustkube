//! Field paths and field sets (`sigs.k8s.io/structured-merge-diff/v6/fieldpath`)
//! with the exact `FieldsV1` wire encoding.
//!
//! A [`FieldSet`] is a trie: `members` are the path elements that are
//! themselves in the set, `children` the sub-sets below a path element. The
//! `FieldsV1` JSON form writes, at every level and in path-element order
//! ([`PathElement`]'s `Ord`, the upstream `PathElement.Compare`), one key
//! per element: `f:<name>` (struct / map field), `k:<sorted JSON object>`
//! (associative-list key), `v:<JSON value>` (set value) or `i:<index>`,
//! whose value is `{}` for a bare member, the child object for a child, and
//! the child object led by `".": {}` when the element is both.

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use rk_dyndoc::{DynDoc, ParseLimits, ValueKind, ValueRef};

use super::value::{Value, compare};

/// One step of a field path.
#[derive(Clone, Debug)]
pub enum PathElement {
    /// Struct field or map key (`f:`).
    Field(String),
    /// Associative-list element key fields, sorted by name (`k:`).
    Key(Vec<(String, Value)>),
    /// Set element value (`v:`).
    Value(Value),
    /// List index (`i:`).
    Index(i64),
}

const fn pe_rank(pe: &PathElement) -> u8 {
    match pe {
        PathElement::Field(_) => 0,
        PathElement::Key(_) => 1,
        PathElement::Value(_) => 2,
        PathElement::Index(_) => 3,
    }
}

fn key_cmp(a: &[(String, Value)], b: &[(String, Value)]) -> Ordering {
    for ((na, va), (nb, vb)) in a.iter().zip(b) {
        let c = na.cmp(nb).then_with(|| compare(va, vb));
        if c != Ordering::Equal {
            return c;
        }
    }
    a.len().cmp(&b.len())
}

#[cfg(test)]
thread_local! {
    /// Number of [`PathElement`] comparisons on this thread (complexity
    /// regression tests of the list walkers).
    pub(crate) static PE_COMPARISONS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

impl Ord for PathElement {
    fn cmp(&self, other: &Self) -> Ordering {
        #[cfg(test)]
        PE_COMPARISONS.with(|c| c.set(c.get() + 1));
        match (self, other) {
            (Self::Field(a), Self::Field(b)) => a.cmp(b),
            (Self::Key(a), Self::Key(b)) => key_cmp(a, b),
            (Self::Value(a), Self::Value(b)) => compare(a, b),
            (Self::Index(a), Self::Index(b)) => a.cmp(b),
            _ => pe_rank(self).cmp(&pe_rank(other)),
        }
    }
}

impl PartialOrd for PathElement {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for PathElement {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for PathElement {}

impl PathElement {
    /// A field element.
    #[must_use]
    pub fn field(name: &str) -> Self {
        Self::Field(name.to_owned())
    }

    /// `PathElement.String()` (`.name`, `[k=v,...]`, `[=v]`, `[i]`).
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Field(n) => format!(".{n}"),
            Self::Key(kv) => {
                let parts: Vec<String> = kv
                    .iter()
                    .map(|(k, v)| format!("{k}={}", v.to_go_string()))
                    .collect();
                format!("[{}]", parts.join(","))
            }
            Self::Value(v) => format!("[={}]", v.to_go_string()),
            Self::Index(i) => format!("[{i}]"),
        }
    }

    /// The `FieldsV1` key of this element.
    #[must_use]
    pub fn serialize(&self) -> String {
        match self {
            Self::Field(n) => format!("f:{n}"),
            Self::Key(kv) => {
                let mut out = b"k:{".to_vec();
                for (i, (k, v)) in kv.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    rk_api_meta::write_json_string(k, &mut out);
                    out.push(b':');
                    v.write_json(&mut out);
                }
                out.push(b'}');
                String::from_utf8_lossy(&out).into_owned()
            }
            Self::Value(v) => {
                let mut out = b"v:".to_vec();
                v.write_json(&mut out);
                String::from_utf8_lossy(&out).into_owned()
            }
            Self::Index(i) => format!("i:{i}"),
        }
    }

    /// Appends the bytes of [`Self::serialize`] to `out`.
    fn serialize_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Field(n) => {
                out.extend_from_slice(b"f:");
                out.extend_from_slice(n.as_bytes());
            }
            Self::Key(kv) => {
                out.extend_from_slice(b"k:{");
                for (i, (k, v)) in kv.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    rk_api_meta::write_json_string(k, out);
                    out.push(b':');
                    v.write_json(out);
                }
                out.push(b'}');
            }
            Self::Value(v) => {
                out.extend_from_slice(b"v:");
                v.write_json(out);
            }
            Self::Index(i) => {
                out.extend_from_slice(b"i:");
                out.extend_from_slice(i.to_string().as_bytes());
            }
        }
    }

    /// Appends the `FieldsV1` key of this element as a JSON string (the
    /// bytes of `write_json_string(&self.serialize())`), building the
    /// unescaped key in the caller's reused `scratch` instead of a fresh
    /// `String` per element.
    fn write_fields_v1_key(&self, scratch: &mut Vec<u8>, out: &mut Vec<u8>) {
        scratch.clear();
        self.serialize_into(scratch);
        match core::str::from_utf8(scratch) {
            Ok(key) => rk_api_meta::write_json_string(key, out),
            Err(_) => rk_api_meta::write_json_string(&String::from_utf8_lossy(scratch), out),
        }
    }

    /// `DeserializePathElement`: every key is `<type>:<rest>`. A key
    /// without the `:` delimiter (`"f-data"`) is malformed (an error, so the
    /// whole `FieldsV1` is rejected rather than a path silently dropped);
    /// `Ok(None)` for a properly delimited but unknown type (`x:...`, kept
    /// for a future version and dropped like upstream).
    pub fn deserialize(s: &str) -> Result<Option<Self>, String> {
        let b = s.as_bytes();
        let (Some(&kind), Some(&sep)) = (b.first(), b.get(1)) else {
            return Err("key must be 2 characters long".to_owned());
        };
        if sep != b':' {
            return Err(format!("missing colon: {s}"));
        }
        // Both bytes are ASCII (`sep` is `:`; a non-ASCII lead byte is an
        // unknown type), so the split lands on a char boundary.
        let Some(rest) = s.get(2..) else {
            return Ok(None);
        };
        let prefix = kind;
        let json = |r: &str| {
            Value::from_json(r.as_bytes(), ParseLimits::default()).map_err(|e| e.to_string())
        };
        match prefix {
            b'f' => Ok(Some(Self::Field(rest.to_owned()))),
            b'v' => Ok(Some(Self::Value(json(rest)?))),
            b'i' => rest
                .parse::<i64>()
                .map(|i| Some(Self::Index(i)))
                .map_err(|e| e.to_string()),
            b'k' => match json(rest)? {
                Value::Map(m) => Ok(Some(Self::Key(m.into_iter().collect()))),
                _ => Err(format!("expected a JSON object key, got {rest}")),
            },
            _ => Ok(None),
        }
    }
}

/// A path (sequence of [`PathElement`]s).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path(pub Vec<PathElement>);

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for pe in &self.0 {
            f.write_str(&pe.render())?;
        }
        Ok(())
    }
}

/// One step in a [`FieldSet::filter_include`] prefix matcher
/// (`fieldpath.MakePrefixMatcherOrDie`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathMatcherStep {
    /// Matches a [`PathElement::Field`] with this exact name.
    Field(&'static str),
    /// Matches any [`PathElement`] (`fieldpath.MatchAnyPathElement`).
    Any,
}

impl PathMatcherStep {
    fn matches(self, pe: &PathElement) -> bool {
        match self {
            Self::Field(n) => matches!(pe, PathElement::Field(s) if s == n),
            Self::Any => true,
        }
    }
}

/// A set of field paths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldSet {
    members: BTreeSet<PathElement>,
    children: BTreeMap<PathElement, FieldSet>,
}

impl FieldSet {
    /// The empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// No member at any depth.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.children.values().all(Self::is_empty)
    }

    /// Inserts `path` (the empty path is ignored).
    ///
    /// Only the elements of new nodes are cloned: a prefix already in the
    /// set (every walker re-inserts its whole path per leaf) is looked up,
    /// never copied just to be dropped by the map.
    pub fn insert(&mut self, path: &[PathElement]) {
        match path {
            [] => {}
            [last] => {
                if !self.members.contains(last) {
                    self.members.insert(last.clone());
                }
            }
            [first, rest @ ..] => match self.children.get_mut(first) {
                Some(child) => child.insert(rest),
                None => {
                    let mut child = Self::new();
                    child.insert(rest);
                    self.children.insert(first.clone(), child);
                }
            },
        }
    }

    /// `true` when `path` is a member.
    #[must_use]
    pub fn has(&self, path: &[PathElement]) -> bool {
        match path {
            [] => false,
            [last] => self.members.contains(last),
            [first, rest @ ..] => self.children.get(first).is_some_and(|c| c.has(rest)),
        }
    }

    /// `true` when `pe` is a member at this level.
    #[must_use]
    pub fn has_member(&self, pe: &PathElement) -> bool {
        self.members.contains(pe)
    }

    /// The child set below `pe` (`WithPrefix`).
    #[must_use]
    pub fn child(&self, pe: &PathElement) -> Option<&Self> {
        self.children.get(pe).filter(|c| !c.is_empty())
    }

    /// Members at this level.
    pub fn members(&self) -> impl Iterator<Item = &PathElement> {
        self.members.iter()
    }

    /// Children at this level.
    pub fn children(&self) -> impl Iterator<Item = (&PathElement, &Self)> {
        self.children.iter()
    }

    /// Removes `prefix` and every path below it, dropping a child emptied on
    /// the way: in place, the content of `self.recursive_difference(s)` for
    /// the set `s` = `{prefix}` (whose only member is `prefix`).
    pub(crate) fn remove_prefix(&mut self, prefix: &[PathElement]) {
        match prefix {
            [] => {}
            [last] => {
                self.members.remove(last);
                self.children.remove(last);
            }
            [first, rest @ ..] => {
                if let Some(c) = self.children.get_mut(first) {
                    c.remove_prefix(rest);
                    if c.is_empty() {
                        self.children.remove(first);
                    }
                }
            }
        }
    }

    /// Removes every exact path in `other` from `self` in place
    /// (the in-place equivalent of `self.difference(other)`).
    pub fn remove_set(&mut self, other: &Self) {
        for m in &other.members {
            self.members.remove(m);
        }
        for (pe, oc) in &other.children {
            let empty = if let Some(c) = self.children.get_mut(pe) {
                c.remove_set(oc);
                c.is_empty()
            } else {
                false
            };
            if empty {
                self.children.remove(pe);
            }
        }
    }

    /// Removes every field path in `paths` and all of its descendants in place
    /// (the in-place equivalent of `recursive_difference` against a reset-fields set).
    pub fn remove_reset_paths(&mut self, paths: &[&[&str]]) {
        for path in paths {
            self.remove_field_prefix(path);
        }
    }

    fn remove_field_prefix(&mut self, path: &[&str]) {
        match path {
            [] => {}
            [last] => {
                if self.members.len() <= 16 {
                    self.members
                        .retain(|pe| !matches!(pe, PathElement::Field(s) if s == *last));
                } else {
                    self.members.remove(&PathElement::field(last));
                }
                if self.children.len() <= 16 {
                    self.children
                        .retain(|pe, _| !matches!(pe, PathElement::Field(s) if s == *last));
                } else {
                    self.children.remove(&PathElement::field(last));
                }
            }
            [first, rest @ ..] => {
                if self.children.len() <= 16 {
                    let mut emptied = false;
                    for (pe, c) in &mut self.children {
                        if matches!(pe, PathElement::Field(s) if s == *first) {
                            c.remove_field_prefix(rest);
                            emptied = c.is_empty();
                            break;
                        }
                    }
                    if emptied {
                        self.children
                            .retain(|pe, _| !matches!(pe, PathElement::Field(s) if s == *first));
                    }
                } else {
                    let key = PathElement::field(first);
                    let emptied = if let Some(c) = self.children.get_mut(&key) {
                        c.remove_field_prefix(rest);
                        c.is_empty()
                    } else {
                        false
                    };
                    if emptied {
                        self.children.remove(&key);
                    }
                }
            }
        }
    }

    /// Keeps only the top-level field elements for which `keep` holds, in place.
    pub fn retain_top(&mut self, keep: impl Fn(&PathElement) -> bool) {
        self.members.retain(|pe| keep(pe));
        self.children.retain(|pe, _| keep(pe));
    }

    pub(crate) fn insert_member(&mut self, pe: PathElement) {
        self.members.insert(pe);
    }

    pub(crate) fn set_child(&mut self, pe: PathElement, child: Self) {
        if child.is_empty() {
            self.children.remove(&pe);
        } else {
            self.children.insert(pe, child);
        }
    }

    /// `s ∪ o`.
    #[must_use]
    pub fn union(&self, o: &Self) -> Self {
        let mut out = self.clone();
        out.members.extend(o.members.iter().cloned());
        for (pe, c) in &o.children {
            let merged = match out.children.get(pe) {
                Some(mine) => mine.union(c),
                None => c.clone(),
            };
            out.set_child(pe.clone(), merged);
        }
        out
    }

    /// `s − o` (exact paths; children of removed members survive).
    #[must_use]
    pub fn difference(&self, o: &Self) -> Self {
        let mut out = Self::new();
        out.members = self.members.difference(&o.members).cloned().collect();
        for (pe, c) in &self.children {
            let rest = match o.children.get(pe) {
                Some(oc) => c.difference(oc),
                None => c.clone(),
            };
            out.set_child(pe.clone(), rest);
        }
        out
    }

    /// `s ∩ o`.
    #[must_use]
    pub fn intersection(&self, o: &Self) -> Self {
        let mut out = Self::new();
        out.members = self.members.intersection(&o.members).cloned().collect();
        for (pe, c) in &self.children {
            if let Some(oc) = o.children.get(pe) {
                out.set_child(pe.clone(), c.intersection(oc));
            }
        }
        out
    }

    /// `RecursiveDifference`: removes every path of `o` together with
    /// everything below a member of `o`.
    #[must_use]
    pub fn recursive_difference(&self, o: &Self) -> Self {
        let mut out = Self::new();
        out.members = self.members.difference(&o.members).cloned().collect();
        for (pe, c) in &self.children {
            if o.members.contains(pe) {
                continue;
            }
            let rest = match o.children.get(pe) {
                Some(oc) => c.recursive_difference(oc),
                None => c.clone(),
            };
            out.set_child(pe.clone(), rest);
        }
        out
    }

    /// Keeps only the top-level field elements for which `keep` holds
    /// (with everything below them).
    #[must_use]
    pub fn filter_top(&self, keep: impl Fn(&PathElement) -> bool) -> Self {
        let mut out = Self::new();
        out.members = self.members.iter().filter(|p| keep(p)).cloned().collect();
        for (pe, c) in &self.children {
            if keep(pe) {
                out.set_child(pe.clone(), c.clone());
            }
        }
        out
    }

    /// Keeps only paths matching one of `prefixes` and their descendants
    /// (`fieldpath.NewIncludeMatcherFilter` with prefix matchers).
    #[must_use]
    pub fn filter_include(&self, prefixes: &[&[PathMatcherStep]]) -> Self {
        let mut out = Self::new();
        for p in prefixes {
            out = out.union(&self.filter_prefix(p));
        }
        out
    }

    fn filter_prefix(&self, prefix: &[PathMatcherStep]) -> Self {
        let Some((&first, rest)) = prefix.split_first() else {
            return self.clone();
        };
        let mut out = Self::new();
        if rest.is_empty() {
            for m in &self.members {
                if first.matches(m) {
                    out.members.insert(m.clone());
                }
            }
            for (pe, c) in &self.children {
                if first.matches(pe) {
                    out.set_child(pe.clone(), c.clone());
                }
            }
        } else {
            for (pe, c) in &self.children {
                if first.matches(pe) {
                    out.set_child(pe.clone(), c.filter_prefix(rest));
                }
            }
        }
        out
    }

    /// Every member path in `Set.Iterate` order (members of a level, then
    /// its children recursively).
    #[must_use]
    pub fn paths(&self) -> Vec<Path> {
        let mut out = Vec::new();
        self.collect_paths(&mut Vec::new(), &mut out);
        out
    }

    fn collect_paths(&self, prefix: &mut Vec<PathElement>, out: &mut Vec<Path>) {
        for m in &self.members {
            let mut p = prefix.clone();
            p.push(m.clone());
            out.push(Path(p));
        }
        for (pe, c) in &self.children {
            prefix.push(pe.clone());
            c.collect_paths(prefix, out);
            prefix.pop();
        }
    }

    /// The `FieldsV1` JSON encoding (`Set.ToJSON`).
    #[must_use]
    pub fn to_fields_v1(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let mut key = Vec::new();
        self.emit(false, &mut out, &mut key);
        out
    }

    fn emit(&self, is_member: bool, out: &mut Vec<u8>, key: &mut Vec<u8>) {
        out.push(b'{');
        let mut first = true;
        let mut sep = |out: &mut Vec<u8>| {
            if !core::mem::replace(&mut first, false) {
                out.push(b',');
            }
        };
        if is_member {
            sep(out);
            out.extend_from_slice(br#"".":{}"#);
        }
        let mut members = self.members.iter().peekable();
        let mut children = self
            .children
            .iter()
            .filter(|(_, c)| !c.is_empty())
            .peekable();
        loop {
            let order = match (members.peek(), children.peek()) {
                (None, None) => break,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(m), Some((c, _))) => (*m).cmp(*c),
            };
            sep(out);
            match order {
                Ordering::Less => {
                    if let Some(m) = members.next() {
                        m.write_fields_v1_key(key, out);
                        out.extend_from_slice(b":{}");
                    }
                }
                Ordering::Greater => {
                    if let Some((pe, c)) = children.next() {
                        pe.write_fields_v1_key(key, out);
                        out.push(b':');
                        c.emit(false, out, key);
                    }
                }
                Ordering::Equal => {
                    members.next();
                    if let Some((pe, c)) = children.next() {
                        pe.write_fields_v1_key(key, out);
                        out.push(b':');
                        c.emit(true, out, key);
                    }
                }
            }
        }
        out.push(b'}');
    }

    /// Decodes a `FieldsV1` JSON object (`Set.FromJSON`).
    ///
    /// Walks the parsed document directly: its objects iterate key-sorted
    /// with duplicate keys resolved last-wins, exactly like the owned
    /// [`Value::Map`] this used to build first (one `String` and one map
    /// node per key, dropped right after).
    pub fn from_fields_v1(raw: &[u8]) -> Result<Self, String> {
        let doc =
            DynDoc::parse_with_limits(raw, ParseLimits::default()).map_err(|e| e.to_string())?;
        let root = doc.root_ref();
        match root.kind() {
            ValueKind::Object => Ok(read_level(root)?.0.unwrap_or_default()),
            ValueKind::Null => Ok(Self::new()),
            _ => Err("FieldsV1 must be a JSON object".to_owned()),
        }
    }
}

/// `readIterV1`: the child set of one object and whether the object marks
/// its own element as a member.
fn read_level(v: ValueRef<'_>) -> Result<(Option<FieldSet>, bool), String> {
    if v.kind() != ValueKind::Object {
        return Err("FieldsV1 entries must be JSON objects".to_owned());
    }
    let mut set: Option<FieldSet> = None;
    let mut is_member = false;
    for (k, child) in v.object_entries() {
        if k == "." {
            is_member = true;
            continue;
        }
        let Some(pe) = PathElement::deserialize(k)? else {
            continue;
        };
        let (grand, child_member) = read_level(child)?;
        let s = set.get_or_insert_with(FieldSet::new);
        match grand {
            Some(g) => {
                if child_member {
                    s.insert_member(pe.clone());
                }
                s.set_child(pe, g);
            }
            None => {
                if child_member {
                    s.insert_member(pe);
                }
            }
        }
    }
    if set.is_none() {
        is_member = true;
    }
    Ok((set, is_member))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(n: &str) -> PathElement {
        PathElement::field(n)
    }

    #[test]
    fn fields_v1_canonical_order_and_markers() {
        let mut s = FieldSet::new();
        s.insert(&[f("spec"), f("replicas")]);
        let key = PathElement::Key(vec![("name".into(), Value::Str("app".into()))]);
        s.insert(&[f("spec"), f("containers"), key.clone()]);
        s.insert(&[f("spec"), f("containers"), key, f("image")]);
        s.insert(&[f("metadata"), f("labels"), f("a")]);
        s.insert(&[
            f("metadata"),
            f("finalizers"),
            PathElement::Value(Value::Str("x".into())),
        ]);
        let json = String::from_utf8(s.to_fields_v1()).unwrap();
        assert_eq!(
            json,
            r#"{"f:metadata":{"f:finalizers":{"v:\"x\"":{}},"f:labels":{"f:a":{}}},"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:image":{}}},"f:replicas":{}}}"#
        );
        let back = FieldSet::from_fields_v1(json.as_bytes()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.to_fields_v1(), json.as_bytes());
    }

    /// The previous decoder, through an owned [`Value`] tree.
    fn from_fields_v1_via_value(raw: &[u8]) -> Result<FieldSet, String> {
        fn level(v: &Value) -> Result<(Option<FieldSet>, bool), String> {
            let Value::Map(m) = v else {
                return Err("FieldsV1 entries must be JSON objects".to_owned());
            };
            let mut set: Option<FieldSet> = None;
            let mut is_member = false;
            for (k, child) in m {
                if k == "." {
                    is_member = true;
                    continue;
                }
                let Some(pe) = PathElement::deserialize(k)? else {
                    continue;
                };
                let (grand, child_member) = level(child)?;
                let s = set.get_or_insert_with(FieldSet::new);
                if child_member {
                    s.insert_member(pe.clone());
                }
                if let Some(g) = grand {
                    s.set_child(pe, g);
                }
            }
            if set.is_none() {
                is_member = true;
            }
            Ok((set, is_member))
        }
        let v = Value::from_json(raw, ParseLimits::default()).map_err(|e| e.to_string())?;
        match &v {
            Value::Map(_) => Ok(level(&v)?.0.unwrap_or_default()),
            Value::Null => Ok(FieldSet::new()),
            _ => Err("FieldsV1 must be a JSON object".to_owned()),
        }
    }

    /// Decoding straight from the parsed document equals decoding through
    /// the owned value tree: sets, encodings and error messages.
    #[test]
    fn fields_v1_decode_matches_value_tree_decoder() {
        let corpus: &[&[u8]] = &[
            b"null",
            b"{}",
            b"[]",
            b"1",
            b"\"s\"",
            b"{",
            b"",
            br#"{"f:a":{}}"#,
            br#"{".":{},"f:a":{}}"#,
            br#"{"f:a":{".":{},"f:b":{}},"f:c":{"f:d":{"f:e":{}}}}"#,
            br#"{"f:a":{"f:x":{}},"f:a":{"f:y":{}}}"#,
            br#"{"f:a":{"f:x":{}},"f:a":{}}"#,
            br#"{"zz":{},"f-data":{}}"#,
            br#"{"f-data":{},"zz":{}}"#,
            br#"{"f:a":1}"#,
            br#"{"f:a":{"f:b":[]}}"#,
            br#"{"f:a":{},"x:future":{"f:q":{}},"f:b":{"y:z":{}}}"#,
            br#"{"k:{\"name\":\"a\",\"port\":80}":{".":{},"f:v":{}},"k:{\"name\":\"b\"}":{}}"#,
            br#"{"k:[1]":{}}"#,
            br#"{"k:{bad":{}}"#,
            br#"{"v:\"x\"":{},"v:1":{},"v:1.0":{},"v:true":{},"v:null":{},"v:[1,2]":{}}"#,
            br#"{"v:1.0":{"f:a":{}},"v:1":{"f:b":{}}}"#,
            br#"{"i:0":{},"i:-3":{},"i:x":{}}"#,
            br#"{"f:\u00e9\u2028<&>":{},"f:a\"b":{"f:\\":{}},"f:\ud800":{}}"#,
            br#"{"f:":{},"f":{}}"#,
            br#"{"\u0066:a":{"\u002e":{}}}"#,
        ];
        for raw in corpus {
            let got = FieldSet::from_fields_v1(raw);
            let want = from_fields_v1_via_value(raw);
            assert_eq!(got, want, "{}", String::from_utf8_lossy(raw));
            if let (Ok(g), Ok(w)) = (&got, &want) {
                assert_eq!(g.to_fields_v1(), w.to_fields_v1());
            }
        }
    }

    /// The reused-scratch `FieldsV1` key writer emits exactly the JSON
    /// string of [`PathElement::serialize`].
    #[test]
    fn fields_v1_key_matches_serialize() {
        let map = Value::from_json(
            br#"{"b":[1,2.5,"x"],"a":{"c":null}}"#,
            ParseLimits::default(),
        )
        .unwrap();
        let elements = [
            PathElement::field("a"),
            PathElement::field(""),
            PathElement::field("a\"b<&>\u{2028}\u{e9}\t\\/"),
            PathElement::Key(vec![
                ("name".into(), Value::Str("app".into())),
                ("port".into(), Value::Int(80)),
            ]),
            PathElement::Key(vec![
                ("f".into(), Value::Float(1e21)),
                ("q\"<".into(), Value::Float(-0.5)),
                ("z".into(), map.clone()),
            ]),
            PathElement::Key(Vec::new()),
            PathElement::Value(Value::Str("x\"y\u{2029}".into())),
            PathElement::Value(Value::Float(1.5)),
            PathElement::Value(Value::Float(1e-7)),
            PathElement::Value(Value::Int(i64::MIN)),
            PathElement::Value(Value::Null),
            PathElement::Value(Value::Bool(true)),
            PathElement::Value(Value::List(vec![Value::Int(1), Value::Str("&".into())])),
            PathElement::Value(map),
            PathElement::Index(0),
            PathElement::Index(-5),
            PathElement::Index(i64::MAX),
        ];
        let mut scratch = b"stale".to_vec();
        for pe in &elements {
            let mut want = Vec::new();
            rk_api_meta::write_json_string(&pe.serialize(), &mut want);
            let mut got = b"prefix".to_vec();
            pe.write_fields_v1_key(&mut scratch, &mut got);
            assert_eq!(got.get(6..), Some(want.as_slice()), "{pe:?}");
            let mut set = FieldSet::new();
            set.insert(&[pe.clone(), PathElement::field("x")]);
            set.insert(std::slice::from_ref(pe));
            let mut doc = b"{".to_vec();
            doc.extend_from_slice(&want);
            doc.extend_from_slice(br#":{".":{},"f:x":{}}}"#);
            assert_eq!(set.to_fields_v1(), doc, "{pe:?}");
        }
    }

    /// The previous `insert`: clones every element of the path.
    fn insert_cloning(s: &mut FieldSet, path: &[PathElement]) {
        match path {
            [] => {}
            [last] => {
                s.members.insert(last.clone());
            }
            [first, rest @ ..] => {
                insert_cloning(s.children.entry(first.clone()).or_default(), rest);
            }
        }
    }

    /// `insert` builds the same set as the cloning insert for any sequence
    /// of (overlapping, repeated, prefix-of-each-other) paths.
    #[test]
    fn insert_matches_cloning_insert() {
        let alphabet = [
            f("a"),
            f("b"),
            PathElement::Key(vec![("name".into(), Value::Str("x".into()))]),
            PathElement::Value(Value::Int(1)),
            PathElement::Value(Value::Float(1.0)),
            PathElement::Index(0),
        ];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).unwrap() % n
        };
        for _ in 0..200 {
            let (mut got, mut want) = (FieldSet::new(), FieldSet::new());
            for _ in 0..next(24) {
                let path: Vec<PathElement> = (0..next(5))
                    .map(|_| alphabet[next(alphabet.len())].clone())
                    .collect();
                got.insert(&path);
                insert_cloning(&mut want, &path);
            }
            assert_eq!(got, want);
            assert_eq!(got.to_fields_v1(), want.to_fields_v1());
            assert_eq!(got.paths(), want.paths());
        }
    }

    #[test]
    fn set_algebra() {
        let mut a = FieldSet::new();
        a.insert(&[f("a"), f("b")]);
        a.insert(&[f("a")]);
        a.insert(&[f("c")]);
        let mut b = FieldSet::new();
        b.insert(&[f("a")]);
        let d = a.difference(&b);
        assert!(d.has(&[f("a"), f("b")]) && !d.has(&[f("a")]) && d.has(&[f("c")]));
        let r = a.recursive_difference(&b);
        assert!(!r.has(&[f("a"), f("b")]) && r.has(&[f("c")]));
        let i = a.intersection(&b);
        assert!(i.has(&[f("a")]) && !i.has(&[f("c")]));
        assert_eq!(a.union(&b), a);
        assert_eq!(
            a.paths()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [".a", ".c", ".a.b"]
        );
    }

    #[test]
    fn fields_v1_keys_require_the_colon_delimiter() {
        // A malformed key is an error (PUT then falls back to the live
        // ownership) instead of a silently dropped path.
        let err = FieldSet::from_fields_v1(br#"{"f-data":{}}"#).unwrap_err();
        assert_eq!(err, "missing colon: f-data");
        assert!(FieldSet::from_fields_v1(br#"{"f:a":{"fx":{}}}"#).is_err());
        assert!(FieldSet::from_fields_v1(br#"{"f":{}}"#).is_err());
        // A properly delimited unknown type is ignored (future versions).
        let s = FieldSet::from_fields_v1(br#"{"f:a":{},"x:future":{}}"#).unwrap();
        let mut want = FieldSet::new();
        want.insert(&[f("a")]);
        assert_eq!(s, want);
        assert_eq!(PathElement::deserialize("x:").unwrap(), None);
        assert_eq!(
            PathElement::deserialize("f:").unwrap(),
            Some(PathElement::field(""))
        );
    }

    #[test]
    fn path_rendering() {
        let p = Path(vec![
            f("spec"),
            f("ports"),
            PathElement::Key(vec![
                ("containerPort".into(), Value::Int(80)),
                ("protocol".into(), Value::Str("TCP".into())),
            ]),
            PathElement::Value(Value::Str("v".into())),
            PathElement::Index(3),
        ]);
        assert_eq!(
            p.to_string(),
            r#".spec.ports[containerPort=80,protocol="TCP"][="v"][3]"#
        );
    }

    #[test]
    fn remove_set_and_remove_reset_paths_match_allocating_ops() {
        let mut base = FieldSet::new();
        for i in 0..24 {
            base.insert(&[f(&format!("k{i:02}"))]);
            base.insert(&[f(&format!("k{i:02}")), f("leaf")]);
        }
        base.insert(&[f("metadata")]);
        base.insert(&[f("metadata"), f("name")]);
        base.insert(&[f("metadata"), f("labels"), f("app")]);
        base.insert(&[f("spec"), f("replicas")]);
        base.insert(&[f("spec"), f("template"), f("spec")]);

        // Exact-path `remove_set` matches `difference`.
        let mut rem = FieldSet::new();
        rem.insert(&[f("metadata")]);
        rem.insert(&[f("metadata"), f("name")]);
        rem.insert(&[f("k03")]);
        rem.insert(&[f("k20"), f("leaf")]);
        let want_diff = base.difference(&rem);
        let mut got_diff = base.clone();
        got_diff.remove_set(&rem);
        assert_eq!(got_diff, want_diff);

        // Recursive `remove_reset_paths` matches `recursive_difference` on both wide (>16)
        // and narrow (<=16) levels.
        let paths: &[&[&str]] = &[&["spec"], &["metadata", "labels"], &["k21"]];
        let mut reset = FieldSet::new();
        for p in paths {
            let elems: Vec<PathElement> = p.iter().map(|n| f(n)).collect();
            reset.insert(&elems);
        }
        let want_reset = base.recursive_difference(&reset);
        let mut got_reset = base;
        got_reset.remove_reset_paths(paths);
        assert_eq!(got_reset, want_reset);
    }
}
