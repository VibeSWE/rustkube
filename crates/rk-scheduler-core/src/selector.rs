//! Compiled, interned label sets and selectors (`labels.Selector`,
//! `v1.NodeSelectorTerm`, `fwk.AffinityTerm`) with upstream-exact matching.

use crate::input::{LabelSelectorInput, NodeSelectorTermInput, RequirementInput};
use crate::intern::{Interner, Sym, SymMarks};

/// Interned label set sorted by key (binary-searched in hot loops).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels(Box<[(Sym, Sym)]>);

impl Labels {
    /// Interns and sorts `pairs` (later duplicates win, like a Go map literal).
    pub fn compile(interner: &mut Interner, pairs: &[(String, String)]) -> Self {
        let mut v: Vec<(Sym, Sym)> = Vec::with_capacity(pairs.len());
        for (k, val) in pairs {
            let k = interner.intern(k);
            let val = interner.intern(val);
            if let Some(slot) = v.iter_mut().find(|(ek, _)| *ek == k) {
                slot.1 = val;
            } else {
                v.push((k, val));
            }
        }
        v.sort_unstable_by_key(|&(k, _)| k);
        Self(v.into_boxed_slice())
    }

    /// Value of `key`, if present.
    #[inline]
    #[must_use]
    pub fn get(&self, key: Sym) -> Option<Sym> {
        self.0
            .binary_search_by_key(&key, |&(k, _)| k)
            .ok()
            .and_then(|i| self.0.get(i))
            .map(|&(_, v)| v)
    }

    /// `true` when `key` is present.
    #[inline]
    #[must_use]
    pub fn has(&self, key: Sym) -> bool {
        self.get(key).is_some()
    }

    /// Sorted `(key, value)` pairs.
    #[inline]
    #[must_use]
    pub fn pairs(&self) -> &[(Sym, Sym)] {
        &self.0
    }

    /// `true` when there are no labels.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        for &(k, v) in &self.0 {
            marks.mark(k);
            marks.mark(v);
        }
    }
}

/// Selector operator.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SelOp {
    /// `In` / `=` / `==`.
    In,
    /// `NotIn` / `!=`.
    NotIn,
    /// `Exists`.
    Exists,
    /// `DoesNotExist`.
    DoesNotExist,
    /// `Gt` (node selectors only).
    Gt,
    /// `Lt` (node selectors only).
    Lt,
}

/// One compiled `labels.Requirement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    key: Sym,
    op: SelOp,
    /// Sorted values for `In`/`NotIn`.
    values: Box<[Sym]>,
    /// Integer operand for `Gt`/`Lt`.
    num: i64,
}

impl Requirement {
    /// Upstream `labels.Requirement.Matches`.
    #[inline]
    #[must_use]
    pub fn matches(&self, labels: &Labels, interner: &Interner) -> bool {
        let v = labels.get(self.key);
        match self.op {
            SelOp::In => v.is_some_and(|v| self.values.binary_search(&v).is_ok()),
            SelOp::NotIn => v.is_none_or(|v| self.values.binary_search(&v).is_err()),
            SelOp::Exists => v.is_some(),
            SelOp::DoesNotExist => v.is_none(),
            SelOp::Gt => v
                .and_then(|v| interner.int_value(v))
                .is_some_and(|n| n > self.num),
            SelOp::Lt => v
                .and_then(|v| interner.int_value(v))
                .is_some_and(|n| n < self.num),
        }
    }

    /// Compiles one requirement; `None` when invalid (unknown operator, wrong
    /// value arity, non-integer `Gt`/`Lt` operand, or `Gt`/`Lt` when
    /// `allow_numeric` is false as for `metav1.LabelSelector`).
    fn compile(
        interner: &mut Interner,
        req: &RequirementInput,
        allow_numeric: bool,
    ) -> Option<Self> {
        let op = match req.operator.as_str() {
            "In" | "=" | "==" => SelOp::In,
            "NotIn" | "!=" => SelOp::NotIn,
            "Exists" => SelOp::Exists,
            "DoesNotExist" => SelOp::DoesNotExist,
            "Gt" if allow_numeric => SelOp::Gt,
            "Lt" if allow_numeric => SelOp::Lt,
            _ => return None,
        };
        let key = interner.intern(&req.key);
        match op {
            SelOp::In | SelOp::NotIn => {
                if req.values.is_empty() {
                    return None;
                }
                let mut values: Vec<Sym> = req.values.iter().map(|v| interner.intern(v)).collect();
                values.sort_unstable();
                values.dedup();
                Some(Self {
                    key,
                    op,
                    values: values.into_boxed_slice(),
                    num: 0,
                })
            }
            SelOp::Exists | SelOp::DoesNotExist => req.values.is_empty().then(|| Self {
                key,
                op,
                values: Box::default(),
                num: 0,
            }),
            SelOp::Gt | SelOp::Lt => {
                let [only] = req.values.as_slice() else {
                    return None;
                };
                let num = crate::intern::parse_go_int64(only)?;
                Some(Self {
                    key,
                    op,
                    values: Box::default(),
                    num,
                })
            }
        }
    }

    fn in_single(key: Sym, value: Sym, op: SelOp) -> Self {
        Self {
            key,
            op,
            values: Box::new([value]),
            num: 0,
        }
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            key,
            op: _,
            values,
            num: _,
        } = self;
        marks.mark(*key);
        for &v in values {
            marks.mark(v);
        }
    }
}

/// Compiled `labels.Selector`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LabelSelector {
    /// `labels.Nothing()` (nil selector or invalid selector).
    #[default]
    Nothing,
    /// Conjunction of requirements (empty = `labels.Everything()`).
    Reqs(Box<[Requirement]>),
}

impl LabelSelector {
    /// `metav1.LabelSelectorAsSelector`: `None` selects nothing; an invalid
    /// requirement also selects nothing (upstream surfaces it as an error).
    pub fn compile(interner: &mut Interner, sel: Option<&LabelSelectorInput>) -> Self {
        let Some(sel) = sel else {
            return Self::Nothing;
        };
        let mut reqs = Vec::with_capacity(sel.match_labels.len() + sel.match_expressions.len());
        for (k, v) in &sel.match_labels {
            let k = interner.intern(k);
            let v = interner.intern(v);
            reqs.push(Requirement::in_single(k, v, SelOp::In));
        }
        for expr in &sel.match_expressions {
            match Requirement::compile(interner, expr, false) {
                Some(r) => reqs.push(r),
                None => return Self::Nothing,
            }
        }
        Self::Reqs(reqs.into_boxed_slice())
    }

    /// `selector.Matches(labels)`.
    #[inline]
    #[must_use]
    pub fn matches(&self, labels: &Labels, interner: &Interner) -> bool {
        #[cfg(test)]
        crate::work::bump(crate::work::SELECTOR_EVALS);
        match self {
            Self::Nothing => false,
            Self::Reqs(reqs) => reqs.iter().all(|r| r.matches(labels, interner)),
        }
    }

    /// `selector.Empty()` (`Everything`, i.e. zero requirements).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Reqs(r) if r.is_empty())
    }

    /// Appends `key In (value)` / `key NotIn (value)` for every `keys` entry
    /// present in `pod_labels` (`matchLabelKeys` / `mismatchLabelKeys`).
    /// A `Nothing` selector is left untouched.
    pub fn merge_label_keys(
        &mut self,
        interner: &mut Interner,
        keys: &[String],
        pod_labels: &Labels,
        op: SelOp,
    ) {
        let Self::Reqs(reqs) = self else {
            return;
        };
        let mut merged: Vec<Requirement> = reqs.to_vec();
        let mut changed = false;
        for key in keys {
            let k = interner.intern(key);
            if let Some(v) = pod_labels.get(k) {
                merged.push(Requirement::in_single(k, v, op));
                changed = true;
            }
        }
        if changed {
            *reqs = merged.into_boxed_slice();
        }
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        match self {
            Self::Nothing => {}
            Self::Reqs(reqs) => {
                for r in reqs {
                    r.mark_syms(marks);
                }
            }
        }
    }
}

/// `matchFields` requirement on `metadata.name`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FieldReq {
    negate: bool,
    values: Box<[Sym]>,
}

/// Compiled non-empty, valid `v1.NodeSelectorTerm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTerm {
    exprs: Box<[Requirement]>,
    fields: Box<[FieldReq]>,
}

impl NodeTerm {
    /// Compiles a term; `None` for an empty term (selects nothing) or an
    /// invalid one (upstream lazy-error terms never match).
    pub fn compile(interner: &mut Interner, term: &NodeSelectorTermInput) -> Option<Self> {
        if term.match_expressions.is_empty() && term.match_fields.is_empty() {
            return None;
        }
        let mut exprs = Vec::with_capacity(term.match_expressions.len());
        for e in &term.match_expressions {
            exprs.push(Requirement::compile(interner, e, true)?);
        }
        let mut fields = Vec::with_capacity(term.match_fields.len());
        for f in &term.match_fields {
            if f.key != "metadata.name" || f.values.len() != 1 {
                return None;
            }
            let negate = match f.operator.as_str() {
                "In" => false,
                "NotIn" => true,
                _ => return None,
            };
            let mut values: Vec<Sym> = f.values.iter().map(|v| interner.intern(v)).collect();
            values.sort_unstable();
            fields.push(FieldReq {
                negate,
                values: values.into_boxed_slice(),
            });
        }
        Some(Self {
            exprs: exprs.into_boxed_slice(),
            fields: fields.into_boxed_slice(),
        })
    }

    /// Term match against a node's labels and name.
    #[inline]
    #[must_use]
    pub fn matches(&self, labels: &Labels, node_name: Sym, interner: &Interner) -> bool {
        self.exprs.iter().all(|r| r.matches(labels, interner))
            && self.fields.iter().all(|f| {
                let found = f.values.binary_search(&node_name).is_ok();
                found != f.negate
            })
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self { exprs, fields } = self;
        for r in exprs {
            r.mark_syms(marks);
        }
        for f in fields {
            let FieldReq { negate: _, values } = f;
            for &v in values {
                marks.mark(v);
            }
        }
    }
}

/// Evaluates uncompiled [`NodeSelectorTermInput`]s (OR across terms, AND within
/// a term) against an interned node without mutating `interner`.
///
/// An empty term matches nothing (matching upstream `nodeaffinity.NewNodeSelector`),
/// and an empty `terms` slice matches nothing.
#[must_use]
pub fn matches_node_selector_terms(
    terms: &[NodeSelectorTermInput],
    labels: &Labels,
    node_name: Sym,
    interner: &Interner,
) -> bool {
    let node_name_str = interner.resolve(node_name);
    terms.iter().any(|t| {
        if t.match_expressions.is_empty() && t.match_fields.is_empty() {
            return false;
        }
        let exprs_ok = t
            .match_expressions
            .iter()
            .all(|r| matches_raw_label_req(r, labels, interner));
        if !exprs_ok {
            return false;
        }
        t.match_fields.iter().all(|f| {
            if f.key != "metadata.name" || f.values.is_empty() {
                return false;
            }
            let found = f.values.iter().any(|v| v == node_name_str);
            match f.operator.as_str() {
                "In" => found,
                "NotIn" => !found,
                _ => false,
            }
        })
    })
}

fn matches_raw_label_req(req: &RequirementInput, labels: &Labels, interner: &Interner) -> bool {
    let label_val = interner
        .get(&req.key)
        .and_then(|k| labels.get(k))
        .map(|v| interner.resolve(v));
    match req.operator.as_str() {
        "In" | "=" | "==" => {
            !req.values.is_empty() && label_val.is_some_and(|v| req.values.iter().any(|x| x == v))
        }
        "NotIn" | "!=" => {
            !req.values.is_empty() && label_val.is_none_or(|v| req.values.iter().all(|x| x != v))
        }
        "Exists" => req.values.is_empty() && label_val.is_some(),
        "DoesNotExist" => req.values.is_empty() && label_val.is_none(),
        "Gt" | "Lt" => {
            let [only] = req.values.as_slice() else {
                return false;
            };
            let Some(rhs) = crate::intern::parse_go_int64(only) else {
                return false;
            };
            let Some(lhs) = label_val.and_then(crate::intern::parse_go_int64) else {
                return false;
            };
            if req.operator == "Gt" {
                lhs > rhs
            } else {
                lhs < rhs
            }
        }
        _ => false,
    }
}

/// `fwk.AffinityTerm` (namespaces resolved, selectors compiled).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffinityTerm {
    /// Pod label selector (with `matchLabelKeys`/`mismatchLabelKeys` merged).
    pub selector: LabelSelector,
    /// Explicit namespaces (sorted); the owning pod's namespace when both
    /// `namespaces` and `namespaceSelector` are unset.
    pub namespaces: Box<[Sym]>,
    /// Namespace label selector (`Nothing` when unset).
    pub ns_selector: LabelSelector,
    /// `topologyKey`.
    pub topology_key: Sym,
}

impl AffinityTerm {
    /// Upstream `AffinityTerm.Matches(pod, nsLabels)`: the target pod's
    /// namespace is listed or its namespace labels match the namespace
    /// selector, and its labels match the pod selector. With unknown namespace
    /// labels (`None`) only an empty (`Everything`) namespace selector matches,
    /// mirroring upstream matching against a nil label set.
    #[inline]
    #[must_use]
    pub fn matches(
        &self,
        pod_ns: Sym,
        pod_labels: &Labels,
        ns_labels: Option<&Labels>,
        interner: &Interner,
    ) -> bool {
        self.matches_with(pod_ns, pod_labels, || ns_labels, interner)
    }

    /// [`Self::matches`] resolving the target namespace's labels lazily:
    /// `ns_labels` runs only when `pod_ns` is not listed and the term has a
    /// namespace selector (`Nothing` matches no label set, known or not), so
    /// the common own-namespace term never probes the namespace index.
    #[inline]
    #[must_use]
    pub(crate) fn matches_with<'l>(
        &self,
        pod_ns: Sym,
        pod_labels: &Labels,
        ns_labels: impl FnOnce() -> Option<&'l Labels>,
        interner: &Interner,
    ) -> bool {
        let ns_ok = self.namespaces.binary_search(&pod_ns).is_ok()
            || match &self.ns_selector {
                LabelSelector::Nothing => false,
                sel => match ns_labels() {
                    Some(l) => sel.matches(l, interner),
                    None => sel.is_empty(),
                },
            };
        ns_ok && self.selector.matches(pod_labels, interner)
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            selector,
            namespaces,
            ns_selector,
            topology_key,
        } = self;
        selector.mark_syms(marks);
        for &ns in namespaces {
            marks.mark(ns);
        }
        ns_selector.mark_syms(marks);
        marks.mark(*topology_key);
    }
}

/// `(weight, term)` preferred affinity term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedAffinityTerm {
    /// Term weight (`1..=100`).
    pub weight: i32,
    /// Term.
    pub term: AffinityTerm,
}
