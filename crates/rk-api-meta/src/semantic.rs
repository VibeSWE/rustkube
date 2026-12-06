//! `apiequality.Semantic.DeepEqual` for generated API types.
//!
//! Upstream compares immutable fields with
//! `k8s.io/apimachinery/pkg/api/equality.Semantic.DeepEqual`
//! (`third_party/forked/golang/reflect`): unlike `reflect.DeepEqual`, an
//! **empty** slice or map equals a **nil** one, and quantities compare by
//! value. Pointers keep their identity of presence: a nil `*T` never equals
//! a pointer to an empty `T`.
//!
//! The generated types spell a nullable Go slice / map as
//! `Option<Vec<_>>` / `Option<BTreeMap<_, _>>`, so `{"nodeSelector": {}}`
//! decodes to `Some(empty)` while an omitted field is `None`.
//! [`semantic_eq`] compares the two after folding every empty nullable
//! collection to `None`; [`Quantity`](crate::Quantity) equality is already
//! by value.

use std::collections::BTreeMap;

use crate::schema::{FieldVisitorMut, Message, Value, ValueVisitor, ValueVisitorMut, WellKnown};

/// `true` for an empty slice / map / byte string value.
#[derive(Default)]
struct EmptyCollection(bool);

impl ValueVisitor for EmptyCollection {
    fn bool(&mut self, _: bool) {}
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, v: &[u8]) {
        self.0 = v.is_empty();
    }
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, _: &M) {}
    fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.0 = v.is_empty();
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.0 = v.is_empty();
    }
}

/// Folds every empty nullable slice / map to nil, depth first.
struct NilEmpty;

impl FieldVisitorMut for NilEmpty {
    fn field<T: Value + Default>(&mut self, _: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl ValueVisitorMut for NilEmpty {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        let mut i = 0;
        while i < M::FIELD_COUNT {
            v.visit_field_mut(i, self);
            i += 1;
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        let Some(inner) = v.as_mut() else {
            return;
        };
        inner.accept_mut(self);
        let mut probe = EmptyCollection::default();
        inner.accept(&mut probe);
        if probe.0 {
            *v = None;
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        for x in v {
            x.accept_mut(self);
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        for x in v.values_mut() {
            x.accept_mut(self);
        }
    }
}

/// Folds every empty nullable slice / map inside `v` to `None` (the
/// canonical form [`semantic_eq`] compares).
pub fn normalize_empty<T: Value>(v: &mut T) {
    v.accept_mut(&mut NilEmpty);
}

/// `apiequality.Semantic.DeepEqual(a, b)`: equal, or different only in
/// nil-versus-empty slices and maps.
#[must_use]
pub fn semantic_eq<T: Value + Clone + PartialEq>(a: &T, b: &T) -> bool {
    if a == b {
        return true;
    }
    let (mut a, mut b) = (a.clone(), b.clone());
    normalize_empty(&mut a);
    normalize_empty(&mut b);
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta_v1::{LabelSelector, LabelSelectorRequirement, ObjectMeta};

    #[test]
    fn nil_and_empty_collections_are_equal_at_any_depth() {
        let nil = LabelSelector::default();
        let empty = LabelSelector {
            match_labels: Some(BTreeMap::new()),
            match_expressions: Vec::new(),
        };
        assert_ne!(nil, empty);
        assert!(semantic_eq(&nil, &empty));
        // Nested: an Option<Box<message>> holding the difference.
        let a: Option<Box<LabelSelector>> = Some(Box::new(nil.clone()));
        let b: Option<Box<LabelSelector>> = Some(Box::new(empty.clone()));
        assert!(semantic_eq(&a, &b));
        // A nil pointer is NOT a pointer to an empty struct.
        assert!(!semantic_eq(&None, &a));
        // Top-level nullable map.
        let m: Option<BTreeMap<String, String>> = Some(BTreeMap::new());
        assert!(semantic_eq(&m, &None));
        let meta_nil = ObjectMeta::default();
        let meta_empty = ObjectMeta {
            labels: Some(BTreeMap::new()),
            annotations: Some(BTreeMap::new()),
            ..ObjectMeta::default()
        };
        assert!(semantic_eq(&meta_nil, &meta_empty));
    }

    #[test]
    fn real_differences_stay_differences() {
        let a = LabelSelector {
            match_labels: Some([("k".to_owned(), "v".to_owned())].into_iter().collect()),
            match_expressions: Vec::new(),
        };
        let mut b = a.clone();
        assert!(semantic_eq(&a, &b));
        b.match_expressions
            .push(LabelSelectorRequirement::default());
        assert!(!semantic_eq(&a, &b));
        assert!(!semantic_eq(&a, &LabelSelector::default()));
        // An empty string is not a nil pointer.
        assert!(!semantic_eq(&Some(String::new()), &None));
    }
}
