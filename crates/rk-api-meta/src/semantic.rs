//! Semantic deep equality (`k8s.io/apimachinery/pkg/api/equality.Semantic`)
//! for generated Kubernetes API types.
//!
//! Port of `k8s.io/apimachinery/pkg/api/equality.Semantic.DeepEqual`
//! (`staging/src/k8s.io/apimachinery/pkg/api/equality/semantic.go:29-52`,
//! `third_party/forked/golang/reflect/deep_equal.go:104-290`):
//!
//! * **Nil vs. empty collections**: a `None` (`nil`) slice, byte slice or map
//!   equals `Some(empty)` (`equateNilAndEmpty = true`, `deep_equal.go:160, 212`).
//!   Pointers to structs, scalars or well-known values (`Option<Box<M>>`,
//!   `Option<i32>`, `Option<Quantity>`, `Option<RawExtension>`, ...) still treat
//!   `None != Some(_)` (`deep_equal.go:107, 202`).
//! * **Well-known types**: [`crate::Quantity`] compares numerically (`Cmp == 0`,
//!   so `"1000m" == "1"` and `"1Gi" == "1024Mi"`), [`crate::Time`] and
//!   [`crate::MicroTime`] compare UTC instants, and [`crate::RawExtension`] /
//!   [`crate::Json`] equate `Raw: nil` (`None`) with `Raw: []byte{}` (`Some([])`)
//!   because Go's `runtime.RawExtension.Raw` / `apiextensions/v1.JSON.Raw` is a
//!   `[]byte` slice subject to `equateNilAndEmpty = true` (while `Raw: nil` !=
//!   `Raw: []byte("{}")`, and `*RawExtension` `None` != `Some(default)`).
//! * **Known `Any` limitation**: [`crate::Any`] stores canonical JSON bytes
//!   without a separate Go runtime type tag, so `Any` values decoded from `1`
//!   and `1.0` compare equal here (`"1" == "1"`), whereas Go's
//!   `reflect.DeepEqual` preserves `int64` vs. `float64` and compares them
//!   unequal.
//! * Zero-allocation descriptor traversal with zero `unsafe`.

use core::any::Any as StdAny;
use std::collections::BTreeMap;

use crate::schema::{
    FieldVisitor, FieldVisitorMut, Message, Value, ValueVisitor, ValueVisitorMut, WellKnown,
};
use crate::wellknown::WellKnownRef;

/// `true` for an empty slice / map / byte string value (the Go types for which
/// `equateNilAndEmpty` treats `nil == empty`), and `false` for scalars,
/// structs, well-known values and nested options.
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

fn is_empty_collection<T: Value>(v: &T) -> bool {
    let mut probe = EmptyCollection::default();
    v.accept(&mut probe);
    probe.0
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
        if is_empty_collection(inner) {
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

/// Folds every empty nullable slice / map inside `v` to `None`.
pub fn normalize_empty<T: Value>(v: &mut T) {
    v.accept_mut(&mut NilEmpty);
}

fn well_known_eq<W: WellKnown>(a: &W, b: &W) -> bool {
    match (WellKnownRef::of(a), WellKnownRef::of(b)) {
        (Some(WellKnownRef::Time(x)), Some(WellKnownRef::Time(y))) => x == y,
        (Some(WellKnownRef::MicroTime(x)), Some(WellKnownRef::MicroTime(y))) => x == y,
        (Some(WellKnownRef::Duration(x)), Some(WellKnownRef::Duration(y))) => x == y,
        (Some(WellKnownRef::Quantity(x)), Some(WellKnownRef::Quantity(y))) => x == y,
        (Some(WellKnownRef::IntOrString(x)), Some(WellKnownRef::IntOrString(y))) => x == y,
        (Some(WellKnownRef::FieldsV1(x)), Some(WellKnownRef::FieldsV1(y))) => x == y,
        (Some(WellKnownRef::RawExtension(x)), Some(WellKnownRef::RawExtension(y))) => {
            x.raw().unwrap_or(&[]) == y.raw().unwrap_or(&[])
        }
        (Some(WellKnownRef::Json(x)), Some(WellKnownRef::Json(y))) => {
            x.raw().unwrap_or(&[]) == y.raw().unwrap_or(&[])
        }
        (Some(WellKnownRef::Any(x)), Some(WellKnownRef::Any(y))) => x.as_json() == y.as_json(),
        _ => false,
    }
}

struct EqVisitor<'a> {
    other: &'a dyn StdAny,
    eq: bool,
}

impl EqVisitor<'_> {
    fn downcast_boxed<T: 'static>(&self) -> Option<&T> {
        self.other
            .downcast_ref::<T>()
            .or_else(|| self.other.downcast_ref::<Box<T>>().map(Box::as_ref))
    }
}

struct FieldEqVisitor<'a, M> {
    other: &'a M,
    eq: bool,
}

impl<M: Message> FieldVisitor for FieldEqVisitor<'_, M> {
    fn field<T: Value>(&mut self, idx: u8, a: &T) {
        struct Second<'a, T: Value> {
            first: &'a T,
            eq: bool,
        }
        impl<T: Value> FieldVisitor for Second<'_, T> {
            fn field<U: Value>(&mut self, _idx: u8, b: &U) {
                let b_any: &dyn StdAny = b;
                self.eq = b_any
                    .downcast_ref::<T>()
                    .is_some_and(|b| semantic_eq(self.first, b));
            }
        }
        let mut second = Second {
            first: a,
            eq: false,
        };
        self.other.visit_field(idx, &mut second);
        self.eq = second.eq;
    }
}

impl ValueVisitor for EqVisitor<'_> {
    fn bool(&mut self, a: bool) {
        self.eq = self.downcast_boxed::<bool>() == Some(&a);
    }

    fn i32(&mut self, a: i32) {
        self.eq = self.downcast_boxed::<i32>() == Some(&a);
    }

    fn i64(&mut self, a: i64) {
        self.eq = self.downcast_boxed::<i64>() == Some(&a);
    }

    fn u32(&mut self, a: u32) {
        self.eq = self.downcast_boxed::<u32>() == Some(&a);
    }

    fn u64(&mut self, a: u64) {
        self.eq = self.downcast_boxed::<u64>() == Some(&a);
    }

    #[allow(clippy::float_cmp)] // Go `reflect.DeepEqual` compares float64 via `==`.
    fn f64(&mut self, a: f64) {
        self.eq = self.downcast_boxed::<f64>().is_some_and(|&b| a == b);
    }

    fn str(&mut self, a: &str) {
        self.eq = self
            .downcast_boxed::<String>()
            .is_some_and(|b| a == b.as_str());
    }

    fn bytes(&mut self, a: &[u8]) {
        self.eq = self
            .downcast_boxed::<Vec<u8>>()
            .is_some_and(|b| a == b.as_slice());
    }

    fn well_known<W: WellKnown>(&mut self, a: &W) {
        self.eq = self
            .downcast_boxed::<W>()
            .is_some_and(|b| well_known_eq(a, b));
    }

    fn message<M: Message>(&mut self, a: &M) {
        let Some(b) = self.downcast_boxed::<M>() else {
            self.eq = false;
            return;
        };
        for idx in 0..M::FIELD_COUNT {
            let mut fv = FieldEqVisitor { other: b, eq: true };
            a.visit_field(idx, &mut fv);
            if !fv.eq {
                self.eq = false;
                return;
            }
        }
        self.eq = true;
    }

    fn option<T: Value + Default>(&mut self, a: Option<&T>) {
        let Some(b) = self.downcast_boxed::<Option<T>>() else {
            self.eq = false;
            return;
        };
        self.eq = match (a, b.as_ref()) {
            (None, None) => true,
            (Some(x), Some(y)) => semantic_eq(x, y),
            (None, Some(y)) => is_empty_collection(y),
            (Some(x), None) => is_empty_collection(x),
        };
    }

    fn list<T: Value + Default>(&mut self, a: &[T]) {
        let Some(b) = self.downcast_boxed::<Vec<T>>() else {
            self.eq = false;
            return;
        };
        self.eq = a.len() == b.len() && a.iter().zip(b).all(|(x, y)| semantic_eq(x, y));
    }

    fn map<T: Value + Default>(&mut self, a: &BTreeMap<String, T>) {
        let Some(b) = self.downcast_boxed::<BTreeMap<String, T>>() else {
            self.eq = false;
            return;
        };
        self.eq = a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|((ka, va), (kb, vb))| ka == kb && semantic_eq(va, vb));
    }
}

/// `apiequality.Semantic.DeepEqual(a, b)`: zero-allocation semantic equality
/// for generated Kubernetes API [`Value`] / [`Message`] types.
///
/// Equates `None` and empty collections (`Vec<T>`, `Vec<u8>`,
/// `BTreeMap<String, T>`), equates `RawExtension` / `Json` `Raw: nil` with
/// `Raw: []byte{}`, compares [`crate::Quantity`] numerically and
/// [`crate::Time`] / [`crate::MicroTime`] by UTC instant, and preserves
/// `None != Some(_)` for pointers.
#[must_use]
pub fn semantic_eq<T: Value>(a: &T, b: &T) -> bool {
    let mut visitor = EqVisitor {
        other: b,
        eq: false,
    };
    a.accept(&mut visitor);
    visitor.eq
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta_v1::{LabelSelector, LabelSelectorRequirement, ObjectMeta};
    use crate::{Json, Quantity, RawExtension};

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
        // Nested inside ObjectMeta.
        let meta_nil = ObjectMeta::default();
        let meta_empty = ObjectMeta {
            labels: Some(BTreeMap::new()),
            annotations: Some(BTreeMap::new()),
            ..ObjectMeta::default()
        };
        assert_ne!(meta_nil, meta_empty);
        assert!(semantic_eq(&meta_nil, &meta_empty));
        // Non-empty differs.
        let non_empty = LabelSelector {
            match_expressions: vec![LabelSelectorRequirement {
                key: "a".to_owned(),
                operator: "Exists".to_owned(),
                values: Vec::new(),
            }],
            ..LabelSelector::default()
        };
        assert!(!semantic_eq(&non_empty, &LabelSelector::default()));
        // Pointer to empty string still differs from nil.
        assert!(!semantic_eq(&Some(String::new()), &None));
    }

    #[test]
    fn quantity_numeric_equality() {
        let a = Quantity::parse("1000m").unwrap();
        let b = Quantity::parse("1").unwrap();
        let c = Quantity::parse("500m").unwrap();
        assert!(semantic_eq(&a, &b));
        assert!(!semantic_eq(&a, &c));
        assert!(semantic_eq(
            &Quantity::parse("1Gi").unwrap(),
            &Quantity::parse("1024Mi").unwrap(),
        ));
    }

    #[test]
    fn nil_and_non_nil_pointers_differ() {
        let nil_i32: Option<i32> = None;
        let zero_i32: Option<i32> = Some(0);
        assert!(!semantic_eq(&nil_i32, &zero_i32));

        let nil_sel: Option<Box<LabelSelector>> = None;
        let empty_sel: Option<Box<LabelSelector>> = Some(Box::new(LabelSelector::default()));
        assert!(!semantic_eq(&nil_sel, &empty_sel));
    }

    #[test]
    fn raw_extension_and_json_match_go_semantic_equality() {
        // Go `runtime.RawExtension{Raw: nil}` vs `RawExtension{Raw: []byte{}}`:
        // `Raw` is a byte slice, so `equateNilAndEmpty = true` treats them equal.
        let nil_raw = RawExtension::default();
        let empty_raw = RawExtension::new(Vec::new());
        let obj_raw = RawExtension::new(b"{}".to_vec());
        assert_ne!(nil_raw, empty_raw);
        assert!(semantic_eq(&nil_raw, &empty_raw));
        assert!(semantic_eq(&empty_raw, &nil_raw));
        assert!(!semantic_eq(&nil_raw, &obj_raw));
        assert!(!semantic_eq(&empty_raw, &obj_raw));

        // Go `*runtime.RawExtension`: nil pointer != non-nil pointer to empty RawExtension.
        let ptr_none: Option<RawExtension> = None;
        let ptr_nil: Option<RawExtension> = Some(RawExtension::default());
        let ptr_empty: Option<RawExtension> = Some(RawExtension::new(Vec::new()));
        assert!(!semantic_eq(&ptr_none, &ptr_nil));
        assert!(!semantic_eq(&ptr_none, &ptr_empty));
        assert!(semantic_eq(&ptr_nil, &ptr_empty));

        // Same for `apiextensions/v1.JSON` (`Raw []byte`).
        let nil_json = Json::default();
        let empty_json = Json::new(Vec::new());
        let obj_json = Json::new(b"{}".to_vec());
        assert_ne!(nil_json, empty_json);
        assert!(semantic_eq(&nil_json, &empty_json));
        assert!(!semantic_eq(&nil_json, &obj_json));
    }
}
