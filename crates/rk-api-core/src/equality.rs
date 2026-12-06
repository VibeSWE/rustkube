//! Semantic deep equality (`k8s.io/apimachinery/pkg/api/equality.Semantic`)
//! over any generated Kubernetes API [`Value`]:
//!
//! * `None` and empty collections (`Some(vec![])`, `Some(BTreeMap::new())`)
//!   compare equal, matching Go's `equateNilAndEmpty` for slices and maps;
//! * `None` and `Some(_)` for pointer-to-struct / pointer-to-scalar fields
//!   compare **not** equal, matching Go's `reflect.Pointer` semantics;
//! * [`rk_api_meta::Quantity`] compares numerically (`"100m" == "0.1"`), and
//!   [`rk_api_meta::Time`] / [`rk_api_meta::MicroTime`] compare by UTC instant;
//! * every [`Message`] field, slice element and map entry is compared
//!   recursively through the descriptor visitor with zero `unsafe`.

use core::any::Any;
use std::collections::BTreeMap;

use rk_api_meta::schema::{FieldVisitor, Message, Value, ValueVisitor, WellKnown};
use rk_api_meta::wellknown::WellKnownRef;

/// Returns `true` when `a` and `b` are semantically equal in the sense of
/// upstream `apiequality.Semantic.DeepEqual` (nil and empty slices/maps are
/// equal; numeric quantities compare by value; pointers distinguish `None`
/// from `Some(_)`).
#[must_use]
pub fn semantic_eq<T: Value>(a: &T, b: &T) -> bool {
    let mut visitor = EqVisitor {
        other: b,
        eq: false,
    };
    a.accept(&mut visitor);
    visitor.eq
}

/// Returns `true` iff `v` is an empty slice (`Vec<T>`, `Vec<u8>`) or empty map
/// (`BTreeMap<String, T>`). Never `true` for pointers to structs or scalars.
fn is_empty_collection<T: Value>(v: &T) -> bool {
    struct EmptyVisitor(bool);

    impl ValueVisitor for EmptyVisitor {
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
        fn option<U: Value + Default>(&mut self, _: Option<&U>) {}
        fn list<U: Value + Default>(&mut self, v: &[U]) {
            self.0 = v.is_empty();
        }
        fn map<U: Value + Default>(&mut self, v: &BTreeMap<String, U>) {
            self.0 = v.is_empty();
        }
    }

    let mut vis = EmptyVisitor(false);
    v.accept(&mut vis);
    vis.0
}

fn well_known_eq<W: WellKnown>(a: &W, b: &W) -> bool {
    match (WellKnownRef::of(a), WellKnownRef::of(b)) {
        (Some(WellKnownRef::Time(x)), Some(WellKnownRef::Time(y))) => x == y,
        (Some(WellKnownRef::MicroTime(x)), Some(WellKnownRef::MicroTime(y))) => x == y,
        (Some(WellKnownRef::Duration(x)), Some(WellKnownRef::Duration(y))) => x == y,
        (Some(WellKnownRef::Quantity(x)), Some(WellKnownRef::Quantity(y))) => x == y,
        (Some(WellKnownRef::IntOrString(x)), Some(WellKnownRef::IntOrString(y))) => x == y,
        (Some(WellKnownRef::FieldsV1(x)), Some(WellKnownRef::FieldsV1(y))) => x == y,
        (Some(WellKnownRef::RawExtension(x)), Some(WellKnownRef::RawExtension(y))) => x == y,
        (Some(WellKnownRef::Json(x)), Some(WellKnownRef::Json(y))) => x == y,
        (Some(WellKnownRef::Any(x)), Some(WellKnownRef::Any(y))) => x == y,
        _ => false,
    }
}

struct EqVisitor<'a> {
    other: &'a dyn Any,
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
                let b_any: &dyn Any = b;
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

    #[allow(clippy::float_cmp)]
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
