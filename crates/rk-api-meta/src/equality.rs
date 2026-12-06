//! Semantic equality for generated Kubernetes API types: a zero-allocation
//! port of `k8s.io/apimachinery/pkg/api/equality.Semantic.DeepEqual`
//! (`pkg/api/equality/semantic.go:29-52` and
//! `third_party/forked/golang/reflect/deep_equal.go:104-290`).
//!
//! Differences from derived `PartialEq`:
//!
//! * **Nil vs. empty collections**: a `None` (`nil`) slice, byte slice or map
//!   equals `Some(empty)` (`equateNilAndEmpty = true`, `deep_equal.go:160, 212`).
//!   Pointers to structs, scalars or well-known values (`Option<Box<M>>`,
//!   `Option<i32>`, `Option<Quantity>`, ...) still treat `None != Some(_)`
//!   (`deep_equal.go:107, 202`).
//! * **Well-known types**: [`crate::Quantity`] compares numerically (`Cmp == 0`,
//!   so `"1000m" == "1"` and `"1Gi" == "1024Mi"`), [`crate::Time`] and
//!   [`crate::MicroTime`] compare UTC instants, and [`crate::RawExtension`] /
//!   [`crate::Json`] / [`crate::Any`] treat `None` and `Some([])` alike.

use std::any::Any as StdAny;
use std::collections::BTreeMap;

use crate::generated::schema::{FieldVisitor, Message, Value, ValueVisitor, WellKnown};
use crate::wellknown::WellKnownRef;

/// `apiequality.Semantic.DeepEqual(a, b)` for any generated API [`Value`] or
/// [`Message`].
#[must_use]
pub fn semantic_eq<T: Value>(a: &T, b: &T) -> bool {
    let mut cmp = Left { rhs: b, eq: false };
    a.accept(&mut cmp);
    cmp.eq
}

/// True when `v` is an empty slice, byte slice or map (the Go types for which
/// `equateNilAndEmpty` treats `nil == empty`), and `false` for scalars,
/// structs, well-known values and nested options.
fn is_empty_collection<T: Value>(v: &T) -> bool {
    struct Check(bool);

    impl ValueVisitor for Check {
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

    let mut c = Check(false);
    v.accept(&mut c);
    c.0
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

fn message_eq<M: Message>(a: &M, b: &M) -> bool {
    struct LeftField<'a, M> {
        rhs: &'a M,
        eq: bool,
    }

    struct RightField<'a, T> {
        lhs: &'a T,
        eq: &'a mut bool,
    }

    impl<T: Value> FieldVisitor for RightField<'_, T> {
        fn field<U: Value>(&mut self, _idx: u8, rhs: &U) {
            if let Some(r) = (rhs as &dyn StdAny).downcast_ref::<T>() {
                *self.eq = semantic_eq(self.lhs, r);
            }
        }
    }

    impl<M: Message> FieldVisitor for LeftField<'_, M> {
        fn field<T: Value>(&mut self, idx: u8, lhs: &T) {
            let mut rf = RightField {
                lhs,
                eq: &mut self.eq,
            };
            self.rhs.visit_field(idx, &mut rf);
        }
    }

    let mut idx = 0;
    while idx < M::FIELD_COUNT {
        let mut lf = LeftField { rhs: b, eq: false };
        a.visit_field(idx, &mut lf);
        if !lf.eq {
            return false;
        }
        idx += 1;
    }
    true
}

struct Left<'a, R: Value> {
    rhs: &'a R,
    eq: bool,
}

impl<R: Value> ValueVisitor for Left<'_, R> {
    fn bool(&mut self, lhs: bool) {
        struct V<'a> {
            lhs: bool,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, rhs: bool) {
                *self.eq = self.lhs == rhs;
            }
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn i32(&mut self, lhs: i32) {
        struct V<'a> {
            lhs: i32,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, rhs: i32) {
                *self.eq = self.lhs == rhs;
            }
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn i64(&mut self, lhs: i64) {
        struct V<'a> {
            lhs: i64,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, rhs: i64) {
                *self.eq = self.lhs == rhs;
            }
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn u32(&mut self, lhs: u32) {
        struct V<'a> {
            lhs: u32,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, rhs: u32) {
                *self.eq = self.lhs == rhs;
            }
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn u64(&mut self, lhs: u64) {
        struct V<'a> {
            lhs: u64,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, rhs: u64) {
                *self.eq = self.lhs == rhs;
            }
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn f64(&mut self, lhs: f64) {
        struct V<'a> {
            lhs: f64,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            #[allow(clippy::float_cmp)] // Go `reflect.DeepEqual` compares float64 via `==`.
            fn f64(&mut self, rhs: f64) {
                *self.eq = self.lhs == rhs;
            }
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn str(&mut self, lhs: &str) {
        struct V<'a> {
            lhs: &'a str,
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, rhs: &str) {
                *self.eq = self.lhs == rhs;
            }
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn bytes(&mut self, lhs: &[u8]) {
        struct V<'a> {
            lhs: &'a [u8],
            eq: &'a mut bool,
        }
        impl ValueVisitor for V<'_> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, rhs: &[u8]) {
                *self.eq = self.lhs == rhs;
            }
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn well_known<W: WellKnown>(&mut self, lhs: &W) {
        struct V<'a, W> {
            lhs: &'a W,
            eq: &'a mut bool,
        }
        impl<W: WellKnown> ValueVisitor for V<'_, W> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<U: WellKnown>(&mut self, rhs: &U) {
                if let Some(r) = (rhs as &dyn StdAny).downcast_ref::<W>() {
                    *self.eq = well_known_eq(self.lhs, r);
                }
            }
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn message<M: Message>(&mut self, lhs: &M) {
        struct V<'a, M> {
            lhs: &'a M,
            eq: &'a mut bool,
        }
        impl<M: Message> ValueVisitor for V<'_, M> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<U: Message>(&mut self, rhs: &U) {
                if let Some(r) = (rhs as &dyn StdAny).downcast_ref::<M>() {
                    *self.eq = message_eq(self.lhs, r);
                }
            }
            fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
            fn list<T: Value + Default>(&mut self, _: &[T]) {}
            fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn option<T: Value + Default>(&mut self, lhs: Option<&T>) {
        struct V<'a, T> {
            lhs: Option<&'a T>,
            eq: &'a mut bool,
        }
        impl<T: Value + Default> ValueVisitor for V<'_, T> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<U: Value + Default>(&mut self, rhs: Option<&U>) {
                *self.eq = match (self.lhs, rhs) {
                    (None, None) => true,
                    (Some(a), Some(b)) => (b as &dyn StdAny)
                        .downcast_ref::<T>()
                        .is_some_and(|r| semantic_eq(a, r)),
                    (Some(a), None) => is_empty_collection(a),
                    (None, Some(b)) => is_empty_collection(b),
                };
            }
            fn list<U: Value + Default>(&mut self, _: &[U]) {}
            fn map<U: Value + Default>(&mut self, _: &BTreeMap<String, U>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn list<T: Value + Default>(&mut self, lhs: &[T]) {
        struct V<'a, T> {
            lhs: &'a [T],
            eq: &'a mut bool,
        }
        impl<T: Value + Default> ValueVisitor for V<'_, T> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<U: Value + Default>(&mut self, _: Option<&U>) {}
            fn list<U: Value + Default>(&mut self, rhs: &[U]) {
                *self.eq = self.lhs.len() == rhs.len()
                    && self.lhs.iter().zip(rhs.iter()).all(|(a, b)| {
                        (b as &dyn StdAny)
                            .downcast_ref::<T>()
                            .is_some_and(|r| semantic_eq(a, r))
                    });
            }
            fn map<U: Value + Default>(&mut self, _: &BTreeMap<String, U>) {}
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }

    fn map<T: Value + Default>(&mut self, lhs: &BTreeMap<String, T>) {
        struct V<'a, T> {
            lhs: &'a BTreeMap<String, T>,
            eq: &'a mut bool,
        }
        impl<T: Value + Default> ValueVisitor for V<'_, T> {
            fn bool(&mut self, _: bool) {}
            fn i32(&mut self, _: i32) {}
            fn i64(&mut self, _: i64) {}
            fn u32(&mut self, _: u32) {}
            fn u64(&mut self, _: u64) {}
            fn f64(&mut self, _: f64) {}
            fn str(&mut self, _: &str) {}
            fn bytes(&mut self, _: &[u8]) {}
            fn well_known<W: WellKnown>(&mut self, _: &W) {}
            fn message<M: Message>(&mut self, _: &M) {}
            fn option<U: Value + Default>(&mut self, _: Option<&U>) {}
            fn list<U: Value + Default>(&mut self, _: &[U]) {}
            fn map<U: Value + Default>(&mut self, rhs: &BTreeMap<String, U>) {
                *self.eq = self.lhs.len() == rhs.len()
                    && self.lhs.iter().zip(rhs.iter()).all(|((k1, a), (k2, b))| {
                        k1 == k2
                            && (b as &dyn StdAny)
                                .downcast_ref::<T>()
                                .is_some_and(|r| semantic_eq(a, r))
                    });
            }
        }
        self.rhs.accept(&mut V {
            lhs,
            eq: &mut self.eq,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{LabelSelector, ObjectMeta, Quantity, RawExtension};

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
    fn nil_and_empty_maps_and_slices_are_equal() {
        let a = ObjectMeta::default();
        let b = ObjectMeta {
            labels: Some(BTreeMap::new()),
            annotations: Some(BTreeMap::new()),
            ..ObjectMeta::default()
        };
        assert_ne!(a, b);
        assert!(semantic_eq(&a, &b));

        let empty_vec: Option<Vec<String>> = Some(Vec::new());
        let nil_vec: Option<Vec<String>> = None;
        assert!(semantic_eq(&nil_vec, &empty_vec));
        assert!(semantic_eq(&empty_vec, &nil_vec));

        let nonempty: Option<Vec<String>> = Some(vec!["a".to_owned()]);
        assert!(!semantic_eq(&nil_vec, &nonempty));

        let ls_a = LabelSelector::default();
        let ls_b = LabelSelector {
            match_labels: Some(BTreeMap::new()),
            ..LabelSelector::default()
        };
        assert_ne!(ls_a, ls_b);
        assert!(semantic_eq(&ls_a, &ls_b));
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
    fn raw_extension_nil_equals_empty() {
        let a = RawExtension::default();
        let b = RawExtension::new(Vec::new());
        assert_ne!(a, b);
        assert!(semantic_eq(&a, &b));
        assert!(!semantic_eq(&a, &RawExtension::new(b"{}".to_vec())));
    }
}
