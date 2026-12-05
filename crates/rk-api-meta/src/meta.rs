//! Accessors on the generated [`ObjectMeta`], [`TypeMeta`] and [`ListMeta`]
//! (`metav1.Object` / `metav1.ListInterface` / `schema.ObjectKind` style).

use std::collections::BTreeMap;

use crate::generated::meta_v1::{ListMeta, ObjectMeta, TypeMeta};
use crate::wellknown::Time;

/// `metav1.NamespaceDefault`.
pub const NAMESPACE_DEFAULT: &str = "default";

impl ObjectMeta {
    /// The namespace, or `"default"` when unset (what clients assume for
    /// namespaced objects).
    #[must_use]
    pub fn namespace_or_default(&self) -> &str {
        if self.namespace.is_empty() {
            NAMESPACE_DEFAULT
        } else {
            &self.namespace
        }
    }

    /// `GetUID()`.
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// `GetResourceVersion()`.
    #[must_use]
    pub fn resource_version(&self) -> &str {
        &self.resource_version
    }

    /// `GetGeneration()`.
    #[must_use]
    pub fn generation(&self) -> i64 {
        self.generation
    }

    /// True when `finalizers` contains `name`.
    #[must_use]
    pub fn has_finalizer(&self, name: &str) -> bool {
        self.finalizers.iter().any(|f| f == name)
    }

    /// Appends `name` to `finalizers` unless present; returns whether it was added.
    pub fn add_finalizer(&mut self, name: &str) -> bool {
        if self.has_finalizer(name) {
            return false;
        }
        self.finalizers.push(name.to_owned());
        true
    }

    /// Removes every occurrence of `name`; returns whether any was removed.
    pub fn remove_finalizer(&mut self, name: &str) -> bool {
        let before = self.finalizers.len();
        self.finalizers.retain(|f| f != name);
        self.finalizers.len() != before
    }

    /// True once `deletionTimestamp` is set (graceful deletion in progress).
    #[must_use]
    pub fn is_being_deleted(&self) -> bool {
        self.deletion_timestamp.is_some()
    }

    /// `GetCreationTimestamp()`.
    #[must_use]
    pub fn creation_timestamp(&self) -> Time {
        self.creation_timestamp
    }

    /// One label value.
    #[must_use]
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels.as_ref()?.get(key).map(String::as_str)
    }

    /// One annotation value.
    #[must_use]
    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.annotations.as_ref()?.get(key).map(String::as_str)
    }

    /// The labels (an empty map for nil), e.g. for [`LabelSelector::matches`](crate::LabelSelector::matches).
    #[must_use]
    pub fn labels_or_empty(&self) -> &BTreeMap<String, String> {
        static EMPTY: BTreeMap<String, String> = BTreeMap::new();
        self.labels.as_ref().unwrap_or(&EMPTY)
    }
}

impl TypeMeta {
    /// Builds `{apiVersion, kind}`.
    #[must_use]
    pub fn new(api_version: &str, kind: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            api_version: api_version.to_owned(),
        }
    }

    /// `schema.ParseGroupVersion(apiVersion)` as `(group, version)`: no slash
    /// is the core group (`"v1"` → `("", "v1")`), one slash splits, and more
    /// than one (`"apps/v1/extra"`) is upstream's error case, reported here as
    /// the empty `GroupVersion{}` (`("", "")`).
    #[must_use]
    pub fn group_version(&self) -> (&str, &str) {
        let gv = self.api_version.as_str();
        match gv.split_once('/') {
            None => ("", gv),
            Some((_, rest)) if rest.contains('/') => ("", ""),
            Some((group, version)) => (group, version),
        }
    }

    /// `schema.ParseGroupVersion(apiVersion).Group` (`""` for `v1` and for an
    /// unparseable multi-slash `apiVersion`).
    #[must_use]
    pub fn group(&self) -> &str {
        self.group_version().0
    }

    /// `schema.ParseGroupVersion(apiVersion).Version` (`""` for an
    /// unparseable multi-slash `apiVersion`).
    #[must_use]
    pub fn version(&self) -> &str {
        self.group_version().1
    }
}

impl ListMeta {
    /// `GetResourceVersion()`.
    #[must_use]
    pub fn resource_version(&self) -> &str {
        &self.resource_version
    }

    /// `GetContinue()`.
    #[must_use]
    pub fn continue_token(&self) -> &str {
        &self.continue_
    }

    /// `GetRemainingItemCount()`.
    #[must_use]
    pub fn remaining_item_count(&self) -> Option<i64> {
        self.remaining_item_count
    }
}

/// Adds group/version/kind constants and a `type_meta()` constructor to the
/// served kinds of a generated API group crate (the Rust counterpart of
/// `schema.GroupVersionKind` + `SetGroupVersionKind`).
///
/// ```ignore
/// rk_api_meta::impl_kinds! {
///     api_version: "apps/v1";
///     table: apps_v1;
///     Deployment => "deployments", namespaced, list DeploymentList;
/// }
/// ```
///
/// Each kind gets `API_VERSION`, `KIND`, `PLURAL`, `NAMESPACED` and
/// `type_meta()`; its list kind gets `API_VERSION`, `KIND` and `type_meta()`.
/// The generated crates cross-check every invocation against their `KINDS`
/// descriptor table and the generated [`crate::schema::Message::GVK`] in tests.
#[macro_export]
macro_rules! impl_kinds {
    (
        api_version: $av:expr;
        table: $tbl:ident;
        $($kind:ident => $plural:literal, $scope:ident $(, list $list:ident)?;)*
    ) => {$(
        impl $kind {
            /// `apiVersion` (`group/version`, or `v1` for the legacy core group).
            pub const API_VERSION: &'static str = $av;
            /// `kind`.
            pub const KIND: &'static str = stringify!($kind);
            /// Resource (plural) name served under `API_VERSION`.
            pub const PLURAL: &'static str = $plural;
            /// Whether the resource is namespace-scoped.
            pub const NAMESPACED: bool = $crate::impl_kinds!(@scope $scope);

            /// A `TypeMeta` carrying `API_VERSION` and `KIND`.
            #[must_use]
            pub fn type_meta() -> $crate::TypeMeta {
                $crate::TypeMeta::new(Self::API_VERSION, Self::KIND)
            }
        }
        $(
            impl $list {
                /// `apiVersion` (`group/version`, or `v1` for the legacy core group).
                pub const API_VERSION: &'static str = $av;
                /// `kind`.
                pub const KIND: &'static str = stringify!($list);

                /// A `TypeMeta` carrying `API_VERSION` and `KIND`.
                #[must_use]
                pub fn type_meta() -> $crate::TypeMeta {
                    $crate::TypeMeta::new(Self::API_VERSION, Self::KIND)
                }
            }
        )?
    )*

        /// Every `impl_kinds!` row agrees with the generated `KINDS` table
        /// (kind name, message ids, scope) and the table has no extra rows.
        #[cfg(test)]
        #[test]
        fn impl_kinds_match_generated_kinds_table() {
            use $crate::schema::{Message as _, KIND_NAMESPACED};
            let mut rows = 0_usize;
            $(
                rows += 1;
                let e = $tbl::kind_by_plural($plural).expect($plural);
                assert_eq!($tbl::name(e.kind), Some(stringify!($kind)));
                assert_eq!(e.msg, <$kind>::MSG);
                assert_eq!(e.flags & KIND_NAMESPACED != 0, <$kind>::NAMESPACED);
                let gvk = <$kind as $crate::schema::Message>::GVK.expect(stringify!($kind));
                assert_eq!(gvk.kind, stringify!($kind));
                assert!(gvk.matches_api_version(<$kind>::API_VERSION), "{gvk:?}");
                $(
                    assert_eq!(e.list_msg, <$list>::MSG);
                    assert_eq!($tbl::name(e.list_kind), Some(stringify!($list)));
                    let gvk = <$list as $crate::schema::Message>::GVK.expect(stringify!($list));
                    assert_eq!(gvk.kind, stringify!($list));
                    assert!(gvk.matches_api_version(<$list>::API_VERSION), "{gvk:?}");
                )?
            )*
            assert_eq!(rows, $tbl::KINDS.len());
        }
    };
    (@scope namespaced) => { true };
    (@scope cluster) => { false };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_meta_accessors() {
        let mut m = ObjectMeta {
            uid: "u-1".to_owned(),
            resource_version: "42".to_owned(),
            generation: 3,
            ..ObjectMeta::default()
        };
        assert_eq!(m.namespace_or_default(), "default");
        m.namespace = "kube-system".to_owned();
        assert_eq!(m.namespace_or_default(), "kube-system");
        assert_eq!(
            (m.uid(), m.resource_version(), m.generation()),
            ("u-1", "42", 3)
        );
        assert!(m.add_finalizer("a") && !m.add_finalizer("a"));
        assert!(m.has_finalizer("a") && !m.has_finalizer("b"));
        assert!(m.remove_finalizer("a") && !m.has_finalizer("a"));
        assert!(!m.is_being_deleted());
        assert!(m.labels_or_empty().is_empty());
        assert_eq!(m.label("x"), None);
        assert!(m.creation_timestamp().is_zero());
    }

    #[test]
    fn type_and_list_meta() {
        let t = TypeMeta::new("apps/v1", "Deployment");
        assert_eq!((t.group(), t.version()), ("apps", "v1"));
        let core = TypeMeta::new("v1", "Pod");
        assert_eq!((core.group(), core.version()), ("", "v1"));
        for bad in ["apps/v1/extra", "a/b/c/d", "//"] {
            assert_eq!(TypeMeta::new(bad, "X").group_version(), ("", ""), "{bad}");
        }
        assert_eq!(TypeMeta::new("/", "X").group_version(), ("", ""));
        assert_eq!(TypeMeta::new("", "X").group_version(), ("", ""));
        assert_eq!(TypeMeta::new("apps/", "X").group_version(), ("apps", ""));
        let l = ListMeta {
            resource_version: "7".to_owned(),
            continue_: "tok".to_owned(),
            remaining_item_count: Some(2),
            ..ListMeta::default()
        };
        assert_eq!(
            (
                l.resource_version(),
                l.continue_token(),
                l.remaining_item_count()
            ),
            ("7", "tok", Some(2))
        );
    }
}
