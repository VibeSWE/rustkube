//! Immutable, reference-counted object keys (`(namespace, name)`).
//!
//! Uses `Arc<str>` so clones are a single atomic increment and all objects in
//! the same namespace share one namespace allocation via the store's interning
//! helper (no unbounded global string interner leak over multi-month uptime).

use core::fmt;
use std::sync::Arc;

use rk_api_meta::ObjectMeta;

use crate::error::InformerError;

/// Canonical `(namespace, name)` identity of a cached Kubernetes object.
///
/// Cluster-scoped objects use an empty `namespace` (`""`). Ordering is strict
/// ascending UTF-8 `(namespace, name)` lexical order, matching Kubernetes API
/// list semantics.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectKey {
    namespace: Arc<str>,
    name: Arc<str>,
}

const _: () = assert!(core::mem::size_of::<ObjectKey>() <= 32);

impl ObjectKey {
    /// Constructs a namespaced [`ObjectKey`].
    #[must_use]
    pub fn namespaced(namespace: impl AsRef<str>, name: impl AsRef<str>) -> Self {
        Self {
            namespace: Arc::from(namespace.as_ref()),
            name: Arc::from(name.as_ref()),
        }
    }

    /// Constructs a cluster-scoped [`ObjectKey`] (`namespace == ""`).
    #[must_use]
    pub fn cluster(name: impl AsRef<str>) -> Self {
        Self {
            namespace: Arc::from(""),
            name: Arc::from(name.as_ref()),
        }
    }

    /// Constructs an [`ObjectKey`] directly from shared `Arc<str>` handles.
    #[inline]
    #[must_use]
    pub fn from_arcs(namespace: Arc<str>, name: Arc<str>) -> Self {
        Self { namespace, name }
    }

    /// Validates `meta` against `is_namespaced` and builds an [`ObjectKey`].
    ///
    /// For namespaced objects with an empty `metadata.namespace`, defaults to
    /// [`rk_api_meta::meta::NAMESPACE_DEFAULT`] (`"default"`).
    pub fn from_meta(meta: &ObjectMeta, is_namespaced: bool) -> Result<Self, InformerError> {
        let (ns, name) = validate_meta_key(meta, is_namespaced)?;
        Ok(Self {
            namespace: Arc::from(ns),
            name: Arc::from(name),
        })
    }

    /// Borrows the namespace (`""` for cluster-scoped objects).
    #[inline]
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Borrows the object name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Shared `Arc<str>` for the namespace.
    #[inline]
    #[must_use]
    pub fn namespace_arc(&self) -> &Arc<str> {
        &self.namespace
    }

    /// Shared `Arc<str>` for the name.
    #[inline]
    #[must_use]
    pub fn name_arc(&self) -> &Arc<str> {
        &self.name
    }

    /// `true` when this key represents a cluster-scoped object (`namespace.is_empty()`).
    #[inline]
    #[must_use]
    pub fn is_cluster_scoped(&self) -> bool {
        self.namespace.is_empty()
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace.is_empty() {
            f.write_str(&self.name)
        } else {
            write!(f, "{}/{}", self.namespace, self.name)
        }
    }
}

/// Canonical namespace key for a validated [`ObjectMeta`] without allocating.
#[inline]
pub(crate) fn canonical_meta_ns(meta: &ObjectMeta, is_namespaced: bool) -> &str {
    if is_namespaced {
        meta.namespace_or_default()
    } else {
        ""
    }
}

/// Validates and extracts `(namespace, name)` from [`ObjectMeta`] without allocating.
pub(crate) fn validate_meta_key(
    meta: &ObjectMeta,
    is_namespaced: bool,
) -> Result<(&str, &str), InformerError> {
    if meta.name.is_empty() {
        return Err(InformerError::invalid_object(
            "object metadata.name must not be empty",
        ));
    }
    if !is_namespaced && !meta.namespace.is_empty() {
        return Err(InformerError::invalid_object(format!(
            "cluster-scoped object {:?} must not carry metadata.namespace {:?}",
            meta.name, meta.namespace
        )));
    }
    Ok((canonical_meta_ns(meta, is_namespaced), meta.name.as_str()))
}
