//! Typed Kubernetes object contract ([`ResourceObject`]) bridging generated
//! `rk-api-*` structs with [`crate::RkClient`].

use rk_api_meta::{ObjectMeta, TypeMeta};

use crate::error::ClientError;
use crate::resource::{
    CollectionRef, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource,
    NamespaceScope, ObjectRef,
};

/// Contract implemented by typed Kubernetes API objects (`Pod`, `Node`,
/// `Deployment`, `Lease`, `Binding`, `Eviction`, `TokenRequest`, etc.).
///
/// Allows callers to use typed [`crate::RkClient`] verbs (`get_typed`,
/// `list_typed`, `create_typed`, `update_typed`, `update_status`, `watch_typed`,
/// `bind_pod`, `evict_pod`, `create_token`) over either `Loopback` or `Remote`
/// transports without pulling any codec or API-group crate into `rk-client-api`.
pub trait ResourceObject: Sized + Send + Sync + Unpin + 'static {
    /// Canonical Group/Version/Resource used for REST routing.
    fn gvr() -> GroupVersionResource;

    /// Canonical Group/Version/Kind used for `TypeMeta` and wire envelopes.
    fn gvk() -> GroupVersionKind;

    /// Returns `true` for namespaced resources and `false` for cluster-scoped resources.
    fn is_namespaced() -> bool;

    /// Borrows `metadata`.
    fn metadata(&self) -> &ObjectMeta;

    /// Mutably borrows `metadata`.
    fn metadata_mut(&mut self) -> &mut ObjectMeta;

    /// Encodes this object into the requested wire [`ContentFormat`].
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError>;

    /// Decodes an object from an [`EncodedBody`].
    fn decode(body: &EncodedBody) -> Result<Self, ClientError>;

    /// Builds the [`TypeMeta`] corresponding to [`Self::gvk`].
    #[must_use]
    fn type_meta() -> TypeMeta {
        Self::gvk().to_type_meta()
    }

    /// Derives the parent [`CollectionRef`] from this object's `metadata.namespace`
    /// and [`Self::is_namespaced`].
    ///
    /// For namespaced objects with an empty `metadata.namespace`, defaults to
    /// [`rk_api_meta::meta::NAMESPACE_DEFAULT`] (`"default"`).
    #[must_use]
    fn collection_ref(&self) -> CollectionRef {
        collection_ref_for_meta(Self::gvr(), Self::is_namespaced(), self.metadata())
    }

    /// Derives the single-object [`ObjectRef`] from this object's `metadata`.
    ///
    /// Fails with [`ClientErrorKind::InvalidArgument`](crate::ClientErrorKind::InvalidArgument)
    /// when `metadata.name` is empty or when a cluster-scoped object carries a
    /// non-empty `metadata.namespace`.
    fn object_ref(&self) -> Result<ObjectRef, ClientError> {
        object_ref_for_meta(Self::gvr(), Self::is_namespaced(), self.metadata())
    }
}

/// Validates that `scope` is legal for a single-object operation on a resource
/// whose namespacedness is `is_namespaced`:
/// * Cluster-scoped (`!is_namespaced`) + [`NamespaceScope::Namespaced`] -> error.
/// * Namespaced (`is_namespaced`) + [`NamespaceScope::Cluster`] -> error.
pub(crate) fn validate_object_scope(
    is_namespaced: bool,
    scope: &NamespaceScope,
) -> Result<(), ClientError> {
    match (is_namespaced, scope) {
        (false, NamespaceScope::Namespaced(ns)) => Err(ClientError::invalid_argument(format!(
            "cluster-scoped resource cannot be addressed in namespace {ns:?}"
        ))),
        (true, NamespaceScope::Cluster) => Err(ClientError::invalid_argument(
            "namespaced resource requires NamespaceScope::Namespaced for single-object operations",
        )),
        (false, NamespaceScope::Cluster) | (true, NamespaceScope::Namespaced(_)) => Ok(()),
    }
}

/// Validates that `scope` is legal for a collection operation (`list`/`watch`)
/// on a resource whose namespacedness is `is_namespaced`:
/// * Cluster-scoped (`!is_namespaced`) + [`NamespaceScope::Namespaced`] -> error.
/// * Namespaced (`is_namespaced`) + [`NamespaceScope::Cluster`] -> valid (all-namespaces).
pub(crate) fn validate_collection_scope(
    is_namespaced: bool,
    scope: &NamespaceScope,
) -> Result<(), ClientError> {
    if !is_namespaced {
        if let NamespaceScope::Namespaced(ns) = scope {
            return Err(ClientError::invalid_argument(format!(
                "cluster-scoped resource cannot be listed or watched in namespace {ns:?}"
            )));
        }
    }
    Ok(())
}

/// Non-generic helper building a [`CollectionRef`] from `ObjectMeta`.
pub(crate) fn collection_ref_for_meta(
    gvr: GroupVersionResource,
    is_namespaced: bool,
    meta: &ObjectMeta,
) -> CollectionRef {
    let scope = if is_namespaced {
        NamespaceScope::namespaced(meta.namespace_or_default())
    } else {
        NamespaceScope::Cluster
    };
    CollectionRef::new(gvr, scope)
}

/// Non-generic helper building a validated [`CollectionRef`] for `create_typed`.
pub(crate) fn validated_collection_ref_for_meta(
    gvr: GroupVersionResource,
    is_namespaced: bool,
    meta: &ObjectMeta,
) -> Result<CollectionRef, ClientError> {
    if !is_namespaced && !meta.namespace.is_empty() {
        return Err(ClientError::invalid_argument(format!(
            "cluster-scoped resource must not specify metadata.namespace ({:?})",
            meta.namespace
        )));
    }
    Ok(collection_ref_for_meta(gvr, is_namespaced, meta))
}

/// Non-generic helper building an [`ObjectRef`] from `ObjectMeta`.
pub(crate) fn object_ref_for_meta(
    gvr: GroupVersionResource,
    is_namespaced: bool,
    meta: &ObjectMeta,
) -> Result<ObjectRef, ClientError> {
    if meta.name.is_empty() {
        return Err(ClientError::invalid_argument(
            "object metadata.name must not be empty",
        ));
    }
    if !is_namespaced && !meta.namespace.is_empty() {
        return Err(ClientError::invalid_argument(format!(
            "cluster-scoped resource must not specify metadata.namespace ({:?})",
            meta.namespace
        )));
    }
    let scope = if is_namespaced {
        NamespaceScope::namespaced(meta.namespace_or_default())
    } else {
        NamespaceScope::Cluster
    };
    Ok(ObjectRef::new(gvr, scope, meta.name.clone()))
}
