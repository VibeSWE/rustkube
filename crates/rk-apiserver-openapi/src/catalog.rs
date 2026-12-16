//! Shared API catalog metadata types, OpenAPI view trait, and media-type
//! constants used by both `rk-apiserver-openapi` and `rk-apiserver`.

use std::io::Write as _;
use std::sync::Arc;

/// Kubernetes minor/patch version advertised in discovery and OpenAPI `info`.
pub const KUBE_VERSION: &str = "v1.37.3";

/// Whether PATCH accepts server-side apply (`application/apply-patch+yaml`).
/// The OpenAPI patch contract is derived from [`PATCH_MEDIA_TYPES`], so it can
/// never advertise more than the REST PATCH handler accepts.
pub const SERVER_SIDE_APPLY: bool = true;

/// Every PATCH `Content-Type` accepted by the API server, in upstream OpenAPI
/// `consumes` order.
pub const PATCH_MEDIA_TYPES: [&str; 4] = [
    "application/json-patch+json",
    "application/merge-patch+json",
    "application/strategic-merge-patch+json",
    "application/apply-patch+yaml",
];

/// One served subresource (`pods/status`, `deployments/scale`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubresourceInfo {
    /// Subresource name (`status`).
    pub name: String,
    /// Response kind group when it differs from the parent's (`autoscaling`
    /// for `scale`, `policy` for `eviction`; `""` otherwise).
    pub group: String,
    /// Response kind version when it differs from the parent's.
    pub version: String,
    /// Response kind.
    pub kind: String,
    /// Verbs.
    pub verbs: Vec<String>,
}

/// One served resource.
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceInfo {
    /// Plural resource name.
    pub resource: String,
    /// Singular resource name.
    pub singular: String,
    /// Kind.
    pub kind: String,
    /// List kind.
    pub list_kind: String,
    /// Namespace-scoped.
    pub namespaced: bool,
    /// Verbs (sorted).
    pub verbs: Vec<String>,
    /// Short names.
    pub short_names: Vec<String>,
    /// Categories (`all`).
    pub categories: Vec<String>,
    /// Upstream `discovery.StorageVersionHash` of the storage GVK.
    pub storage_version_hash: String,
    /// Subresources (sorted by name).
    pub subresources: Vec<SubresourceInfo>,
    /// DELETE answers with the deleted object instead of a `Status`.
    pub delete_returns_object: bool,
    /// OpenAPI v3 structural schema of the kind (CRD-style), stored as compact
    /// UTF-8 JSON bytes (`None` resolves the built-in generated tables by
    /// `group/version/kind`).
    pub schema: Option<Arc<[u8]>>,
    /// Served as JSON only, without watch (the built-in
    /// `metrics.k8s.io/v1beta1` resources): OpenAPI operations then list
    /// only `application/json` and no watch parameters.
    pub json_only: bool,
}

impl ResourceInfo {
    /// Encodes an OpenAPI v3 structural schema [`serde_json::Value`] into the
    /// compact UTF-8 JSON representation stored on [`Self::schema`].
    #[must_use]
    pub fn encode_schema(schema: &serde_json::Value) -> Arc<[u8]> {
        Arc::from(serde_json::to_vec(schema).unwrap_or_else(|_| b"{}".to_vec()))
    }
}

/// One served version of a group.
#[derive(Clone, Debug, PartialEq)]
pub struct VersionInfo {
    /// Version (`v1`).
    pub version: String,
    /// Resources (sorted by name).
    pub resources: Vec<ResourceInfo>,
}

/// One served API group.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupInfo {
    /// Group name (`""` = legacy core).
    pub name: String,
    /// Group priority (higher first, ties by name).
    pub priority: i32,
    /// Versions, preferred first.
    pub versions: Vec<VersionInfo>,
}

/// Core `v1` connect subresources: `(parent resource, subresource name, kind,
/// verbs)`, exactly as upstream kube-apiserver lists them in discovery.
pub const CONNECT_SUBRESOURCES: [(&str, &str, &str, &[&str]); 7] = [
    (
        "nodes",
        "proxy",
        "NodeProxyOptions",
        &["create", "delete", "get", "patch", "update"],
    ),
    ("pods", "attach", "PodAttachOptions", &["create", "get"]),
    ("pods", "exec", "PodExecOptions", &["create", "get"]),
    ("pods", "log", "Pod", &["get"]),
    (
        "pods",
        "portforward",
        "PodPortForwardOptions",
        &["create", "get"],
    ),
    (
        "pods",
        "proxy",
        "PodProxyOptions",
        &["create", "delete", "get", "patch", "update"],
    ),
    (
        "services",
        "proxy",
        "ServiceProxyOptions",
        &["create", "delete", "get", "patch", "update"],
    ),
];

/// Whether core `v1` `resource/sub` is one of [`CONNECT_SUBRESOURCES`].
#[must_use]
pub fn is_connect_subresource(group: &str, version: &str, resource: &str, sub: &str) -> bool {
    group.is_empty()
        && version == "v1"
        && CONNECT_SUBRESOURCES
            .iter()
            .any(|(r, s, _, _)| *r == resource && *s == sub)
}

/// Read-only view of a served API catalog snapshot required by OpenAPI
/// generation and bundle pruning.
pub trait OpenApiCatalog {
    /// All served local API groups.
    fn groups(&self) -> &[GroupInfo];

    /// Looks up a served API group by name (`""` for core).
    fn group(&self, name: &str) -> Option<&GroupInfo>;

    /// Looks up a served version inside `group`.
    fn version(&self, group: &str, version: &str) -> Option<&VersionInfo>;

    /// Looks up a served resource inside `(group, version)`.
    fn resource(&self, group: &str, version: &str, resource: &str) -> Option<&ResourceInfo>;

    /// Whether the OIDC discovery endpoints (`/.well-known/openid-configuration`,
    /// `/openid/v1/jwks`) are served.
    fn oidc_discovery(&self) -> bool;

    /// Whether `(group, version)` was installed or replaced after an external
    /// OpenAPI bundle was loaded.
    fn openapi_overridden(&self, group: &str, version: &str) -> bool;
}

impl<T: OpenApiCatalog + ?Sized> OpenApiCatalog for &T {
    fn groups(&self) -> &[GroupInfo] {
        (**self).groups()
    }
    fn group(&self, name: &str) -> Option<&GroupInfo> {
        (**self).group(name)
    }
    fn version(&self, group: &str, version: &str) -> Option<&VersionInfo> {
        (**self).version(group, version)
    }
    fn resource(&self, group: &str, version: &str, resource: &str) -> Option<&ResourceInfo> {
        (**self).resource(group, version, resource)
    }
    fn oidc_discovery(&self) -> bool {
        (**self).oidc_discovery()
    }
    fn openapi_overridden(&self, group: &str, version: &str) -> bool {
        (**self).openapi_overridden(group, version)
    }
}

impl<T: OpenApiCatalog + ?Sized> OpenApiCatalog for Arc<T> {
    fn groups(&self) -> &[GroupInfo] {
        (**self).groups()
    }
    fn group(&self, name: &str) -> Option<&GroupInfo> {
        (**self).group(name)
    }
    fn version(&self, group: &str, version: &str) -> Option<&VersionInfo> {
        (**self).version(group, version)
    }
    fn resource(&self, group: &str, version: &str, resource: &str) -> Option<&ResourceInfo> {
        (**self).resource(group, version, resource)
    }
    fn oidc_discovery(&self) -> bool {
        (**self).oidc_discovery()
    }
    fn openapi_overridden(&self, group: &str, version: &str) -> bool {
        (**self).openapi_overridden(group, version)
    }
}

/// Default-level gzip encoding used when serializing an [`crate::OpenApiBundle`].
pub(crate) fn gzip_default(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(
        Vec::with_capacity(data.len() / 4 + 64),
        flate2::Compression::default(),
    );
    if enc.write_all(data).is_err() {
        return Vec::new();
    }
    enc.finish().unwrap_or_default()
}
