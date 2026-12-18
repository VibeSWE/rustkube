//! Core Kubernetes discovery metadata types.

use kctl_client::Gvr;

/// Namespace scoping of a discovered resource.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ResourceScope {
    /// The resource is scoped to a namespace.
    Namespaced,
    /// The resource is cluster-scoped.
    Cluster,
}

impl ResourceScope {
    /// Returns `true` for [`Self::Namespaced`].
    #[must_use]
    pub const fn is_namespaced(self) -> bool {
        matches!(self, Self::Namespaced)
    }

    /// Returns the Kubernetes discovery wire spelling (`Namespaced` or `Cluster`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespaced => "Namespaced",
            Self::Cluster => "Cluster",
        }
    }
}

/// One discovered API resource (one group/version/plural resource tuple).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiResource {
    /// API group, or the empty string for the core (`v1`) group.
    pub group: String,
    /// API version such as `v1` or `v1beta1`.
    pub version: String,
    /// Plural resource name used in REST paths (for example `deployments`).
    pub resource: String,
    /// Canonical singular resource name (for example `deployment`).
    pub singular_name: String,
    /// Kubernetes kind (for example `Deployment`).
    pub kind: String,
    /// Namespaced versus cluster scope.
    pub scope: ResourceScope,
    /// Short names accepted by kubectl (for example `deploy`, `po`).
    pub short_names: Vec<String>,
    /// Categories this resource belongs to (for example `all`).
    pub categories: Vec<String>,
    /// Supported verbs advertised by discovery.
    pub verbs: Vec<String>,
    /// Subresource names advertised by discovery (for example `status`, `scale`).
    pub subresources: Vec<String>,
    /// Whether this resource belongs to its group's preferred version.
    pub preferred: bool,
}

impl ApiResource {
    /// Builds the REST [`Gvr`] for this resource.
    #[must_use]
    pub fn gvr(&self) -> Gvr {
        Gvr::new(
            self.group.clone(),
            self.version.clone(),
            self.resource.clone(),
        )
    }

    /// Returns the manifest `apiVersion` spelling (`v1` or `apps/v1`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }

    /// Returns `true` when this resource is namespace-scoped.
    #[must_use]
    pub fn is_namespaced(&self) -> bool {
        self.scope.is_namespaced()
    }
}

/// Complete discovery view for one API server, suitable for caching.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoverySnapshot {
    /// All discovered resources across every group/version.
    pub resources: Vec<ApiResource>,
    /// Sorted group/version strings (`v1`, `apps/v1`, ...).
    pub api_versions: Vec<String>,
    /// Response ETag for the aggregated `/api` discovery root.
    pub etag_api: Option<String>,
    /// Response ETag for the aggregated `/apis` discovery root.
    pub etag_apis: Option<String>,
    /// Unix timestamp (seconds) when this snapshot was fetched or revalidated.
    pub fetched_unix_secs: u64,
}
