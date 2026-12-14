//! The served-API catalog behind discovery and OpenAPI.
//!
//! [`ApiCatalog`] holds the group / version / resource model every
//! discovery document (legacy `/api`, `/apis`, `/apis/{g}`, resource lists,
//! KEP-3352 aggregated `apidiscovery.k8s.io/v2`) and every OpenAPI v2 / v3
//! document is rendered from, as an immutable, generation-stamped
//! [`CatalogSnapshot`]. Every change ([`ApiCatalog::install`],
//! [`ApiCatalog::uninstall`], [`ApiCatalog::set_openapi_bundle`]) publishes a
//! fresh snapshot, so the rendered documents (cached per snapshot) and their
//! content ETags rotate automatically — ready for CRDs and aggregated
//! APIs.
//!
//! The built-in catalog mirrors [`crate::registry`] (scope, short names,
//! subresources), the generated `KINDS` tables (categories) and upstream
//! group priorities (`kube-aggregator` `apiservicePriorities`), which order
//! `/apis` and aggregated discovery exactly like kube-apiserver.
//!
//! **Aggregation overlay** ([`ApiCatalog::set_remote`]): group-versions
//! served by remote extension API servers (`APIService`s with
//! `spec.service`, see [`crate::aggregation`]) are kept apart from the local
//! groups. Discovery reads the merged view ([`CatalogSnapshot::served_groups`]:
//! a remote group-version replaces a local one of the same name, groups are
//! ordered by `groupPriorityMinimum` and versions by `versionPriority` then
//! kube-aware version order, like `kube-aggregator`), while the local view
//! ([`CatalogSnapshot::groups`]) keeps driving OpenAPI generation, onto which
//! the validated remote OpenAPI documents are merged.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use bytes::Bytes;
use rk_wire::WireFormat;

use crate::error::ApiError;
use crate::httpcache::Artifact;
use crate::openapi::{OpenApiBundle, OpenApiDocs, OpenApiV2, OpenApiV3, tables};
use crate::registry::{
    self, ResourceDef, ResourceId, SUB_APPROVAL, SUB_BINDING, SUB_EPHEMERAL_CONTAINERS,
    SUB_EVICTION, SUB_FINALIZE, SUB_RESIZE, SUB_SCALE, SUB_STATUS,
};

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

/// One group-version served by a remote extension API server (an
/// `apiregistration.k8s.io/v1` `APIService` with `spec.service`), overlaid
/// on the local catalog for discovery and merged into OpenAPI.
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteVersion {
    /// API group (never `""`).
    pub group: String,
    /// API version.
    pub version: String,
    /// `spec.groupPriorityMinimum`.
    pub group_priority_minimum: i32,
    /// `spec.versionPriority`.
    pub version_priority: i32,
    /// Resources of the extension's `/apis/<group>/<version>` discovery
    /// document (empty before the first successful fetch).
    pub resources: Vec<ResourceInfo>,
    /// The last discovery fetch failed (or none succeeded yet): aggregated
    /// discovery reports `freshness: Stale`.
    pub stale: bool,
    /// Validated OpenAPI v2 contribution: `{"paths": …, "definitions": …}`
    /// with only paths under `/apis/<group>/<version>`.
    pub openapi_v2: Option<Arc<serde_json::Value>>,
    /// Validated OpenAPI v3 document of `apis/<group>/<version>`.
    pub openapi_v3: Option<Arc<serde_json::Value>>,
}

/// `(group, version)` → remote group-version.
pub type RemoteVersions = BTreeMap<(String, String), Arc<RemoteVersion>>;

/// Upstream default `versionPriority` of a local group-version
/// (`apiVersionPriorities`: GA `15`, beta `9`, alpha / other `1`), used to
/// order local versions next to remote ones.
#[must_use]
pub fn default_version_priority(version: &str) -> i32 {
    let Some(rest) = version.strip_prefix('v') else {
        return 1;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    match rest.get(digits..) {
        Some("") if digits > 0 => 15,
        Some(q) if digits > 0 && q.starts_with("beta") => 9,
        _ => 1,
    }
}

/// The `versionPriority` of a local group-version's automanaged
/// `APIService`: [`default_version_priority`] for built-ins, upstream
/// `crdregistration`'s `100` for CRD group-versions — so a CRD version and
/// a remote version of one group order exactly like their `APIService`s.
fn local_version_priority(group: &str, version: &str) -> i32 {
    if crate::aggregation::is_builtin_gv(group, version) {
        default_version_priority(version)
    } else {
        crate::aggregation::CRD_VERSION_PRIORITY
    }
}

/// The merged discovery view: `local` with every remote group-version
/// replacing (or adding) its local namesake. A group's priority is the
/// highest of its own and its remote `groupPriorityMinimum`s; groups with a
/// remote version order their versions by `versionPriority` (local versions
/// take [`default_version_priority`]) then kube-aware version order.
fn overlay(local: &[GroupInfo], remote: &RemoteVersions) -> Vec<GroupInfo> {
    let mut groups = local.to_vec();
    let mut prio: BTreeMap<(String, String), i32> = BTreeMap::new();
    let mut mixed: BTreeSet<String> = BTreeSet::new();
    for r in remote.values() {
        let gi = match groups.iter().position(|g| g.name == r.group) {
            Some(i) => i,
            None => {
                groups.push(GroupInfo {
                    name: r.group.clone(),
                    priority: r.group_priority_minimum,
                    versions: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let Some(g) = groups.get_mut(gi) else {
            continue;
        };
        g.priority = g.priority.max(r.group_priority_minimum);
        g.versions.retain(|v| v.version != r.version);
        g.versions.push(VersionInfo {
            version: r.version.clone(),
            resources: r.resources.clone(),
        });
        prio.insert((r.group.clone(), r.version.clone()), r.version_priority);
        mixed.insert(r.group.clone());
    }
    for g in groups.iter_mut().filter(|g| mixed.contains(&g.name)) {
        let p = |v: &VersionInfo| {
            prio.get(&(g.name.clone(), v.version.clone()))
                .copied()
                .unwrap_or_else(|| local_version_priority(&g.name, &v.version))
        };
        let mut keyed: Vec<(i32, VersionInfo)> = g.versions.drain(..).map(|v| (p(&v), v)).collect();
        keyed.sort_by(|(pa, a), (pb, b)| {
            pb.cmp(pa)
                .then_with(|| kube_version_order(&a.version, &b.version))
        });
        g.versions = keyed.into_iter().map(|(_, v)| v).collect();
    }
    groups.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.name.cmp(&b.name)));
    groups
}

/// Upstream `kube-aggregator` group priorities; CRD / unknown groups get
/// `1000` (`crdregistration` `GroupPriorityMinimum`).
#[must_use]
pub fn group_priority(group: &str) -> i32 {
    match group {
        "" | "apiregistration.k8s.io" => 18000,
        "apps" => 17800,
        "events.k8s.io" => 17750,
        "authentication.k8s.io" => 17700,
        "authorization.k8s.io" => 17600,
        "autoscaling" => 17500,
        "batch" => 17400,
        "certificates.k8s.io" => 17300,
        "networking.k8s.io" => 17200,
        "policy" => 17100,
        "rbac.authorization.k8s.io" => 17000,
        "storage.k8s.io" => 16800,
        "admissionregistration.k8s.io" | "apiextensions.k8s.io" => 16700,
        "scheduling.k8s.io" => 16600,
        "coordination.k8s.io" => 16500,
        "node.k8s.io" => 16300,
        "discovery.k8s.io" => 16200,
        "flowcontrol.apiserver.k8s.io" => 16100,
        "resource.k8s.io" => 15900,
        // Upstream `pkg/controlplane/apiserver/aggregator.go` (`apiVersionPriorities`).
        "storagemigration.k8s.io" => 15800,
        _ => 1000,
    }
}

/// Kube-aware version ordering (`version.CompareKubeAwareVersionStrings`):
/// GA before beta before alpha, higher numbers first, non-Kubernetes
/// versions last in lexical order. `Less` = sorts first.
#[must_use]
pub fn kube_version_order(a: &str, b: &str) -> core::cmp::Ordering {
    fn parse(v: &str) -> Option<(u8, u64, u64)> {
        let rest = v.strip_prefix('v')?;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let major: u64 = rest.get(..digits)?.parse().ok()?;
        let tail = rest.get(digits..)?;
        if tail.is_empty() {
            return Some((3, major, 0));
        }
        let (rank, num) = if let Some(n) = tail.strip_prefix("beta") {
            (2, n)
        } else {
            (1, tail.strip_prefix("alpha")?)
        };
        Some((rank, major, num.parse().ok()?))
    }
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => core::cmp::Ordering::Less,
        (None, Some(_)) => core::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// Upstream `discovery.StorageVersionHash`: base64 (std) of the first 8
/// bytes of `sha256("<group>/<version>/<kind>")`.
#[must_use]
pub fn storage_version_hash(group: &str, version: &str, kind: &str) -> String {
    use base64::Engine as _;
    let mut gvk = String::with_capacity(group.len() + version.len() + kind.len() + 2);
    gvk.push_str(group);
    gvk.push('/');
    gvk.push_str(version);
    gvk.push('/');
    gvk.push_str(kind);
    let d = ring::digest::digest(&ring::digest::SHA256, gvk.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(d.as_ref().get(..8).unwrap_or_default())
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

pub(crate) const CRUD_VERBS: [&str; 8] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "update",
    "watch",
];

pub(crate) fn sub(
    name: &str,
    group: &str,
    version: &str,
    kind: &str,
    verbs: &[&str],
) -> SubresourceInfo {
    SubresourceInfo {
        name: name.to_owned(),
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        verbs: strings(verbs),
    }
}

/// The catalog entry of a built-in registry resource.
#[must_use]
pub fn builtin_resource(d: &ResourceDef) -> ResourceInfo {
    let verbs: Vec<String> = CRUD_VERBS
        .iter()
        // Upstream `namespaces` storage is not a `CollectionDeleter`.
        .filter(|v| d.allows_delete_collection() || **v != "deletecollection")
        .map(|v| (*v).to_owned())
        .collect();
    let categories = tables::group_version(d.group, d.version)
        .and_then(|g| {
            Some(
                g.categories(g.kind_by_plural(d.resource)?)
                    .collect::<Vec<_>>(),
            )
        })
        .unwrap_or_default();
    // `events.k8s.io/v1` events cohabit with (and are stored as) core/v1.
    let (sg, sv, sk) = if d.id == ResourceId::EventsV1 {
        ("", "v1", "Event")
    } else if d.id == ResourceId::HorizontalPodAutoscalers {
        // `autoscaling/v1` HPAs are stored as `autoscaling/v2`.
        ("autoscaling", "v2", "HorizontalPodAutoscaler")
    } else {
        (d.group, d.version, d.kind)
    };
    let mut subresources = Vec::new();
    if d.has(SUB_APPROVAL) {
        subresources.push(sub("approval", "", "", d.kind, &["get", "patch", "update"]));
    }
    if d.has(SUB_BINDING) {
        subresources.push(sub("binding", "", "", "Binding", &["create"]));
    }
    if d.has(SUB_EPHEMERAL_CONTAINERS) {
        subresources.push(sub(
            "ephemeralcontainers",
            "",
            "",
            d.kind,
            &["get", "patch", "update"],
        ));
    }
    if d.has(SUB_EVICTION) {
        subresources.push(sub("eviction", "policy", "v1", "Eviction", &["create"]));
    }
    if d.has(SUB_FINALIZE) {
        subresources.push(sub("finalize", "", "", d.kind, &["update"]));
    }
    if d.has(SUB_RESIZE) {
        subresources.push(sub("resize", "", "", d.kind, &["get", "patch", "update"]));
    }
    if d.has(SUB_SCALE) {
        subresources.push(sub(
            "scale",
            "autoscaling",
            "v1",
            "Scale",
            &["get", "patch", "update"],
        ));
    }
    if d.has(SUB_STATUS) {
        subresources.push(sub("status", "", "", d.kind, &["get", "patch", "update"]));
    }
    ResourceInfo {
        resource: d.resource.to_owned(),
        singular: d.singular.to_owned(),
        kind: d.kind.to_owned(),
        list_kind: d.list_kind.to_owned(),
        namespaced: d.namespaced,
        verbs,
        short_names: strings(d.short_names),
        categories: strings(&categories),
        storage_version_hash: storage_version_hash(sg, sv, sk),
        subresources,
        delete_returns_object: d.return_deleted,
        json_only: false,
        schema: None,
    }
}

/// The upgrade-aware connect subresources of core `v1` served by the node
/// proxy (`ApiServer::with_node_proxy`): `(resource, subresource, kind,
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

/// Creates a create-only virtual review [`ResourceInfo`] (no storage version
/// hash or list kind).
fn review_resource(resource: &str, singular: &str, kind: &str, namespaced: bool) -> ResourceInfo {
    ResourceInfo {
        resource: resource.to_owned(),
        singular: singular.to_owned(),
        kind: kind.to_owned(),
        list_kind: String::new(),
        namespaced,
        verbs: vec!["create".to_owned()],
        short_names: Vec::new(),
        categories: Vec::new(),
        storage_version_hash: String::new(),
        subresources: Vec::new(),
        delete_returns_object: false,
        json_only: false,
        schema: None,
    }
}

/// `authentication.k8s.io/v1` discovery resources (`SelfSubjectReview`,
/// `TokenReview`).
#[must_use]
pub fn authentication_v1() -> VersionInfo {
    VersionInfo {
        version: "v1".to_owned(),
        resources: vec![
            review_resource(
                "selfsubjectreviews",
                "selfsubjectreview",
                "SelfSubjectReview",
                false,
            ),
            review_resource("tokenreviews", "tokenreview", "TokenReview", false),
        ],
    }
}

/// `authorization.k8s.io/v1` discovery resources (`LocalSubjectAccessReview`,
/// `SelfSubjectAccessReview`, `SelfSubjectRulesReview`, `SubjectAccessReview`).
#[must_use]
pub fn authorization_v1() -> VersionInfo {
    VersionInfo {
        version: "v1".to_owned(),
        resources: vec![
            review_resource(
                "localsubjectaccessreviews",
                "localsubjectaccessreview",
                "LocalSubjectAccessReview",
                true,
            ),
            review_resource(
                "selfsubjectaccessreviews",
                "selfsubjectaccessreview",
                "SelfSubjectAccessReview",
                false,
            ),
            review_resource(
                "selfsubjectrulesreviews",
                "selfsubjectrulesreview",
                "SelfSubjectRulesReview",
                false,
            ),
            review_resource(
                "subjectaccessreviews",
                "subjectaccessreview",
                "SubjectAccessReview",
                false,
            ),
        ],
    }
}

/// The built-in groups ([`registry::ALL`]), sorted.
///
/// Built once per process and cloned on subsequent pipeline constructions so
/// repeated `ApiCatalog::builtin()` calls (e.g. external + bootstrap pipelines)
/// do not recompute SHA-256 `storage_version_hash` values or re-sort tables.
#[must_use]
pub fn builtin_groups() -> Vec<GroupInfo> {
    static BUILTIN: OnceLock<Vec<GroupInfo>> = OnceLock::new();
    BUILTIN
        .get_or_init(|| {
            let mut groups: Vec<GroupInfo> = Vec::new();
            for d in &registry::ALL {
                let r = builtin_resource(d);
                let gi = match groups.iter().position(|g| g.name == d.group) {
                    Some(i) => i,
                    None => {
                        groups.push(GroupInfo {
                            name: d.group.to_owned(),
                            priority: group_priority(d.group),
                            versions: Vec::new(),
                        });
                        groups.len() - 1
                    }
                };
                let Some(g) = groups.get_mut(gi) else {
                    continue;
                };
                match g.versions.iter_mut().find(|v| v.version == d.version) {
                    Some(v) => v.resources.push(r),
                    None => g.versions.push(VersionInfo {
                        version: d.version.to_owned(),
                        resources: vec![r],
                    }),
                }
            }
            normalize(&mut groups);
            groups
        })
        .clone()
}

/// Sorts groups (priority desc, name), versions (kube-aware) and resources
/// / subresources (name); drops empty versions and groups.
fn normalize(groups: &mut Vec<GroupInfo>) {
    for g in groups.iter_mut() {
        g.versions.retain(|v| !v.resources.is_empty());
        g.versions
            .sort_by(|a, b| kube_version_order(&a.version, &b.version));
        for v in &mut g.versions {
            v.resources.sort_by(|a, b| a.resource.cmp(&b.resource));
            for r in &mut v.resources {
                r.subresources.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
    }
    groups.retain(|g| !g.versions.is_empty());
    groups.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.name.cmp(&b.name)));
}

/// Cache key for legacy discovery encoded bodies (`/api`, `/api/v1`, `/apis`,
/// `/apis/{g}`, `/apis/{g}/{v}`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum LegacyDiscoveryKey {
    /// `/api` (`APIVersions`).
    ApiRoot(WireFormat),
    /// `/apis` (`APIGroupList`).
    ApisRoot(WireFormat),
    /// `/apis/{group}` (`APIGroup`).
    Group(String, WireFormat),
    /// `/api/{version}` or `/apis/{group}/{version}` (`APIResourceList`).
    ResourceList(String, String, WireFormat),
}

/// Lazily rendered documents of one snapshot.
#[derive(Debug, Default)]
pub(crate) struct SnapshotCaches {
    /// Aggregated discovery (`[root][protobuf]`): lazy per-format [`Artifact`].
    pub aggregated: [[OnceLock<Arc<Artifact>>; 2]; 2],
    /// Legacy discovery encoded bodies (non-pretty JSON / Protobuf), populated
    /// lazily per endpoint and shared across requests via zero-copy [`Bytes`].
    pub legacy_discovery: RwLock<HashMap<LegacyDiscoveryKey, Bytes>>,
    /// OpenAPI v2 documents (rendered lazily only when `/openapi/v2` is hit).
    pub openapi_v2: OnceLock<Result<Arc<OpenApiV2>, ApiError>>,
    /// OpenAPI v3 index + per-GV documents (rendered lazily only when
    /// `/openapi/v3` is hit).
    pub openapi_v3: OnceLock<Result<Arc<OpenApiV3>, ApiError>>,
    /// Combined [`OpenApiDocs`] handle for callers of [`crate::openapi::docs`].
    pub openapi: OnceLock<Result<Arc<OpenApiDocs>, ApiError>>,
}

/// The mutable state an [`ApiCatalog`] update edits.
#[derive(Debug, Clone, Default)]
struct State {
    groups: Vec<GroupInfo>,
    bundle: Option<Arc<OpenApiBundle>>,
    /// `(group, version)`s installed or replaced after the bundle was
    /// loaded: the bundle no longer describes them.
    overridden: BTreeSet<(String, String)>,
    /// The aggregation overlay ([`ApiCatalog::set_remote`]).
    remote: RemoteVersions,
    /// Whether ServiceAccount issuer OIDC discovery (`/.well-known/openid-configuration`
    /// and `/openid/v1/jwks`) is installed (upstream `routes.NewOpenIDMetadataServer`).
    oidc_discovery: bool,
}

/// An immutable view of the served APIs.
#[derive(Debug)]
pub struct CatalogSnapshot {
    generation: u64,
    groups: Vec<GroupInfo>,
    /// The merged discovery view (`None`: no remote group-version, the
    /// local groups are served as they are).
    served: Option<Vec<GroupInfo>>,
    remote: RemoteVersions,
    bundle: Option<Arc<OpenApiBundle>>,
    overridden: BTreeSet<(String, String)>,
    oidc_discovery: bool,
    pub(crate) caches: SnapshotCaches,
}

impl CatalogSnapshot {
    fn new(generation: u64, st: State) -> Self {
        let served = (!st.remote.is_empty()).then(|| overlay(&st.groups, &st.remote));
        Self {
            generation,
            groups: st.groups,
            served,
            remote: st.remote,
            bundle: st.bundle,
            overridden: st.overridden,
            oidc_discovery: st.oidc_discovery,
            caches: SnapshotCaches::default(),
        }
    }

    fn state(&self) -> State {
        State {
            groups: self.groups.clone(),
            bundle: self.bundle.clone(),
            overridden: self.overridden.clone(),
            remote: self.remote.clone(),
            oidc_discovery: self.oidc_discovery,
        }
    }

    /// Whether ServiceAccount issuer OIDC discovery (`/.well-known/openid-configuration`
    /// and `/openid/v1/jwks`) is served and advertised in OpenAPI v2/v3.
    #[must_use]
    pub const fn oidc_discovery(&self) -> bool {
        self.oidc_discovery
    }

    /// Every group discovery serves (local groups merged with the remote
    /// overlay), in discovery order.
    #[must_use]
    pub fn served_groups(&self) -> &[GroupInfo] {
        self.served.as_deref().unwrap_or(&self.groups)
    }

    /// Group `name` as discovery serves it.
    #[must_use]
    pub fn served_group(&self, name: &str) -> Option<&GroupInfo> {
        self.served_groups().iter().find(|g| g.name == name)
    }

    /// `group/version` as discovery serves it.
    #[must_use]
    pub fn served_version(&self, group: &str, version: &str) -> Option<&VersionInfo> {
        self.served_group(group)?
            .versions
            .iter()
            .find(|v| v.version == version)
    }

    /// The remote (aggregated) group-versions.
    #[must_use]
    pub const fn remote(&self) -> &RemoteVersions {
        &self.remote
    }

    /// Remote group-version `group/version`, if one is registered.
    #[must_use]
    pub fn remote_version(&self, group: &str, version: &str) -> Option<&RemoteVersion> {
        if self.remote.is_empty() {
            return None;
        }
        self.remote
            .get(&(group.to_owned(), version.to_owned()))
            .map(AsRef::as_ref)
    }

    /// Whether `group/version` is remote and its discovery is stale
    /// (aggregated discovery `freshness: Stale`).
    #[must_use]
    pub fn is_stale(&self, group: &str, version: &str) -> bool {
        self.remote_version(group, version).is_some_and(|r| r.stale)
    }

    /// Whether `group/version` was installed or replaced after the OpenAPI
    /// bundle was loaded (its OpenAPI is then generated from the catalog,
    /// not taken from the bundle).
    #[must_use]
    pub fn openapi_overridden(&self, group: &str, version: &str) -> bool {
        self.overridden
            .iter()
            .any(|(g, v)| g == group && v == version)
    }

    /// Monotonic generation (bumped by every catalog change).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Every served group (core `""` included), in discovery order.
    #[must_use]
    pub fn groups(&self) -> &[GroupInfo] {
        &self.groups
    }

    /// Served group `name`.
    #[must_use]
    pub fn group(&self, name: &str) -> Option<&GroupInfo> {
        self.groups.iter().find(|g| g.name == name)
    }

    /// Served `group/version`.
    #[must_use]
    pub fn version(&self, group: &str, version: &str) -> Option<&VersionInfo> {
        self.group(group)?
            .versions
            .iter()
            .find(|v| v.version == version)
    }

    /// Served `group/version/resource`.
    #[must_use]
    pub fn resource(&self, group: &str, version: &str, resource: &str) -> Option<&ResourceInfo> {
        self.version(group, version)?
            .resources
            .iter()
            .find(|r| r.resource == resource)
    }

    /// The external OpenAPI bundle, if one is loaded.
    #[must_use]
    pub fn openapi_bundle(&self) -> Option<&OpenApiBundle> {
        self.bundle.as_deref()
    }
}

/// The live, swappable catalog (see the module docs).
#[derive(Clone, Debug)]
pub struct ApiCatalog {
    current: Arc<RwLock<Arc<CatalogSnapshot>>>,
}

impl Default for ApiCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ApiCatalog {
    /// The built-in catalog (generation 1).
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(CatalogSnapshot::new(
                1,
                State {
                    groups: builtin_groups(),
                    ..State::default()
                },
            )))),
        }
    }

    /// The current snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Arc<CatalogSnapshot> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The current generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.snapshot().generation
    }

    /// Serves (or replaces) `group/version` with `version.resources`. With
    /// an OpenAPI bundle loaded, the group-version's OpenAPI is from then on
    /// generated from `version` (merged over the bundle), so new or changed
    /// resources show up in `/openapi/v2` and `/openapi/v3` immediately.
    pub fn install(&self, group: &str, priority: i32, version: &VersionInfo) {
        self.update(|st| {
            if st.bundle.is_some() {
                st.overridden
                    .insert((group.to_owned(), version.version.clone()));
            }
            let groups = &mut st.groups;
            match groups.iter_mut().find(|g| g.name == group) {
                Some(g) => {
                    g.priority = priority;
                    g.versions.retain(|v| v.version != version.version);
                    g.versions.push(version.clone());
                }
                None => groups.push(GroupInfo {
                    name: group.to_owned(),
                    priority,
                    versions: vec![version.clone()],
                }),
            }
            true
        });
    }

    /// Per-resource merge into `group/version`: upserts `upsert` (by
    /// resource name) and withdraws the resources named in `remove`, leaving
    /// every other resource of the group-version — built-in ones included —
    /// untouched (a new group is created with `priority`; an existing
    /// group keeps its own). A group-version left without resources stops
    /// being served. With an OpenAPI bundle loaded, only the merged
    /// resources' own paths and schemas are generated onto the bundled
    /// document of the group-version (unlike [`Self::install`]). `false`
    /// when nothing changed.
    pub fn merge_resources(
        &self,
        group: &str,
        priority: i32,
        version: &str,
        upsert: &[ResourceInfo],
        remove: &[&str],
    ) -> bool {
        self.update(|st| {
            let gi = match st.groups.iter().position(|g| g.name == group) {
                Some(i) => i,
                None if upsert.is_empty() => return false,
                None => {
                    st.groups.push(GroupInfo {
                        name: group.to_owned(),
                        priority,
                        versions: Vec::new(),
                    });
                    st.groups.len() - 1
                }
            };
            let Some(g) = st.groups.get_mut(gi) else {
                return false;
            };
            let vi = match g.versions.iter().position(|v| v.version == version) {
                Some(i) => i,
                None if upsert.is_empty() => return false,
                None => {
                    g.versions.push(VersionInfo {
                        version: version.to_owned(),
                        resources: Vec::new(),
                    });
                    g.versions.len() - 1
                }
            };
            let Some(v) = g.versions.get_mut(vi) else {
                return false;
            };
            let mut changed = false;
            let before = v.resources.len();
            v.resources
                .retain(|r| !remove.contains(&r.resource.as_str()));
            changed |= before != v.resources.len();
            for r in upsert {
                match v.resources.iter_mut().find(|x| x.resource == r.resource) {
                    Some(x) if x == r => {}
                    Some(x) => {
                        *x = r.clone();
                        changed = true;
                    }
                    None => {
                        v.resources.push(r.clone());
                        changed = true;
                    }
                }
            }
            // Merged resources never take over a bundled group-version:
            // their paths and schemas are generated per resource for
            // whatever the bundle lacks (`bundle::missing_resources`), so
            // the bundle's own entries stay verbatim and withdrawing the
            // last merged resource restores the bundled document exactly.
            if changed && v.resources.is_empty() {
                st.overridden
                    .retain(|(og, ov)| !(og == group && ov == version));
            }
            changed
        })
    }

    /// Stops serving `group/version`; `false` if it was not served.
    pub fn uninstall(&self, group: &str, version: &str) -> bool {
        self.update(|st| {
            let Some(g) = st.groups.iter_mut().find(|g| g.name == group) else {
                return false;
            };
            let before = g.versions.len();
            g.versions.retain(|v| v.version != version);
            st.overridden
                .retain(|(og, ov)| !(og == group && ov == version));
            before != g.versions.len()
        })
    }

    /// Loads (or clears) the external OpenAPI bundle; it describes every
    /// group-version served at load time.
    pub fn set_openapi_bundle(&self, bundle: Option<OpenApiBundle>) {
        let bundle = bundle.map(Arc::new);
        self.update(|st| {
            st.bundle.clone_from(&bundle);
            st.overridden.clear();
            true
        });
    }

    /// Serves (`true`) or withdraws (`false`) the core `v1`
    /// [`CONNECT_SUBRESOURCES`] in legacy and aggregated discovery and
    /// OpenAPI; `false` when nothing changed.
    pub fn set_connect_subresources(&self, served: bool) -> bool {
        self.set_connect_where(served, |_, _| true)
    }

    /// [`Self::set_connect_subresources`] for exactly one of them
    /// (`resource/subresource`, e.g. `pods/log`), for a server that proxies
    /// only part of the connect surface: discovery must list what is really
    /// served, nothing more. `false` when nothing changed (also for a pair that
    /// is not in [`CONNECT_SUBRESOURCES`]).
    pub fn set_connect_subresource(&self, resource: &str, subresource: &str, served: bool) -> bool {
        self.set_connect_where(served, |r, s| r == resource && s == subresource)
    }

    fn set_connect_where(&self, served: bool, pick: impl Fn(&str, &str) -> bool) -> bool {
        self.update(|st| {
            let Some(v) = st
                .groups
                .iter_mut()
                .find(|g| g.name.is_empty())
                .and_then(|g| g.versions.iter_mut().find(|v| v.version == "v1"))
            else {
                return false;
            };
            let mut changed = false;
            for (res, name, kind, verbs) in CONNECT_SUBRESOURCES {
                if !pick(res, name) {
                    continue;
                }
                let Some(r) = v.resources.iter_mut().find(|r| r.resource == res) else {
                    continue;
                };
                let has = r.subresources.iter().any(|s| s.name == name);
                if served && !has {
                    r.subresources.push(sub(name, "", "", kind, verbs));
                    changed = true;
                } else if !served && has {
                    r.subresources.retain(|s| s.name != name);
                    changed = true;
                }
            }
            changed
        })
    }

    /// Serves (`true`) or withdraws (`false`) the ServiceAccount issuer OIDC
    /// discovery operations (`/.well-known/openid-configuration/` and
    /// `/openid/v1/jwks/`) in `/openapi/v2` and `/openapi/v3`; `false` when
    /// nothing changed.
    pub fn set_oidc_discovery(&self, served: bool) -> bool {
        if self.snapshot().oidc_discovery == served {
            return false;
        }
        self.update(|st| {
            if st.oidc_discovery == served {
                return false;
            }
            st.oidc_discovery = served;
            true
        })
    }

    /// Serves (`true`) or withdraws (`false`) `authentication.k8s.io/v1` and
    /// `authorization.k8s.io/v1` in legacy and aggregated discovery and OpenAPI.
    pub fn set_auth_apis(&self, served: bool) -> bool {
        if served {
            self.install(
                "authentication.k8s.io",
                group_priority("authentication.k8s.io"),
                &authentication_v1(),
            );
            self.install(
                "authorization.k8s.io",
                group_priority("authorization.k8s.io"),
                &authorization_v1(),
            );
            true
        } else {
            let a = self.uninstall("authentication.k8s.io", "v1");
            let b = self.uninstall("authorization.k8s.io", "v1");
            a || b
        }
    }

    /// Serves (`true`) or withdraws (`false`) the storage-less legacy core
    /// `v1` resources `bindings` (create only) and `componentstatuses`
    /// (`get` / `list`, short name `cs`) in legacy and aggregated discovery
    /// and OpenAPI, with upstream's discovery shape; `false` when nothing
    /// changed.
    pub fn set_legacy_core_apis(&self, served: bool) -> bool {
        self.update(|st| {
            let Some(v) = st
                .groups
                .iter_mut()
                .find(|g| g.name.is_empty())
                .and_then(|g| g.versions.iter_mut().find(|v| v.version == "v1"))
            else {
                return false;
            };
            let before = v.resources.len();
            v.resources
                .retain(|r| !matches!(r.resource.as_str(), "bindings" | "componentstatuses"));
            let had = before - v.resources.len();
            if served {
                v.resources
                    .push(review_resource("bindings", "binding", "Binding", true));
                let mut cs = review_resource(
                    "componentstatuses",
                    "componentstatus",
                    "ComponentStatus",
                    false,
                );
                cs.list_kind = "ComponentStatusList".to_owned();
                cs.verbs = vec!["get".to_owned(), "list".to_owned()];
                cs.short_names = vec!["cs".to_owned()];
                v.resources.push(cs);
                v.resources.sort_by(|a, b| a.resource.cmp(&b.resource));
            }
            had != if served { 2 } else { 0 }
        })
    }

    /// Serves (`true`) or withdraws (`false`) the core `v1`
    /// `serviceaccounts/token` (`authentication.k8s.io/v1.TokenRequest`)
    /// subresource in legacy and aggregated discovery and OpenAPI.
    pub fn set_service_account_token(&self, served: bool) -> bool {
        self.update(|st| {
            let Some(sa) = st
                .groups
                .iter_mut()
                .find(|g| g.name.is_empty())
                .and_then(|g| g.versions.iter_mut().find(|v| v.version == "v1"))
                .and_then(|v| {
                    v.resources
                        .iter_mut()
                        .find(|r| r.resource == "serviceaccounts")
                })
            else {
                return false;
            };
            let has = sa.subresources.iter().any(|s| s.name == "token");
            if served && !has {
                sa.subresources.push(sub(
                    "token",
                    "authentication.k8s.io",
                    "v1",
                    "TokenRequest",
                    &["create"],
                ));
                true
            } else if !served && has {
                sa.subresources.retain(|s| s.name != "token");
                true
            } else {
                false
            }
        })
    }

    /// Replaces the aggregation overlay (remote group-versions served by
    /// extension API servers); `false` when nothing changed. Remote entries
    /// for the core group (`""`) are ignored.
    pub fn set_remote(&self, remote: RemoteVersions) -> bool {
        let remote: RemoteVersions = remote
            .into_iter()
            .filter(|((g, _), _)| !g.is_empty())
            .collect();
        self.update(|st| {
            if st.remote == remote {
                return false;
            }
            st.remote.clone_from(&remote);
            true
        })
    }

    /// Copy-on-write update: `f` edits a copy of the current state outside
    /// the lock; the result is published as the next generation unless a
    /// concurrent update won (then `f` re-runs on the newer state).
    fn update(&self, mut f: impl FnMut(&mut State) -> bool) -> bool {
        loop {
            let cur = self.snapshot();
            let mut st = cur.state();
            if !f(&mut st) {
                return false;
            }
            normalize(&mut st.groups);
            let next = Arc::new(CatalogSnapshot::new(cur.generation + 1, st));
            let mut w = self.current.write().unwrap_or_else(PoisonError::into_inner);
            if Arc::ptr_eq(&w, &cur) {
                let old = core::mem::replace(&mut *w, next);
                drop(w);
                drop(old);
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_version_hash_golden() {
        // Values served by upstream kube-apiserver.
        assert_eq!(storage_version_hash("", "v1", "Pod"), "xPOwRZ+Yhw8=");
        assert_eq!(
            storage_version_hash("apps", "v1", "Deployment"),
            "8aSe+NMegvE="
        );
        assert_eq!(storage_version_hash("", "v1", "Namespace"), "Q3oi5N2YM8M=");
        assert_eq!(storage_version_hash("", "v1", "Event"), "r2yiGXH7wu8=");
    }

    #[test]
    fn builtin_order_and_scope() {
        let g = builtin_groups();
        let names: Vec<&str> = g.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "",
                "apps",
                "events.k8s.io",
                "autoscaling",
                "batch",
                "certificates.k8s.io",
                "networking.k8s.io",
                "policy",
                "rbac.authorization.k8s.io",
                "storage.k8s.io",
                "admissionregistration.k8s.io",
                "scheduling.k8s.io",
                "coordination.k8s.io",
                "node.k8s.io",
                "discovery.k8s.io",
                "flowcontrol.apiserver.k8s.io",
                "storagemigration.k8s.io",
            ]
        );
        assert!(
            !builtin_resource(&registry::NAMESPACES)
                .verbs
                .contains(&"deletecollection".to_owned())
        );
        let ev = builtin_resource(&registry::EVENTS_V1);
        assert_eq!(ev.storage_version_hash, "r2yiGXH7wu8=");
    }

    #[test]
    fn version_order() {
        let mut v = vec!["v1alpha1", "v2", "v1beta2", "foo", "v1", "v1beta1", "v10"];
        v.sort_by(|a, b| kube_version_order(a, b));
        assert_eq!(
            v,
            ["v10", "v2", "v1", "v1beta2", "v1beta1", "v1alpha1", "foo"]
        );
    }

    #[test]
    fn connect_subresources_toggle() {
        let c = ApiCatalog::builtin();
        let subs = |c: &ApiCatalog, res: &str| -> Vec<String> {
            c.snapshot()
                .resource("", "v1", res)
                .unwrap()
                .subresources
                .iter()
                .map(|s| s.name.clone())
                .collect()
        };
        assert!(!subs(&c, "pods").contains(&"exec".to_owned()));
        let g = c.generation();
        assert!(c.set_connect_subresources(true));
        assert!(c.generation() > g);
        assert_eq!(
            subs(&c, "pods"),
            [
                "attach",
                "binding",
                "ephemeralcontainers",
                "eviction",
                "exec",
                "log",
                "portforward",
                "proxy",
                "resize",
                "status"
            ]
        );
        assert_eq!(subs(&c, "services"), ["proxy", "status"]);
        assert_eq!(subs(&c, "nodes"), ["proxy", "status"]);
        assert!(!c.set_connect_subresources(true));
        assert!(c.set_connect_subresources(false));
        assert_eq!(
            subs(&c, "pods"),
            [
                "binding",
                "ephemeralcontainers",
                "eviction",
                "resize",
                "status"
            ]
        );
        assert!(is_connect_subresource("", "v1", "pods", "exec"));
        assert!(!is_connect_subresource("", "v1", "pods", "status"));
        assert!(!is_connect_subresource("apps", "v1", "pods", "exec"));

        // One of them alone (a server that proxies only `pods/log`).
        assert!(c.set_connect_subresource("pods", "log", true));
        assert_eq!(
            subs(&c, "pods"),
            [
                "binding",
                "ephemeralcontainers",
                "eviction",
                "log",
                "resize",
                "status"
            ]
        );
        assert_eq!(subs(&c, "services"), ["status"]);
        assert_eq!(subs(&c, "nodes"), ["status"]);
        assert!(!c.set_connect_subresource("pods", "log", true));
        assert!(!c.set_connect_subresource("pods", "status", true));
        assert!(!c.set_connect_subresource("pods", "nosuch", true));
        assert!(c.set_connect_subresource("pods", "log", false));
        assert_eq!(
            subs(&c, "pods"),
            [
                "binding",
                "ephemeralcontainers",
                "eviction",
                "resize",
                "status"
            ]
        );
    }

    #[test]
    fn install_rotates_generation() {
        let c = ApiCatalog::builtin();
        let g0 = c.generation();
        c.install(
            "stable.example.com",
            group_priority("stable.example.com"),
            &VersionInfo {
                version: "v1".into(),
                resources: Vec::new(),
            },
        );
        // Empty versions are not served.
        assert!(c.snapshot().group("stable.example.com").is_none());
        assert_eq!(c.generation(), g0 + 1);
        assert!(c.uninstall("apps", "v1"));
        assert!(c.snapshot().group("apps").is_none());
        assert!(!c.uninstall("apps", "v1"));
    }

    fn remote(
        group: &str,
        version: &str,
        gpm: i32,
        vp: i32,
    ) -> ((String, String), Arc<RemoteVersion>) {
        (
            (group.to_owned(), version.to_owned()),
            Arc::new(RemoteVersion {
                group: group.to_owned(),
                version: version.to_owned(),
                group_priority_minimum: gpm,
                version_priority: vp,
                resources: Vec::new(),
                stale: true,
                openapi_v2: None,
                openapi_v3: None,
            }),
        )
    }

    #[test]
    fn mixed_crd_and_remote_versions_order_like_their_apiservices() {
        let cat = ApiCatalog::builtin();
        // A CRD-like local group-version (any resource will do).
        let some = cat.snapshot().version("apps", "v1").unwrap().resources[..1].to_vec();
        cat.install(
            "stable.example.com",
            1000,
            &VersionInfo {
                version: "v1".to_owned(),
                resources: some,
            },
        );
        // CRD `v1` (`versionPriority` 100) outranks a remote `v2` at 15,
        // even though `v2` sorts first by kube-aware version order.
        assert!(
            cat.set_remote(
                [remote("stable.example.com", "v2", 1000, 15)]
                    .into_iter()
                    .collect()
            )
        );
        let snap = cat.snapshot();
        let vs: Vec<&str> = snap
            .served_group("stable.example.com")
            .unwrap()
            .versions
            .iter()
            .map(|v| v.version.as_str())
            .collect();
        assert_eq!(vs, ["v1", "v2"]);
        // A built-in version keeps its default priority (GA: 15): a tie
        // with a remote GA version is broken by kube-aware version order.
        assert!(cat.set_remote([remote("apps", "v2", 17800, 15)].into_iter().collect()));
        let snap = cat.snapshot();
        let vs: Vec<&str> = snap
            .served_group("apps")
            .unwrap()
            .versions
            .iter()
            .map(|v| v.version.as_str())
            .collect();
        assert_eq!(vs, ["v2", "v1"]);
    }

    #[test]
    fn remote_overlay_orders_by_priority_and_replaces_local_versions() {
        let cat = ApiCatalog::builtin();
        let before = cat.snapshot();
        let local = before.served_groups().to_vec();
        assert!(
            cat.set_remote(
                [
                    remote("wardle.example.com", "v1alpha1", 1000, 15),
                    remote("wardle.example.com", "v1beta1", 1000, 20),
                    // Outranks every built-in group.
                    remote("metrics.k8s.io", "v1beta1", 50_000, 100),
                    // Takes over the built-in `scheduling.k8s.io/v1`.
                    remote("scheduling.k8s.io", "v1", 100, 15),
                    // The legacy core group is never remote.
                    remote("", "v1", 1, 1),
                ]
                .into_iter()
                .collect()
            )
        );
        // Same overlay again: no new generation.
        let snap = cat.snapshot();
        assert!(!cat.set_remote(snap.remote().clone()));
        let names: Vec<&str> = snap
            .served_groups()
            .iter()
            .map(|g| g.name.as_str())
            .collect();
        // Group priority (desc): 50000 outranks even the legacy group's 18000
        // (which discovery serves separately under `/api`).
        assert_eq!(names.first(), Some(&"metrics.k8s.io"));
        assert!(names.contains(&""));
        assert_eq!(names.last(), Some(&"wardle.example.com"));
        // Versions inside a group by `versionPriority` (desc).
        let w = snap.served_group("wardle.example.com").unwrap();
        let vs: Vec<&str> = w.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(vs, ["v1beta1", "v1alpha1"]);
        assert!(snap.is_stale("wardle.example.com", "v1beta1"));
        // A remote group-version replaces the local one in discovery only;
        // the local catalog (OpenAPI / storage) is untouched.
        assert!(
            snap.served_version("scheduling.k8s.io", "v1")
                .unwrap()
                .resources
                .is_empty()
        );
        assert!(
            !snap
                .version("scheduling.k8s.io", "v1")
                .unwrap()
                .resources
                .is_empty()
        );
        assert!(snap.remote_version("", "v1").is_none());
        assert_eq!(snap.groups(), before.groups());
        // Clearing the overlay restores the built-in discovery.
        assert!(cat.set_remote(RemoteVersions::new()));
        assert_eq!(cat.snapshot().served_groups(), local.as_slice());
    }
}
