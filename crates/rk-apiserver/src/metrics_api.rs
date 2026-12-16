//! Built-in `metrics.k8s.io/v1beta1` (build-graph node `rk-metrics-api`,
//! opt-in through [`ApiPipeline::with_metrics_api`]).
//!
//! The group-version is a local catalog entry like any built-in: it shows in
//! legacy and aggregated discovery, in OpenAPI v2 / v3 (CRD-style schemas
//! from [`rk_metrics_api::wire::openapi_schema`]) and, with the aggregation
//! layer, gets its automanaged `onstart` local `APIService`
//! (`v1beta1.metrics.k8s.io`). Requests run the regular path — HTTP
//! authentication, APF, then [`ApiPipeline::handle`] with RBAC on
//! `metrics.k8s.io` `nodes` / `pods` — and are answered from
//! [`rk_metrics_api::MetricsApi`]'s in-memory store:
//!
//! * `get` / `list` only (metrics-server's verbs); every other verb and
//!   `watch` is `405 MethodNotAllowed` (after authorization, like upstream's
//!   filter order).
//! * Node / pod objects are read from storage (never written) to select by
//!   `labelSelector` and to copy their labels; `fieldSelector` takes
//!   `metadata.name` / `metadata.namespace`. A missing object is upstream's
//!   lister error (`node "x" not found`); an object without metrics is
//!   `nodemetrics.metrics.k8s.io "x" not found` / `podmetrics…
//!   "ns/x" not found`.
//! * JSON, `as=Table` (metrics-server's `Name` / `cpu` / `memory` /
//!   `Window` columns, `includeObject`) and `PartialObjectMetadata(List)`;
//!   protobuf-only `Accept` is `406` (every Kubernetes client also accepts
//!   JSON).
//!
//! **Yielding to a user `APIService`.** A remote `v1beta1.metrics.k8s.io`
//! (e.g. kubernetes-sigs/metrics-server) takes the group-version over
//! exactly like any built-in: the HTTP server proxies its requests and the
//! catalog overlay replaces its discovery / OpenAPI, while in-process
//! callers get `503` rather than local data. Deleting the `APIService` or
//! setting `spec.service: null` removes the route and the local engine
//! serves again.
//!
//! Metrics requests never write: no storage transaction, no revision
//! change, no WAL record.

use std::sync::Arc;

use rk_api_core::{Node, Pod};
use rk_metrics_api::wire::{self, IncludeObject};
use rk_metrics_api::{ErrorKind, MetricsApi, ObjectInfo, Selector, Want};
use rk_store_api::KvStore;
use rk_wire::{EndpointKind, NegotiationContext, RequestInfo, ServedFormats, Target, Verb};
use serde_json::Value;

use crate::auth::{AuthzAttributes, check};
use crate::catalog::{ResourceInfo, VersionInfo, storage_version_hash};
use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;
use crate::rest::{RestReply, RestRequest, RestResponse};

/// `metrics.k8s.io`.
pub const GROUP: &str = wire::GROUP;
/// `v1beta1`.
pub const VERSION: &str = wire::VERSION;
/// `groupPriorityMinimum` of metrics-server's `APIService` manifest.
pub const GROUP_PRIORITY: i32 = 100;

/// Whether `(group, version)` is the built-in metrics group-version.
#[must_use]
pub fn is_metrics_gv(group: &str, version: &str) -> bool {
    group == GROUP && version == VERSION
}

/// The resources the built-in metrics API serves (`nodes`, `pods`); any
/// other resource of the group-version (a CRD) is routed as usual.
pub const RESOURCES: [&str; 2] = ["nodes", "pods"];

/// Whether `group/version/resource` is a built-in metrics resource.
#[must_use]
pub fn is_metrics_resource(group: &str, version: &str, resource: &str) -> bool {
    is_metrics_gv(group, version) && RESOURCES.contains(&resource)
}

/// The CRD names the enabled built-in metrics API reserves (a CRD
/// `nodes.metrics.k8s.io` / `pods.metrics.k8s.io` is never established, so
/// it can neither shadow the built-in routes nor overwrite their discovery).
pub(crate) const RESERVED_NAMES: [rk_crd::BuiltinNames; 2] = [
    rk_crd::BuiltinNames {
        group: GROUP,
        plural: "nodes",
        singular: "node",
        kind: "NodeMetrics",
        short_names: &[],
    },
    rk_crd::BuiltinNames {
        group: GROUP,
        plural: "pods",
        singular: "pod",
        kind: "PodMetrics",
        short_names: &[],
    },
];

/// One discovery entry. `singularName` is empty, exactly as metrics-server
/// advertises it (its storages implement `GetSingularName() == ""`): clients
/// then derive the singular from the kind, so `kubectl get nodemetrics` /
/// `kubectl get podmetrics` resolve exactly as against upstream. (Advertising
/// `node` / `pod` instead made both fail with "the server doesn't have a
/// resource type"; found by `tools/kubectl-top`.)
fn resource(plural: &str, kind: &str, namespaced: bool) -> ResourceInfo {
    ResourceInfo {
        resource: plural.to_owned(),
        singular: String::new(),
        kind: kind.to_owned(),
        list_kind: format!("{kind}List"),
        namespaced,
        verbs: vec!["get".to_owned(), "list".to_owned()],
        short_names: Vec::new(),
        categories: Vec::new(),
        storage_version_hash: storage_version_hash(GROUP, VERSION, kind),
        subresources: Vec::new(),
        delete_returns_object: false,
        schema: Some(ResourceInfo::encode_schema(&wire::openapi_schema(kind))),
        json_only: true,
    }
}

/// The catalog entry: `nodes` (`NodeMetrics`, cluster-scoped) and `pods`
/// (`PodMetrics`, namespaced), verbs `get` / `list`.
#[must_use]
pub fn version_info() -> VersionInfo {
    VersionInfo {
        version: VERSION.to_owned(),
        resources: vec![
            resource("nodes", "NodeMetrics", false),
            resource("pods", "PodMetrics", true),
        ],
    }
}

fn object_info(namespace: &str, meta: &rk_api_meta::ObjectMeta) -> ObjectInfo {
    ObjectInfo {
        namespace: namespace.to_owned(),
        name: meta.name.clone(),
        labels: meta.labels.clone().unwrap_or_default(),
    }
}

/// One metrics read, after authorization and negotiation.
struct Req<'a, 'i> {
    api: &'a MetricsApi,
    info: &'a RequestInfo<'i>,
    sel: &'a Selector,
    shape: &'a Shape,
    now: u64,
}

/// The negotiated response shape.
struct Shape {
    target: Target,
    meta_api_version: &'static str,
    include: IncludeObject,
    pretty: bool,
}

fn json_reply(body: Vec<u8>) -> RestReply {
    RestReply::Response(RestResponse {
        code: 200,
        content_type: "application/json",
        body,
        headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        ..RestResponse::default()
    })
}

fn render_value(v: &Value, pretty: bool) -> RestReply {
    json_reply(wire::to_json(v, pretty))
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves `metrics.k8s.io/v1beta1` from `api` (module docs): installs
    /// the group-version in the catalog (discovery, OpenAPI, and the local
    /// `APIService` with the aggregation layer).
    #[must_use]
    pub fn with_metrics_api(mut self, api: Arc<MetricsApi>) -> Self {
        self.catalog.install(GROUP, GROUP_PRIORITY, &version_info());
        self.metrics_api = Some(api);
        self
    }

    /// The built-in metrics engine (`None` unless enabled).
    #[must_use]
    pub fn metrics_api(&self) -> Option<&Arc<MetricsApi>> {
        self.metrics_api.as_ref()
    }

    /// Whether `(group, version)` is the enabled built-in metrics API.
    pub(crate) fn serves_builtin_metrics(&self, group: &str, version: &str) -> bool {
        self.metrics_api.is_some() && is_metrics_gv(group, version)
    }

    /// The built-in names a CRD may not take (the built-in metrics API's
    /// `nodes` / `pods` included while it is enabled).
    pub(crate) fn crd_reserved_names(&self) -> &'static [rk_crd::BuiltinNames] {
        crate::crd::served_builtins(self.metrics_api.is_some())
    }

    /// Whether `group/version/resource` is served by the enabled built-in
    /// metrics API (only `nodes` / `pods`: other resources of
    /// `metrics.k8s.io/v1beta1` are CRDs).
    pub(crate) fn serves_builtin_metrics_resource(
        &self,
        group: &str,
        version: &str,
        resource: &str,
    ) -> bool {
        self.metrics_api.is_some() && is_metrics_resource(group, version, resource)
    }

    /// One `metrics.k8s.io/v1beta1` resource request (cold: boxed by the
    /// caller).
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn metrics_resource(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<rk_wire::WireError>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        let Some(api) = self.metrics_api.clone() else {
            return Err(ApiError::route_not_found());
        };
        let namespaced = match info.resource {
            "nodes" => false,
            "pods" => true,
            _ => return Err(ApiError::route_not_found()),
        };
        if !info.subresource.is_empty() || (!namespaced && !info.namespace.is_empty()) {
            return Err(ApiError::route_not_found());
        }
        // Upstream `requestinfo.go:222-271`: named `GET` keeps verb `"get"`
        // even with `?watch=true`, and collection `list` / `watch` forwards
        // `fieldSelector` / `labelSelector` to the authorizer.
        let verb = info.verb;
        if !pre_authorized {
            let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
            let (field_selector, label_selector) = crate::auth::extract_request_selectors(
                info.path,
                verb.as_str(),
                no_frag.split_once('?').map(|(_, q)| q),
            );
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity: req.identity,
                    verb: verb.as_str(),
                    resource_request: true,
                    api_group: GROUP,
                    api_version: info.api_version,
                    resource: info.resource,
                    subresource: "",
                    namespace: if namespaced { info.namespace } else { "" },
                    name: &info.name,
                    path: info.path,
                    field_selector: &field_selector,
                    label_selector: &label_selector,
                },
            )?;
        }
        if verb == Verb::Get {
            if let Some(err) = ApiError::invalid_name_param(&info.name) {
                return Err(err);
            }
        }
        if namespaced && matches!(info.namespace, "." | "..") {
            let key = format!(
                "/registry/{GROUP}/{}/{}/{}",
                info.resource, info.namespace, info.name
            );
            ApiError::validate_storage_key(&key)?;
        }
        let endpoint = match verb {
            Verb::Get => EndpointKind::Get,
            Verb::List => EndpointKind::List,
            _ => {
                return Err(ApiError::method_not_supported(
                    gr(GROUP, info.resource),
                    verb.as_str(),
                ));
            }
        };
        if let Some(e) = query_err {
            return Err(ApiError::wire(&e));
        }
        let n = rk_wire::negotiate_output(
            req.accept,
            &NegotiationContext {
                served: ServedFormats::JSON_ONLY,
                endpoint,
                tables: true,
            },
        )
        .map_err(|e| ApiError::wire(&e))?;
        // An invalid `includeObject` is a `400` for `Table` output, before
        // any scrape or storage read (the regular REST path's order).
        let include_object = if n.target == Target::Table {
            info.query
                .table_include_object()
                .map_err(|e| ApiError::wire(&e))?
        } else {
            info.query.include_object
        };
        let shape = Shape {
            target: n.target,
            meta_api_version: n.meta_version.api_version(),
            include: match include_object {
                rk_wire::IncludeObject::None => IncludeObject::None,
                rk_wire::IncludeObject::Metadata => IncludeObject::Metadata,
                rk_wire::IncludeObject::Object => IncludeObject::Object,
            },
            pretty: crate::rest::wants_pretty(n, &info.query, req.user_agent),
        };
        let sel = if verb == Verb::List {
            Selector::parse(info.query.label_selector, info.query.field_selector).map_err(|e| {
                match e.kind() {
                    ErrorKind::BadRequest => ApiError::bad_request(e.message()),
                    _ => ApiError::internal(e.message()),
                }
            })?
        } else {
            Selector::everything()
        };
        // A named pod is read first: a missing pod is the lister's `404`
        // without waiting for a scrape, and its `spec.nodeName` is the node
        // the engine scrapes first and waits for.
        // (Boxed: it is held across the scrape wait.)
        let pod = if namespaced && verb == Verb::Get {
            Some(Box::new(
                self.get::<Pod>(info.namespace, &info.name, "")
                    .await
                    .map_err(|e| lister_error(e, "pod", &info.name))?,
            ))
        } else {
            None
        };
        let want = match (namespaced, verb == Verb::Get) {
            (false, true) => Want::Node(&info.name),
            (false, false) => Want::NodeList,
            (true, true) => Want::Pod {
                namespace: info.namespace,
                name: &info.name,
                node_name: pod
                    .as_ref()
                    .map(|p| p.spec.node_name.as_str())
                    .filter(|n| !n.is_empty()),
            },
            (true, false) => Want::PodList {
                namespace: (!info.namespace.is_empty()).then_some(info.namespace),
            },
        };
        api.ensure_fresh_for(want).await;
        let r = Req {
            api: &api,
            info,
            sel: &sel,
            shape: &shape,
            now: api.now_unix_ns(),
        };
        match (namespaced, pod) {
            (false, _) if verb == Verb::Get => self.node_metrics_get(&r).await,
            (false, _) => self.node_metrics_list(&r).await,
            (true, Some(pod)) => Self::pod_metrics_get(&r, &pod),
            (true, None) => self.pod_metrics_list(&r).await,
        }
    }

    async fn node_metrics_get(&self, r: &Req<'_, '_>) -> ApiResult<RestReply> {
        let node = self
            .get::<Node>("", &r.info.name, "")
            .await
            .map_err(|e| lister_error(e, "node", &r.info.name))?;
        let inv = [object_info("", &node.metadata)];
        let item = r
            .api
            .select_nodes(Some(&inv), r.sel)
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::not_found(gr(GROUP, "nodemetrics"), &r.info.name))?;
        let m = wire::node_metrics(&item, r.now);
        single(
            r.shape,
            "NodeMetrics",
            &m.metadata,
            |pretty| wire::to_json(&m, pretty),
            |sh| wire::node_table(core::slice::from_ref(&m), sh.include, sh.meta_api_version),
        )
    }

    async fn node_metrics_list(&self, r: &Req<'_, '_>) -> ApiResult<RestReply> {
        let nodes = self.list_all::<Node>("").await?;
        let inv: Vec<ObjectInfo> = nodes.iter().map(|o| object_info("", &o.metadata)).collect();
        let items = r.api.select_nodes(Some(&inv), r.sel);
        let list = wire::node_metrics_list(&items, r.now);
        Ok(match r.shape.target {
            Target::Table => render_value(
                &wire::node_table(&list.items, r.shape.include, r.shape.meta_api_version),
                r.shape.pretty,
            ),
            Target::PartialObjectMetadata => {
                return Err(ApiError::not_acceptable(
                    "you requested PartialObjectMetadata, but the requested object is a list (*metrics.NodeMetricsList)",
                ));
            }
            Target::PartialObjectMetadataList => render_value(
                &wire::partial_object_metadata_list(
                    list.items.iter().map(|i| &i.metadata),
                    r.shape.meta_api_version,
                ),
                r.shape.pretty,
            ),
            Target::Object => json_reply(wire::to_json(&list, r.shape.pretty)),
        })
    }

    /// A named pod's metrics: read from its host node (`spec.nodeName`)
    /// only when it is bound, so a reading of the same `(namespace, name)`
    /// cached on another node (a deleted predecessor rescheduled elsewhere)
    /// is never served for the current pod.
    fn pod_metrics_get(r: &Req<'_, '_>, pod: &Pod) -> ApiResult<RestReply> {
        let inv = [object_info(r.info.namespace, &pod.metadata)];
        let item = match Some(pod.spec.node_name.as_str()).filter(|n| !n.is_empty()) {
            Some(node) => rk_metrics_api::select::select_pods(
                r.api
                    .pod_metrics_on_node(r.info.namespace, &r.info.name, node)
                    .into_iter()
                    .collect(),
                Some(&inv),
                r.sel,
            ),
            None => r.api.select_pods(Some(r.info.namespace), Some(&inv), r.sel),
        }
        .into_iter()
        .next()
        .ok_or_else(|| {
            ApiError::not_found(
                gr(GROUP, "podmetrics"),
                &format!("{}/{}", r.info.namespace, r.info.name),
            )
        })?;
        let totals = item.item.totals();
        let m = wire::pod_metrics(&item, r.now);
        single(
            r.shape,
            "PodMetrics",
            &m.metadata,
            |pretty| wire::to_json(&m, pretty),
            |sh| wire::pod_table(&[(m.clone(), totals)], sh.include, sh.meta_api_version),
        )
    }

    async fn pod_metrics_list(&self, r: &Req<'_, '_>) -> ApiResult<RestReply> {
        let pods = self.list_all::<Pod>(r.info.namespace).await?;
        let inv: Vec<ObjectInfo> = pods
            .iter()
            .map(|o| object_info(&o.metadata.namespace, &o.metadata))
            .collect();
        let ns = (!r.info.namespace.is_empty()).then_some(r.info.namespace);
        let items = r.api.select_pods(ns, Some(&inv), r.sel);
        Ok(match r.shape.target {
            Target::Table => {
                let rows: Vec<_> = items
                    .iter()
                    .map(|p| (wire::pod_metrics(p, r.now), p.item.totals()))
                    .collect();
                render_value(
                    &wire::pod_table(&rows, r.shape.include, r.shape.meta_api_version),
                    r.shape.pretty,
                )
            }
            Target::PartialObjectMetadata => {
                return Err(ApiError::not_acceptable(
                    "you requested PartialObjectMetadata, but the requested object is a list (*metrics.PodMetricsList)",
                ));
            }
            Target::PartialObjectMetadataList => {
                let list = wire::pod_metrics_list(&items, r.now);
                render_value(
                    &wire::partial_object_metadata_list(
                        list.items.iter().map(|i| &i.metadata),
                        r.shape.meta_api_version,
                    ),
                    r.shape.pretty,
                )
            }
            Target::Object => json_reply(wire::to_json(
                &wire::pod_metrics_list(&items, r.now),
                r.shape.pretty,
            )),
        })
    }
}

/// A single-object reply in the negotiated shape.
fn single(
    shape: &Shape,
    kind: &str,
    meta: &wire::ObjectMeta,
    object: impl FnOnce(bool) -> Vec<u8>,
    table: impl FnOnce(&Shape) -> Value,
) -> ApiResult<RestReply> {
    Ok(match shape.target {
        Target::Table => render_value(&table(shape), shape.pretty),
        Target::PartialObjectMetadata => render_value(
            &wire::partial_object_metadata(meta, shape.meta_api_version),
            shape.pretty,
        ),
        Target::PartialObjectMetadataList => {
            return Err(ApiError::not_acceptable(format!(
                "you requested PartialObjectMetadataList, but the requested object is not a list (*metrics.{kind})"
            )));
        }
        Target::Object => json_reply(object(shape.pretty)),
    })
}

/// metrics-server's lister `NotFound` (`node "x" not found`); other errors
/// pass through.
fn lister_error(e: ApiError, kind: &str, name: &str) -> ApiError {
    if e.code() == 404 {
        ApiError::not_found(gr("", kind), name)
    } else {
        e
    }
}
