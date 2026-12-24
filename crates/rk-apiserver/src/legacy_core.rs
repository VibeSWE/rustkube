//! Legacy core `v1` endpoints without storage of their own (opt-in through
//! [`ApiPipeline::with_legacy_core_apis`]):
//!
//! * `POST /api/v1/namespaces/{ns}/bindings` — upstream
//!   `pkg/registry/core/pod/storage` `LegacyBindingREST`: the pod is named by
//!   the `Binding`'s own `metadata.name` and the request is otherwise exactly
//!   `pods/{name}/binding` ([`ApiPipeline::bind`]). Authorization is `create`
//!   on the namespaced resource `bindings` (never `pods/binding`), as
//!   upstream's request info yields for this path.
//! * `GET /api/v1/componentstatuses[/{name}]` — upstream
//!   `pkg/registry/core/componentstatus`: a read-only, storage-less view of
//!   the control-plane components (`get` / `list` only, short name `cs`),
//!   deprecated since v1.19: every response carries upstream's
//!   `Warning: v1 ComponentStatus is deprecated in v1.19+`. The components
//!   and their health come from the embedding server
//!   ([`ComponentStatusSource`]); a list honours `labelSelector` /
//!   `fieldSelector` over the generic metadata fields like upstream's
//!   `matchesPredicate`.
//!
//! Both are advertised in discovery with upstream's shape
//! ([`crate::catalog::ApiCatalog::set_legacy_core_apis`]).

use std::sync::Arc;

use rk_api_core::{Binding, ComponentCondition, ComponentStatus, ComponentStatusList};
use rk_api_meta::{ListMeta, ObjectMeta, TypeMeta};
use rk_meta_soa::LabelSelector;
use rk_store_api::KvStore;
use rk_wire::table::{Column, NAME, col, table_for_list_with, table_for_object_with};
use rk_wire::{EndpointKind, RequestInfo, TableOptions, Target, Verb, WireFormat};

use crate::auth::{AuthzAttributes, check};
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::label_lookup;
use crate::pipeline::{ApiPipeline, ClientOptions, WriteOpts};
use crate::rest::{
    RestReply, RestRequest, RestResponse, created_status, decode_body, encode_msg, negotiate,
    status_reply, wants_pretty, with_warnings,
};
use crate::selector::FieldSelector;
use crate::ssa::{Tracking, check_write_options, manager_or_user_agent};

/// Upstream's deprecation warning of every `v1` `ComponentStatus` response.
pub const COMPONENT_STATUS_DEPRECATION: &str = "v1 ComponentStatus is deprecated in v1.19+";

/// Health of one control-plane component, as probed by the embedding server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComponentHealth {
    /// Component name (`scheduler`, `controller-manager`, `etcd-0`).
    pub name: String,
    /// `Some(true)` healthy, `Some(false)` unhealthy, `None` unknown
    /// (upstream `probe.Success` / `probe.Failure` / `probe.Unknown`).
    pub healthy: Option<bool>,
    /// Probe message (`ok` when healthy).
    pub message: String,
    /// Probe error text (empty when healthy).
    pub error: String,
}

/// Probes the control-plane components for `componentstatuses`.
pub type ComponentStatusSource = Arc<dyn Fn() -> Vec<ComponentHealth> + Send + Sync>;

const COLUMNS: &[Column] = &[
    NAME,
    col("Status", "string", "Status of the component conditions"),
    col("Message", "string", "Message of the component conditions"),
    col("Error", "string", "Error of the component conditions"),
];

/// Upstream `getComponentStatus`: one `Healthy` condition.
fn component_status(h: ComponentHealth) -> ComponentStatus {
    ComponentStatus {
        type_meta: TypeMeta::new("v1", "ComponentStatus"),
        metadata: ObjectMeta {
            name: h.name,
            ..ObjectMeta::default()
        },
        conditions: vec![ComponentCondition {
            type_: "Healthy".to_owned(),
            status: match h.healthy {
                Some(true) => "True",
                Some(false) => "False",
                None => "Unknown",
            }
            .to_owned(),
            message: h.message,
            error: h.error,
        }],
    }
}

/// Upstream `printComponentStatus`.
fn print_row(cs: &ComponentStatus, _now: i64, row: &mut rk_wire::table::Row) {
    let healthy = cs.conditions.iter().find(|c| c.type_ == "Healthy");
    row.push_str(&cs.metadata.name);
    row.push_str(match healthy.map(|c| c.status.as_str()) {
        Some("True") => "Healthy",
        Some("False") => "Unhealthy",
        _ => "Unknown",
    });
    row.push_str(healthy.map_or("", |c| c.message.as_str()));
    row.push_str(healthy.map_or("", |c| c.error.as_str()));
}

fn encode_partial_cs(
    n: rk_wire::Negotiated,
    obj: &ComponentStatus,
    list: Option<&ComponentStatusList>,
) -> ApiResult<Vec<u8>> {
    let mut out = Vec::new();
    let r = match (list, n.format == WireFormat::Protobuf) {
        (Some(l), true) => rk_wire::encode_partial_list_protobuf(l, n.meta_version, &mut out),
        (Some(l), false) => rk_wire::encode_partial_list_json(l, n.meta_version, &mut out),
        (None, true) => rk_wire::encode_partial_protobuf(obj, n.meta_version, &mut out),
        (None, false) => rk_wire::encode_partial_json(obj, n.meta_version, &mut out),
    };
    r.map(|()| out).map_err(|e| ApiError::wire(&e))
}

fn response(n: rk_wire::Negotiated, body: Vec<u8>) -> ApiResult<RestReply> {
    with_warnings(
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        })),
        vec![COMPONENT_STATUS_DEPRECATION.to_owned()],
    )
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves the legacy core `v1` `bindings` and `componentstatuses`
    /// resources (see the [module docs](self)) and advertises them in
    /// discovery. `components` reports the control-plane components'
    /// health for `componentstatuses`.
    #[must_use]
    pub fn with_legacy_core_apis(mut self, components: ComponentStatusSource) -> Self {
        self.component_statuses = Some(components);
        self.catalog.set_legacy_core_apis(true);
        self
    }

    /// Routes a core `v1` request for `bindings` / `componentstatuses`
    /// (`Ok(None)`: not one of them, or not enabled). When `pre_authorized` is
    /// `true`, the caller (`https.rs` via [`Self::authorize_request_with_method`])
    /// has already authorized the request once, so the legacy handler does not
    /// re-invoke the authorizer.
    pub(crate) async fn try_legacy_core(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<Option<RestReply>> {
        let Some(components) = self.component_statuses.as_ref() else {
            return Ok(None);
        };
        if !info.api_group.is_empty() || info.api_version != "v1" {
            return Ok(None);
        }
        match info.resource {
            "bindings" => Box::pin(self.legacy_binding(info, req, pre_authorized))
                .await
                .map(Some),
            "componentstatuses" => self
                .component_statuses_reply(components, info, req, pre_authorized)
                .map(Some),
            _ => Ok(None),
        }
    }

    async fn legacy_binding(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        if !info.subresource.is_empty() || info.namespace.is_empty() {
            return Err(ApiError::route_not_found());
        }
        if info.verb == Verb::Create && !info.name.is_empty() {
            return Err(ApiError::method_not_supported(
                gr("", "bindings"),
                info.verb.as_str(),
            ));
        }
        if !pre_authorized {
            let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
            let (field_selector, label_selector) = crate::auth::extract_request_selectors(
                info.path,
                info.verb.as_str(),
                no_frag.split_once('?').map(|(_, q)| q),
            );
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity: req.identity,
                    verb: info.verb.as_str(),
                    resource_request: true,
                    api_group: "",
                    api_version: "v1",
                    resource: "bindings",
                    subresource: "",
                    namespace: info.namespace,
                    name: &info.name,
                    path: info.path,
                    field_selector: &field_selector,
                    label_selector: &label_selector,
                },
            )?;
        }
        if info.verb != Verb::Create {
            return Err(ApiError::method_not_supported(
                gr("", "bindings"),
                info.verb.as_str(),
            ));
        }
        let n = negotiate(req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", info.query.field_manager)?;
        let (b, warnings) = decode_body::<Binding>(req, &info.query)?;
        if !b.metadata.namespace.is_empty() && b.metadata.namespace != info.namespace {
            return Err(ApiError::bad_request(
                "the namespace of the provided object does not match the namespace sent on the request",
            ));
        }
        if b.metadata.name.is_empty() {
            // Upstream `BindingREST.Create` validates the named Binding;
            // without a name there is no pod to bind.
            return Err(ApiError::bad_request(
                "metadata.name: Required value: name of the pod to bind",
            ));
        }
        let manager = manager_or_user_agent(info.query.field_manager, req.user_agent);
        let w = WriteOpts {
            identity: req.identity,
            dry_run: info.query.dry_run(),
            tracking: Tracking::Update(&manager),
            patch: false,
            exact: false,
            options: ClientOptions::write(&info.query),
        };
        let rv = self
            .bind_with_route(
                crate::admission::BindingRoute::LegacyBindings,
                info.namespace,
                &b.metadata.name,
                &b,
                &w,
            )
            .await?;
        with_warnings(
            status_reply(
                n,
                wants_pretty(n, &info.query, req.user_agent),
                201,
                &created_status(rv),
            ),
            warnings,
        )
    }

    fn component_statuses_reply(
        &self,
        components: &ComponentStatusSource,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        if !info.subresource.is_empty() || !info.namespace.is_empty() {
            return Err(ApiError::route_not_found());
        }
        // Upstream `requestinfo.go:222` + `componentstatus/rest.go:135`: only
        // nameless GETs rewrite `?watch=true` to `watch` (`rk-wire` already
        // sets `info.verb = Verb::Watch` for collection watches); a named
        // `GET /api/v1/componentstatuses/{name}?watch=true` stays `get` and
        // returns `200 ComponentStatus`.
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
                    api_group: "",
                    api_version: "v1",
                    resource: "componentstatuses",
                    subresource: "",
                    namespace: "",
                    name: &info.name,
                    path: info.path,
                    field_selector: &field_selector,
                    label_selector: &label_selector,
                },
            )?;
        }
        let endpoint = match verb {
            Verb::Get => EndpointKind::Get,
            Verb::List => EndpointKind::List,
            verb => {
                return Err(ApiError::method_not_supported(
                    gr("", "componentstatuses"),
                    verb.as_str(),
                ));
            }
        };
        let n = negotiate(req.accept, endpoint)?;
        let pretty = wants_pretty(n, &info.query, req.user_agent);
        let opts = TableOptions {
            include_object: if n.target == Target::Table {
                info.query
                    .table_include_object()
                    .map_err(|e| ApiError::wire(&e))?
            } else {
                info.query.include_object
            },
            meta_version: n.meta_version,
            no_headers: false,
            now_unix: self.now().unix_seconds(),
        };
        let mut items: Vec<ComponentStatus> =
            components().into_iter().map(component_status).collect();
        items.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        if info.verb == Verb::Get {
            let Some(one) = items.into_iter().find(|c| c.metadata.name == info.name) else {
                return Err(ApiError::not_found(gr("", "componentstatus"), &info.name));
            };
            let body = match n.target {
                Target::Object => encode_msg(&one, n.format, pretty)?,
                Target::Table => {
                    let t = table_for_object_with(&one, COLUMNS, &opts, print_row)
                        .map_err(|e| ApiError::wire(&e))?;
                    encode_msg(&t, n.format, pretty)?
                }
                Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                    encode_partial_cs(n, &one, None)?
                }
            };
            return response(n, body);
        }
        let labels = if info.query.label_selector.trim().is_empty() {
            None
        } else {
            Some(
                LabelSelector::parse(info.query.label_selector).map_err(|e| {
                    ApiError::bad_request(format!("unable to parse requirement: {e}"))
                })?,
            )
        };
        let fields = FieldSelector::parse(info.query.field_selector)?;
        items.retain(|c| {
            labels
                .as_ref()
                .is_none_or(|l| l.matches_with(label_lookup(&c.metadata)))
                && fields.terms.iter().all(|t| {
                    // Upstream `matchesPredicate`: only the generic metadata
                    // fields exist; any other label reads as empty.
                    let v = if t.field == "metadata.name" {
                        c.metadata.name.as_str()
                    } else {
                        ""
                    };
                    (v == t.value) != t.negate
                })
        });
        let meta = ListMeta::default();
        let body = match n.target {
            Target::Table => {
                let t = table_for_list_with(&items, &meta, COLUMNS, &opts, print_row)
                    .map_err(|e| ApiError::wire(&e))?;
                encode_msg(&t, n.format, pretty)?
            }
            target => {
                let list = ComponentStatusList {
                    type_meta: TypeMeta::new("v1", "ComponentStatusList"),
                    metadata: meta,
                    items: Some(items),
                };
                if target == Target::Object {
                    encode_msg(&list, n.format, pretty)?
                } else {
                    encode_partial_cs(n, &ComponentStatus::default(), Some(&list))?
                }
            }
        };
        response(n, body)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::Pod;
    use rk_client_api::Identity;
    use rk_mvcc_cacher::MvccCacher;
    use rk_wire::Method;
    use serde_json::{Value, json};

    use super::*;
    use crate::auth::{Authorizer, AuthzAttributes, Decision};
    use crate::pipeline::ApiPipeline;
    use crate::rest::{RestRequest, RestResponse};

    struct RuleAuthz {
        allow_fn: Box<dyn Fn(&AuthzAttributes<'_>) -> bool + Send + Sync>,
    }

    impl Authorizer for RuleAuthz {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
            if (self.allow_fn)(attrs) {
                Decision::Allow
            } else {
                Decision::Deny("denied by test".to_owned())
            }
        }
    }

    fn make_pipeline(authz: RuleAuthz) -> ApiPipeline<MvccCacher> {
        ApiPipeline::new(MvccCacher::new())
            .with_authorizer(authz)
            .with_legacy_core_apis(Arc::new(|| {
                vec![
                    ComponentHealth {
                        name: "scheduler".to_owned(),
                        healthy: Some(true),
                        message: "ok".to_owned(),
                        error: String::new(),
                    },
                    ComponentHealth {
                        name: "etcd-0".to_owned(),
                        healthy: Some(true),
                        message: "ok".to_owned(),
                        error: String::new(),
                    },
                    ComponentHealth {
                        name: "controller-manager".to_owned(),
                        healthy: Some(false),
                        message: String::new(),
                        error: "disabled".to_owned(),
                    },
                ]
            }))
    }

    fn allow_all() -> RuleAuthz {
        RuleAuthz {
            allow_fn: Box::new(|_| true),
        }
    }

    async fn send(
        pipe: &ApiPipeline<MvccCacher>,
        method: Method,
        target: &str,
        accept: &str,
        body: &[u8],
        id: &Identity,
    ) -> RestResponse {
        let req = RestRequest {
            method,
            target,
            accept,
            content_type: "application/json",
            body,
            identity: id,
            user_agent: "test/1.0",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        };
        Box::pin(pipe.handle(&req))
            .await
            .into_response()
            .expect("expected non-streaming response")
    }

    #[tokio::test]
    async fn componentstatuses_list_get_table_selectors_and_deprecation_header() {
        let pipe = make_pipeline(allow_all());
        let id = Identity::new("alice");

        // List returns sorted items and carries the v1.19+ deprecation warning.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses",
            "application/json",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 200);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains(COMPONENT_STATUS_DEPRECATION)),
            "warnings: {:?}",
            r.warnings
        );
        let list: Value = serde_json::from_slice(&r.body).unwrap();
        let names: Vec<&str> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["controller-manager", "etcd-0", "scheduler"]);

        // Named GET + 404 on unknown component.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses/etcd-0",
            "application/json",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 200);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains(COMPONENT_STATUS_DEPRECATION))
        );
        let one: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(one["metadata"]["name"], "etcd-0");
        assert_eq!(one["conditions"][0]["status"], "True");

        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses/missing",
            "application/json",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 404);

        // Table output renders Healthy/Unhealthy columns.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses",
            "application/json;as=Table;v=v1;g=meta.k8s.io",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 200);
        let tbl: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(tbl["rows"][0]["cells"][0], "controller-manager");
        assert_eq!(tbl["rows"][0]["cells"][1], "Unhealthy");
        assert_eq!(tbl["rows"][1]["cells"][0], "etcd-0");
        assert_eq!(tbl["rows"][1]["cells"][1], "Healthy");

        // Field selector filters by metadata.name.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses?fieldSelector=metadata.name%3Dscheduler",
            "application/json",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 200);
        let filtered: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(filtered["items"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["items"][0]["metadata"]["name"], "scheduler");

        // Read-only: POST, DELETE, and collection watch are 405; named GET
        // with `?watch=true` keeps verb `get` and returns 200 (upstream
        // `requestinfo.go:222`, `componentstatus/rest.go:135`).
        for (method, target) in [
            (Method::Post, "/api/v1/componentstatuses"),
            (Method::Delete, "/api/v1/componentstatuses/etcd-0"),
            (Method::Get, "/api/v1/componentstatuses?watch=true"),
        ] {
            let r = send(&pipe, method, target, "application/json", b"{}", &id).await;
            assert_eq!(r.code, 405, "{method:?} {target}");
        }
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses/etcd-0?watch=true",
            "application/json",
            &[],
            &id,
        )
        .await;
        assert_eq!(r.code, 200, "named GET ?watch=true must return 200");
        let watched_one: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(watched_one["kind"], "ComponentStatus");
        assert_eq!(watched_one["metadata"]["name"], "etcd-0");
    }

    #[tokio::test]
    async fn componentstatuses_named_watch_authorizes_get_once_and_returns_200() {
        use std::sync::Mutex;

        let seen: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let authz = RuleAuthz {
            allow_fn: Box::new(move |a| {
                seen_cb.lock().unwrap().push((
                    a.verb.to_owned(),
                    a.resource.to_owned(),
                    a.name.to_owned(),
                ));
                a.api_group.is_empty()
                    && a.api_version == "v1"
                    && a.resource == "componentstatuses"
                    && a.verb == "get"
            }),
        };
        let pipe = make_pipeline(authz);
        let reader = Identity::new("cs-get-only");

        // Pre-body + preauthorized dispatch (matching https.rs) authorizes `get`
        // exactly ONCE and returns 200 ComponentStatus.
        let target = "/api/v1/componentstatuses/etcd-0?watch=true";
        pipe.authorize_request_with_method("GET", target, &reader)
            .await
            .expect("get-only reader must be authorized for named ?watch=true");
        let req = RestRequest {
            method: Method::Get,
            target,
            accept: "application/json",
            content_type: "application/json",
            body: &[],
            identity: &reader,
            user_agent: "test/1.0",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        };
        let r = pipe
            .handle_preauthorized_with_method("GET", &req)
            .await
            .into_response()
            .expect("non-streaming response");
        assert_eq!(r.code, 200, "body: {}", String::from_utf8_lossy(&r.body));
        let obj: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(obj["kind"], "ComponentStatus");
        assert_eq!(obj["metadata"]["name"], "etcd-0");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(
                "get".to_owned(),
                "componentstatuses".to_owned(),
                "etcd-0".to_owned()
            )],
            "named ComponentStatus GET ?watch=true must authorize `get` exactly once"
        );

        // Standalone handle() also authorizes `get` once and returns 200.
        seen.lock().unwrap().clear();
        let r = send(&pipe, Method::Get, target, "application/json", &[], &reader).await;
        assert_eq!(r.code, 200);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(
                "get".to_owned(),
                "componentstatuses".to_owned(),
                "etcd-0".to_owned()
            )]
        );

        // Collection watch still authorizes `watch` (denied 403 for get-only reader).
        seen.lock().unwrap().clear();
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/componentstatuses?watch=true",
            "application/json",
            &[],
            &reader,
        )
        .await;
        assert_eq!(r.code, 403);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(
                "watch".to_owned(),
                "componentstatuses".to_owned(),
                String::new()
            )]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn legacy_bindings_binds_pod_and_checks_bindings_authz() {
        // Only allow `create` on `bindings` for `binder`; deny `pod-sub-only`
        // who only holds `pods/binding`, proving the legacy endpoint checks
        // `resource = "bindings"`, `subresource = ""`.
        let authz = RuleAuthz {
            allow_fn: Box::new(|a| match a.identity.username.as_str() {
                "admin" => true,
                "binder" => {
                    a.api_group.is_empty()
                        && a.resource == "bindings"
                        && a.subresource.is_empty()
                        && a.verb == "create"
                        && a.namespace == "default"
                }
                "pod-sub-only" => {
                    a.api_group.is_empty()
                        && a.resource == "pods"
                        && a.subresource == "binding"
                        && a.verb == "create"
                }
                _ => false,
            }),
        };
        let pipe = make_pipeline(authz);
        let admin = Identity::new("admin");
        let ns_body = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "default" },
        }))
        .unwrap();
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces",
            "application/json",
            &ns_body,
            &admin,
        )
        .await;
        assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
        let pod_body = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": "default" },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] },
        }))
        .unwrap();
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            "application/json",
            &pod_body,
            &admin,
        )
        .await;
        assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));

        let body = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": { "name": "p1", "namespace": "default" },
            "target": { "apiVersion": "v1", "kind": "Node", "name": "node-1" },
        }))
        .unwrap();

        // Principal with only `pods/binding` is denied (403).
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &body,
            &Identity::new("pod-sub-only"),
        )
        .await;
        assert_eq!(r.code, 403);

        // Unauthorized GET on `bindings` is denied (403), not 405.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &[],
            &Identity::new("pod-sub-only"),
        )
        .await;
        assert_eq!(r.code, 403);

        // Authorized GET on `bindings` is 405 MethodNotAllowed.
        let r = send(
            &pipe,
            Method::Get,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &[],
            &admin,
        )
        .await;
        assert_eq!(r.code, 405);

        // Namespace mismatch is 400 BadRequest.
        let wrong_ns = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": { "name": "p1", "namespace": "other" },
            "target": { "apiVersion": "v1", "kind": "Node", "name": "node-1" },
        }))
        .unwrap();
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &wrong_ns,
            &Identity::new("binder"),
        )
        .await;
        assert_eq!(r.code, 400);

        // Missing metadata.name is 400 BadRequest.
        let no_name = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": { "namespace": "default" },
            "target": { "apiVersion": "v1", "kind": "Node", "name": "node-1" },
        }))
        .unwrap();
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &no_name,
            &Identity::new("binder"),
        )
        .await;
        assert_eq!(r.code, 400);

        // Principal with `create` on `bindings` binds the pod (201 Status Success).
        let r = send(
            &pipe,
            Method::Post,
            "/api/v1/namespaces/default/bindings",
            "application/json",
            &body,
            &Identity::new("binder"),
        )
        .await;
        assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
        let bound = pipe.get::<Pod>("default", "p1", "").await.unwrap();
        assert_eq!(bound.spec.node_name, "node-1");
    }
}
