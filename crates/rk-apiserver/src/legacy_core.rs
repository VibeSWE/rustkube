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
use crate::pipeline::{ApiPipeline, WriteOpts};
use crate::rest::{
    RestReply, RestRequest, RestResponse, created_status, decode_body, encode_msg, negotiate,
    status_reply, with_warnings,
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
        Some(_) => "Unhealthy",
        None => "Unknown",
    });
    row.push_str(healthy.map_or("", |c| c.message.as_str()));
    row.push_str(healthy.map_or("", |c| c.error.as_str()));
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
    /// (`Ok(None)`: not one of them, or not enabled).
    pub(crate) async fn try_legacy_core(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<Option<RestReply>> {
        let Some(components) = self.component_statuses.as_ref() else {
            return Ok(None);
        };
        if !info.api_group.is_empty() || info.api_version != "v1" {
            return Ok(None);
        }
        match info.resource {
            "bindings" => Box::pin(self.legacy_binding(info, req)).await.map(Some),
            "componentstatuses" => self.component_statuses_reply(components, info, req).map(Some),
            _ => Ok(None),
        }
    }

    async fn legacy_binding(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        if !info.subresource.is_empty() || info.namespace.is_empty() {
            return Err(ApiError::route_not_found());
        }
        if info.verb != Verb::Create || !info.name.is_empty() {
            return Err(ApiError::method_not_supported(
                gr("", "bindings"),
                info.verb.as_str(),
            ));
        }
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: "",
                resource: "bindings",
                subresource: "",
                namespace: info.namespace,
                name: "",
                path: info.path,
            },
        )?;
        let n = negotiate(req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", info.query.field_manager)?;
        let (b, warnings) = decode_body::<Binding>(req, &info.query)?;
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
        };
        self.bind(info.namespace, &b.metadata.name, &b, &w).await?;
        with_warnings(
            status_reply(
                n,
                n.pretty() || info.query.pretty(),
                201,
                &created_status(),
            ),
            warnings,
        )
    }

    fn component_statuses_reply(
        &self,
        components: &ComponentStatusSource,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        if !info.subresource.is_empty() || !info.namespace.is_empty() {
            return Err(ApiError::route_not_found());
        }
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: "",
                resource: "componentstatuses",
                subresource: "",
                namespace: "",
                name: &info.name,
                path: info.path,
            },
        )?;
        let endpoint = match info.verb {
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
        let pretty = n.pretty() || info.query.pretty();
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
        let partial = |obj: &ComponentStatus, list: Option<&ComponentStatusList>| {
            let mut out = Vec::new();
            let r = match (list, n.format == WireFormat::Protobuf) {
                (Some(l), true) => rk_wire::encode_partial_list_protobuf(l, n.meta_version, &mut out),
                (Some(l), false) => rk_wire::encode_partial_list_json(l, n.meta_version, &mut out),
                (None, true) => rk_wire::encode_partial_protobuf(obj, n.meta_version, &mut out),
                (None, false) => rk_wire::encode_partial_json(obj, n.meta_version, &mut out),
            };
            r.map(|()| out).map_err(|e| ApiError::wire(&e))
        };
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
                    partial(&one, None)?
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
                    partial(&ComponentStatus::default(), Some(&list))?
                }
            }
        };
        response(n, body)
    }
}
