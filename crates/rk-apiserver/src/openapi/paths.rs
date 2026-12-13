//! Built-in OpenAPI documents: discovery and REST paths of every served
//! resource (operation ids, tags, `x-kubernetes-action`,
//! `x-kubernetes-group-version-kind`, query parameters, request bodies and
//! responses in the shape `kube-openapi` publishes), rendered as Swagger 2.0
//! or as OpenAPI 3.0 per group-version.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::schema::MsgId;
use serde_json::{Map, Value, json};

use super::meta::MetaMap;
use super::schema::{Definitions, Flavor, PATCH, gvk_value};
use super::tables;
use crate::catalog::{CatalogSnapshot, GroupInfo, ResourceInfo, VersionInfo};
use crate::discovery::KUBE_VERSION;

/// Which paths one document covers.
#[derive(Clone, Debug, Default)]
pub(crate) struct Scope {
    /// `/api/`.
    pub api_root: bool,
    /// `/apis/`.
    pub apis_root: bool,
    /// `/.well-known/openid-configuration/` (upstream `swagger.json:26215`).
    pub oidc_discovery: bool,
    /// `/openid/v1/jwks/` (upstream `swagger.json:110353`).
    pub oidc_jwks: bool,
    /// `/apis/{group}/`.
    pub groups: BTreeSet<String>,
    /// `/api/v1/…`, `/apis/{group}/{version}/…`.
    pub gvs: Vec<(String, String)>,
    /// Restricts a group-version of [`Self::gvs`] to these resources
    /// (plurals); group-versions absent here are emitted in full.
    pub only: BTreeMap<(String, String), BTreeSet<String>>,
}

impl Scope {
    /// Everything served (the v2 document).
    pub(crate) fn all(snap: &CatalogSnapshot) -> Self {
        let mut s = Self::default();
        if snap.oidc_discovery() {
            s.oidc_discovery = true;
            s.oidc_jwks = true;
        }
        for g in snap.groups() {
            if g.name.is_empty() {
                s.api_root = true;
            } else {
                s.apis_root = true;
                s.groups.insert(g.name.clone());
            }
            for v in &g.versions {
                s.gvs.push((g.name.clone(), v.version.clone()));
            }
        }
        s
    }

    /// The v3 document `key` (`api`, `api/v1`, `apis`, `apis/{g}`,
    /// `apis/{g}/{v}`, `.well-known/openid-configuration`, `openid/v1/jwks`);
    /// `None` when not served.
    pub(crate) fn v3(snap: &CatalogSnapshot, key: &str) -> Option<Self> {
        let mut s = Self::default();
        let mut parts = key.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("api"), None, ..) => {
                snap.group("")?;
                s.api_root = true;
            }
            (Some("api"), Some(v), None, _) => {
                snap.version("", v)?;
                s.gvs.push((String::new(), v.to_owned()));
            }
            (Some("apis"), None, ..) => {
                snap.groups().iter().find(|g| !g.name.is_empty())?;
                s.apis_root = true;
            }
            (Some("apis"), Some(g), None, _) if !g.is_empty() => {
                snap.group(g)?;
                s.groups.insert(g.to_owned());
            }
            (Some("apis"), Some(g), Some(v), None) if !g.is_empty() => {
                snap.version(g, v)?;
                s.gvs.push((g.to_owned(), v.to_owned()));
            }
            (Some(".well-known"), Some("openid-configuration"), None, _)
                if snap.oidc_discovery() =>
            {
                s.oidc_discovery = true;
            }
            (Some("openid"), Some("v1"), Some("jwks"), None) if snap.oidc_discovery() => {
                s.oidc_jwks = true;
            }
            _ => return None,
        }
        Some(s)
    }
}

/// Every v3 document key of `snap`, in index order (matching upstream
/// `routes.OpenAPI.InstallV3`, `staging/src/k8s.io/apiserver/pkg/server/routes/openapi.go:67`).
pub(crate) fn v3_keys(snap: &CatalogSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    if snap.oidc_discovery() {
        out.push(".well-known/openid-configuration".to_owned());
        out.push("openid/v1/jwks".to_owned());
    }
    for g in snap.groups() {
        if g.name.is_empty() {
            out.push("api".to_owned());
            for v in &g.versions {
                out.push(format!("api/{}", v.version));
            }
        } else {
            out.push(format!("apis/{}", g.name));
            for v in &g.versions {
                out.push(format!("apis/{}/{}", g.name, v.version));
            }
        }
    }
    if snap.groups().iter().any(|g| !g.name.is_empty()) {
        out.push("apis".to_owned());
    }
    out
}

/// `x-kubernetes-group-version-kind` per message for the GVs in `scope`.
fn gvk_map(snap: &CatalogSnapshot, scope: &Scope) -> BTreeMap<MsgId, Vec<Value>> {
    let mut m: BTreeMap<MsgId, BTreeSet<(String, String, String)>> = BTreeMap::new();
    let mut add = |group: &str, version: &str, kind: &str, id: Option<MsgId>| {
        if let Some(id) = id {
            m.entry(id).or_default().insert((
                group.to_owned(),
                version.to_owned(),
                kind.to_owned(),
            ));
        }
    };
    let meta = |kind: &str| tables::message_for_kind("meta.k8s.io", "v1", kind);
    for (g, v) in &scope.gvs {
        let Some(vi) = snap.version(g, v) else {
            continue;
        };
        let only = scope.only.get(&(g.clone(), v.clone()));
        for r in vi
            .resources
            .iter()
            .filter(|r| r.schema.is_none() && only.is_none_or(|o| o.contains(&r.resource)))
        {
            add(g, v, &r.kind, tables::message_for_kind(g, v, &r.kind));
            add(
                g,
                v,
                &r.list_kind,
                tables::message_for_kind(g, v, &r.list_kind),
            );
            for s in &r.subresources {
                let (sg, sv) = if s.group.is_empty() && s.version.is_empty() {
                    (g.as_str(), v.as_str())
                } else {
                    (s.group.as_str(), s.version.as_str())
                };
                add(sg, sv, &s.kind, tables::message_for_kind(sg, sv, &s.kind));
            }
        }
        for kind in ["DeleteOptions", "WatchEvent"] {
            add(g, v, kind, meta(kind));
        }
    }
    if !scope.gvs.is_empty() || scope.api_root || scope.apis_root || !scope.groups.is_empty() {
        for kind in [
            "APIGroup",
            "APIGroupList",
            "APIResourceList",
            "APIVersions",
            "Status",
        ] {
            add("", "v1", kind, meta(kind));
        }
    }
    m.into_iter()
        .map(|(id, set)| {
            (
                id,
                set.into_iter()
                    .map(|(g, v, k)| gvk_value(&g, &v, &k))
                    .collect(),
            )
        })
        .collect()
}

/// `Core`, `Apps`, `RbacAuthorization`, `StableExampleCom`.
fn group_camel(group: &str) -> String {
    if group.is_empty() {
        return "Core".to_owned();
    }
    let g = group.strip_suffix(".k8s.io").unwrap_or(group);
    let mut out = String::with_capacity(g.len());
    for part in g.split(['.', '-']) {
        let mut cs = part.chars();
        if let Some(c) = cs.next() {
            out.extend(c.to_uppercase());
            out.push_str(cs.as_str());
        }
    }
    out
}

fn lower_first(s: &str) -> String {
    let mut cs = s.chars();
    cs.next().map_or_else(String::new, |c| {
        let mut out: String = c.to_lowercase().collect();
        out.push_str(cs.as_str());
        out
    })
}

fn upper_first(s: &str) -> String {
    let mut cs = s.chars();
    cs.next().map_or_else(String::new, |c| {
        let mut out: String = c.to_uppercase().collect();
        out.push_str(cs.as_str());
        out
    })
}

/// One query parameter.
#[derive(Clone, Copy, Debug)]
struct Param {
    name: &'static str,
    ty: &'static str,
    desc: &'static str,
}

const fn p(name: &'static str, ty: &'static str, desc: &'static str) -> Param {
    Param { name, ty, desc }
}

const ALLOW_WATCH_BOOKMARKS: Param = p(
    "allowWatchBookmarks",
    "boolean",
    "allowWatchBookmarks requests watch events with type \"BOOKMARK\". Servers that do not implement bookmarks may ignore this flag and bookmarks are sent at the server's discretion. Clients should not assume bookmarks are returned at any specific interval, nor may they assume the server will send any BOOKMARK event during a session. If this is not a watch, this field is ignored.",
);
const CONTINUE: Param = p(
    "continue",
    "string",
    "The continue option should be set when retrieving more results from the server. Since this value is server defined, clients may only use the continue value from a previous query result with identical query parameters (except for the value of continue) and the server may reject a continue value it does not recognize.",
);
const FIELD_SELECTOR: Param = p(
    "fieldSelector",
    "string",
    "A selector to restrict the list of returned objects by their fields. Defaults to everything.",
);
const LABEL_SELECTOR: Param = p(
    "labelSelector",
    "string",
    "A selector to restrict the list of returned objects by their labels. Defaults to everything.",
);
const LIMIT: Param = p(
    "limit",
    "integer",
    "limit is a maximum number of responses to return for a list call. If more items exist, the server will set the `continue` field on the list metadata to a value that can be used with the same initial query to retrieve the next set of results.",
);
const RESOURCE_VERSION: Param = p(
    "resourceVersion",
    "string",
    "resourceVersion sets a constraint on what resource versions a request may be served from. See https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions for details.\n\nDefaults to unset",
);
const RESOURCE_VERSION_MATCH: Param = p(
    "resourceVersionMatch",
    "string",
    "resourceVersionMatch determines how resourceVersion is applied to list calls. It is highly recommended that resourceVersionMatch be set for list calls where resourceVersion is set See https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions for details.\n\nDefaults to unset",
);
const SEND_INITIAL_EVENTS: Param = p(
    "sendInitialEvents",
    "boolean",
    "`sendInitialEvents=true` may be set together with `watch=true`. In that case, the watch stream will begin with synthetic events to produce the current state of objects in the collection. Once all such events have been sent, a synthetic \"Bookmark\" event will be sent.",
);
const TIMEOUT_SECONDS: Param = p(
    "timeoutSeconds",
    "integer",
    "Timeout for the list/watch call. This limits the duration of the call, regardless of any activity or inactivity.",
);
const WATCH: Param = p(
    "watch",
    "boolean",
    "Watch for changes to the described resources and return them as a stream of add, update, and remove notifications. Specify resourceVersion.",
);
const DRY_RUN: Param = p(
    "dryRun",
    "string",
    "When present, indicates that modifications should not be persisted. An invalid or unrecognized dryRun directive will result in an error response and no further processing of the request. Valid values are: - All: all dry run stages will be processed",
);
const FIELD_MANAGER: Param = p(
    "fieldManager",
    "string",
    "fieldManager is a name associated with the actor or entity that is making these changes. The value must be less than or 128 characters long, and only contain printable characters, as defined by https://golang.org/pkg/unicode/#IsPrint.",
);
const FIELD_VALIDATION: Param = p(
    "fieldValidation",
    "string",
    "fieldValidation instructs the server on how to handle objects in the request (POST/PUT/PATCH) containing unknown or duplicate fields. Valid values are: - Ignore - Warn (default) - Strict",
);
const FORCE: Param = p(
    "force",
    "boolean",
    "Force is going to \"force\" Apply requests. It means user will re-acquire conflicting fields owned by other people. Force flag must be unset for non-apply patch requests.",
);
const GRACE_PERIOD_SECONDS: Param = p(
    "gracePeriodSeconds",
    "integer",
    "The duration in seconds before the object should be deleted. Value must be non-negative integer. The value zero indicates delete immediately. If this value is nil, the default grace period for the specified type will be used. Defaults to a per object value if not specified. zero means delete immediately.",
);
const IGNORE_STORE_READ_ERROR: Param = p(
    "ignoreStoreReadErrorWithClusterBreakingPotential",
    "boolean",
    "if set to true, it will trigger an unsafe deletion of the resource in case the normal deletion flow fails with a corrupt object error.",
);
const ORPHAN_DEPENDENTS: Param = p(
    "orphanDependents",
    "boolean",
    "Deprecated: please use the PropagationPolicy, this field will be deprecated in 1.7. Should the dependent objects be orphaned. If true/false, the \"orphan\" finalizer will be added to/removed from the object's finalizers list. Either this field or PropagationPolicy may be set, but not both.",
);
const PROPAGATION_POLICY: Param = p(
    "propagationPolicy",
    "string",
    "Whether and how garbage collection will be performed. Either this field or OrphanDependents may be set, but not both. The default policy is decided by the existing finalizer set in the metadata.finalizers and the resource-specific default policy. Acceptable values are: 'Orphan', 'Background', 'Foreground'.",
);
const PRETTY: Param = p(
    "pretty",
    "string",
    "If 'true', then the output is pretty printed. Defaults to 'false' unless the user-agent indicates a browser or command-line HTTP tool (curl and wget).",
);

const LIST_PARAMS: [Param; 10] = [
    ALLOW_WATCH_BOOKMARKS,
    CONTINUE,
    FIELD_SELECTOR,
    LABEL_SELECTOR,
    LIMIT,
    RESOURCE_VERSION,
    RESOURCE_VERSION_MATCH,
    SEND_INITIAL_EVENTS,
    TIMEOUT_SECONDS,
    WATCH,
];
/// List parameters of a resource served without watch
/// ([`ResourceInfo::json_only`]): [`LIST_PARAMS`] minus `watch`,
/// `allowWatchBookmarks` and `sendInitialEvents`.
const LIST_PARAMS_NO_WATCH: [Param; 7] = [
    CONTINUE,
    FIELD_SELECTOR,
    LABEL_SELECTOR,
    LIMIT,
    RESOURCE_VERSION,
    RESOURCE_VERSION_MATCH,
    TIMEOUT_SECONDS,
];
const WRITE_PARAMS: [Param; 3] = [DRY_RUN, FIELD_MANAGER, FIELD_VALIDATION];
const PATCH_PARAMS: [Param; 4] = [DRY_RUN, FIELD_MANAGER, FIELD_VALIDATION, FORCE];
const DELETE_PARAMS: [Param; 5] = [
    DRY_RUN,
    GRACE_PERIOD_SECONDS,
    IGNORE_STORE_READ_ERROR,
    ORPHAN_DEPENDENTS,
    PROPAGATION_POLICY,
];
const DELETE_COLLECTION_PARAMS: [Param; 13] = [
    CONTINUE,
    DRY_RUN,
    FIELD_SELECTOR,
    GRACE_PERIOD_SECONDS,
    IGNORE_STORE_READ_ERROR,
    LABEL_SELECTOR,
    LIMIT,
    ORPHAN_DEPENDENTS,
    PROPAGATION_POLICY,
    RESOURCE_VERSION,
    RESOURCE_VERSION_MATCH,
    SEND_INITIAL_EVENTS,
    TIMEOUT_SECONDS,
];

const MT_PLAIN: [&str; 3] = [
    "application/json",
    "application/yaml",
    "application/vnd.kubernetes.protobuf",
];
const MT_LIST: [&str; 5] = [
    "application/json",
    "application/yaml",
    "application/vnd.kubernetes.protobuf",
    "application/json;stream=watch",
    "application/vnd.kubernetes.protobuf;stream=watch",
];
const MT_ANY: [&str; 1] = ["*/*"];
/// [`ResourceInfo::json_only`] resources and `/.well-known/openid-configuration/`.
const MT_JSON: [&str; 1] = ["application/json"];
/// `/openid/v1/jwks/` (`pkg/routes/openidmetadata.go:42`).
const MT_JWKS: [&str; 1] = ["application/jwk-set+json"];
/// `pods/log` (upstream `LogREST.ProducesMIMETypes`).
const MT_LOG: [&str; 4] = [
    "text/plain",
    "application/json",
    "application/yaml",
    "application/vnd.kubernetes.protobuf",
];
/// PATCH bodies of built-in kinds: exactly what the REST handler accepts.
const MT_PATCH: [&str; 4] = crate::rest::PATCH_MEDIA_TYPES;
/// PATCH bodies of CRD-style kinds (no strategic merge, like upstream).
const MT_PATCH_CRD: [&str; 3] = [
    "application/json-patch+json",
    "application/merge-patch+json",
    "application/apply-patch+yaml",
];
// Server-side apply is advertised (`application/apply-patch+yaml`) in both
// lists now that `rk-ssa-apply` is served by the REST handler.
const _: () = assert!(crate::rest::SERVER_SIDE_APPLY);

/// Request body of an operation.
#[derive(Debug)]
enum Body {
    None,
    Required(Value),
    Optional(Value),
}

/// One operation (dialect-neutral).
#[derive(Debug)]
struct Op {
    method: &'static str,
    id: String,
    desc: String,
    tag: String,
    action: Option<&'static str>,
    gvk: Option<Value>,
    query: &'static [Param],
    body: Body,
    responses: Vec<(&'static str, Option<Value>)>,
    produces: &'static [&'static str],
    consumes: &'static [&'static str],
}

/// One path item.
#[derive(Debug)]
struct PathSpec {
    path: String,
    path_params: Vec<(&'static str, String)>,
    pretty: bool,
    ops: Vec<Op>,
}

const fn response_desc(code: &str) -> &'static str {
    match code.as_bytes() {
        b"201" => "Created",
        b"202" => "Accepted",
        b"401" => "Unauthorized",
        _ => "OK",
    }
}

fn render_param_v2(p: &Param) -> Value {
    json!({
        "description": p.desc,
        "in": "query",
        "name": p.name,
        "type": p.ty,
        "uniqueItems": true
    })
}

fn render_param_v3(p: &Param) -> Value {
    json!({
        "description": p.desc,
        "in": "query",
        "name": p.name,
        "schema": { "type": p.ty, "uniqueItems": true }
    })
}

fn render_path_param(flavor: Flavor, name: &str, desc: &str) -> Value {
    match flavor {
        Flavor::V2 => json!({
            "description": desc,
            "in": "path",
            "name": name,
            "required": true,
            "type": "string",
            "uniqueItems": true
        }),
        Flavor::V3 => json!({
            "description": desc,
            "in": "path",
            "name": name,
            "required": true,
            "schema": { "type": "string", "uniqueItems": true }
        }),
    }
}

fn render_op_v2(op: &Op) -> Value {
    // The body parameter leads, as in upstream documents.
    let mut params: Vec<Value> = Vec::with_capacity(op.query.len() + 1);
    match &op.body {
        Body::None => {}
        Body::Required(s) | Body::Optional(s) => params.push(json!({
            "in": "body",
            "name": "body",
            "required": matches!(op.body, Body::Required(_)),
            "schema": s
        })),
    }
    params.extend(op.query.iter().map(render_param_v2));
    let mut responses = Map::new();
    for (code, schema) in &op.responses {
        let mut r = Map::new();
        r.insert("description".to_owned(), Value::from(response_desc(code)));
        if let Some(s) = schema {
            r.insert("schema".to_owned(), s.clone());
        }
        responses.insert((*code).to_owned(), Value::Object(r));
    }
    let mut o = Map::new();
    if !op.consumes.is_empty() {
        o.insert("consumes".to_owned(), json!(op.consumes));
    }
    o.insert("description".to_owned(), Value::from(op.desc.as_str()));
    o.insert("operationId".to_owned(), Value::from(op.id.as_str()));
    if !params.is_empty() {
        o.insert("parameters".to_owned(), Value::Array(params));
    }
    o.insert("produces".to_owned(), json!(op.produces));
    o.insert("responses".to_owned(), Value::Object(responses));
    o.insert("schemes".to_owned(), json!(["https"]));
    o.insert("tags".to_owned(), json!([op.tag]));
    if let Some(a) = op.action {
        o.insert("x-kubernetes-action".to_owned(), Value::from(a));
    }
    if let Some(g) = &op.gvk {
        o.insert("x-kubernetes-group-version-kind".to_owned(), g.clone());
    }
    Value::Object(o)
}

fn content(media: &[&str], schema: &Value) -> Value {
    let mut c = Map::new();
    for m in media {
        c.insert((*m).to_owned(), json!({ "schema": schema }));
    }
    Value::Object(c)
}

fn render_op_v3(op: &Op) -> Value {
    let params: Vec<Value> = op.query.iter().map(render_param_v3).collect();
    let mut responses = Map::new();
    for (code, schema) in &op.responses {
        let mut r = Map::new();
        if let Some(s) = schema {
            r.insert("content".to_owned(), content(op.produces, s));
        }
        r.insert("description".to_owned(), Value::from(response_desc(code)));
        responses.insert((*code).to_owned(), Value::Object(r));
    }
    let mut o = Map::new();
    o.insert("description".to_owned(), Value::from(op.desc.as_str()));
    o.insert("operationId".to_owned(), Value::from(op.id.as_str()));
    if !params.is_empty() {
        o.insert("parameters".to_owned(), Value::Array(params));
    }
    match &op.body {
        Body::None => {}
        Body::Required(s) | Body::Optional(s) => {
            let mut b = Map::new();
            b.insert("content".to_owned(), content(op.consumes, s));
            if matches!(op.body, Body::Required(_)) {
                b.insert("required".to_owned(), Value::Bool(true));
            }
            o.insert("requestBody".to_owned(), Value::Object(b));
        }
    }
    o.insert("responses".to_owned(), Value::Object(responses));
    o.insert("tags".to_owned(), json!([op.tag]));
    if let Some(a) = op.action {
        o.insert("x-kubernetes-action".to_owned(), Value::from(a));
    }
    if let Some(g) = &op.gvk {
        o.insert("x-kubernetes-group-version-kind".to_owned(), g.clone());
    }
    Value::Object(o)
}

fn render_paths(flavor: Flavor, specs: Vec<PathSpec>) -> Map<String, Value> {
    let mut out = Map::new();
    for s in specs {
        let mut item = Map::new();
        let mut params: Vec<Value> = s
            .path_params
            .iter()
            .map(|(n, d)| render_path_param(flavor, n, d))
            .collect();
        if s.pretty {
            params.push(match flavor {
                Flavor::V2 => render_param_v2(&PRETTY),
                Flavor::V3 => render_param_v3(&PRETTY),
            });
        }
        for op in &s.ops {
            let v = match flavor {
                Flavor::V2 => render_op_v2(op),
                Flavor::V3 => render_op_v3(op),
            };
            item.insert(op.method.to_owned(), v);
        }
        if !params.is_empty() {
            item.insert("parameters".to_owned(), Value::Array(params));
        }
        out.insert(s.path, Value::Object(item));
    }
    out
}

/// Shared naming context of one group-version.
struct GvCtx<'a> {
    group: &'a str,
    version: &'a str,
    base: String,
    prefix: String,
    tag: String,
}

impl<'a> GvCtx<'a> {
    fn new(group: &'a str, version: &'a str) -> Self {
        let gc = group_camel(group);
        let base = if group.is_empty() {
            format!("/api/{version}")
        } else {
            format!("/apis/{group}/{version}")
        };
        let vc = upper_first(version);
        Self {
            group,
            version,
            base,
            prefix: format!("{gc}{vc}"),
            tag: format!("{}_{version}", lower_first(&gc)),
        }
    }

    fn gvk(&self, kind: &str) -> Value {
        gvk_value(self.group, self.version, kind)
    }
}

fn discovery_op(id: String, tag: String, desc: &str, schema: Value) -> Op {
    Op {
        method: "get",
        id,
        desc: desc.to_owned(),
        tag,
        action: None,
        gvk: None,
        query: &[],
        body: Body::None,
        responses: vec![("200", Some(schema)), ("401", None)],
        produces: &MT_PLAIN,
        consumes: &MT_PLAIN,
    }
}

fn discovery_path(path: String, op: Op) -> PathSpec {
    PathSpec {
        path,
        path_params: Vec::new(),
        pretty: false,
        ops: vec![op],
    }
}

fn meta_ref(defs: &mut Definitions<'_>, kind: &str) -> Value {
    tables::message_for_kind("meta.k8s.io", "v1", kind)
        .map_or_else(|| json!({ "type": "object" }), |id| defs.reference_msg(id))
}

/// `(kind schema, list schema)` of `r`.
fn kind_refs(defs: &mut Definitions<'_>, ctx: &GvCtx<'_>, r: &ResourceInfo) -> (Value, Value) {
    if let Some(schema_raw) = &r.schema {
        let parsed: Value = serde_json::from_slice(schema_raw).unwrap_or_else(|_| json!({}));
        let base = format!("{}.{}", reverse_group(ctx.group), ctx.version);
        let kind_name = format!("{base}.{}", r.kind);
        let list_name = format!("{base}.{}", r.list_kind);
        let om = defs.reference_msg(rk_api_meta::ObjectMeta::MSG);
        let lm = defs.reference_msg(rk_api_meta::ListMeta::MSG);
        let kind_ref = defs.flavor().reference(&kind_name);
        let flavor = defs.flavor();
        let mut k = crd_kind_schema(&parsed, flavor, &om);
        if let Value::Object(obj) = &mut k {
            obj.insert(
                "x-kubernetes-group-version-kind".to_owned(),
                json!([ctx.gvk(&r.kind)]),
            );
        }
        defs.insert(kind_name, k);
        // Upstream `builder.buildListSchema`.
        defs.insert(
            list_name.clone(),
            json!({
                "description": format!("{} is a list of {}", r.list_kind, r.kind),
                "properties": {
                    "apiVersion": type_meta_api_version(),
                    "items": {
                        "description": format!("List of {}. {LIST_ITEMS_MORE_INFO}", r.resource),
                        "items": kind_ref,
                        "type": "array"
                    },
                    "kind": type_meta_kind(),
                    "metadata": described_ref(&lm, LIST_META_DESCRIPTION, flavor)
                },
                "required": ["items"],
                "type": "object",
                "x-kubernetes-group-version-kind": [ctx.gvk(&r.list_kind)]
            }),
        );
        let list_ref = flavor.reference(&list_name);
        return (kind_ref, list_ref);
    }
    let resolve = |defs: &mut Definitions<'_>, kind: &str| {
        tables::message_for_kind(ctx.group, ctx.version, kind)
            .map_or_else(|| json!({ "type": "object" }), |id| defs.reference_msg(id))
    };
    (resolve(defs, &r.kind), resolve(defs, &r.list_kind))
}

/// `metav1.TypeMeta` `apiVersion` doc (`openapi-gen` / `SwaggerDoc`).
pub(crate) const TYPE_META_API_VERSION_DESCRIPTION: &str = "APIVersion defines the versioned schema of this representation of an object. Servers should convert recognized schemas to the latest internal value, and may reject unrecognized values. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
/// `metav1.TypeMeta` `kind` doc.
pub(crate) const TYPE_META_KIND_DESCRIPTION: &str = "Kind is a string value representing the REST resource this object represents. Servers may infer this from the endpoint the client submits requests to. Cannot be updated. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
/// `metav1beta1.PartialObjectMetadata{}.SwaggerDoc()["metadata"]`.
pub(crate) const OBJECT_META_DESCRIPTION: &str = "Standard object's metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata";
/// `metav1beta1.PartialObjectMetadataList{}.SwaggerDoc()["metadata"]`.
pub(crate) const LIST_META_DESCRIPTION: &str = "Standard list metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
/// Suffix of a custom resource list's `items` doc (`List of <plural>. …`).
const LIST_ITEMS_MORE_INFO: &str = "More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md";
/// `addEmbeddedProperties` `apiVersion` doc of an embedded resource.
pub(crate) const EMBEDDED_API_VERSION_DESCRIPTION: &str = "apiVersion defines the versioned schema of this representation of an object. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
/// `addEmbeddedProperties` `kind` doc of an embedded resource.
pub(crate) const EMBEDDED_KIND_DESCRIPTION: &str = "kind is a string value representing the type of this object. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";

/// `getDefinition(typeMetaType).Properties["apiVersion"]`.
fn type_meta_api_version() -> Value {
    json!({ "description": TYPE_META_API_VERSION_DESCRIPTION, "type": "string" })
}

/// `getDefinition(typeMetaType).Properties["kind"]`.
fn type_meta_kind() -> Value {
    json!({ "description": TYPE_META_KIND_DESCRIPTION, "type": "string" })
}

/// `spec.RefSchema(r).WithDescription(desc)` as `kube-openapi` serializes
/// it: `{"$ref", "description"}` in Swagger 2.0, the `$ref` wrapped in a
/// one-element `allOf` next to the description in OpenAPI 3.0.
fn described_ref(reference: &Value, desc: &str, flavor: Flavor) -> Value {
    let mut m = reference.as_object().cloned().unwrap_or_default();
    if flavor == Flavor::V3 {
        if let Some(r) = m.remove("$ref") {
            let mut one = Map::new();
            one.insert("$ref".to_owned(), r);
            m.insert("allOf".to_owned(), Value::Array(vec![Value::Object(one)]));
        }
    }
    m.insert("description".to_owned(), Value::from(desc));
    Value::Object(m)
}

/// The definition of a CRD-style kind from its structural schema
/// (upstream `apiextensions-apiserver` `builder.buildKubeNative`): Swagger
/// 2.0 gets [`structural_to_v2`] and, when the root preserves unknown
/// fields, a bare `{"type": "object"}` (fixed `properties` would make
/// `kubectl`'s v2 validation reject every custom field).
///
/// The root `apiVersion` / `kind` are ALWAYS replaced by the `TypeMeta`
/// definitions (with their upstream descriptions, so `kubectl explain`
/// never prints `<no description>`) and `metadata` by the `ObjectMeta`
/// reference described as `PartialObjectMetadata.metadata`: upstream
/// `SetProperty` overwrites whatever the CRD's `openAPIV3Schema` declared
/// for these three. Every other property (and its description) is kept.
fn crd_kind_schema(schema: &Value, flavor: Flavor, object_meta: &Value) -> Value {
    let preserve = schema
        .get("x-kubernetes-preserve-unknown-fields")
        .and_then(Value::as_bool)
        == Some(true);
    if flavor == Flavor::V2 && preserve {
        return json!({ "type": "object" });
    }
    let mut k = schema.clone();
    if flavor == Flavor::V2 {
        structural_to_v2(&mut k);
    }
    if let Value::Object(obj) = &mut k {
        let props = obj
            .entry("properties")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(props) = props {
            props.insert(
                "metadata".to_owned(),
                described_ref(object_meta, OBJECT_META_DESCRIPTION, flavor),
            );
            props.insert("apiVersion".to_owned(), type_meta_api_version());
            props.insert("kind".to_owned(), type_meta_kind());
        }
    }
    add_embedded_properties(&mut k, flavor, object_meta);
    k
}

/// Upstream `builder.addEmbeddedProperties`: every node (root included)
/// marked `x-kubernetes-embedded-resource: true` (`spec.template`, …) gets
/// `apiVersion` / `kind` (described strings, both `required`) and
/// `metadata` (described `ObjectMeta`) properties, so `kubectl` validation
/// accepts the embedded
/// object's type and object meta — except, in Swagger 2.0, a node that
/// also preserves unknown fields (fixed properties would make `kubectl`
/// reject its unknown fields).
fn add_embedded_properties(s: &mut Value, flavor: Flavor, object_meta: &Value) {
    let Value::Object(m) = s else {
        return;
    };
    if let Some(Value::Object(props)) = m.get_mut("properties") {
        props
            .values_mut()
            .for_each(|p| add_embedded_properties(p, flavor, object_meta));
    }
    match m.get_mut("items") {
        Some(Value::Array(xs)) => xs
            .iter_mut()
            .for_each(|x| add_embedded_properties(x, flavor, object_meta)),
        Some(x) => add_embedded_properties(x, flavor, object_meta),
        None => {}
    }
    if let Some(a @ Value::Object(_)) = m.get_mut("additionalProperties") {
        add_embedded_properties(a, flavor, object_meta);
    }
    let flag = |k: &str| m.get(k).and_then(Value::as_bool) == Some(true);
    if flavor == Flavor::V2 && flag("x-kubernetes-preserve-unknown-fields") {
        return;
    }
    if !flag("x-kubernetes-embedded-resource") {
        return;
    }
    let props = m
        .entry("properties")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(props) = props {
        props.insert(
            "apiVersion".to_owned(),
            json!({ "description": EMBEDDED_API_VERSION_DESCRIPTION, "type": "string" }),
        );
        props.insert(
            "kind".to_owned(),
            json!({ "description": EMBEDDED_KIND_DESCRIPTION, "type": "string" }),
        );
        props.insert(
            "metadata".to_owned(),
            described_ref(object_meta, OBJECT_META_DESCRIPTION, flavor),
        );
    }
    let req = m
        .entry("required")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(req) = req {
        for k in ["kind", "apiVersion"] {
            if !req.iter().any(|r| r == k) {
                req.push(Value::from(k));
            }
        }
    }
}

/// Upstream `openapi/v2.ToStructuralOpenAPIV2`, applied pre-order to every
/// structural node (`items`, `properties`, `additionalProperties`): drops
/// the v3-only junctors (`allOf`, `oneOf`, `anyOf`, `not`); a `nullable`
/// node loses `type`, `items` and `properties`; a node preserving unknown
/// fields loses `items` / `properties` (and an `object` type); an `array`
/// without `items` loses its type; nullable properties (or nullable
/// `additionalProperties`) are no longer `required`.
pub(crate) fn structural_to_v2(s: &mut Value) {
    let Value::Object(m) = s else {
        return;
    };
    for k in ["allOf", "oneOf", "anyOf", "not"] {
        m.remove(k);
    }
    let is_nullable = |v: &Value| v.get("nullable").and_then(Value::as_bool) == Some(true);
    if m.remove("nullable").and_then(|v| v.as_bool()) == Some(true) {
        for k in ["type", "items", "properties"] {
            m.remove(k);
        }
    }
    let preserve = m
        .get("x-kubernetes-preserve-unknown-fields")
        .and_then(Value::as_bool)
        == Some(true);
    if preserve {
        m.remove("items");
        m.remove("properties");
    }
    let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
    if (ty == "array" && !m.contains_key("items")) || (preserve && ty == "object") {
        m.remove("type");
    }
    let nullable_props: Vec<String> = m
        .get("properties")
        .and_then(Value::as_object)
        .map(|p| {
            p.iter()
                .filter(|(_, v)| is_nullable(v))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    let nullable_additional = m.get("additionalProperties").is_some_and(is_nullable);
    if nullable_additional {
        m.remove("required");
    } else if !nullable_props.is_empty() {
        if let Some(Value::Array(req)) = m.get_mut("required") {
            req.retain(|r| {
                r.as_str()
                    .is_none_or(|r| !nullable_props.iter().any(|p| p == r))
            });
            if req.is_empty() {
                m.remove("required");
            }
        }
    }
    match m.get_mut("items") {
        Some(Value::Array(xs)) => xs.iter_mut().for_each(structural_to_v2),
        Some(x) => structural_to_v2(x),
        None => {}
    }
    if let Some(Value::Object(props)) = m.get_mut("properties") {
        props.values_mut().for_each(structural_to_v2);
    }
    if let Some(a @ Value::Object(_)) = m.get_mut("additionalProperties") {
        structural_to_v2(a);
    }
}

/// `stable.example.com` → `com.example.stable`.
fn reverse_group(group: &str) -> String {
    group.rsplit('.').collect::<Vec<_>>().join(".")
}

/// The exact definition names [`kind_refs`] generates for a custom
/// resource of `group/version` (its kind and list kind).
pub(crate) fn cr_definition_names(group: &str, version: &str, r: &ResourceInfo) -> [String; 2] {
    let base = format!("{}.{version}", reverse_group(group));
    [
        format!("{base}.{}", r.kind),
        format!("{base}.{}", r.list_kind),
    ]
}

struct ResCtx<'a> {
    gv: &'a GvCtx<'a>,
    r: &'a ResourceInfo,
    /// `Namespaced` infix for namespaced kinds.
    ns: &'static str,
    kind_ref: Value,
    list_ref: Value,
    status_ref: Value,
    watch_ref: Value,
    delete_options_ref: Value,
    patch_ref: Value,
}

impl ResCtx<'_> {
    fn has(&self, verb: &str) -> bool {
        self.r.verbs.iter().any(|v| v == verb)
    }

    fn op(&self, method: &'static str, id: String, action: &'static str, desc: String) -> Op {
        Op {
            method,
            id,
            desc,
            tag: self.gv.tag.clone(),
            action: Some(action),
            gvk: Some(self.gv.gvk(&self.r.kind)),
            query: &[],
            body: Body::None,
            responses: Vec::new(),
            produces: if self.r.json_only {
                &MT_JSON
            } else {
                &MT_PLAIN
            },
            consumes: &MT_ANY,
        }
    }

    /// A `list` operation: JSON only and without watch parameters for a
    /// [`ResourceInfo::json_only`] resource.
    fn list_op(&self, id: String) -> Op {
        let k = &self.r.kind;
        let desc = if self.r.json_only {
            format!("list objects of kind {k}")
        } else {
            format!("list or watch objects of kind {k}")
        };
        let mut op = self.op("get", id, "list", desc);
        op.responses = vec![("200", Some(self.list_ref.clone())), ("401", None)];
        if self.r.json_only {
            op.query = &LIST_PARAMS_NO_WATCH;
        } else {
            op.query = &LIST_PARAMS;
            op.produces = &MT_LIST;
        }
        op
    }

    fn patch_consumes(&self) -> &'static [&'static str] {
        if self.r.schema.is_some() {
            &MT_PATCH_CRD
        } else {
            &MT_PATCH
        }
    }
}

fn collection_ops(c: &ResCtx<'_>) -> Vec<Op> {
    let (p, k, ns) = (&c.gv.prefix, &c.r.kind, c.ns);
    let mut ops = Vec::new();
    if c.has("list") {
        ops.push(c.list_op(format!("list{p}{ns}{k}")));
    }
    if c.has("create") {
        let mut op = c.op(
            "post",
            format!("create{p}{ns}{k}"),
            "post",
            format!("create a {k}"),
        );
        op.query = &WRITE_PARAMS;
        op.body = Body::Required(c.kind_ref.clone());
        op.responses = vec![
            ("200", Some(c.kind_ref.clone())),
            ("201", Some(c.kind_ref.clone())),
            ("202", Some(c.kind_ref.clone())),
            ("401", None),
        ];
        ops.push(op);
    }
    if c.has("deletecollection") {
        let mut op = c.op(
            "delete",
            format!("delete{p}Collection{ns}{k}"),
            "deletecollection",
            format!("delete collection of {k}"),
        );
        op.query = &DELETE_COLLECTION_PARAMS;
        op.body = Body::Optional(c.delete_options_ref.clone());
        op.responses = vec![("200", Some(c.status_ref.clone())), ("401", None)];
        ops.push(op);
    }
    ops
}

fn item_ops(c: &ResCtx<'_>) -> Vec<Op> {
    let (p, k, ns) = (&c.gv.prefix, &c.r.kind, c.ns);
    let mut ops = Vec::new();
    if c.has("get") {
        let mut op = c.op(
            "get",
            format!("read{p}{ns}{k}"),
            "get",
            format!("read the specified {k}"),
        );
        op.responses = vec![("200", Some(c.kind_ref.clone())), ("401", None)];
        ops.push(op);
    }
    if c.has("update") {
        let mut op = c.op(
            "put",
            format!("replace{p}{ns}{k}"),
            "put",
            format!("replace the specified {k}"),
        );
        op.query = &WRITE_PARAMS;
        op.body = Body::Required(c.kind_ref.clone());
        op.responses = vec![
            ("200", Some(c.kind_ref.clone())),
            ("201", Some(c.kind_ref.clone())),
            ("401", None),
        ];
        ops.push(op);
    }
    if c.has("patch") {
        let mut op = c.op(
            "patch",
            format!("patch{p}{ns}{k}"),
            "patch",
            format!("partially update the specified {k}"),
        );
        op.query = &PATCH_PARAMS;
        op.body = Body::Required(c.patch_ref.clone());
        op.consumes = c.patch_consumes();
        op.responses = vec![
            ("200", Some(c.kind_ref.clone())),
            ("201", Some(c.kind_ref.clone())),
            ("401", None),
        ];
        ops.push(op);
    }
    if c.has("delete") {
        let mut op = c.op(
            "delete",
            format!("delete{p}{ns}{k}"),
            "delete",
            format!("delete a {k}"),
        );
        op.query = &DELETE_PARAMS;
        op.body = Body::Optional(c.delete_options_ref.clone());
        let ret = if c.r.delete_returns_object {
            c.kind_ref.clone()
        } else {
            c.status_ref.clone()
        };
        op.responses = vec![
            ("200", Some(ret.clone())),
            ("202", Some(ret)),
            ("401", None),
        ];
        ops.push(op);
    }
    ops
}

fn watch_op(c: &ResCtx<'_>, id: String, action: &'static str, desc: String) -> Op {
    let mut op = c.op("get", id, action, desc);
    op.query = &LIST_PARAMS;
    op.responses = vec![("200", Some(c.watch_ref.clone())), ("401", None)];
    op.produces = &MT_LIST;
    op
}

/// `pods/log` query parameters.
const LOG_PARAMS: [Param; 10] = [
    p(
        "container",
        "string",
        "The container for which to stream logs. Defaults to only container if there is one container in the pod.",
    ),
    p(
        "follow",
        "boolean",
        "Follow the log stream of the pod. Defaults to false.",
    ),
    p(
        "insecureSkipTLSVerifyBackend",
        "boolean",
        "insecureSkipTLSVerifyBackend indicates that the apiserver should not confirm the validity of the serving certificate of the backend it is connecting to. Not supported: kubelet serving certificates are always verified.",
    ),
    p(
        "limitBytes",
        "integer",
        "If set, the number of bytes to read from the server before terminating the log output. This may not display a complete final line of logging, and may return slightly more or slightly less than the specified limit.",
    ),
    p(
        "previous",
        "boolean",
        "Return previous terminated container logs. Defaults to false.",
    ),
    p(
        "sinceSeconds",
        "integer",
        "A relative time in seconds before the current time from which to show logs. If this value precedes the time a pod was started, only logs since the pod start will be returned. If this value is in the future, no logs will be returned. Only one of sinceSeconds or sinceTime may be specified.",
    ),
    p(
        "sinceTime",
        "string",
        "An RFC3339 timestamp from which to show logs. If this value precedes the time a pod was started, only logs since the pod start will be returned. If this value is in the future, no logs will be returned. Only one of sinceSeconds or sinceTime may be specified.",
    ),
    p(
        "stream",
        "string",
        "Specify which container log stream to return to the client. Acceptable values are \"All\", \"Stdout\" and \"Stderr\". If not specified, \"All\" is used, and both stdout and stderr are returned interleaved. Note that when \"TailLines\" is specified, \"Stream\" can only be set to nil or \"All\". Its use requires the PodLogsQuerySplitStreams feature gate (disabled).",
    ),
    p(
        "tailLines",
        "integer",
        "If set, the number of lines from the end of the logs to show. If not specified, logs are shown from the creation of the container or sinceSeconds or sinceTime. Note that when \"TailLines\" is specified, \"Stream\" can only be set to nil or \"All\".",
    ),
    p(
        "timestamps",
        "boolean",
        "If true, add an RFC3339 or RFC3339Nano timestamp at the beginning of every line of log output. Defaults to false.",
    ),
];
/// `pods/exec` query parameters.
const EXEC_PARAMS: [Param; 6] = [
    p(
        "command",
        "string",
        "Command is the remote command to execute. argv array. Not executed within a shell.",
    ),
    p(
        "container",
        "string",
        "Container in which to execute the command. Defaults to only container if there is only one container in the pod.",
    ),
    p(
        "stderr",
        "boolean",
        "Redirect the standard error stream of the pod for this call.",
    ),
    p(
        "stdin",
        "boolean",
        "Redirect the standard input stream of the pod for this call. Defaults to false.",
    ),
    p(
        "stdout",
        "boolean",
        "Redirect the standard output stream of the pod for this call.",
    ),
    p(
        "tty",
        "boolean",
        "TTY if true indicates that a tty will be allocated for the exec call. Defaults to false.",
    ),
];
/// `pods/attach` query parameters.
const ATTACH_PARAMS: [Param; 5] = [
    p(
        "container",
        "string",
        "The container in which to execute the command. Defaults to only container if there is only one container in the pod.",
    ),
    p(
        "stderr",
        "boolean",
        "Stderr if true indicates that stderr is to be redirected for the attach call. Defaults to true.",
    ),
    p(
        "stdin",
        "boolean",
        "Stdin if true, redirects the standard input stream of the pod for this call. Defaults to false.",
    ),
    p(
        "stdout",
        "boolean",
        "Stdout if true indicates that stdout is to be redirected for the attach call. Defaults to true.",
    ),
    p(
        "tty",
        "boolean",
        "TTY if true indicates that a tty will be allocated for the attach call. This is passed through the container runtime so the tty is allocated on the worker node by the container runtime. Defaults to false.",
    ),
];
/// `pods/portforward` query parameters.
const PORT_FORWARD_PARAMS: [Param; 1] = [p(
    "ports",
    "integer",
    "List of ports to forward Required when using WebSockets",
)];
/// `*/proxy` (no `{path}`) query parameters.
const PROXY_PARAMS: [Param; 1] = [p(
    "path",
    "string",
    "Path is the URL path to use for the current proxy request.",
)];
/// Upstream `ProxyREST.ConnectMethods()` order of the generated operations.
const PROXY_METHODS: [(&str, &str); 7] = [
    ("delete", "Delete"),
    ("get", "Get"),
    ("head", "Head"),
    ("options", "Options"),
    ("patch", "Patch"),
    ("post", "Post"),
    ("put", "Put"),
];
/// Upgradeable connect methods (`exec`, `attach`, `portforward`).
const STREAM_METHODS: [(&str, &str); 2] = [("get", "Get"), ("post", "Post")];

/// Paths of one core `v1` connect subresource (upstream `connect*`
/// operations; `pods/log` is a `get`): `…/{name}/<sub>`, plus
/// `…/{name}/proxy/{path}` for the proxies.
fn connect_paths(
    c: &ResCtx<'_>,
    s: &crate::catalog::SubresourceInfo,
    coll: &str,
    params: &[(&'static str, String)],
    out: &mut Vec<PathSpec>,
) {
    let (pfx, k, ns) = (&c.gv.prefix, &c.r.kind, c.ns);
    let suffix = upper_first(&s.name);
    let string = json!({ "type": "string" });
    if s.name == "log" {
        let mut op = c.op(
            "get",
            format!("read{pfx}{ns}{k}Log"),
            "get",
            format!("read log of the specified {k}"),
        );
        op.query = &LOG_PARAMS;
        op.responses = vec![("200", Some(string)), ("401", None)];
        op.produces = &MT_LOG;
        out.push(PathSpec {
            path: format!("{coll}/{{name}}/log"),
            path_params: params.to_vec(),
            pretty: false,
            ops: vec![op],
        });
        return;
    }
    let (methods, query): (&[(&str, &str)], &'static [Param]) = match s.name.as_str() {
        "exec" => (&STREAM_METHODS, &EXEC_PARAMS),
        "attach" => (&STREAM_METHODS, &ATTACH_PARAMS),
        "portforward" => (&STREAM_METHODS, &PORT_FORWARD_PARAMS),
        _ => (&PROXY_METHODS, &PROXY_PARAMS),
    };
    let ops = |with_path: bool, query: &'static [Param]| -> Vec<Op> {
        methods
            .iter()
            .map(|&(method, m)| {
                let with = if with_path { "WithPath" } else { "" };
                Op {
                    method,
                    id: format!("connect{pfx}{m}{ns}{k}{suffix}{with}"),
                    desc: format!("connect {} requests to {} of {k}", m.to_uppercase(), s.name),
                    tag: c.gv.tag.clone(),
                    action: Some("connect"),
                    gvk: Some(c.gv.gvk(&s.kind)),
                    query,
                    body: Body::None,
                    responses: vec![("200", Some(string.clone())), ("401", None)],
                    produces: &MT_ANY,
                    consumes: &MT_ANY,
                }
            })
            .collect()
    };
    out.push(PathSpec {
        path: format!("{coll}/{{name}}/{}", s.name),
        path_params: params.to_vec(),
        pretty: false,
        ops: ops(false, query),
    });
    if s.name == "proxy" {
        let mut with_path = params.to_vec();
        with_path.push(("path", "path to the resource".to_owned()));
        out.push(PathSpec {
            path: format!("{coll}/{{name}}/proxy/{{path}}"),
            path_params: with_path,
            pretty: false,
            ops: ops(true, &[]),
        });
    }
}

/// `(method, action, operationId, description, query, body, responses)` of
/// one subresource verb.
type SubOp = (
    &'static str,
    &'static str,
    String,
    String,
    &'static [Param],
    Body,
    Vec<(&'static str, Option<Value>)>,
);

fn subresource_ops(
    c: &ResCtx<'_>,
    defs: &mut Definitions<'_>,
    s: &crate::catalog::SubresourceInfo,
) -> Vec<Op> {
    let (sg, sv) = if s.group.is_empty() && s.version.is_empty() {
        (c.gv.group, c.gv.version)
    } else {
        (s.group.as_str(), s.version.as_str())
    };
    let schema = if s.kind == c.r.kind && sg == c.gv.group && sv == c.gv.version {
        c.kind_ref.clone()
    } else {
        tables::message_for_kind(sg, sv, &s.kind)
            .map_or_else(|| json!({ "type": "object" }), |id| defs.reference_msg(id))
    };
    let gvk = gvk_value(sg, sv, &s.kind);
    let suffix = upper_first(&s.name);
    let (p, k, ns) = (&c.gv.prefix, &c.r.kind, c.ns);
    let mut ops = Vec::new();
    for verb in &s.verbs {
        let (method, action, id, desc, query, body, responses): SubOp = match verb.as_str() {
            "get" => (
                "get",
                "get",
                format!("read{p}{ns}{k}{suffix}"),
                format!("read {} of the specified {k}", s.name),
                &[],
                Body::None,
                vec![("200", Some(schema.clone())), ("401", None)],
            ),
            "update" => (
                "put",
                "put",
                format!("replace{p}{ns}{k}{suffix}"),
                format!("replace {} of the specified {k}", s.name),
                &WRITE_PARAMS,
                Body::Required(schema.clone()),
                vec![
                    ("200", Some(schema.clone())),
                    ("201", Some(schema.clone())),
                    ("401", None),
                ],
            ),
            "patch" => (
                "patch",
                "patch",
                format!("patch{p}{ns}{k}{suffix}"),
                format!("partially update {} of the specified {k}", s.name),
                &PATCH_PARAMS,
                Body::Required(c.patch_ref.clone()),
                vec![
                    ("200", Some(schema.clone())),
                    ("201", Some(schema.clone())),
                    ("401", None),
                ],
            ),
            "create" => (
                "post",
                "post",
                format!("create{p}{ns}{k}{suffix}"),
                format!("create {} of a {k}", s.name),
                &WRITE_PARAMS,
                Body::Required(schema.clone()),
                vec![
                    ("200", Some(schema.clone())),
                    ("201", Some(schema.clone())),
                    ("202", Some(schema.clone())),
                    ("401", None),
                ],
            ),
            _ => continue,
        };
        ops.push(Op {
            method,
            id,
            desc,
            tag: c.gv.tag.clone(),
            action: Some(action),
            gvk: Some(gvk.clone()),
            query,
            body,
            responses,
            produces: &MT_PLAIN,
            consumes: if method == "patch" {
                c.patch_consumes()
            } else {
                &MT_ANY
            },
        });
    }
    ops
}

fn resource_paths(
    defs: &mut Definitions<'_>,
    gv: &GvCtx<'_>,
    r: &ResourceInfo,
    out: &mut Vec<PathSpec>,
) {
    let (kind_ref, list_ref) = kind_refs(defs, gv, r);
    let c = ResCtx {
        gv,
        r,
        ns: if r.namespaced { "Namespaced" } else { "" },
        kind_ref,
        list_ref,
        status_ref: meta_ref(defs, "Status"),
        watch_ref: meta_ref(defs, "WatchEvent"),
        delete_options_ref: meta_ref(defs, "DeleteOptions"),
        patch_ref: defs.reference_named(PATCH),
    };
    let k = &r.kind;
    let p = &gv.prefix;
    let name_desc = format!("name of the {k}");
    let ns_param = (
        "namespace",
        "object name and auth scope, such as for teams and projects".to_owned(),
    );
    let coll = if r.namespaced {
        format!("{}/namespaces/{{namespace}}/{}", gv.base, r.resource)
    } else {
        format!("{}/{}", gv.base, r.resource)
    };
    let watch_coll = if r.namespaced {
        format!("{}/watch/namespaces/{{namespace}}/{}", gv.base, r.resource)
    } else {
        format!("{}/watch/{}", gv.base, r.resource)
    };
    let scope_params = |with_name: bool| {
        let mut v = Vec::new();
        if with_name {
            v.push(("name", name_desc.clone()));
        }
        if r.namespaced {
            v.push(ns_param.clone());
        }
        v
    };
    let ops = collection_ops(&c);
    if !ops.is_empty() {
        out.push(PathSpec {
            path: coll.clone(),
            path_params: scope_params(false),
            pretty: true,
            ops,
        });
    }
    let ops = item_ops(&c);
    if !ops.is_empty() {
        out.push(PathSpec {
            path: format!("{coll}/{{name}}"),
            path_params: scope_params(true),
            pretty: true,
            ops,
        });
    }
    if c.has("watch") {
        let ns = c.ns;
        out.push(PathSpec {
            path: watch_coll.clone(),
            path_params: scope_params(false),
            pretty: true,
            ops: vec![watch_op(&c, format!("watch{p}{ns}{k}List"), "watchlist", format!("watch individual changes to a list of {k}. deprecated: use the 'watch' parameter with a list operation instead."))],
        });
        out.push(PathSpec {
            path: format!("{watch_coll}/{{name}}"),
            path_params: scope_params(true),
            pretty: true,
            ops: vec![watch_op(&c, format!("watch{p}{ns}{k}"), "watch", format!("watch changes to an object of kind {k}. deprecated: use the 'watch' parameter with a list operation instead, filtered to a single item with the 'fieldSelector' parameter."))],
        });
    }
    if r.namespaced {
        if c.has("list") {
            let op = c.list_op(format!("list{p}{k}ForAllNamespaces"));
            out.push(PathSpec {
                path: format!("{}/{}", gv.base, r.resource),
                path_params: Vec::new(),
                pretty: true,
                ops: vec![op],
            });
        }
        if c.has("watch") {
            out.push(PathSpec {
                path: format!("{}/watch/{}", gv.base, r.resource),
                path_params: Vec::new(),
                pretty: true,
                ops: vec![watch_op(&c, format!("watch{p}{k}ListForAllNamespaces"), "watchlist", format!("watch individual changes to a list of {k}. deprecated: use the 'watch' parameter with a list operation instead."))],
            });
        }
    }
    for s in &r.subresources {
        if crate::catalog::is_connect_subresource(gv.group, gv.version, &r.resource, &s.name) {
            connect_paths(&c, s, &coll, &scope_params(true), out);
            continue;
        }
        let ops = subresource_ops(&c, defs, s);
        if !ops.is_empty() {
            out.push(PathSpec {
                path: format!("{coll}/{{name}}/{}", s.name),
                path_params: {
                    let mut v = vec![("name", name_desc.clone())];
                    if r.namespaced {
                        v.push(ns_param.clone());
                    }
                    v
                },
                pretty: true,
                ops,
            });
        }
    }
}

fn gv_paths(
    defs: &mut Definitions<'_>,
    gi: &GroupInfo,
    vi: &VersionInfo,
    only: Option<&BTreeSet<String>>,
    out: &mut Vec<PathSpec>,
) {
    let gv = GvCtx::new(&gi.name, &vi.version);
    let rl = meta_ref(defs, "APIResourceList");
    out.push(discovery_path(
        format!("{}/", gv.base),
        discovery_op(
            format!("get{}APIResources", gv.prefix),
            gv.tag.clone(),
            "get available resources",
            rl,
        ),
    ));
    for r in &vi.resources {
        if only.is_none_or(|o| o.contains(&r.resource)) {
            resource_paths(defs, &gv, r, out);
        }
    }
}

/// Owned definition-name prefix of `group/version` (`io.k8s.api.apps.v1.`,
/// `com.example.stable.v1.`): the definitions generated for its kinds.
pub(crate) fn definition_prefix(group: &str, version: &str) -> String {
    match tables::group_version(group, version) {
        Some(g) => format!("{}.", g.package),
        None => format!("{}.{version}.", reverse_group(group)),
    }
}

/// Builds the paths + definitions of `scope` in `flavor`.
fn build(
    snap: &CatalogSnapshot,
    flavor: Flavor,
    scope: &Scope,
    meta: &MetaMap,
) -> (Map<String, Value>, BTreeMap<String, Value>) {
    let mut defs = Definitions::new(flavor, meta, gvk_map(snap, scope));
    let mut specs = Vec::new();
    if scope.oidc_discovery {
        // Upstream `api/openapi-spec/swagger.json:26215` and
        // `api/openapi-spec/v3/.well-known__openid-configuration_openapi.json`.
        specs.push(PathSpec {
            path: "/.well-known/openid-configuration/".to_owned(),
            path_params: Vec::new(),
            pretty: false,
            ops: vec![Op {
                method: "get",
                id: "getServiceAccountIssuerOpenIDConfiguration".to_owned(),
                desc: "get service account issuer OpenID configuration, also known as the 'OIDC discovery doc'".to_owned(),
                tag: "WellKnown".to_owned(),
                action: None,
                gvk: None,
                query: &[],
                body: Body::None,
                responses: vec![
                    ("200", Some(json!({ "type": "string" }))),
                    ("401", None),
                ],
                produces: &MT_JSON,
                consumes: &[],
            }],
        });
    }
    if scope.api_root {
        let r = meta_ref(&mut defs, "APIVersions");
        specs.push(discovery_path(
            "/api/".to_owned(),
            discovery_op(
                "getCoreAPIVersions".to_owned(),
                "core".to_owned(),
                "get available API versions",
                r,
            ),
        ));
    }
    if scope.apis_root {
        let r = meta_ref(&mut defs, "APIGroupList");
        specs.push(discovery_path(
            "/apis/".to_owned(),
            discovery_op(
                "getAPIVersions".to_owned(),
                "apis".to_owned(),
                "get available API versions",
                r,
            ),
        ));
    }
    for g in &scope.groups {
        let gc = group_camel(g);
        let r = meta_ref(&mut defs, "APIGroup");
        specs.push(discovery_path(
            format!("/apis/{g}/"),
            discovery_op(
                format!("get{gc}APIGroup"),
                lower_first(&gc),
                "get information of a group",
                r,
            ),
        ));
    }
    for (g, v) in &scope.gvs {
        let (Some(gi), Some(vi)) = (snap.group(g), snap.version(g, v)) else {
            continue;
        };
        let only = scope.only.get(&(g.clone(), v.clone()));
        gv_paths(&mut defs, gi, vi, only, &mut specs);
    }
    if scope.oidc_jwks {
        // Upstream `api/openapi-spec/swagger.json:110353` and
        // `api/openapi-spec/v3/openid__v1__jwks_openapi.json`.
        specs.push(PathSpec {
            path: "/openid/v1/jwks/".to_owned(),
            path_params: Vec::new(),
            pretty: false,
            ops: vec![Op {
                method: "get",
                id: "getServiceAccountIssuerOpenIDKeyset".to_owned(),
                desc: "get service account issuer OpenID JSON Web Key Set (contains public token verification keys)".to_owned(),
                tag: "openid".to_owned(),
                action: None,
                gvk: None,
                query: &[],
                body: Body::None,
                responses: vec![
                    ("200", Some(json!({ "type": "string" }))),
                    ("401", None),
                ],
                produces: &MT_JWKS,
                consumes: &[],
            }],
        });
    }
    defs.queue_kinds();
    let paths = render_paths(flavor, specs);
    (paths, defs.finish())
}

fn bearer() -> Value {
    json!({
        "description": "Bearer Token authentication",
        "in": "header",
        "name": "authorization",
        "type": "apiKey"
    })
}

/// The Swagger 2.0 document of `scope`.
pub(crate) fn build_v2(snap: &CatalogSnapshot, scope: &Scope, meta: &MetaMap) -> Value {
    let (paths, defs) = build(snap, Flavor::V2, scope, meta);
    json!({
        "definitions": defs,
        "info": { "title": "Kubernetes", "version": KUBE_VERSION },
        "paths": paths,
        "security": [{ "BearerToken": [] }],
        "securityDefinitions": { "BearerToken": bearer() },
        "swagger": "2.0"
    })
}

/// The OpenAPI 3.0 document of `scope`.
pub(crate) fn build_v3(snap: &CatalogSnapshot, scope: &Scope, meta: &MetaMap) -> Value {
    let (paths, defs) = build(snap, Flavor::V3, scope, meta);
    let mut components = Map::new();
    if !defs.is_empty() {
        components.insert("schemas".to_owned(), json!(defs));
    }
    components.insert(
        "securitySchemes".to_owned(),
        json!({ "BearerToken": bearer() }),
    );
    json!({
        "components": components,
        "info": { "title": "Kubernetes", "version": KUBE_VERSION },
        "openapi": "3.0.0",
        "paths": paths,
        "security": [{ "BearerToken": [] }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ApiCatalog;

    #[test]
    fn names() {
        assert_eq!(group_camel(""), "Core");
        assert_eq!(
            group_camel("rbac.authorization.k8s.io"),
            "RbacAuthorization"
        );
        assert_eq!(group_camel("stable.example.com"), "StableExampleCom");
        assert_eq!(reverse_group("stable.example.com"), "com.example.stable");
        let gv = GvCtx::new("rbac.authorization.k8s.io", "v1");
        assert_eq!(gv.tag, "rbacAuthorization_v1");
        assert_eq!(gv.prefix, "RbacAuthorizationV1");
    }

    #[test]
    fn v2_paths() {
        let snap = ApiCatalog::builtin().snapshot();
        let meta = super::super::meta::load();
        let doc = build_v2(&snap, &Scope::all(&snap), &meta);
        let paths = &doc["paths"];
        let pods = &paths["/api/v1/namespaces/{namespace}/pods"];
        assert_eq!(pods["get"]["operationId"], "listCoreV1NamespacedPod");
        assert_eq!(pods["post"]["x-kubernetes-action"], "post");
        assert_eq!(
            pods["delete"]["operationId"],
            "deleteCoreV1CollectionNamespacedPod"
        );
        assert_eq!(
            paths["/api/v1/namespaces/{namespace}/pods/{name}/eviction"]["post"]["x-kubernetes-group-version-kind"]
                ["group"],
            "policy"
        );
        assert_eq!(
            paths["/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale"]["put"]["operationId"],
            "replaceAppsV1NamespacedDeploymentScale"
        );
        // Namespaces have no DELETECOLLECTION upstream.
        assert!(paths["/api/v1/namespaces"].get("delete").is_none());
        assert_eq!(
            paths["/api/v1/namespaces/{name}/finalize"]["put"]["operationId"],
            "replaceCoreV1NamespaceFinalize"
        );
        assert!(paths.get("/api/v1/pods").is_some());
        assert!(paths.get("/apis/rbac.authorization.k8s.io/").is_some());
        let defs = &doc["definitions"];
        assert!(defs.get("io.k8s.api.autoscaling.v1.Scale").is_some());
        assert_eq!(
            defs["io.k8s.api.policy.v1.Eviction"]["x-kubernetes-group-version-kind"][0]["kind"],
            "Eviction"
        );
        assert!(
            defs.get("io.k8s.apimachinery.pkg.apis.meta.v1.WatchEvent")
                .is_some()
        );
    }

    #[test]
    fn v3_scopes() {
        let snap = ApiCatalog::builtin().snapshot();
        let keys = v3_keys(&snap);
        assert!(keys.contains(&"api/v1".to_owned()));
        assert!(keys.contains(&"apis/apps/v1".to_owned()));
        // Served GA `storagemigration.k8s.io/v1` has a scope; its unserved
        // beta does not.
        assert!(keys.contains(&"apis/storagemigration.k8s.io/v1".to_owned()));
        assert!(Scope::v3(&snap, "apis/storagemigration.k8s.io/v1").is_some());
        assert!(Scope::v3(&snap, "apis/storagemigration.k8s.io/v1beta1").is_none());
        let meta = super::super::meta::load();
        let doc = build_v3(&snap, &Scope::v3(&snap, "apis/apps/v1").unwrap(), &meta);
        assert_eq!(doc["openapi"], "3.0.0");
        assert!(doc["paths"].get("/apis/apps/v1/").is_some());
        assert!(
            doc["paths"]
                .get("/api/v1/namespaces/{namespace}/pods")
                .is_none()
        );
        let post = &doc["paths"]["/apis/apps/v1/namespaces/{namespace}/deployments"]["post"];
        assert_eq!(
            post["requestBody"]["content"]["*/*"]["schema"]["$ref"],
            "#/components/schemas/io.k8s.api.apps.v1.Deployment"
        );
        assert!(
            doc["components"]["schemas"]
                .get("io.k8s.api.apps.v1.Deployment")
                .is_some()
        );
        assert!(
            doc["components"]["schemas"]
                .get("io.k8s.api.core.v1.Pod")
                .is_none()
        );
    }
}
