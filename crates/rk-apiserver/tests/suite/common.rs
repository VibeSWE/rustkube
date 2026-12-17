//! Shared helpers: a `rk_dst::ApiHandler` adapter over the REST layer and
//! JSON request helpers.

use core::task::{Context, Poll};
use std::sync::Arc;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::{ApiPipeline, PipelineConfig, registry};
use rk_client_api::Identity;
use rk_dst::oracle::WatchRecord;
use rk_dst::{ApiHandler, ApiRequest, ApiResponse, block_on};
use rk_store_api::{KvStore, Revision};
use rk_wire::Method;
use serde_json::{Value, json};

/// Admission chain used for golden replays (the upstream fixtures were
/// recorded with only `Priority` + `DefaultTolerationSeconds` mutating pods).
pub fn golden_admission() -> AdmissionChain {
    AdmissionChain::with_config(
        AdmissionConfig::none()
            .with_plugin(BuiltinPlugin::Priority, true)
            .with_plugin(BuiltinPlugin::DefaultTolerationSeconds, true),
    )
}

/// Compile the REST/HTTP implementation once across fault-injection stores.
/// Ordinary MVCC tests still exercise the production concrete path.
pub fn fault_pipeline<S: KvStore>(store: S) -> ApiPipeline<rk_dst::TestStore>
where
    S::Watch: 'static,
{
    ApiPipeline::new(rk_dst::TestStore::new(store))
}

/// Pipeline over `store` with the golden admission chain.
pub fn golden_pipeline<S: KvStore>(store: S, elide_noop_updates: bool) -> ApiPipeline<S> {
    ApiPipeline::new(store).with_config(PipelineConfig {
        elide_noop_updates,
        admission: Some(golden_admission()),
    })
}

/// URL for a dst-style request.
pub fn api_path(
    group: Option<&str>,
    resource: &str,
    ns: &str,
    name: Option<&str>,
    sub: Option<&str>,
) -> String {
    let (prefix, group_name) = match group {
        None | Some("" | "v1") => ("/api/v1".to_owned(), ""),
        Some(gv) => (format!("/apis/{gv}"), gv.split('/').next().unwrap_or("")),
    };
    let namespaced = registry::ALL
        .iter()
        .find(|d| d.resource == resource && d.group == group_name)
        .is_none_or(|d| d.namespaced);
    let mut p = prefix;
    if namespaced && !ns.is_empty() {
        p.push_str("/namespaces/");
        p.push_str(ns);
    }
    p.push('/');
    p.push_str(resource);
    if let Some(n) = name {
        p.push('/');
        p.push_str(n);
    }
    if let Some(s) = sub {
        p.push('/');
        p.push_str(s);
    }
    p
}

/// Percent-escapes a query value.
pub fn esc(v: &str) -> String {
    let mut o = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// One JSON request against the REST layer.
pub fn call<S: KvStore>(
    api: &ApiPipeline<S>,
    method: Method,
    target: &str,
    body: &Value,
) -> RestReply
where
    S::Watch: 'static,
{
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let ct = if method == Method::Patch {
        "application/merge-patch+json"
    } else {
        "application/json"
    };
    call_raw(api, method, target, &raw, ct, "application/json")
}

/// Raw request.
pub fn call_raw<S: KvStore>(
    api: &ApiPipeline<S>,
    method: Method,
    target: &str,
    body: &[u8],
    content_type: &str,
    accept: &str,
) -> RestReply
where
    S::Watch: 'static,
{
    let id = Identity::new("system:admin").with_group("system:masters");
    block_on(api.handle(&RestRequest {
        method,
        target,
        accept,
        content_type,
        body,
        identity: &id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }))
}

/// Raw request as `id`.
pub fn call_as<S: KvStore>(
    api: &ApiPipeline<S>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> RestReply
where
    S::Watch: 'static,
{
    block_on(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type,
        body,
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }))
}

/// `(code, json body)` of a complete reply.
pub fn json_of(reply: RestReply) -> (u16, Value) {
    match reply {
        RestReply::Response(r) => (
            r.code,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        ),
        RestReply::List(_) => (0, Value::Null),
        RestReply::Watch(_) | RestReply::Stream(_) => (200, Value::Null),
    }
}

/// Drains currently available watch events.
pub fn drain(reply: RestReply) -> Result<Vec<WatchRecord>, (u16, Value)> {
    let mut w = match reply {
        RestReply::Watch(w) => w,
        other => return Err(json_of(other)),
    };
    let mut cx = Context::from_waker(core::task::Waker::noop());
    let mut out = Vec::new();
    while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
        out.push(WatchRecord {
            kind: ev.event.as_str().to_owned(),
            object: serde_json::from_slice(&ev.body).unwrap(),
        });
    }
    Ok(out)
}

/// `rk_dst::ApiHandler` over the REST layer (JSON wire).
pub struct RestAdapter<S: KvStore> {
    /// Pipeline.
    pub api: Arc<ApiPipeline<S>>,
}

impl<S: KvStore> RestAdapter<S> {
    pub fn new(api: ApiPipeline<S>) -> Self {
        Self { api: Arc::new(api) }
    }
}

fn resp((code, body): (u16, Value)) -> ApiResponse {
    ApiResponse {
        code,
        body,
        events: Vec::new(),
    }
}

impl<S: KvStore> ApiHandler for RestAdapter<S>
where
    S::Watch: 'static,
{
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        let api = &*self.api;
        match req {
            ApiRequest::Create {
                api_group,
                resource,
                namespace,
                name,
                subresource,
                body,
            } => {
                let p = api_path(
                    api_group.as_deref(),
                    resource,
                    namespace,
                    name.as_deref(),
                    subresource.as_deref(),
                );
                resp(json_of(call(api, Method::Post, &p, body)))
            }
            ApiRequest::Get {
                api_group,
                resource,
                namespace,
                name,
                subresource,
            } => {
                let p = api_path(
                    api_group.as_deref(),
                    resource,
                    namespace,
                    Some(name),
                    subresource.as_deref(),
                );
                resp(json_of(call(api, Method::Get, &p, &Value::Null)))
            }
            ApiRequest::Update {
                api_group,
                resource,
                namespace,
                name,
                subresource,
                body,
            } => {
                let p = api_path(
                    api_group.as_deref(),
                    resource,
                    namespace,
                    Some(name),
                    subresource.as_deref(),
                );
                resp(json_of(call(api, Method::Put, &p, body)))
            }
            ApiRequest::Delete {
                api_group,
                resource,
                namespace,
                name,
                subresource,
                resource_version,
            } => {
                let p = api_path(
                    api_group.as_deref(),
                    resource,
                    namespace,
                    Some(name),
                    subresource.as_deref(),
                );
                let body = resource_version.as_ref().map_or(
                    Value::Null,
                    |rv| json!({"preconditions": {"resourceVersion": rv}}),
                );
                resp(json_of(call(api, Method::Delete, &p, &body)))
            }
            ApiRequest::List {
                api_group,
                resource,
                namespace,
                label_selector,
            } => {
                let mut p = api_path(api_group.as_deref(), resource, namespace, None, None);
                if let Some(s) = label_selector {
                    p.push_str("?labelSelector=");
                    p.push_str(&esc(s));
                }
                resp(json_of(call(api, Method::Get, &p, &Value::Null)))
            }
            ApiRequest::Watch {
                api_group,
                resource,
                namespace,
                resource_version,
                label_selector,
                send_initial_events,
            } => {
                let mut p = api_path(api_group.as_deref(), resource, namespace, None, None);
                p.push_str("?watch=true");
                if let Some(s) = label_selector {
                    p.push_str("&labelSelector=");
                    p.push_str(&esc(s));
                }
                if *send_initial_events {
                    p.push_str("&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan");
                }
                if let Some(rv) = resource_version {
                    p.push_str("&resourceVersion=");
                    p.push_str(&esc(rv));
                }
                match drain(call(api, Method::Get, &p, &Value::Null)) {
                    Ok(events) => ApiResponse {
                        code: 200,
                        body: Value::Null,
                        events,
                    },
                    Err(r) => resp(r),
                }
            }
            ApiRequest::Compact => {
                let cur = api.store().current_revision();
                match block_on(api.store().compact(cur)) {
                    Ok(_) => resp((200, json!({}))),
                    Err(e) => resp((500, json!({"message": e.to_string()}))),
                }
            }
        }
    }
}

/// Current store revision (debug helper).
#[allow(dead_code)]
pub fn rev<S: KvStore>(api: &ApiPipeline<S>) -> Revision {
    api.store().current_revision()
}

/// Issuer of the ServiceAccount authenticators the bound-token tests build.
pub const SA_ISSUER: &str = "https://kubernetes.default.svc";

/// ServiceAccount-JWT claims (valid for an hour) for `ns`/`sa` (`sa_uid`),
/// optionally bound to `pod` (`(name, uid)`).
pub fn sa_jwt_claims(ns: &str, sa: &str, sa_uid: &str, pod: Option<(&str, &str)>) -> Value {
    let now = rk_authn::Clock::now_unix_secs(&rk_authn::SystemClock);
    let mut k8s = json!({"namespace": ns, "serviceaccount": {"name": sa, "uid": sa_uid}});
    if let Some((name, uid)) = pod {
        k8s["pod"] = json!({"name": name, "uid": uid});
    }
    json!({"iss": SA_ISSUER, "sub": format!("system:serviceaccount:{ns}:{sa}"),
           "aud": [SA_ISSUER], "exp": now + 3600, "nbf": now - 10, "iat": now - 10,
           "kubernetes.io": k8s})
}

/// A hand-crafted ES256 JWT carrying `claims` with a garbage (never valid)
/// signature and no `kid` (so every trusted key is tried and fails).
pub fn forged_jwt(claims: &Value) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.{}",
        b64.encode(br#"{"alg":"ES256","typ":"JWT"}"#),
        b64.encode(serde_json::to_vec(claims).unwrap()),
        b64.encode([7_u8; 64]),
    )
}
