//! `spec.conversion.strategy: Webhook`: the `apiextensions.k8s.io`
//! `ConversionReview` (`v1` / `v1beta1`) codec, upstream response
//! verification and the [`ConversionTransport`] hook through which the API
//! server performs the actual (pooled, mTLS, `caBundle`-pinned) HTTPS call.
//!
//! This module stays runtime-free and zero-I/O: the transport is a trait
//! object attached by the server ([`crate::CrdRegistry::set_conversion_transport`])
//! returning a boxed future, which the server drives on the caller's own
//! task ([`WebhookConverter::convert`]): no helper thread, no blocking
//! wait, cancelled when the caller drops it.
//! A CRD with `strategy: None` carries no converter at all, so its
//! conversion path is unchanged.
//!
//! Verification is strict and fails closed (upstream `webhookConverter`):
//! the response `uid` must echo the request, `result.status` must be
//! `Success`, `convertedObjects` must have exactly one object per input, in
//! order, each with the desired `apiVersion`, the input `kind`, and the
//! input `metadata.name` / `metadata.namespace` / `metadata.uid`; every other
//! metadata field except `labels` and `annotations` is restored from the
//! input, and the returned `labels` / `annotations` must be valid (label
//! key / value syntax, annotation keys, 256 KiB total annotation size).

use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_api_apiextensions::{WebhookClientConfig, WebhookConversion};
use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, validate_annotations, validate_labels,
    webhook_service_path_echo, webhook_service_path_errors,
};
use serde_json::{Map, Value};

/// Upstream conversion webhook call timeout (not configurable for CRDs).
pub const CONVERSION_WEBHOOK_TIMEOUT_SECS: u64 = 30;

/// `ConversionReview` version spoken with a webhook.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ConversionReviewVersion {
    /// `apiextensions.k8s.io/v1`.
    V1,
    /// `apiextensions.k8s.io/v1beta1`.
    V1beta1,
}

impl ConversionReviewVersion {
    /// `apiVersion` of the review.
    #[must_use]
    pub const fn api_version(self) -> &'static str {
        match self {
            Self::V1 => "apiextensions.k8s.io/v1",
            Self::V1beta1 => "apiextensions.k8s.io/v1beta1",
        }
    }
}

/// The pending HTTPS round trip of one `ConversionReview`.
pub type ConversionFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;

/// Performs the HTTPS round trip of a conversion webhook.
pub trait ConversionTransport: Send + Sync + core::fmt::Debug {
    /// POSTs `body` (a `ConversionReview`) to `client`; the future resolves
    /// to the response body. Implementations must verify the server against
    /// the `caBundle` only (failing closed on an empty / malformed bundle),
    /// refuse redirects, bound the response size and bound the WHOLE
    /// exchange (queueing, target resolution, dial, TLS, HTTP) by ONE
    /// [`CONVERSION_WEBHOOK_TIMEOUT_SECS`] deadline. Dropping the future
    /// cancels the call.
    ///
    /// The future resolves to an error on any transport, TLS or HTTP
    /// failure.
    fn post(&self, client: &WebhookClientConfig, body: Vec<u8>) -> ConversionFuture;
}

/// The compiled conversion webhook of a CRD (plus the server transport).
#[derive(Clone, Debug)]
pub struct WebhookConverter {
    /// CRD name (`<plural>.<group>`), for error messages.
    pub crd_name: String,
    /// `spec.conversion.webhook.clientConfig`.
    pub client: WebhookClientConfig,
    /// Negotiated review version.
    pub review_version: ConversionReviewVersion,
    /// The server transport (`None` until attached: conversions then fail
    /// closed).
    pub transport: Option<Arc<dyn ConversionTransport>>,
}

fn review_version(versions: &[String]) -> Option<ConversionReviewVersion> {
    versions.iter().find_map(|v| match v.as_str() {
        "v1" => Some(ConversionReviewVersion::V1),
        "v1beta1" => Some(ConversionReviewVersion::V1beta1),
        _ => None,
    })
}

/// The converter of a CRD whose strategy is `Webhook` (`None` otherwise).
#[must_use]
pub fn converter_of(
    crd_name: &str,
    strategy: &str,
    webhook: Option<&WebhookConversion>,
) -> Option<WebhookConverter> {
    if strategy != "Webhook" {
        return None;
    }
    let wh = webhook?;
    Some(WebhookConverter {
        crd_name: crd_name.to_owned(),
        client: wh.client_config.as_deref().cloned().unwrap_or_default(),
        review_version: review_version(
            wh.conversion_review_versions.as_deref().unwrap_or_default(),
        )
        .unwrap_or(ConversionReviewVersion::V1),
        transport: None,
    })
}

fn https_url_error(url: &str) -> Option<&'static str> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Some("'https' is the only allowed URL scheme");
    };
    if rest.contains(['?', '#']) {
        return Some("query parameters and fragments are not allowed");
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return Some("user information is not permitted in the URL");
    }
    if authority.is_empty() || authority.starts_with(':') {
        return Some("host must be specified");
    }
    None
}

/// `ValidateCustomResourceConversion` for `strategy: Webhook`.
pub(crate) fn validate_webhook(
    wh: Option<&WebhookConversion>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let wp = path.child("webhook");
    let Some(wh) = wh else {
        errs.push(FieldError::required(
            &wp,
            "must be set when strategy is Webhook",
        ));
        return;
    };
    let cp = wp.child("clientConfig");
    match wh.client_config.as_deref() {
        None => errs.push(FieldError::required(&cp, "")),
        Some(c) => validate_client(c, &cp, errs),
    }
    let vp = wp.child("conversionReviewVersions");
    let versions = wh.conversion_review_versions.as_deref().unwrap_or_default();
    if review_version(versions).is_none() {
        errs.push(FieldError::invalid(
            &vp,
            versions.join(","),
            "must include at least one of v1, v1beta1",
        ));
    }
    for (i, v) in versions.iter().enumerate() {
        if versions.iter().take(i).any(|o| o == v) {
            errs.push(FieldError::duplicate(&vp.index(i), v.as_str()));
        }
    }
}

fn validate_client(c: &WebhookClientConfig, cp: &FieldPath, errs: &mut ErrorList) {
    match (&c.url, &c.service) {
        (Some(url), None) => {
            if let Some(why) = https_url_error(url) {
                errs.push(FieldError::invalid(&cp.child("url"), url.as_str(), why));
            }
        }
        (None, Some(s)) => {
            let sp = cp.child("service");
            if s.namespace.is_empty() {
                errs.push(FieldError::required(&sp.child("namespace"), ""));
            }
            if s.name.is_empty() {
                errs.push(FieldError::required(&sp.child("name"), ""));
            }
            // Upstream `ValidateWebhookService` `path` rule (shared with
            // admission webhooks): no traversal, query or fragment.
            if let Some(p) = s.path.as_deref() {
                let found = webhook_service_path_errors(p);
                if !found.is_empty() {
                    let shown = webhook_service_path_echo(p);
                    for why in found {
                        errs.push(FieldError::invalid(&sp.child("path"), shown.as_str(), why));
                    }
                }
            }
            if let Some(port) = s.port.filter(|p| !(1..=65535).contains(p)) {
                errs.push(FieldError::invalid(
                    &sp.child("port"),
                    i64::from(port),
                    "port is not valid: must be between 1 and 65535, inclusive",
                ));
            }
        }
        _ => errs.push(FieldError::required(
            cp,
            "exactly one of url or service is required",
        )),
    }
}

static REVIEW_SEQ: AtomicU64 = AtomicU64::new(1);

/// `metadata.<field>` as a string (`""` when absent or not a string), given
/// an object's `metadata` value.
fn meta_str<'a>(metadata: Option<&'a Value>, field: &str) -> &'a str {
    metadata
        .and_then(|m| m.get(field))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The `ConversionReview` request bytes, streamed straight from the
/// borrowed `objects`: byte for byte what serializing
/// `json!({"apiVersion", "kind", "request": {"uid", "desiredAPIVersion",
/// "objects"}})` produces (`serde_json` maps serialize their keys sorted),
/// without first deep-cloning every object into a temporary `Value` tree.
fn write_review(
    api_version: &str,
    uid: &str,
    desired_api_version: &str,
    objects: &[Value],
) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"{\"apiVersion\":");
    serde_json::to_writer(&mut out, api_version)?;
    out.extend_from_slice(b",\"kind\":\"ConversionReview\",\"request\":{\"desiredAPIVersion\":");
    serde_json::to_writer(&mut out, desired_api_version)?;
    out.extend_from_slice(b",\"objects\":[");
    for (i, o) in objects.iter().enumerate() {
        if i != 0 {
            out.push(b',');
        }
        // F-347: webhooks decode with Go; send Go's float spelling.
        crate::gojson::to_writer(&mut out, o)?;
    }
    out.extend_from_slice(b"],\"uid\":");
    serde_json::to_writer(&mut out, uid)?;
    out.extend_from_slice(b"}}");
    Ok(out)
}

impl WebhookConverter {
    /// The `ConversionReview` request body and its `uid`.
    #[must_use]
    pub fn review_body(&self, objects: &[Value], desired_api_version: &str) -> (Vec<u8>, String) {
        let seq = REVIEW_SEQ.fetch_add(1, Ordering::Relaxed);
        let uid = format!("{}-conversion-{seq}", self.crd_name);
        let body = write_review(
            self.review_version.api_version(),
            &uid,
            desired_api_version,
            objects,
        )
        .unwrap_or_default();
        (body, uid)
    }

    /// Converts `objects` to `desired_api_version` through the webhook, in
    /// ONE `ConversionReview` (a whole list page is converted by one call).
    ///
    /// # Errors
    /// No transport, a transport failure, or a response failing
    /// [`Self::verify_response`] (the conversion fails closed).
    pub async fn convert(
        &self,
        objects: &[Value],
        desired_api_version: &str,
    ) -> Result<Vec<Value>, String> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }
        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| "conversion webhook transport is not configured".to_owned())?;
        let (body, uid) = self.review_body(objects, desired_api_version);
        let resp = transport
            .post(&self.client, body)
            .await
            .map_err(|e| format!("conversion webhook for {} failed: {e}", self.crd_name))?;
        self.verify_response(&resp, &uid, objects, desired_api_version)
            .map_err(|e| {
                format!(
                    "conversion webhook for {} returned an invalid response: {e}",
                    self.crd_name
                )
            })
    }

    /// Verifies a `ConversionReview` response and restores every input
    /// metadata field but `labels` / `annotations`.
    ///
    /// # Errors
    /// Any upstream verification failure.
    pub fn verify_response(
        &self,
        body: &[u8],
        uid: &str,
        inputs: &[Value],
        desired_api_version: &str,
    ) -> Result<Vec<Value>, String> {
        let mut v: Value =
            serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
        if self.review_version == ConversionReviewVersion::V1 {
            let av = v.get("apiVersion").and_then(Value::as_str).unwrap_or("");
            let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
            if av != ConversionReviewVersion::V1.api_version() || kind != "ConversionReview" {
                return Err(format!(
                    "expected apiextensions.k8s.io/v1, Kind=ConversionReview, got {av}, Kind={kind}"
                ));
            }
        }
        let r = v
            .get("response")
            .and_then(Value::as_object)
            .ok_or_else(|| "no response provided".to_owned())?;
        let got = r.get("uid").and_then(Value::as_str).unwrap_or("");
        if got != uid {
            return Err(format!("expected response.uid={uid:?}, got {got:?}"));
        }
        let result = r.get("result");
        let status = result
            .and_then(|s| s.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if status != "Success" {
            let msg = result
                .and_then(|s| s.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("");
            return Err(format!("conversion failed: {msg}"));
        }
        // The converted objects are moved out of the parsed review (it is
        // dropped right after), not deep-cloned one by one in `restore`.
        let converted = match v
            .get_mut("response")
            .and_then(|r| r.get_mut("convertedObjects"))
        {
            Some(Value::Array(objects)) => core::mem::take(objects),
            _ => return Err("response.convertedObjects is missing".to_owned()),
        };
        if converted.len() != inputs.len() {
            return Err(format!(
                "expected {} converted objects, got {}",
                inputs.len(),
                converted.len()
            ));
        }
        inputs
            .iter()
            .zip(converted)
            .enumerate()
            .map(|(i, (input, out))| {
                restore(input, out, desired_api_version)
                    .map_err(|e| format!("convertedObjects[{i}]: {e}"))
            })
            .collect()
    }
}

/// Upstream `validateConvertedObject` + `restoreObjectMeta`, restoring into
/// the (owned) converted object in place.
fn restore(input: &Value, out: Value, desired: &str) -> Result<Value, String> {
    let Value::Object(mut obj) = out else {
        return Err("must be an object".to_owned());
    };
    let av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
    if av != desired {
        return Err(format!("invalid apiVersion {av:?}, expected {desired:?}"));
    }
    let kind_in = input.get("kind").and_then(Value::as_str).unwrap_or("");
    let kind_out = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind_in != kind_out {
        return Err(format!("must have the same kind: {kind_in} != {kind_out}"));
    }
    for f in ["name", "namespace", "uid"] {
        let (a, b) = (
            meta_str(input.get("metadata"), f),
            meta_str(obj.get("metadata"), f),
        );
        if a != b {
            return Err(format!("must have the same {f}: {a:?} != {b:?}"));
        }
    }
    let mut meta: Map<String, Value> = input
        .get("metadata")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let out_meta = obj.get("metadata").and_then(Value::as_object);
    validate_restored(out_meta)?;
    for f in ["labels", "annotations"] {
        match out_meta.and_then(|m| m.get(f)) {
            Some(v) if v.is_object() || v.is_null() => {
                if v.as_object()
                    .is_some_and(|m| m.values().any(|x| !x.is_string()))
                {
                    return Err(format!("metadata.{f} values must be strings"));
                }
                meta.insert(f.to_owned(), v.clone());
            }
            Some(_) => return Err(format!("metadata.{f} must be a map")),
            None => {
                meta.remove(f);
            }
        }
    }
    obj.insert("metadata".to_owned(), Value::Object(meta));
    Ok(Value::Object(obj))
}

/// The `metadata.labels` / `metadata.annotations` a webhook returned must
/// be valid object metadata (upstream `restoreObjectMeta` runs metadata
/// validation): label keys / values, annotation keys and the 256 KiB total
/// annotation size.
fn validate_restored(meta: Option<&Map<String, Value>>) -> Result<(), String> {
    let map_of = |f: &str| -> Option<BTreeMap<String, String>> {
        meta.and_then(|m| m.get(f))
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect()
            })
    };
    let labels = map_of("labels");
    let errs = validate_labels(labels.as_ref(), &FieldPath::new("metadata").child("labels"));
    if !errs.is_empty() {
        return Err(format!("invalid metadata.labels: {errs}"));
    }
    let annotations = map_of("annotations");
    let errs = validate_annotations(
        annotations.as_ref(),
        &FieldPath::new("metadata").child("annotations"),
    );
    if !errs.is_empty() {
        return Err(format!("invalid metadata.annotations: {errs}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rk_api_apiextensions::ServiceReference;

    use super::*;
    use serde_json::json;

    #[test]
    fn streamed_review_body_matches_json_tree() {
        let objects = [
            json!({"apiVersion": "example.com/v1", "kind": "Widget",
                   "metadata": {"name": "w", "labels": {"a": "1"}}, "spec": {"size": 1}}),
            json!({"z": [1, 2.5, 1.0, 1e21, -3, null, "x\"\u{1}\u{e9}"],
                   "a": {"y": 1, "b": 18_446_744_073_709_551_615_u64}}),
            json!(7),
            json!("s"),
        ];
        let none: &[Value] = &[];
        for objs in [&objects[..], &objects[..1], none] {
            for (av, uid, desired) in [
                ("apiextensions.k8s.io/v1", "u-1", "example.com/v2"),
                ("apiextensions.k8s.io/v1beta1", "we\"ird\n", "g/v\u{e9}"),
            ] {
                let tree = crate::gojson::to_vec(&json!({
                    "apiVersion": av,
                    "kind": "ConversionReview",
                    "request": {"uid": uid, "desiredAPIVersion": desired, "objects": objs}
                }))
                .unwrap();
                assert_eq!(write_review(av, uid, desired, objs).unwrap(), tree);
            }
        }
    }

    /// F-347: a conversion webhook (Go) reads the float spelling upstream
    /// sends: `1` and `1e+21`, never `1.0` / `1e21`.
    #[test]
    fn f347_review_objects_use_go_float_spelling() {
        let objs = [json!({"spec": {"i": 1.0, "e": 1e21, "p": 9_223_372_036_854_775_808_u64}})];
        let body =
            String::from_utf8(write_review("apiextensions.k8s.io/v1", "u", "g/v2", &objs).unwrap())
                .unwrap();
        assert!(
            body.contains(r#""spec":{"e":1e+21,"i":1,"p":9223372036854775808}"#)
                || body.contains(r#""spec":{"i":1,"e":1e+21,"p":9223372036854775808}"#),
            "{body}"
        );
    }

    #[derive(Debug)]
    struct Echo(Value);

    impl ConversionTransport for Echo {
        fn post(&self, _c: &WebhookClientConfig, body: Vec<u8>) -> ConversionFuture {
            let resp = self.0.clone();
            Box::pin(async move {
                let req: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                let mut resp = resp;
                if resp["response"]["uid"] == "ECHO" {
                    resp["response"]["uid"] = req["request"]["uid"].clone();
                }
                Ok(serde_json::to_vec(&resp).unwrap_or_default())
            })
        }
    }

    /// Drives an always-ready future (the [`Echo`] transport never waits).
    fn ready<T>(f: impl Future<Output = T>) -> Option<T> {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(v) => Some(v),
            core::task::Poll::Pending => None,
        }
    }

    impl WebhookConverter {
        fn convert_now(&self, objects: &[Value], desired: &str) -> Result<Vec<Value>, String> {
            ready(self.convert(objects, desired)).unwrap_or_else(|| Err("pending".to_owned()))
        }
    }

    fn conv(resp: Value) -> WebhookConverter {
        WebhookConverter {
            crd_name: "widgets.example.com".to_owned(),
            client: WebhookClientConfig::default(),
            review_version: ConversionReviewVersion::V1,
            transport: Some(Arc::new(Echo(resp))),
        }
    }

    fn input() -> Value {
        json!({"apiVersion": "example.com/v1", "kind": "Widget",
               "metadata": {"name": "w", "namespace": "ns", "uid": "u1",
                            "resourceVersion": "5", "labels": {"a": "1"}},
               "spec": {"size": 1}})
    }

    fn ok_response(objs: &Value) -> Value {
        json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
               "response": {"uid": "ECHO", "result": {"status": "Success"}, "convertedObjects": objs}})
    }

    #[test]
    fn converts_and_restores_metadata() {
        let out = json!([{"apiVersion": "example.com/v2", "kind": "Widget",
            "metadata": {"name": "w", "namespace": "ns", "uid": "u1", "resourceVersion": "999",
                         "labels": {"b": "2"}},
            "spec": {"sizeV2": 1}}]);
        let got = conv(ok_response(&out))
            .convert_now(&[input()], "example.com/v2")
            .unwrap();
        assert_eq!(got[0]["spec"], json!({"sizeV2": 1}));
        assert_eq!(got[0]["metadata"]["resourceVersion"], "5");
        assert_eq!(got[0]["metadata"]["labels"], json!({"b": "2"}));
    }

    #[test]
    fn rejects_inconsistent_responses() {
        let good = json!({"apiVersion": "example.com/v2", "kind": "Widget",
            "metadata": {"name": "w", "namespace": "ns", "uid": "u1"}});
        let mut cases = Vec::new();
        let mut uid = ok_response(&json!([good.clone()]));
        uid["response"]["uid"] = json!("someone-else");
        cases.push(uid);
        cases.push(ok_response(&json!([])));
        cases.push(ok_response(&json!([good.clone(), good.clone()])));
        for (field, val) in [("name", "x"), ("namespace", "x"), ("uid", "x")] {
            let mut g = good.clone();
            g["metadata"][field] = json!(val);
            cases.push(ok_response(&json!([g])));
        }
        let mut av = good.clone();
        av["apiVersion"] = json!("example.com/v1");
        cases.push(ok_response(&json!([av])));
        let mut kind = good.clone();
        kind["kind"] = json!("Gadget");
        cases.push(ok_response(&json!([kind])));
        let mut labels = good.clone();
        labels["metadata"]["labels"] = json!({"a": 1});
        cases.push(ok_response(&json!([labels])));
        // Restored labels / annotations must be valid metadata.
        for bad in [
            json!({"labels": {"bad key!": "v"}}),
            json!({"labels": {"k": "not a valid value!"}}),
            json!({"annotations": {"/nope": "v"}}),
            json!({"annotations": {"big": "x".repeat(256 * 1024 + 1)}}),
        ] {
            let mut g = good.clone();
            for (k, v) in bad.as_object().unwrap() {
                g["metadata"][k] = v.clone();
            }
            cases.push(ok_response(&json!([g])));
        }
        let mut failed = ok_response(&json!([good.clone()]));
        failed["response"]["result"] = json!({"status": "Failure", "message": "nope"});
        cases.push(failed);
        let mut wrong_kind = ok_response(&json!([good]));
        wrong_kind["kind"] = json!("AdmissionReview");
        cases.push(wrong_kind);
        for c in cases {
            assert!(
                conv(c.clone())
                    .convert_now(&[input()], "example.com/v2")
                    .is_err(),
                "{c}"
            );
        }
        let no_transport = WebhookConverter {
            transport: None,
            ..conv(json!({}))
        };
        assert!(
            no_transport
                .convert_now(&[input()], "example.com/v2")
                .is_err()
        );
        assert!(
            no_transport
                .convert_now(&[], "example.com/v2")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn validation_of_webhook_configs() {
        let path = FieldPath::new("spec").child("conversion");
        let check = |wh: Option<WebhookConversion>| {
            let mut errs = ErrorList::new();
            validate_webhook(wh.as_ref(), &path, &mut errs);
            errs.len()
        };
        let url = |u: &str| WebhookConversion {
            client_config: Some(Box::new(WebhookClientConfig {
                url: Some(u.to_owned()),
                ..WebhookClientConfig::default()
            })),
            conversion_review_versions: Some(vec!["v1".to_owned()]),
        };
        assert_eq!(check(Some(url("https://conv.example.com/convert"))), 0);
        for bad in ["http://x/", "https://u@x/", "https://x/?a", "https:///p"] {
            assert_eq!(check(Some(url(bad))), 1, "{bad}");
        }
        assert_eq!(check(None), 1);
        let mut versions = url("https://x/");
        versions.conversion_review_versions = Some(vec!["v9".to_owned()]);
        assert_eq!(check(Some(versions)), 1);
        let mut dup = url("https://x/");
        dup.conversion_review_versions = Some(vec!["v1".to_owned(), "v1".to_owned()]);
        assert_eq!(check(Some(dup)), 1);
        let svc = WebhookConversion {
            client_config: Some(Box::new(WebhookClientConfig {
                service: Some(Box::new(ServiceReference {
                    namespace: String::new(),
                    name: "conv".to_owned(),
                    path: Some("convert".to_owned()),
                    port: Some(0),
                })),
                ..WebhookClientConfig::default()
            })),
            conversion_review_versions: Some(vec!["v1beta1".to_owned()]),
        };
        assert_eq!(check(Some(svc)), 3);
        let c = converter_of("w", "Webhook", Some(&url("https://x/"))).unwrap();
        assert_eq!(c.review_version, ConversionReviewVersion::V1);
        assert!(converter_of("w", "None", Some(&url("https://x/"))).is_none());
    }
}
