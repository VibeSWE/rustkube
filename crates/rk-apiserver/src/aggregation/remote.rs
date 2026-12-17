//! Extension API server documents: the discovery check
//! (`GET /apis/<group>/<version>`, which also yields the resources merged
//! into discovery) and the OpenAPI v2 / v3 documents merged into the
//! server's own.
//!
//! Every document is size-capped and validated before it is accepted; a
//! malformed one is rejected (the previous valid copy, if any, is kept), so
//! an extension can never corrupt built-in discovery or OpenAPI:
//!
//! * the resource list must be an `APIResourceList` JSON object for exactly
//!   `<group>/<version>` whose `resources` is an array of objects with
//!   string `name`s (a wrongly typed document never replaces the last good
//!   resource list with an empty one);
//! * the v2 contribution keeps only paths under `/apis/<group>/<version>`
//!   plus `definitions`, and must encode as a gnostic `openapi.v2.Document`;
//! * the v3 document must carry `openapi` and `paths` (again only paths of
//!   the group-version are kept) and encode as a gnostic
//!   `openapi.v3.Document`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Request};
use rustls_pki_types::ServerName;
use serde_json::{Map, Value, json};

use super::client::{self, empty_body};
use super::proxy::IdentityHeaders;
use super::resolver::Target;
use crate::catalog::{ResourceInfo, SubresourceInfo};
use crate::openapi::{gnostic, gnostic_v3, gv_path_prefix, path_in_gv};

/// Identity of the aggregator's own availability / document requests
/// (upstream `system:kube-aggregator` in `system:masters`).
pub const AGGREGATOR_USER: &str = "system:kube-aggregator";

/// Where and how one document is fetched.
pub(crate) struct FetchCtx<'a> {
    /// Candidate addresses (rotated from `start`, failing over).
    pub(crate) targets: &'a [Target],
    /// Rotation start.
    pub(crate) start: usize,
    /// `<service>.<namespace>.svc`.
    pub(crate) server_name: &'a ServerName<'static>,
    /// Client TLS.
    pub(crate) tls: &'a Arc<rustls::ClientConfig>,
    /// Configured front-proxy identity header names.
    pub(crate) headers: &'a IdentityHeaders,
    /// Bound of the whole request (dial, headers and body).
    pub(crate) timeout: Duration,
    /// Body cap.
    pub(crate) limit: usize,
}

/// `GET path` over a fresh connection (used by the availability/discovery
/// liveness probe so a stopped listener cannot appear healthy via a stale
/// pooled HTTP/2 connection), body capped at `limit` bytes, all within
/// `timeout`.
pub(crate) async fn fetch(cx: &FetchCtx<'_>, path: &str) -> Result<(u16, Bytes), String> {
    fetch_inner(cx, path, false).await
}

/// Like [`fetch`], reusing the multiplexed HTTP/2 pool when available (used
/// for OpenAPI v2/v3 document fetches after liveness has been proved).
pub(crate) async fn fetch_pooled(cx: &FetchCtx<'_>, path: &str) -> Result<(u16, Bytes), String> {
    fetch_inner(cx, path, true).await
}

async fn fetch_inner(
    cx: &FetchCtx<'_>,
    path: &str,
    use_pool: bool,
) -> Result<(u16, Bytes), String> {
    let fut = async {
        let mut up = if use_pool {
            Box::pin(client::connect_any(
                cx.targets,
                cx.start,
                cx.server_name,
                cx.tls,
                cx.timeout,
            ))
            .await?
        } else {
            Box::pin(client::connect_any_fresh(
                cx.targets,
                cx.start,
                cx.server_name,
                cx.tls,
                cx.timeout,
            ))
            .await?
        };
        let mut req = Request::get(path)
            .body(empty_body())
            .map_err(|e| e.to_string())?;
        let h = req.headers_mut();
        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        h.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        let mut id = rk_client_api::Identity::new(AGGREGATOR_USER);
        id.groups.push("system:masters".to_owned());
        cx.headers.stamp(h, &id);
        let resp = up.send(req).await?;
        let code = resp.status().as_u16();
        let is_gzip = resp
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        let raw = client::read_limited(resp.into_body(), cx.limit).await?;
        drop(up);
        let body = if is_gzip {
            let limit = cx.limit;
            tokio::task::spawn_blocking(move || gunzip_bounded(&raw, limit))
                .await
                .map_err(|e| format!("gunzip task failed: {e}"))??
        } else {
            raw
        };
        Ok((code, body))
    };
    tokio::time::timeout(cx.timeout, Box::pin(fut))
        .await
        .map_err(|_elapsed| "timeout".to_owned())?
}

fn gunzip_bounded(raw: &[u8], limit: usize) -> Result<Bytes, String> {
    use std::io::Read as _;

    let dec = flate2::read::MultiGzDecoder::new(raw);
    let mut out = Vec::new();
    dec.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("gunzip extension document: {e}"))?;
    if out.len() > limit {
        return Err(format!(
            "decompressed extension document exceeds {limit} bytes"
        ));
    }
    Ok(Bytes::from(out))
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The resources of an extension's `APIResourceList` for
/// `group/version` (subresources `<resource>/<sub>` folded into their
/// parent).
pub(crate) fn parse_resource_list(
    body: &[u8],
    group: &str,
    version: &str,
) -> Result<Vec<ResourceInfo>, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("invalid discovery: {e}"))?;
    let gv = format!("{group}/{version}");
    if str_of(&v, "groupVersion") != gv {
        return Err(format!(
            "discovery document is for {:?}, not {gv:?}",
            str_of(&v, "groupVersion")
        ));
    }
    let items = v
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| "discovery document has no resources array".to_owned())?;
    let mut out: Vec<ResourceInfo> = Vec::with_capacity(items.len());
    let mut subs: Vec<(String, SubresourceInfo)> = Vec::new();
    for r in items {
        if !r.is_object() {
            return Err("discovery resource is not an object".to_owned());
        }
        let name = r
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "discovery resource has no string name".to_owned())?;
        if name.is_empty() {
            continue;
        }
        if let Some((parent, sub)) = name.split_once('/') {
            subs.push((
                parent.to_owned(),
                SubresourceInfo {
                    name: sub.to_owned(),
                    group: str_of(r, "group").to_owned(),
                    version: str_of(r, "version").to_owned(),
                    kind: str_of(r, "kind").to_owned(),
                    verbs: strs(r, "verbs"),
                },
            ));
            continue;
        }
        // `namespaced` decides cluster- vs namespace-scoped routing and
        // authorization: a present non-boolean value rejects the document
        // (absent is `false`, like upstream JSON decoding).
        let namespaced = match r.get("namespaced") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(format!(
                    "discovery resource {name:?} has a non-boolean namespaced field"
                ));
            }
        };
        let kind = str_of(r, "kind").to_owned();
        out.push(ResourceInfo {
            resource: name.to_owned(),
            singular: str_of(r, "singularName").to_owned(),
            list_kind: format!("{kind}List"),
            kind,
            namespaced,
            verbs: strs(r, "verbs"),
            short_names: strs(r, "shortNames"),
            categories: strs(r, "categories"),
            storage_version_hash: str_of(r, "storageVersionHash").to_owned(),
            subresources: Vec::new(),
            delete_returns_object: false,
            json_only: false,
            schema: None,
        });
    }
    // O(N) expected: parent name -> index (first wins).
    let mut index: HashMap<String, usize> = HashMap::with_capacity(out.len());
    for (i, r) in out.iter().enumerate() {
        index.entry(r.resource.clone()).or_insert(i);
    }
    for (parent, s) in subs {
        if let Some(p) = index.get(parent.as_str()).and_then(|&i| out.get_mut(i)) {
            p.subresources.push(s);
        }
    }
    out.sort_by(|a, b| a.resource.cmp(&b.resource));
    for r in &mut out {
        r.subresources.sort_by(|a, b| a.name.cmp(&b.name));
    }
    Ok(out)
}

/// Only the `paths` of `doc` under the group-version.
fn gv_paths(doc: &Value, group: &str, version: &str) -> Result<Map<String, Value>, String> {
    let prefix = gv_path_prefix(group, version);
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "document has no paths object".to_owned())?;
    Ok(paths
        .iter()
        .filter(|(k, _)| path_in_gv(k, &prefix))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect())
}

/// The validated v2 contribution (`{"paths", "definitions"}`) of an
/// extension's `/openapi/v2`.
pub(crate) fn v2_contribution(body: &[u8], group: &str, version: &str) -> Result<Value, String> {
    let doc: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid OpenAPI v2: {e}"))?;
    if !doc.is_object() || doc.get("swagger").and_then(Value::as_str).is_none() {
        return Err("not an OpenAPI v2 document".to_owned());
    }
    let paths = gv_paths(&doc, group, version)?;
    let defs = match doc.get("definitions") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("definitions is not an object".to_owned()),
    };
    let probe = json!({
        "swagger": "2.0",
        "info": {"title": "probe", "version": "probe"},
        "paths": Value::Object(paths.clone()),
        "definitions": Value::Object(defs.clone()),
    });
    gnostic::encode_document(&probe).map_err(|e| format!("unencodable OpenAPI v2: {e}"))?;
    Ok(json!({ "paths": paths, "definitions": defs }))
}

/// The `serverRelativeURL` an extension's `/openapi/v3` index gives for
/// `apis/<group>/<version>`.
pub(crate) fn v3_index_url(body: &[u8], group: &str, version: &str) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let url = v
        .get("paths")?
        .get(format!("apis/{group}/{version}"))?
        .get("serverRelativeURL")?
        .as_str()?;
    url.starts_with('/').then(|| url.to_owned())
}

/// The validated v3 document of `apis/<group>/<version>`.
pub(crate) fn v3_document(body: &[u8], group: &str, version: &str) -> Result<Value, String> {
    let mut doc: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid OpenAPI v3: {e}"))?;
    if doc.get("openapi").and_then(Value::as_str).is_none() {
        return Err("not an OpenAPI v3 document".to_owned());
    }
    let paths = gv_paths(&doc, group, version)?;
    if let Some(o) = doc.as_object_mut() {
        o.insert("paths".to_owned(), Value::Object(paths));
    }
    gnostic_v3::encode_document(&doc).map_err(|e| format!("unencodable OpenAPI v3: {e}"))?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_lists() {
        let body = br#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"wardle.example.com/v1alpha1",
          "resources":[{"name":"flunders","singularName":"flunder","namespaced":true,"kind":"Flunder","verbs":["get","list"],"shortNames":["fl"]},
                       {"name":"flunders/status","namespaced":true,"kind":"Flunder","verbs":["get"]},
                       {"name":"fischers","singularName":"","namespaced":false,"kind":"Fischer","verbs":["get"]}]}"#;
        let rs = parse_resource_list(body, "wardle.example.com", "v1alpha1").unwrap();
        assert_eq!(rs.len(), 2);
        assert_eq!(rs[0].resource, "fischers");
        assert_eq!(rs[1].resource, "flunders");
        assert_eq!(rs[1].subresources[0].name, "status");
        assert_eq!(rs[1].short_names, ["fl"]);
        assert!(parse_resource_list(body, "other.io", "v1").is_err());
        assert!(parse_resource_list(b"<html>", "wardle.example.com", "v1alpha1").is_err());
        // Wrongly typed documents are rejected (the caller keeps the last
        // good list) instead of yielding an empty resource list.
        for bad in [
            &br#"{"groupVersion":"w.io/v1"}"#[..],
            br#"{"groupVersion":"w.io/v1","resources":{"name":"x"}}"#,
            br#"{"groupVersion":"w.io/v1","resources":["flunders"]}"#,
            br#"{"groupVersion":"w.io/v1","resources":[{"name":7}]}"#,
            // `namespaced` must be a boolean when present.
            br#"{"groupVersion":"w.io/v1","resources":[{"name":"x","namespaced":"true"}]}"#,
            br#"{"groupVersion":"w.io/v1","resources":[{"name":"x","namespaced":1}]}"#,
        ] {
            assert!(parse_resource_list(bad, "w.io", "v1").is_err());
        }
        assert!(
            parse_resource_list(
                br#"{"groupVersion":"w.io/v1","resources":[]}"#,
                "w.io",
                "v1"
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn openapi_documents_are_filtered_and_validated() {
        let v2 = br#"{"swagger":"2.0","info":{"title":"x","version":"1"},
          "paths":{"/apis/w.io/v1/flunders":{"get":{"responses":{"200":{"description":"OK"}}}},
                   "/api/v1/pods":{"get":{"responses":{"200":{"description":"hijack"}}}}},
          "definitions":{"io.w.v1.Flunder":{"type":"object"}}}"#;
        let c = v2_contribution(v2, "w.io", "v1").unwrap();
        assert!(c["paths"].get("/apis/w.io/v1/flunders").is_some());
        assert!(c["paths"].get("/api/v1/pods").is_none());
        assert!(c["definitions"].get("io.w.v1.Flunder").is_some());
        assert!(v2_contribution(b"{\"paths\":{}}", "w.io", "v1").is_err());
        assert!(v2_contribution(b"not json", "w.io", "v1").is_err());

        let v3 = br#"{"openapi":"3.0.0","info":{"title":"x","version":"1"},
          "paths":{"/apis/w.io/v1/flunders":{"get":{"responses":{"200":{"description":"OK"}}}},
                   "/api/v1/pods":{}},
          "components":{"schemas":{}}}"#;
        let d = v3_document(v3, "w.io", "v1").unwrap();
        assert!(d["paths"].get("/api/v1/pods").is_none());
        assert!(v3_document(b"{}", "w.io", "v1").is_err());
        let idx = br#"{"paths":{"apis/w.io/v1":{"serverRelativeURL":"/openapi/v3/apis/w.io/v1?hash=AB"}}}"#;
        assert_eq!(
            v3_index_url(idx, "w.io", "v1").as_deref(),
            Some("/openapi/v3/apis/w.io/v1?hash=AB")
        );
        assert_eq!(v3_index_url(idx, "x.io", "v1"), None);
    }
}
