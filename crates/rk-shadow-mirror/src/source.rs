//! Strict read-only source Kubernetes client (`ReadOnlySource`).
//!
//! By construction, [`ReadOnlySource`] NEVER exposes any mutating HTTP verb
//! (`POST`, `PUT`, `PATCH`, `DELETE`). It wraps a private [`RemoteClient`] and
//! funnels every operation through a defense-in-depth `Method::GET` assertion
//! before performing discovery, list, get, or watch calls against the source
//! K3s / Kubernetes API server.

use std::path::Path;
use std::sync::Arc;

use http::Method;
use rk_client_api::{
    CollectionRef, GetOptions, GroupVersionResource, ListOptions, ObjectRef, RequestContext,
    RkClient as _, WatchOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, RemoteWatch, WirePreference};
use serde_json::Value;

use crate::error::MirrorError;
use crate::metrics::MirrorMetrics;

/// Maximum number of list continuation pages fetched for one GVR snapshot.
pub const DEFAULT_MAX_LIST_PAGES: usize = 2_000;
/// Maximum number of objects buffered for a single GVR list snapshot.
pub const DEFAULT_MAX_OBJECTS_PER_GVR: usize = 100_000;

/// Read-only operations permitted against the source cluster.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ReadOnlyOp {
    Discovery,
    Get,
    List,
    Watch,
}

impl ReadOnlyOp {
    const fn http_method(self) -> Method {
        match self {
            Self::Discovery | Self::Get | Self::List | Self::Watch => Method::GET,
        }
    }
}

/// Defense-in-depth runtime assertion enforcing that EVERY source cluster
/// transport invocation uses strictly HTTP `GET`.
#[inline]
fn assert_read_only_method(method: &Method) -> Result<(), MirrorError> {
    if *method == Method::GET {
        Ok(())
    } else {
        Err(MirrorError::source_read_only_violation(format!(
            "refused non-GET HTTP method {method} against read-only source cluster"
        )))
    }
}

/// Complete paginated list snapshot fetched from a Kubernetes API server.
#[derive(Clone, Debug)]
pub struct ListedCollection {
    /// Collection `metadata.resourceVersion` from the first page.
    pub resource_version: String,
    /// Decoded JSON objects in list order.
    pub items: Vec<Value>,
}

/// Single page returned by [`ReadOnlySource::list_page_json`].
#[derive(Clone, Debug)]
pub struct ListPage {
    /// Collection `metadata.resourceVersion`.
    pub resource_version: String,
    /// Opaque continuation token for the next page (empty on the last page).
    pub continue_token: String,
    /// Decoded JSON objects on this page.
    pub items: Vec<Value>,
}

/// Strictly read-only client for the source Kubernetes / K3s API server.
///
/// Structurally incapable of issuing `POST`, `PUT`, `PATCH`, or `DELETE`:
/// the wrapped [`RemoteClient`] is private and every read method additionally
/// checks [`assert_read_only_method`] before touching the network.
#[derive(Clone, Debug)]
pub struct ReadOnlySource {
    // Private by design: never expose `&RemoteClient` or any write verb.
    client: RemoteClient,
    ctx: RequestContext,
    metrics: Option<Arc<MirrorMetrics>>,
}

impl ReadOnlySource {
    /// Constructs a [`ReadOnlySource`] from a [`RemoteClientConfig`].
    ///
    /// Forces `WirePreference::JsonOnly` so built-in resources and arbitrary
    /// CRDs decode uniformly without requiring compiled protobuf schemas.
    pub fn from_config(mut config: RemoteClientConfig) -> Result<Self, MirrorError> {
        config.wire_format = WirePreference::JsonOnly;
        let client = RemoteClient::from_config(config)
            .map_err(|e| MirrorError::config(format!("source client config: {e}")))?;
        Ok(Self {
            client,
            ctx: RequestContext::default().with_user_agent("rk-shadow-mirror/0.0.1"),
            metrics: None,
        })
    }

    /// Loads a [`ReadOnlySource`] from a kubeconfig file on disk (optional context override).
    pub fn from_kubeconfig_file(
        path: impl AsRef<Path>,
        context: Option<&str>,
    ) -> Result<Self, MirrorError> {
        let cfg = match context {
            Some(ctx) if !ctx.is_empty() => {
                RemoteClientConfig::from_kubeconfig_file_with_context(path, ctx)
            }
            _ => RemoteClientConfig::from_kubeconfig_file(path),
        }
        .map_err(|e| MirrorError::config(format!("load source kubeconfig: {e}")))?;
        Self::from_config(cfg)
    }

    /// Loads a [`ReadOnlySource`] from an inline kubeconfig YAML document.
    pub fn from_kubeconfig_yaml(yaml: &str, context: Option<&str>) -> Result<Self, MirrorError> {
        let cfg = RemoteClientConfig::from_kubeconfig_yaml_with_options(yaml, None, context)
            .map_err(|e| MirrorError::config(format!("parse source kubeconfig YAML: {e}")))?;
        Self::from_config(cfg)
    }

    /// Attaches a [`MirrorMetrics`] handle to count every source HTTP `GET`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<MirrorMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Returns the normalized source API server base URL.
    #[inline]
    #[must_use]
    pub fn server_url(&self) -> &str {
        self.client.server_url()
    }

    fn guard_get(&self, op: ReadOnlyOp) -> Result<(), MirrorError> {
        let method = op.http_method();
        assert_read_only_method(&method)?;
        if let Some(m) = self.metrics.as_ref() {
            m.source_gets_total.inc();
        }
        Ok(())
    }

    /// Verifies that an arbitrary HTTP method would be rejected unless it is
    /// strictly `GET` (exposed for defense-in-depth unit testing).
    pub fn verify_method_allowed(method: &Method) -> Result<(), MirrorError> {
        assert_read_only_method(method)
    }

    /// Issues a strict `GET` against a Kubernetes discovery endpoint
    /// (`/api`, `/api/<v>`, `/apis`, or `/apis/<group>/<version>`).
    pub async fn get_discovery_json(&self, path: &str) -> Result<Value, MirrorError> {
        validate_discovery_path(path)?;
        self.guard_get(ReadOnlyOp::Discovery)?;
        let (_fmt, bytes) = self
            .client
            .get_path(&self.ctx, path)
            .await
            .map_err(|e| MirrorError::source_api(&format!("GET {path}"), e))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| MirrorError::codec(format!("decode discovery JSON {path}: {e}")))
    }

    /// Issues a strict `GET` for a single object by [`ObjectRef`].
    pub async fn get_json(&self, target: &ObjectRef) -> Result<Value, MirrorError> {
        self.guard_get(ReadOnlyOp::Get)?;
        let raw = self
            .client
            .get(&self.ctx, target, &GetOptions::default())
            .await
            .map_err(|e| MirrorError::source_api(&format!("GET {target:?}"), e))?;
        serde_json::from_slice(raw.body.as_slice())
            .map_err(|e| MirrorError::codec(format!("decode object JSON {target:?}: {e}")))
    }

    /// Issues a strict `GET` list page for `gvr` across all namespaces (or cluster scope).
    pub async fn list_page_json(
        &self,
        gvr: &GroupVersionResource,
        opts: &ListOptions,
    ) -> Result<ListPage, MirrorError> {
        self.guard_get(ReadOnlyOp::List)?;
        let col = CollectionRef::cluster(gvr.clone());
        let listed = self
            .client
            .list(&self.ctx, &col, opts)
            .await
            .map_err(|e| MirrorError::source_api(&format!("LIST {gvr}"), e))?;
        let mut items = Vec::with_capacity(listed.items.len());
        for raw in listed.items {
            let val: Value = serde_json::from_slice(raw.body.as_slice())
                .map_err(|e| MirrorError::codec(format!("decode list item JSON for {gvr}: {e}")))?;
            items.push(val);
        }
        Ok(ListPage {
            resource_version: listed.metadata.resource_version,
            continue_token: listed.metadata.continue_,
            items,
        })
    }

    /// Fetches all pages of `gvr` via paginated `GET` requests with bounded
    /// memory (`max_objects`) and page (`max_pages`) caps.
    pub async fn list_all_json(
        &self,
        gvr: &GroupVersionResource,
        page_limit: i64,
        max_objects: usize,
    ) -> Result<ListedCollection, MirrorError> {
        let mut all_items = Vec::new();
        let mut first_rv = String::new();
        let mut continue_token = String::new();

        for page_idx in 0..DEFAULT_MAX_LIST_PAGES {
            let opts = ListOptions {
                limit: page_limit.max(0),
                continue_: continue_token,
                ..ListOptions::default()
            };
            let page = self.list_page_json(gvr, &opts).await?;
            if page_idx == 0 {
                first_rv = page.resource_version;
            }
            if all_items.len().saturating_add(page.items.len()) > max_objects {
                return Err(MirrorError::codec(format!(
                    "source list for {gvr} exceeded max_objects cap ({max_objects})"
                )));
            }
            all_items.extend(page.items);
            if page.continue_token.is_empty() {
                return Ok(ListedCollection {
                    resource_version: first_rv,
                    items: all_items,
                });
            }
            continue_token = page.continue_token;
        }

        Err(MirrorError::codec(format!(
            "source list for {gvr} exceeded max page cap ({DEFAULT_MAX_LIST_PAGES})"
        )))
    }

    /// Opens a strict `GET` watch stream for `gvr` starting at `resource_version`
    /// with `allowWatchBookmarks=true`.
    pub async fn watch(
        &self,
        gvr: &GroupVersionResource,
        resource_version: &str,
        timeout_seconds: Option<i64>,
    ) -> Result<RemoteWatch, MirrorError> {
        self.guard_get(ReadOnlyOp::Watch)?;
        let col = CollectionRef::cluster(gvr.clone());
        let mut opts = WatchOptions::from_resource_version(resource_version).with_bookmarks(true);
        if let Some(secs) = timeout_seconds {
            opts = opts.with_timeout_seconds(secs);
        }
        self.client
            .watch(&self.ctx, &col, &opts)
            .await
            .map_err(|e| MirrorError::source_api(&format!("WATCH {gvr} rv={resource_version}"), e))
    }
}

fn validate_discovery_path(path: &str) -> Result<(), MirrorError> {
    let valid = path == "/api"
        || path == "/apis"
        || path.starts_with("/api/")
        || path.starts_with("/apis/");
    if !valid {
        return Err(MirrorError::discovery(format!(
            "unsupported discovery path {path:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use http::Method;

    use crate::error::MirrorErrorKind;
    use crate::source::ReadOnlySource;

    #[test]
    fn read_only_guard_allows_only_get() {
        assert!(ReadOnlySource::verify_method_allowed(&Method::GET).is_ok());
        for forbidden in [
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ] {
            let err = ReadOnlySource::verify_method_allowed(&forbidden)
                .expect_err("non-GET must be rejected");
            assert_eq!(err.kind(), MirrorErrorKind::SourceReadOnlyViolation);
        }
    }
}
