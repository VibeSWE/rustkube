//! Strict read-only source Kubernetes client (`ReadOnlySource`).
//!
//! By construction, [`ReadOnlySource`] NEVER exposes any mutating HTTP verb
//! (`POST`, `PUT`, `PATCH`, `DELETE`). It wraps a private [`RemoteClient`] and
//! funnels every operation through a defense-in-depth `Method::GET` assertion
//! before performing discovery, list, get, or watch calls against the source
//! K3s / Kubernetes API server.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use http::Method;
use rk_client_api::{
    CollectionRef, GetOptions, GroupVersionResource, ListOptions, ObjectRef, RequestContext,
    RkClient as _, WatchOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, RemoteWatch, WirePreference};
use serde_json::Value;

use crate::error::MirrorError;
use crate::metrics::MirrorMetrics;
use crate::pager::{ListEndpoint, Pager};

/// Maximum number of list continuation pages fetched for one GVR snapshot.
pub const DEFAULT_MAX_LIST_PAGES: usize = 2_000;
/// Maximum number of objects buffered for a single GVR list snapshot.
pub const DEFAULT_MAX_OBJECTS_PER_GVR: usize = 100_000;

/// Upper bound of `--source-qps` and `--source-burst` (a typo guard, not a
/// tuning limit).
pub const MAX_SOURCE_RATE: u32 = 10_000;

/// Lower bound of `--source-qps`: one source `GET` per 1000 s (F-054). Keeps
/// the pacer's emission interval (`1 / qps`, at most 1000 s) and burst window
/// (`burst / qps`, at most ~116 days) far inside `Duration` / `Instant` range,
/// so a typo such as `1e-20` (an interval past `Duration::MAX`) or `5e-324`
/// (an infinite one) is refused as a config error instead of panicking the
/// mirror at startup.
pub const MIN_SOURCE_QPS: f64 = 0.001;

/// Client-side pacing of every source `GET` (discovery, get, list page and
/// watch open): `qps` sustained requests per second with bursts of up to
/// `burst` back-to-back requests. Bounds the load the first sync (one paged
/// `LIST` per GVR) puts on a co-resident K3s etcd.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct SourceRateLimit {
    /// Sustained requests per second (`MIN_SOURCE_QPS..=MAX_SOURCE_RATE`).
    pub qps: f64,
    /// Requests allowed back-to-back before pacing (`1..=MAX_SOURCE_RATE`).
    pub burst: u32,
}

impl SourceRateLimit {
    /// Validates `qps` and `burst` (fail closed on NaN, infinity, zero,
    /// below-[`MIN_SOURCE_QPS`] or out-of-range values).
    pub fn new(qps: f64, burst: u32) -> Result<Self, MirrorError> {
        if !(MIN_SOURCE_QPS..=f64::from(MAX_SOURCE_RATE)).contains(&qps) {
            return Err(MirrorError::config(format!(
                "--source-qps must be a finite number in [{MIN_SOURCE_QPS}, {MAX_SOURCE_RATE}], \
                 got {qps}"
            )));
        }
        if burst == 0 || burst > MAX_SOURCE_RATE {
            return Err(MirrorError::config(format!(
                "--source-burst must be in 1..={MAX_SOURCE_RATE}, got {burst}"
            )));
        }
        Ok(Self { qps, burst })
    }
}

/// GCRA token bucket shared by every clone of a [`ReadOnlySource`].
#[derive(Debug)]
struct Pacer {
    /// Emission interval `1 / qps`.
    per_request: Duration,
    /// Burst tolerance `burst x per_request`.
    window: Duration,
    /// Theoretical arrival time of the next request.
    tat: Mutex<Option<Instant>>,
}

impl Pacer {
    fn new(limit: SourceRateLimit) -> Self {
        // `SourceRateLimit`'s fields are public: clamp again so a value that
        // bypassed `SourceRateLimit::new` can never panic `from_secs_f64`.
        let qps = if limit.qps.is_nan() {
            MIN_SOURCE_QPS
        } else {
            limit.qps.clamp(MIN_SOURCE_QPS, f64::from(MAX_SOURCE_RATE))
        };
        let per_request = Duration::from_secs_f64(1.0 / qps);
        Self {
            per_request,
            window: per_request.saturating_mul(limit.burst),
            tat: Mutex::new(None),
        }
    }

    /// Reserves the next request slot at `now` and returns how long the
    /// caller must wait before sending it (zero inside the burst).
    fn reserve(&self, now: Instant) -> Duration {
        let mut tat = self.tat.lock().unwrap_or_else(PoisonError::into_inner);
        let next = tat.map_or(now, |t| t.max(now)) + self.per_request;
        *tat = Some(next);
        next.saturating_duration_since(now)
            .saturating_sub(self.window)
    }
}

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
    pacer: Option<Arc<Pacer>>,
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
            pacer: None,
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

    /// Paces every source `GET` with `limit` (`None` = unpaced).
    #[must_use]
    pub fn with_rate_limit(mut self, limit: Option<SourceRateLimit>) -> Self {
        self.pacer = limit.map(|l| Arc::new(Pacer::new(l)));
        self
    }

    /// Waits for this request's slot when a rate limit is set.
    async fn pace(&self) {
        if let Some(p) = self.pacer.as_ref() {
            let wait = p.reserve(Instant::now());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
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

    pub(crate) async fn aggregated_root(
        &self,
        path: &str,
    ) -> Result<rk_client_remote::ConditionalResponse, MirrorError> {
        validate_discovery_path(path)?;
        self.guard_get(ReadOnlyOp::Discovery)?;
        self.pace().await;
        self.client
            .get_aggregated_discovery(&self.ctx, path, None)
            .await
            .map_err(|e| MirrorError::source_api(&format!("GET {path}"), e))
    }

    /// Issues a strict `GET` against a Kubernetes discovery endpoint
    /// (`/api`, `/api/<v>`, `/apis`, or `/apis/<group>/<version>`).
    pub async fn get_discovery_json(&self, path: &str) -> Result<Value, MirrorError> {
        validate_discovery_path(path)?;
        self.guard_get(ReadOnlyOp::Discovery)?;
        self.pace().await;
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
        self.pace().await;
        let raw = self
            .client
            .get(&self.ctx, target, &GetOptions::default())
            .await
            .map_err(|e| MirrorError::source_api(&format!("GET {target:?}"), e))?;
        serde_json::from_slice(raw.body.as_slice())
            .map_err(|e| MirrorError::codec(format!("decode object JSON {target:?}: {e}")))
    }

    /// Issues a strict `GET` for a single object, returning `Ok(None)` on
    /// `404 NotFound` (used for orphan-prune rechecks and cluster identity).
    pub async fn get_json_optional(
        &self,
        target: &ObjectRef,
    ) -> Result<Option<Value>, MirrorError> {
        match self.get_json(target).await {
            Ok(v) => Ok(Some(v)),
            Err(err)
                if err
                    .client_error()
                    .is_some_and(rk_client_api::ClientError::is_not_found) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Issues a strict `GET` list page for `gvr` across all namespaces (or cluster scope).
    pub async fn list_page_json(
        &self,
        gvr: &GroupVersionResource,
        opts: &ListOptions,
    ) -> Result<ListPage, MirrorError> {
        self.guard_get(ReadOnlyOp::List)?;
        self.pace().await;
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
    /// memory (`max_objects`) and adaptive page halving on response-too-large
    /// errors (see [`crate::pager::Pager`]).
    pub async fn list_all_json(
        &self,
        gvr: &GroupVersionResource,
        page_limit: i64,
        max_objects: usize,
    ) -> Result<ListedCollection, MirrorError> {
        let pager = Pager::new(ListEndpoint::Source(self), gvr, page_limit, max_objects);
        let (resource_version, items) = Box::pin(pager.collect_all()).await?;
        Ok(ListedCollection {
            resource_version,
            items,
        })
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
        self.pace().await;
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
    fn pacer_allows_the_burst_then_spaces_requests() {
        use std::time::{Duration, Instant};

        use super::{Pacer, SourceRateLimit};
        let pacer = Pacer::new(SourceRateLimit::new(2.0, 3).expect("valid"));
        let now = Instant::now();
        let waits: Vec<Duration> = (0..5).map(|_| pacer.reserve(now)).collect();
        assert_eq!(
            waits,
            [
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::from_millis(500),
                Duration::from_millis(1000),
            ]
        );
        // Once the backlog has drained, the next request goes out at once.
        let later = now + Duration::from_millis(3500);
        assert_eq!(pacer.reserve(later), Duration::ZERO);
    }

    /// F-054: the slowest accepted rate (`MIN_SOURCE_QPS`) at the largest
    /// burst builds a pacer whose interval and window stay in range, and a
    /// limit that bypassed `SourceRateLimit::new` (public fields) is clamped
    /// instead of panicking `Duration::from_secs_f64`.
    #[test]
    fn pacer_never_panics_at_or_below_the_qps_floor() {
        use std::time::{Duration, Instant};

        use super::{MAX_SOURCE_RATE, MIN_SOURCE_QPS, Pacer, SourceRateLimit};
        let slowest = SourceRateLimit::new(MIN_SOURCE_QPS, MAX_SOURCE_RATE).expect("floor ok");
        let pacer = Pacer::new(slowest);
        assert_eq!(pacer.per_request, Duration::from_secs(1000));
        let now = Instant::now();
        assert_eq!(pacer.reserve(now), Duration::ZERO, "inside the burst");
        for qps in [1e-20, 5e-324, 0.0, -1.0, f64::NAN, f64::INFINITY] {
            let bypass = SourceRateLimit { qps, burst: 1 };
            assert!(SourceRateLimit::new(qps, 1).is_err(), "{qps} refused");
            let pacer = Pacer::new(bypass);
            assert!(pacer.per_request <= Duration::from_secs(1000), "{qps}");
            assert_eq!(pacer.reserve(now), Duration::ZERO, "{qps}: burst of 1");
        }
    }

    #[test]
    fn rate_limit_rejects_invalid_values() {
        use super::SourceRateLimit;
        for (qps, burst) in [
            (0.0, 1),
            (-1.0, 1),
            (f64::NAN, 1),
            (f64::INFINITY, 1),
            (1.0, 0),
            (1e6, 1),
        ] {
            assert!(SourceRateLimit::new(qps, burst).is_err(), "{qps} {burst}");
        }
        assert!(SourceRateLimit::new(5.0, 10).is_ok());
    }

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
