//! Keeps a [`ResourceRegistry`] that has an authoritative discovery source
//! ([`ResourceRegistry::set_discovery_source`]) current while the manager
//! runs (upstream `GarbageCollector.Sync`, which re-reads discovery every
//! 30 s and resyncs its monitors):
//!
//! * once at start-up, retried with backoff until it succeeds;
//! * on every `CustomResourceDefinition` event (creation, establishment, a
//!   version served or withdrawn, deletion) — the watch is opened BEFORE
//!   discovery is read, so no change between the two is lost;
//! * every [`RESYNC`] as a fallback (no CRD watch, or a missed event).
//!
//! New kinds are registered through [`ResourceRegistry::register`], which
//! raises the collector's gate and attaches a monitor synchronously. The
//! Namespace controller additionally refreshes before each deletion pass.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rk_client_api::{
    ClientWatchEvent, CollectionRef, ContentFormat, GroupVersionResource, NamespaceScope,
    RequestContext, RkClient, WatchOptions, WatchStream,
};
use rk_informer::ShutdownSignal;
use rk_wire::protobuf::{WireVal, next_field, parse_unknown};
use serde_json::Value;

use crate::gc::GcState;
use crate::registry::{
    ConditionalDiscoverySource, DiscoveryPoll, ResourceInfo, ResourceRegistry, ScaleLookup,
};

/// KEP-3352 Aggregated Discovery v2 `Accept` header preferring Protobuf,
/// falling back to Aggregated Discovery v2 JSON and legacy discovery JSON.
pub const AGGREGATED_DISCOVERY_ACCEPT: &str = "application/vnd.kubernetes.protobuf;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList;q=0.9,application/json;q=0.5";

/// Fallback period (upstream `garbagecollector` discovery sync period).
pub const RESYNC: Duration = Duration::from_secs(30);
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Result of a conditional discovery HTTP `GET` (`If-None-Match`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionalPayload {
    /// Server answered `304 Not Modified` (zero body bytes transferred).
    NotModified {
        /// Echoed or updated `ETag` validator, if present.
        etag: Option<String>,
    },
    /// Server answered `2xx` with a fresh representation.
    Modified {
        /// Negotiated wire format (`Protobuf` or `Json`).
        format: ContentFormat,
        /// Raw response body bytes.
        body: Vec<u8>,
        /// Strong or weak `ETag` validator, if present.
        etag: Option<String>,
    },
}

/// Future returned by a [`ConditionalFetcher`] for one conditional GET.
pub type ConditionalFetchFuture =
    Pin<Box<dyn Future<Output = Result<ConditionalPayload, String>> + Send>>;

/// Transport-agnostic conditional GET hook `(api_path, accept_override, if_none_match)`
/// so `rk-controller-manager` stays free of HTTP/TLS dependencies while remote
/// embedders wire `RemoteClient::get_path_conditional` directly.
pub type ConditionalFetcher =
    Arc<dyn Fn(&str, Option<&'static str>, Option<&str>) -> ConditionalFetchFuture + Send + Sync>;

/// Diagnostic counters for [`CachedDiscoveryClient`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DiscoveryCacheStats {
    /// Total conditional HTTP requests issued.
    pub requests: u64,
    /// Total `304 Not Modified` responses received (0 body bytes).
    pub not_modified_hits: u64,
    /// Total `2xx` modified responses received.
    pub modified_fetches: u64,
    /// Total response body bytes received across all fetches.
    pub body_bytes_received: u64,
    /// Total Aggregated Discovery v2 (`APIGroupDiscoveryList`) root parses.
    pub aggregated_hits: u64,
    /// Total legacy discovery (`/api/<v>`, `/apis/<g>/<v>`) fallback passes.
    pub legacy_fallbacks: u64,
}

#[derive(Default)]
struct AtomicDiscoveryStats {
    requests: AtomicU64,
    not_modified_hits: AtomicU64,
    modified_fetches: AtomicU64,
    body_bytes_received: AtomicU64,
    aggregated_hits: AtomicU64,
    legacy_fallbacks: AtomicU64,
}

#[derive(Default)]
struct RootCache {
    etag: Option<String>,
    resources: Vec<ResourceInfo>,
    scale_gvrs: BTreeSet<GroupVersionResource>,
    has_snapshot: bool,
    legacy_gv: BTreeMap<String, LegacyGvCache>,
}

#[derive(Default)]
struct LegacyGvCache {
    etag: Option<String>,
    resources: Vec<ResourceInfo>,
    scale_gvrs: BTreeSet<GroupVersionResource>,
}

#[derive(Default)]
struct CachedDiscoveryState {
    api: RootCache,
    apis: RootCache,
    /// Set whenever a root cache updates before a full poll finishes so a
    /// subsequent all-304 poll still publishes the updated inventory.
    dirty: bool,
}

/// Stateful Aggregated Discovery v2 + ETag (`304 Not Modified`) discovery
/// client with transparent fallback to legacy per-GV discovery for older
/// Kubernetes (< 1.27) apiservers.
///
/// In steady state each [`Self::poll`] issues only 2 conditional `GET`s
/// (`/api` and `/apis` with `If-None-Match`), receiving two `304 Not Modified`
/// responses with **0 body bytes** and returning [`DiscoveryPoll::NotModified`].
pub struct CachedDiscoveryClient {
    fetcher: ConditionalFetcher,
    state: tokio::sync::Mutex<CachedDiscoveryState>,
    scale_gvrs: RwLock<Option<BTreeSet<GroupVersionResource>>>,
    stats: AtomicDiscoveryStats,
}

impl core::fmt::Debug for CachedDiscoveryClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CachedDiscoveryClient")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl CachedDiscoveryClient {
    /// Creates a new [`CachedDiscoveryClient`] backed by `fetcher`.
    #[must_use]
    pub fn new(fetcher: ConditionalFetcher) -> Self {
        Self {
            fetcher,
            state: tokio::sync::Mutex::new(CachedDiscoveryState::default()),
            scale_gvrs: RwLock::new(None),
            stats: AtomicDiscoveryStats::default(),
        }
    }

    /// Snapshot of cache hit, byte, and fallback counters.
    #[must_use]
    pub fn stats(&self) -> DiscoveryCacheStats {
        DiscoveryCacheStats {
            requests: self.stats.requests.load(Ordering::Relaxed),
            not_modified_hits: self.stats.not_modified_hits.load(Ordering::Relaxed),
            modified_fetches: self.stats.modified_fetches.load(Ordering::Relaxed),
            body_bytes_received: self.stats.body_bytes_received.load(Ordering::Relaxed),
            aggregated_hits: self.stats.aggregated_hits.load(Ordering::Relaxed),
            legacy_fallbacks: self.stats.legacy_fallbacks.load(Ordering::Relaxed),
        }
    }

    /// Wraps this client as a [`ConditionalDiscoverySource`] suitable for
    /// [`ResourceRegistry::set_conditional_discovery_source`].
    #[must_use]
    pub fn into_discovery_source(self: Arc<Self>) -> ConditionalDiscoverySource {
        Arc::new(move || {
            let this = Arc::clone(&self);
            Box::pin(async move { this.poll().await })
        })
    }

    /// Returns a [`ScaleLookup`] backed by the `/scale` subresources advertised
    /// in the latest discovery snapshot.
    #[must_use]
    pub fn scale_lookup(self: &Arc<Self>) -> ScaleLookup {
        let weak = Arc::downgrade(self);
        Arc::new(move |gvr: &GroupVersionResource| {
            let this = weak.upgrade()?;
            let guard = this
                .scale_gvrs
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|set| set.contains(gvr))
        })
    }

    /// Polls `/api` and `/apis` conditionally using Aggregated Discovery v2
    /// (falling back to legacy per-GV discovery if needed).
    pub async fn poll(&self) -> Result<DiscoveryPoll, String> {
        let mut st = self.state.lock().await;
        let api_changed = self.poll_root("/api", &mut st.api).await?;
        if api_changed {
            st.dirty = true;
        }
        let apis_changed = self.poll_root("/apis", &mut st.apis).await?;
        if apis_changed {
            st.dirty = true;
        }
        if !st.dirty {
            return Ok(DiscoveryPoll::NotModified);
        }
        st.dirty = false;

        let mut combined = Vec::with_capacity(
            st.api
                .resources
                .len()
                .saturating_add(st.apis.resources.len()),
        );
        combined.extend(st.api.resources.iter().cloned());
        combined.extend(st.apis.resources.iter().cloned());

        let mut scales = BTreeSet::new();
        scales.extend(st.api.scale_gvrs.iter().cloned());
        scales.extend(st.apis.scale_gvrs.iter().cloned());
        *self
            .scale_gvrs
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(scales);

        Ok(DiscoveryPoll::Modified(combined))
    }

    async fn fetch_recorded(
        &self,
        path: &str,
        accept: Option<&'static str>,
        inm: Option<&str>,
    ) -> Result<ConditionalPayload, String> {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let res = (self.fetcher)(path, accept, inm).await?;
        match &res {
            ConditionalPayload::NotModified { .. } => {
                self.stats.not_modified_hits.fetch_add(1, Ordering::Relaxed);
            }
            ConditionalPayload::Modified { body, .. } => {
                self.stats.modified_fetches.fetch_add(1, Ordering::Relaxed);
                let len = u64::try_from(body.len()).unwrap_or(u64::MAX);
                self.stats
                    .body_bytes_received
                    .fetch_add(len, Ordering::Relaxed);
            }
        }
        Ok(res)
    }

    async fn poll_root(&self, root_path: &str, cache: &mut RootCache) -> Result<bool, String> {
        let inm = cache
            .has_snapshot
            .then_some(cache.etag.as_deref())
            .flatten();
        let payload = self
            .fetch_recorded(root_path, Some(AGGREGATED_DISCOVERY_ACCEPT), inm)
            .await?;
        match payload {
            ConditionalPayload::NotModified { etag } => {
                if !cache.has_snapshot {
                    return Err(format!(
                        "{root_path}: server returned 304 Not Modified without cached snapshot"
                    ));
                }
                if let Some(tag) = etag {
                    cache.etag = Some(tag);
                }
                Ok(false)
            }
            ConditionalPayload::Modified { format, body, etag } => {
                let maybe_agg = match format {
                    ContentFormat::Protobuf => decode_aggregated_protobuf(&body)?,
                    ContentFormat::Json => decode_aggregated_json(&body)?,
                    ContentFormat::Cbor => {
                        return Err(format!(
                            "{root_path}: unsupported CBOR discovery representation"
                        ));
                    }
                };
                if let Some(parsed) = maybe_agg {
                    self.stats.aggregated_hits.fetch_add(1, Ordering::Relaxed);
                    cache.etag = etag;
                    cache.resources = parsed.resources;
                    cache.scale_gvrs = parsed.scale_gvrs;
                    cache.has_snapshot = true;
                    cache.legacy_gv.clear();
                    return Ok(true);
                }
                if format != ContentFormat::Json {
                    return Err(format!(
                        "{root_path}: unexpected non-aggregated non-JSON discovery response"
                    ));
                }
                self.poll_legacy_root(root_path, &body, etag, cache).await
            }
        }
    }

    async fn poll_legacy_root(
        &self,
        root_path: &str,
        root_body: &[u8],
        root_etag: Option<String>,
        cache: &mut RootCache,
    ) -> Result<bool, String> {
        self.stats.legacy_fallbacks.fetch_add(1, Ordering::Relaxed);
        let gvs = parse_legacy_root_gvs(root_path, root_body)?;
        let mut active_paths = BTreeSet::new();
        let mut resources = Vec::new();
        let mut scale_gvrs = BTreeSet::new();

        for (group, version) in gvs {
            let gv_path = if group.is_empty() {
                format!("/api/{version}")
            } else {
                format!("/apis/{group}/{version}")
            };
            active_paths.insert(gv_path.clone());
            let prev_etag = cache
                .legacy_gv
                .get(&gv_path)
                .and_then(|e| e.etag.as_deref())
                .map(str::to_owned);
            let gv_payload = self
                .fetch_recorded(&gv_path, Some("application/json"), prev_etag.as_deref())
                .await?;
            match gv_payload {
                ConditionalPayload::NotModified { etag } => {
                    let entry = cache.legacy_gv.get_mut(&gv_path).ok_or_else(|| {
                        format!("{gv_path}: 304 Not Modified without cached GV entry")
                    })?;
                    if let Some(tag) = etag {
                        entry.etag = Some(tag);
                    }
                    resources.extend(entry.resources.iter().cloned());
                    scale_gvrs.extend(entry.scale_gvrs.iter().cloned());
                }
                ConditionalPayload::Modified { body, etag, .. } => {
                    let parsed = parse_legacy_resource_list(&group, &version, &body)?;
                    resources.extend(parsed.resources.iter().cloned());
                    scale_gvrs.extend(parsed.scale_gvrs.iter().cloned());
                    cache.legacy_gv.insert(
                        gv_path,
                        LegacyGvCache {
                            etag,
                            resources: parsed.resources,
                            scale_gvrs: parsed.scale_gvrs,
                        },
                    );
                }
            }
        }

        cache.legacy_gv.retain(|p, _| active_paths.contains(p));
        let changed =
            !cache.has_snapshot || cache.resources != resources || cache.scale_gvrs != scale_gvrs;
        cache.etag = root_etag;
        cache.resources = resources;
        cache.scale_gvrs = scale_gvrs;
        cache.has_snapshot = true;
        Ok(changed)
    }
}

struct ParsedRoot {
    resources: Vec<ResourceInfo>,
    scale_gvrs: BTreeSet<GroupVersionResource>,
}

fn is_deletable_verbs(verbs: &[String]) -> bool {
    let has = |needle: &str| verbs.iter().any(|v| v == needle);
    has("delete") && has("list") && has("watch")
}

fn decode_utf8(bytes: &[u8]) -> Result<&str, String> {
    core::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in discovery protobuf: {e}"))
}

fn parse_pb_object_meta_name(bytes: &[u8]) -> Result<String, String> {
    let mut name = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if tag == 1 {
            if let WireVal::Bytes(b) = val {
                decode_utf8(b)?.clone_into(&mut name);
            }
        }
    }
    Ok(name)
}

fn parse_pb_gvk_kind(bytes: &[u8]) -> Result<String, String> {
    let mut kind = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if tag == 3 {
            if let WireVal::Bytes(b) = val {
                decode_utf8(b)?.clone_into(&mut kind);
            }
        }
    }
    Ok(kind)
}

fn parse_pb_subresource_name(bytes: &[u8]) -> Result<String, String> {
    let mut sub = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if tag == 1 {
            if let WireVal::Bytes(b) = val {
                decode_utf8(b)?.clone_into(&mut sub);
            }
        }
    }
    Ok(sub)
}

fn parse_pb_resource(
    bytes: &[u8],
    group: &str,
    version: &str,
    out: &mut ParsedRoot,
) -> Result<(), String> {
    let mut resource = String::new();
    let mut kind = String::new();
    let mut namespaced = false;
    let mut verbs = Vec::new();
    let mut has_scale = false;
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if let WireVal::Bytes(b) = val {
            match tag {
                1 => decode_utf8(b)?.clone_into(&mut resource),
                2 => kind = parse_pb_gvk_kind(b)?,
                3 => namespaced = decode_utf8(b)? == "Namespaced",
                5 => verbs.push(decode_utf8(b)?.to_owned()),
                8 if parse_pb_subresource_name(b)? == "scale" => has_scale = true,
                _ => {}
            }
        }
    }
    if !resource.is_empty() && !resource.contains('/') {
        if has_scale {
            out.scale_gvrs
                .insert(GroupVersionResource::new(group, version, &resource));
        }
        if is_deletable_verbs(&verbs) {
            out.resources.push(ResourceInfo::new(
                group, version, &resource, &kind, namespaced,
            ));
        }
    }
    Ok(())
}

fn parse_pb_version(bytes: &[u8], group: &str, out: &mut ParsedRoot) -> Result<(), String> {
    let mut version = String::new();
    let mut freshness = String::new();
    let mut raw_resources: Vec<&[u8]> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if let WireVal::Bytes(b) = val {
            match tag {
                1 => decode_utf8(b)?.clone_into(&mut version),
                2 => raw_resources.push(b),
                3 => decode_utf8(b)?.clone_into(&mut freshness),
                _ => {}
            }
        }
    }
    if freshness == "Stale" {
        return Err(format!(
            "aggregated discovery reported Stale freshness for {group}/{version}"
        ));
    }
    for raw in raw_resources {
        parse_pb_resource(raw, group, &version, out)?;
    }
    Ok(())
}

fn parse_pb_group(bytes: &[u8], out: &mut ParsedRoot) -> Result<(), String> {
    let mut group = String::new();
    let mut raw_versions: Vec<&[u8]> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let (tag, val) = next_field(bytes, &mut i).map_err(str::to_owned)?;
        if let WireVal::Bytes(b) = val {
            match tag {
                1 => group = parse_pb_object_meta_name(b)?,
                2 => raw_versions.push(b),
                _ => {}
            }
        }
    }
    for raw in raw_versions {
        parse_pb_version(raw, &group, out)?;
    }
    Ok(())
}

fn decode_aggregated_protobuf(body: &[u8]) -> Result<Option<ParsedRoot>, String> {
    let unknown = parse_unknown(body)
        .map_err(|e| format!("failed to parse aggregated discovery protobuf envelope: {e}"))?;
    if unknown.api_version != "apidiscovery.k8s.io/v2" || unknown.kind != "APIGroupDiscoveryList" {
        return Ok(None);
    }
    let mut out = ParsedRoot {
        resources: Vec::new(),
        scale_gvrs: BTreeSet::new(),
    };
    let mut i = 0;
    while i < unknown.raw.len() {
        let (tag, val) = next_field(unknown.raw, &mut i).map_err(str::to_owned)?;
        if tag == 2 {
            if let WireVal::Bytes(b) = val {
                parse_pb_group(b, &mut out)?;
            }
        }
    }
    Ok(Some(out))
}

fn decode_aggregated_json(body: &[u8]) -> Result<Option<ParsedRoot>, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("failed to parse discovery JSON: {e}"))?;
    let api_version = val.get("apiVersion").and_then(Value::as_str).unwrap_or("");
    let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
    if api_version != "apidiscovery.k8s.io/v2" || kind != "APIGroupDiscoveryList" {
        return Ok(None);
    }
    let mut out = ParsedRoot {
        resources: Vec::new(),
        scale_gvrs: BTreeSet::new(),
    };
    let items = val
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for item in items {
        let group = item
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let versions = item
            .get("versions")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        for ver in versions {
            let version = ver.get("version").and_then(Value::as_str).unwrap_or("");
            if ver.get("freshness").and_then(Value::as_str) == Some("Stale") {
                return Err(format!(
                    "aggregated discovery reported Stale freshness for {group}/{version}"
                ));
            }
            let resources = ver
                .get("resources")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            for res in resources {
                parse_json_agg_resource(res, group, version, &mut out);
            }
        }
    }
    Ok(Some(out))
}

fn parse_json_agg_resource(res: &Value, group: &str, version: &str, out: &mut ParsedRoot) {
    let resource = res.get("resource").and_then(Value::as_str).unwrap_or("");
    if resource.is_empty() || resource.contains('/') {
        return;
    }
    let kind = res
        .get("responseKind")
        .and_then(|k| k.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let namespaced = res.get("scope").and_then(Value::as_str) == Some("Namespaced");
    let has_scale = res
        .get("subresources")
        .and_then(Value::as_array)
        .is_some_and(|subs| {
            subs.iter()
                .any(|s| s.get("subresource").and_then(Value::as_str) == Some("scale"))
        });
    if has_scale {
        out.scale_gvrs
            .insert(GroupVersionResource::new(group, version, resource));
    }
    let verbs: Vec<String> = res
        .get("verbs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if is_deletable_verbs(&verbs) {
        out.resources.push(ResourceInfo::new(
            group, version, resource, kind, namespaced,
        ));
    }
}

fn parse_legacy_root_gvs(root_path: &str, body: &[u8]) -> Result<Vec<(String, String)>, String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("{root_path}: invalid legacy discovery JSON: {e}"))?;
    let mut out = Vec::new();
    if root_path == "/api" {
        if let Some(versions) = val.get("versions").and_then(Value::as_array) {
            for v in versions {
                if let Some(ver) = v.as_str() {
                    if !ver.is_empty() {
                        out.push((String::new(), ver.to_owned()));
                    }
                }
            }
        }
        return Ok(out);
    }
    if let Some(groups) = val.get("groups").and_then(Value::as_array) {
        for g in groups {
            let group = g.get("name").and_then(Value::as_str).unwrap_or("");
            if let Some(versions) = g.get("versions").and_then(Value::as_array) {
                for v in versions {
                    if let Some(ver) = v.get("version").and_then(Value::as_str) {
                        if !ver.is_empty() {
                            out.push((group.to_owned(), ver.to_owned()));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_legacy_resource_list(
    group: &str,
    version: &str,
    body: &[u8],
) -> Result<ParsedRoot, String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("invalid legacy APIResourceList JSON for {group}/{version}: {e}"))?;
    let mut out = ParsedRoot {
        resources: Vec::new(),
        scale_gvrs: BTreeSet::new(),
    };
    let resources = val
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for res in resources {
        let name = res.get("name").and_then(Value::as_str).unwrap_or("");
        if let Some(base) = name.strip_suffix("/scale") {
            if !base.contains('/') {
                out.scale_gvrs
                    .insert(GroupVersionResource::new(group, version, base));
            }
            continue;
        }
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let kind = res.get("kind").and_then(Value::as_str).unwrap_or("");
        let namespaced = res
            .get("namespaced")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let verbs: Vec<String> = res
            .get("verbs")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if is_deletable_verbs(&verbs) {
            out.resources
                .push(ResourceInfo::new(group, version, name, kind, namespaced));
        }
    }
    Ok(out)
}

/// Holds the garbage collector's initial-sync gate raised until discovery has
/// succeeded (and re-raises it while discovery is failing), always lowering on
/// drop so shutdown never leaves the collector gated.
struct DiscoveryGate {
    gc_state: Option<GcState>,
    synced: bool,
}

impl DiscoveryGate {
    fn mark_synced(&mut self) {
        if !self.synced {
            self.synced = true;
            if let Some(state) = &self.gc_state {
                state.monitor_synced();
            }
        }
    }

    fn mark_unsynced(&mut self) {
        if self.synced {
            self.synced = false;
            if let Some(state) = &self.gc_state {
                state.monitor_started();
            }
        }
    }
}

impl Drop for DiscoveryGate {
    fn drop(&mut self) {
        self.mark_synced();
    }
}

/// Runs until `shutdown`; returns at once when `registry` has no source.
///
/// When `gc_state` is `Some`, the caller MUST have already called
/// `gc_state.monitor_started()` synchronously before starting any controller;
/// this task lowers that gate only after the first successful discovery
/// refresh (after every discovered kind's own monitor gate has been raised by
/// [`ResourceRegistry::register`]) and re-raises it whenever discovery fails.
pub(crate) async fn run<C>(
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    gc_state: Option<GcState>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut gate = DiscoveryGate {
        gc_state,
        synced: false,
    };
    if !registry.has_discovery_source() {
        return;
    }
    let crds = CollectionRef::new(
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions"),
        NamespaceScope::Cluster,
    );
    let mut backoff = INITIAL_BACKOFF;
    loop {
        // Watch first, read second: a CRD change after the read below is
        // delivered by this watch. Request watch bookmarks to keep RV current.
        let opts = WatchOptions::new();
        let opened = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            w = client.watch(&request, &crds, &opts) => w,
        };
        let mut stream = opened.ok();
        loop {
            let refreshed = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                r = registry.refresh() => r,
            };
            // Unknown surface: retry soon (the registry reports the failure
            // meanwhile, which holds namespace finalization; the discovery
            // gate holds GC until a clean refresh registers every served kind).
            let wait = if refreshed.is_ok() {
                gate.mark_synced();
                backoff = INITIAL_BACKOFF;
                RESYNC
            } else {
                gate.mark_unsynced();
                let w = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                w
            };
            let timer = tokio::time::sleep(wait);
            tokio::pin!(timer);
            // Wait for a CRD change, the timer, or the end of the watch.
            let reopen = loop {
                let Some(s) = stream.as_mut() else {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return,
                        () = &mut timer => break true,
                    }
                };
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    () = &mut timer => break false,
                    ev = s.next_event() => match ev {
                        Some(Ok(ClientWatchEvent::Bookmark { .. })) => {}
                        Some(Ok(
                            ClientWatchEvent::Added(_)
                            | ClientWatchEvent::Modified(_)
                            | ClientWatchEvent::Deleted(_),
                        )) => break false,
                        // In-band error, stream error or clean end.
                        Some(Ok(ClientWatchEvent::Error(_)) | Err(_)) | None => break true,
                    },
                }
            };
            if reopen {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_gate_holds_gc_until_synced_and_releases_on_drop() {
        let state = GcState::default();
        assert!(state.monitors_synced());
        state.monitor_started();
        assert!(!state.monitors_synced());

        {
            let mut gate = DiscoveryGate {
                gc_state: Some(state.clone()),
                synced: false,
            };
            assert!(!state.monitors_synced());
            gate.mark_synced();
            assert!(state.monitors_synced());
            // Idempotent repeat.
            gate.mark_synced();
            assert!(state.monitors_synced());
            // Subsequent discovery failure re-raises gate.
            gate.mark_unsynced();
            assert!(!state.monitors_synced());
            // Dropping while unsynced lowers the gate so shutdown never hangs.
        }
        assert!(state.monitors_synced());
    }

    type TestResourceSpec<'a> = (&'a str, &'a str, bool, bool);
    type TestGroupSpec<'a> = (&'a str, &'a str, &'a [TestResourceSpec<'a>], &'a str);

    fn encode_test_agg_proto(groups: &[TestGroupSpec<'_>]) -> Vec<u8> {
        use rk_api_meta::{ListMeta, ObjectMeta};
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};

        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        put_key(&mut out, 1, WT_LEN);
        let tm = begin_nested(&mut out);
        put_bytes(&mut out, 1, b"apidiscovery.k8s.io/v2");
        put_bytes(&mut out, 2, b"APIGroupDiscoveryList");
        end_nested(&mut out, tm);

        put_key(&mut out, 2, WT_LEN);
        let raw = begin_nested(&mut out);
        put_key(&mut out, 1, WT_LEN);
        let lm = begin_nested(&mut out);
        drop(rk_wire::encode_protobuf_body(
            &ListMeta::default(),
            &mut out,
        ));
        end_nested(&mut out, lm);

        for &(group, version, resources, freshness) in groups {
            put_key(&mut out, 2, WT_LEN);
            let ga = begin_nested(&mut out);
            put_key(&mut out, 1, WT_LEN);
            let ma = begin_nested(&mut out);
            let om = ObjectMeta {
                name: group.to_owned(),
                ..ObjectMeta::default()
            };
            drop(rk_wire::encode_protobuf_body(&om, &mut out));
            end_nested(&mut out, ma);

            put_key(&mut out, 2, WT_LEN);
            let va = begin_nested(&mut out);
            put_bytes(&mut out, 1, version.as_bytes());
            for &(res, kind, namespaced, has_scale) in resources {
                put_key(&mut out, 2, WT_LEN);
                let ra = begin_nested(&mut out);
                put_bytes(&mut out, 1, res.as_bytes());
                put_key(&mut out, 2, WT_LEN);
                let gvk = begin_nested(&mut out);
                put_bytes(&mut out, 3, kind.as_bytes());
                end_nested(&mut out, gvk);
                put_bytes(
                    &mut out,
                    3,
                    if namespaced {
                        b"Namespaced"
                    } else {
                        b"Cluster"
                    },
                );
                for verb in ["get", "list", "watch", "delete"] {
                    put_bytes(&mut out, 5, verb.as_bytes());
                }
                if has_scale {
                    put_key(&mut out, 8, WT_LEN);
                    let sa = begin_nested(&mut out);
                    put_bytes(&mut out, 1, b"scale");
                    end_nested(&mut out, sa);
                }
                end_nested(&mut out, ra);
            }
            put_bytes(&mut out, 3, freshness.as_bytes());
            end_nested(&mut out, va);
            end_nested(&mut out, ga);
        }

        end_nested(&mut out, raw);
        out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
        out
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cached_discovery_agg_proto_304_zero_bytes_and_crd_refresh() {
        use std::sync::Mutex;

        struct MockServer {
            api_etag: String,
            api_body: Vec<u8>,
            apis_etag: String,
            apis_body: Vec<u8>,
            fail_apis: bool,
        }

        let srv = Arc::new(Mutex::new(MockServer {
            api_etag: "\"api-1\"".to_owned(),
            api_body: encode_test_agg_proto(&[(
                "",
                "v1",
                &[
                    ("pods", "Pod", true, false),
                    ("nodes", "Node", false, false),
                ],
                "Current",
            )]),
            apis_etag: "\"apis-1\"".to_owned(),
            apis_body: encode_test_agg_proto(&[(
                "apps",
                "v1",
                &[("deployments", "Deployment", true, true)],
                "Current",
            )]),
            fail_apis: false,
        }));

        let srv_f = Arc::clone(&srv);
        let client = Arc::new(CachedDiscoveryClient::new(Arc::new(
            move |path, accept, inm| {
                assert_eq!(accept, Some(AGGREGATED_DISCOVERY_ACCEPT));
                let s = srv_f.lock().unwrap();
                let res = match path {
                    "/api" => {
                        if inm == Some(s.api_etag.as_str()) {
                            Ok(ConditionalPayload::NotModified {
                                etag: Some(s.api_etag.clone()),
                            })
                        } else {
                            Ok(ConditionalPayload::Modified {
                                format: ContentFormat::Protobuf,
                                body: s.api_body.clone(),
                                etag: Some(s.api_etag.clone()),
                            })
                        }
                    }
                    "/apis" => {
                        if s.fail_apis {
                            Err("503 apiservice unavailable".to_owned())
                        } else if inm == Some(s.apis_etag.as_str()) {
                            Ok(ConditionalPayload::NotModified {
                                etag: Some(s.apis_etag.clone()),
                            })
                        } else {
                            Ok(ConditionalPayload::Modified {
                                format: ContentFormat::Protobuf,
                                body: s.apis_body.clone(),
                                etag: Some(s.apis_etag.clone()),
                            })
                        }
                    }
                    other => Err(format!("unexpected path {other}")),
                };
                Box::pin(async move { res })
            },
        )));

        let reg = ResourceRegistry::empty();
        reg.set_scale_lookup(client.scale_lookup());
        reg.set_conditional_discovery_source(Arc::clone(&client).into_discovery_source());

        // 1. First poll fetches /api + /apis in 2 requests.
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("v1", "Pod").is_some());
        assert!(reg.lookup_kind("apps/v1", "Deployment").is_some());
        assert_eq!(
            reg.implements_scale(&GroupVersionResource::new("apps", "v1", "deployments")),
            Some(true)
        );
        assert_eq!(
            reg.implements_scale(&GroupVersionResource::core_v1("pods")),
            Some(false)
        );
        let st1 = client.stats();
        assert_eq!(st1.requests, 2);
        assert_eq!(st1.modified_fetches, 2);
        assert_eq!(st1.not_modified_hits, 0);
        assert_eq!(st1.aggregated_hits, 2);
        assert!(st1.body_bytes_received > 0);
        let gen1 = reg.generation();

        // 2. Repeated poll gets two 304 Not Modified responses with ZERO body bytes!
        reg.refresh().await.unwrap();
        let st2 = client.stats();
        assert_eq!(st2.requests, 4);
        assert_eq!(st2.not_modified_hits, 2);
        assert_eq!(
            st2.body_bytes_received, st1.body_bytes_received,
            "304 poll must transfer 0 body bytes"
        );
        assert_eq!(reg.generation(), gen1);

        // 3. CRD added -> /apis ETag changes while /api stays 304 Not Modified!
        {
            let mut s = srv.lock().unwrap();
            s.apis_etag = "\"apis-2\"".to_owned();
            s.apis_body = encode_test_agg_proto(&[
                (
                    "apps",
                    "v1",
                    &[("deployments", "Deployment", true, true)],
                    "Current",
                ),
                (
                    "example.com",
                    "v1",
                    &[("widgets", "Widget", true, true)],
                    "Current",
                ),
            ]);
        }
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_some());
        assert_eq!(
            reg.implements_scale(&GroupVersionResource::new("example.com", "v1", "widgets")),
            Some(true)
        );
        let st3 = client.stats();
        assert_eq!(st3.not_modified_hits, 3, "/api hit 304 during CRD refresh");
        assert_eq!(st3.modified_fetches, 3, "only /apis fetched new body");
        assert!(reg.generation() > gen1);

        // 4. Partial error recovery: /api changes while /apis errors; next all-304
        //    poll still publishes the /api update via the dirty bit!
        {
            let mut s = srv.lock().unwrap();
            s.api_etag = "\"api-2\"".to_owned();
            s.api_body = encode_test_agg_proto(&[(
                "",
                "v1",
                &[
                    ("pods", "Pod", true, false),
                    ("configmaps", "ConfigMap", true, false),
                ],
                "Current",
            )]);
            s.fail_apis = true;
        }
        assert!(reg.refresh().await.is_err());
        {
            srv.lock().unwrap().fail_apis = false;
        }
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("v1", "ConfigMap").is_some());
        assert!(reg.lookup_kind("v1", "Node").is_none());
    }

    #[tokio::test]
    async fn cached_discovery_json_stale_and_legacy_fallback_with_etags() {
        // 1. Aggregated JSON with Stale freshness returns an error.
        let stale_body = br#"{"apiVersion":"apidiscovery.k8s.io/v2","kind":"APIGroupDiscoveryList","items":[{"metadata":{"name":"metrics.k8s.io"},"versions":[{"version":"v1beta1","freshness":"Stale","resources":[]}]}]}"#;
        assert!(decode_aggregated_json(stale_body).is_err());

        // 2. Legacy server returning APIVersions + APIGroupList falls back cleanly
        //    and caches per-GV ETags across repeated polls.
        let client = Arc::new(CachedDiscoveryClient::new(Arc::new(
            move |path, _accept, inm| {
                let (etag, body) = match path {
                    "/api" => ("\"l-api\"", r#"{"kind":"APIVersions","versions":["v1"]}"#),
                    "/api/v1" => (
                        "\"l-v1\"",
                        r#"{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list","watch","delete"]}]}"#,
                    ),
                    "/apis" => (
                        "\"l-apis\"",
                        r#"{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}]}]}"#,
                    ),
                    "/apis/apps/v1" => (
                        "\"l-apps\"",
                        r#"{"kind":"APIResourceList","groupVersion":"apps/v1","resources":[{"name":"deployments","namespaced":true,"kind":"Deployment","verbs":["get","list","watch","delete"]},{"name":"deployments/scale","namespaced":true,"kind":"Scale","verbs":["get","update"]}]}"#,
                    ),
                    other => {
                        let msg = format!("unexpected path {other}");
                        return Box::pin(async move { Err(msg) });
                    }
                };
                let res = if inm == Some(etag) {
                    Ok(ConditionalPayload::NotModified {
                        etag: Some(etag.to_owned()),
                    })
                } else {
                    Ok(ConditionalPayload::Modified {
                        format: ContentFormat::Json,
                        body: body.as_bytes().to_vec(),
                        etag: Some(etag.to_owned()),
                    })
                };
                Box::pin(async move { res })
            },
        )));

        let reg = ResourceRegistry::empty();
        reg.set_scale_lookup(client.scale_lookup());
        reg.set_conditional_discovery_source(Arc::clone(&client).into_discovery_source());
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("v1", "Pod").is_some());
        assert!(reg.lookup_kind("apps/v1", "Deployment").is_some());
        assert_eq!(
            reg.implements_scale(&GroupVersionResource::new("apps", "v1", "deployments")),
            Some(true)
        );
        let st1 = client.stats();
        assert_eq!(st1.legacy_fallbacks, 2);
        assert_eq!(st1.requests, 4);

        // Second poll hits 304 on /api and /apis -> only 2 requests, 0 body bytes!
        reg.refresh().await.unwrap();
        let st2 = client.stats();
        assert_eq!(st2.requests, 6);
        assert_eq!(st2.not_modified_hits, 2);
        assert_eq!(st2.body_bytes_received, st1.body_bytes_received);
    }
}
