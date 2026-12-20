//! Opt-in `apiextensions.k8s.io/v1` CustomResourceDefinitions
//! ([`ApiPipeline::with_crds`]) and the dynamic custom resources they
//! declare.
//!
//! * `customresourcedefinitions` (+ `/status`) are an ordinary typed kind
//!   ([`crate::kind::types::CustomResourceDefinition`], strategy and
//!   validation from [`rk_crd`]): CRUD, watch, list, JSON / merge /
//!   strategic patch and server-side apply come from the generic pipeline.
//! * After every CRD write the pipeline reconciles synchronously (before the
//!   response is returned): the naming controller (`NamesAccepted`,
//!   `status.acceptedNames`, built-in names reserved), the establishing
//!   controller (`Established`; never for — and revoked from — a CRD whose
//!   served names are reserved by a built-in resource), the compiled
//!   [`rk_crd::TypeRegistry`] snapshot (one atomic swap), the served-API
//!   catalog (discovery + OpenAPI merged per resource into built-in
//!   group-versions, ETags rotate) and the finalization controller
//!   (`customresourcecleanup.apiextensions.k8s.io`: `Terminating`, every
//!   custom resource deleted while honouring their finalizers, then the
//!   finalizer removed so the CRD goes away and is unregistered).
//! * The pipeline **follows persisted CRD changes** made by anyone sharing
//!   the store (another `ApiPipeline`, a restore): a store watch cursor on
//!   the CRD prefix is polled (non-blocking) before every custom resource,
//!   discovery and OpenAPI request, and any event — or a failed or pending
//!   reconcile ([`CrdState::needs_reconcile`]) — re-runs the controllers.
//!   Until the first load succeeds, custom resource / discovery / OpenAPI
//!   requests are answered `503` (and the load is retried on the next
//!   request); built-in resources are always served. A dry-run request
//!   (`?dryRun=All`, or a DELETE / deletecollection whose body
//!   `DeleteOptions` carries `dryRun`) never runs the (writing)
//!   controllers: it only loads the persisted CRDs into memory and leaves
//!   the state dirty for the next real request.
//! * Custom resources are served by [`rest`] from the registry snapshot:
//!   JSON objects stored at the storage version under the isolated
//!   [`rk_crd::CR_STORAGE_ROOT`] (`/registry/crds/<group>/<plural>/`),
//!   which no built-in prefix can share. Every write is fenced in its own
//!   store transaction on the CRD's storage key still being at exactly the
//!   `mod_revision` it was resolved from ([`rk_crd::CompiledCrd::mod_rev`],
//!   a compare-only [`rk_store_api::WriteOp::Check`]): deletion marking,
//!   a storage-version switch or a delete + recreate bumps that revision in
//!   the very commit of the CRD write, so a racing custom resource write
//!   never lands (it reloads the CRD: `405` for a create on a terminating
//!   CRD, re-encoding at the new storage version otherwise).
//! * [`ApiPipeline::load_crds`] (also run lazily before the first request)
//!   reloads persisted CRDs and resumes interrupted finalizations.

pub(crate) mod convert_ctx;
mod negotiate;
pub(crate) mod object;
pub(crate) mod rest;
pub(crate) mod watch;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use rk_api_apiextensions::CustomResourceDefinition;
use rk_client_api::Identity;
use rk_crd::status::{find_condition, is_condition_true, reconcile_names};
use rk_crd::{BuiltinNames, CompiledCrd, CompiledVersion, TypeRegistry, condition, set_condition};
use rk_store_api::{KvStore, WatchCursor};

use crate::catalog::{
    CRUD_VERBS, ResourceInfo, VersionInfo, builtin_resource, group_priority, storage_version_hash,
    sub,
};
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{ApiPipeline, UpdateMode, WriteOpts};
use crate::registry;

/// The CRD machinery of one pipeline (`W`: the store's watch cursor).
pub(crate) struct CrdState<W> {
    /// The served-type snapshot.
    pub(crate) registry: rk_crd::CrdRegistry,
    /// Serializes reconciles.
    sync: tokio::sync::Mutex<()>,
    /// The first load succeeded.
    loaded: AtomicBool,
    /// Work requested (a CRD change observed, a failed or unfinished
    /// reconcile, a read-only load): bumped BEFORE the change notification
    /// is consumed, so dropping whoever consumed it never loses it.
    pending: AtomicU64,
    /// The `pending` generation the last successful reconcile covered: the
    /// state is dirty while `pending > clean` (a refresh never clears work
    /// requested after it started).
    clean: AtomicU64,
    /// The refresh running on a task this pipeline owns (single flight,
    /// [`ApiPipeline::crd_refresh`]).
    flight: Mutex<Option<Flight>>,
    /// Store watch on the CRD prefix (`None`: re-subscribe and reload).
    cursor: Mutex<Option<W>>,
    /// The last reconcile error (`None` after a success).
    last_error: Mutex<Option<String>>,
    /// The `(group, version)` → custom resource names merged into the
    /// catalog.
    installed: Mutex<BTreeMap<(String, String), BTreeSet<String>>>,
    /// Stored CRDs this server refused to compile, by name, at the
    /// `mod_revision` already reported (logged + Event, once per revision).
    refused: Mutex<BTreeMap<String, u64>>,
}

/// The version names of `crd`, in order.
fn version_names(crd: &CustomResourceDefinition) -> Vec<&str> {
    crd.spec
        .versions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|v| v.name.as_str())
        .collect()
}

/// A stored CRD [`ApiPipeline::publish_crds`] could not compile, so it is
/// not served.
pub(crate) struct Refusal {
    name: String,
    uid: String,
    mod_rev: u64,
    message: String,
}

/// `s` cut to at most `max` bytes on a character boundary, from the start
/// (`from_end`: the last bytes).
fn cut_utf8(s: &str, max: usize, from_end: bool) -> &str {
    if s.len() <= max {
        return s;
    }
    if from_end {
        let mut at = s.len() - max;
        while !s.is_char_boundary(at) {
            at += 1;
        }
        s.get(at..).unwrap_or_default()
    } else {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.get(..at).unwrap_or_default()
    }
}

/// A field path of at most [`MAX_FIELD`] bytes that keeps its final segment
/// (F-320 audit2 R6-7): the head, `...`, then the last `.x` / `[x]` step.
fn bounded_field(field: &str) -> String {
    const MAX_FIELD: usize = 256;
    const MAX_TAIL: usize = 96;
    if field.len() <= MAX_FIELD {
        return field.to_owned();
    }
    let tail_at = field.rfind(['.', '[']).unwrap_or(0);
    let tail = cut_utf8(field.get(tail_at..).unwrap_or_default(), MAX_TAIL, true);
    let head = cut_utf8(field, MAX_FIELD - 3 - tail.len(), false);
    format!("{head}...{tail}")
}

/// `name` as a report may carry it: at most 63 bytes, and only DNS-label
/// characters (anything else becomes `?`).
fn bounded_version_name(name: &str) -> String {
    let mut out: String = cut_utf8(name, 63, false)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if out.len() < name.len() {
        out.push_str("...");
    }
    out
}

/// `field` with the name of the version its `spec.versions[i]` prefix
/// points at inserted after the index (`spec.versions[1](v1beta1).schema..`):
/// an index alone does not say which version once they are reordered.
fn with_version_name(field: &str, versions: &[&str]) -> String {
    let named = field
        .strip_prefix("spec.versions[")
        .and_then(|rest| rest.split_once(']'))
        .and_then(|(i, rest)| Some((i, rest, versions.get(i.parse::<usize>().ok()?)?)));
    match named {
        Some((i, rest, name)) => {
            format!("spec.versions[{i}]({}){rest}", bounded_version_name(name))
        }
        None => field.to_owned(),
    }
}

/// The diagnostic a [`Refusal`] reports (F-320 audit2 R5-5, R6-7): each
/// error's field path (with the version's name beside its index, and its
/// final segment kept when cut) and fixed reason (`Invalid value`,
/// `Forbidden`, ...), at most [`MAX_REPORTED_ERRORS`], never a bad value or
/// detail text (those can quote schema literals or CEL source, and the Event
/// lands in `default`). `versions`: the CRD's version names, in order.
fn bounded_diagnostic(errs: &rk_api_meta::validation::ErrorList, versions: &[&str]) -> String {
    let mut out = String::new();
    for e in errs.iter().take(MAX_REPORTED_ERRORS) {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&with_version_name(&bounded_field(&e.field), versions));
        out.push_str(": ");
        out.push_str(e.type_.as_str());
        // A fixed schema-compiler category is safe to name; any other
        // detail is dropped.
        if let Some(kind) = SAFE_REASONS.iter().find(|k| {
            e.detail
                .strip_prefix(**k)
                .is_some_and(|r| r.starts_with(':'))
        }) {
            out.push_str(" (");
            out.push_str(kind);
            out.push(')');
        }
    }
    let more = errs.len().saturating_sub(MAX_REPORTED_ERRORS);
    if more > 0 {
        out.push_str("; and ");
        out.push_str(&more.to_string());
        out.push_str(" more");
    }
    out
}

/// The fixed `rk_schema::SchemaErrorKind` texts a compile error detail
/// starts with (`kind: message`); only these are reported.
const SAFE_REASONS: &[&str] = &[
    "invalid schema JSON",
    "structural schema violation",
    "invalid regex pattern",
    "invalid schema default",
    "invalid JSONPath",
    "schema arena overflow",
    "nesting depth limit exceeded",
];

/// Attempts at a refusal's Event write when it is refused transiently
/// (about 3 s of backoff in all).
const REFUSAL_EVENT_ATTEMPTS: u32 = 5;

/// At most this many errors per [`Refusal`] report.
const MAX_REPORTED_ERRORS: usize = 5;

/// The Event reason for [`Refusal`]s.
pub const REASON_NOT_SERVED: &str = "CustomResourceDefinitionNotServed";

/// Where rk-apiserver sends an operational `WARN` line (component, event,
/// detail). The shipped server installs its log; unset, nothing is written.
pub type WarnSink = fn(&'static str, &'static str, String);

static WARN_SINK: std::sync::OnceLock<WarnSink> = std::sync::OnceLock::new();

/// Installs the process-wide [`WarnSink`] (the first call wins).
pub fn set_warn_sink(sink: WarnSink) {
    let _first = WARN_SINK.set(sink).is_ok();
}

fn warn(event: &'static str, detail: String) {
    if let Some(sink) = WARN_SINK.get() {
        sink("crd-controller", event, detail);
    }
}

impl<W> Default for CrdState<W> {
    fn default() -> Self {
        Self {
            registry: rk_crd::CrdRegistry::default(),
            sync: tokio::sync::Mutex::new(()),
            loaded: AtomicBool::new(false),
            pending: AtomicU64::new(1),
            clean: AtomicU64::new(0),
            flight: Mutex::new(None),
            cursor: Mutex::new(None),
            last_error: Mutex::new(None),
            installed: Mutex::new(BTreeMap::new()),
            refused: Mutex::new(BTreeMap::new()),
        }
    }
}

/// A refresh in flight: its kind and its outcome once settled.
struct Flight {
    read_only: bool,
    done: tokio::sync::watch::Receiver<Option<ApiResult<()>>>,
}

impl<W: WatchCursor> CrdState<W> {
    /// The first load has not succeeded yet, or work is pending (three
    /// atomic loads: the only CRD cost of a built-in request).
    #[inline]
    pub(crate) fn needs_reconcile(&self) -> bool {
        !self.loaded.load(Ordering::Acquire) || self.is_dirty()
    }

    /// Whether persisted CRDs were loaded.
    pub(crate) fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    /// Drains the CRD watch (non-blocking) and records pending work when
    /// anything changed since the last reconcile (or the watch is gone),
    /// in the same step.
    fn poll_changed(&self) {
        if self.drain_changed() {
            self.mark_dirty();
        }
    }

    /// Drains the CRD watch: `true` when anything changed (or the watch is
    /// gone). The caller records it ([`Self::mark_dirty`]) before it can
    /// be dropped.
    fn drain_changed(&self) -> bool {
        let mut g = self.cursor.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(c) = g.as_mut() else {
            return true;
        };
        let mut changed = false;
        loop {
            match c.try_next() {
                Ok(Some(_)) => changed = true,
                Ok(None) => return changed,
                Err(_) => {
                    *g = None;
                    return true;
                }
            }
        }
    }

    /// Forces the next request to reconcile (a write observed that the
    /// snapshot is behind the store).
    pub(crate) fn mark_dirty(&self) {
        self.pending.fetch_add(1, Ordering::AcqRel);
    }

    /// Whether work is pending: a failed or unfinished reconcile, a change
    /// observed since, or a dry run / stale write that left work for the
    /// next real request.
    pub(crate) fn is_dirty(&self) -> bool {
        self.pending.load(Ordering::Acquire) > self.clean.load(Ordering::Acquire)
    }

    /// Records a reconcile that started at the `pending` generation
    /// `start`: a success covers the work requested up to then.
    fn record(&self, r: &ApiResult<()>, start: u64) {
        let mut e = self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match r {
            Ok(()) => {
                *e = None;
                self.loaded.store(true, Ordering::Release);
                self.clean.fetch_max(start, Ordering::AcqRel);
            }
            Err(err) => {
                *e = Some(err.message().to_owned());
                self.mark_dirty();
            }
        }
    }
}

/// Controller rounds one [`ApiPipeline::reconcile_crds`] runs before it
/// yields (staying dirty when the last round still had work).
pub(crate) const MAX_RECONCILE_ROUNDS: usize = 16;

/// Identity of the in-process CRD controllers.
fn controller_identity() -> Identity {
    let mut id = Identity::new("system:apiextensions-controller");
    id.groups.push("system:masters".to_owned());
    id
}

/// The names of every resource this server serves itself (reserved for
/// CRDs on top of [`rk_crd::reserved::UPSTREAM`]).
static SERVED_BUILTINS: LazyLock<Vec<BuiltinNames>> = LazyLock::new(|| {
    registry::ALL
        .iter()
        .copied()
        .chain(core::iter::once(&registry::CUSTOMRESOURCEDEFINITIONS))
        .map(|d| BuiltinNames {
            group: d.group,
            plural: d.resource,
            singular: d.singular,
            kind: d.kind,
            short_names: d.short_names,
        })
        .collect()
});

/// [`SERVED_BUILTINS`] plus the built-in `metrics.k8s.io/v1beta1` `nodes` /
/// `pods` (reserved while [`ApiPipeline::with_metrics_api`] is enabled).
static SERVED_BUILTINS_WITH_METRICS: LazyLock<Vec<BuiltinNames>> = LazyLock::new(|| {
    SERVED_BUILTINS
        .iter()
        .copied()
        .chain(crate::metrics_api::RESERVED_NAMES)
        .collect()
});

/// The names reserved by this server's built-in resources (with the
/// built-in metrics API's when `metrics` is enabled).
pub(crate) fn served_builtins(metrics: bool) -> &'static [BuiltinNames] {
    if metrics {
        &SERVED_BUILTINS_WITH_METRICS
    } else {
        &SERVED_BUILTINS
    }
}

/// `prefix` overlaps (is, contains or is contained in) a built-in storage
/// prefix or the CRD prefix.
pub(crate) fn overlaps_builtin_storage(prefix: &str) -> bool {
    registry::ALL
        .iter()
        .map(|d| d.prefix)
        .chain([
            registry::CUSTOMRESOURCEDEFINITIONS.prefix,
            rk_crd::CRD_PREFIX,
        ])
        .any(|b| b.starts_with(prefix) || prefix.starts_with(b))
}

/// The names `crd` serves (`status.acceptedNames`, falling back to
/// `spec.names` before the naming controller ran).
fn served_names(
    crd: &CustomResourceDefinition,
) -> &rk_api_apiextensions::CustomResourceDefinitionNames {
    if crd.status.accepted_names.plural.is_empty() {
        &crd.spec.names
    } else {
        &crd.status.accepted_names
    }
}

/// `Established`, unless a served name is reserved by a built-in resource
/// of `reserved` (then the CRD is never routed, whatever its stored status
/// says).
pub(crate) fn effectively_established(
    crd: &CustomResourceDefinition,
    reserved: &[BuiltinNames],
) -> bool {
    is_condition_true(crd, condition::ESTABLISHED)
        && !rk_crd::reserved::names_reserved(&crd.spec.group, served_names(crd), reserved)
}

/// The `mod_revision` of a stored CRD (its `resourceVersion`).
pub(crate) fn crd_mod_rev(crd: &CustomResourceDefinition) -> u64 {
    crd.metadata.resource_version.parse().unwrap_or(0)
}

/// Being deleted (`deletionTimestamp` or `Terminating=True`).
pub(crate) fn crd_terminating(crd: &CustomResourceDefinition) -> bool {
    crd.metadata.deletion_timestamp.is_some() || is_condition_true(crd, condition::TERMINATING)
}

/// `stale` re-pointed at the stored `crd` without recompiling when only
/// its revision / lifecycle flags moved (same uid, generation, served names
/// and compilation input), `None` when it must be recompiled.
///
/// The input check (F-320 audit2 R4-1(b)): at another revision the stored
/// `spec` bytes must hash to [`CompiledCrd::input_digest`] too, so an update
/// that keeps the generation (a change upstream's decoded comparison cannot
/// see) never leaves a server on an older compilation than a cold load of
/// the same revision would build. The same revision is the same bytes.
pub(crate) fn refresh_compiled(
    stale: &CompiledCrd,
    crd: &CustomResourceDefinition,
    reserved: &[BuiltinNames],
) -> Option<CompiledCrd> {
    let same = stale.uid == crd.metadata.uid
        && stale.generation == crd.metadata.generation
        && &stale.names == served_names(crd)
        && ((stale.mod_rev != 0 && stale.mod_rev == crd_mod_rev(crd))
            || stale
                .input_digest
                .is_some_and(|d| rk_crd::spec_digest(&crd.spec) == Some(d)));
    same.then(|| {
        let mut c = stale.clone();
        c.mod_rev = crd_mod_rev(crd);
        c.established = effectively_established(crd, reserved);
        c.terminating = crd_terminating(crd);
        c
    })
}

/// [`rk_crd::compile_crd`] with the server's own reserved names applied.
pub(crate) fn compile_served(
    crd: &CustomResourceDefinition,
    reserved: &[BuiltinNames],
) -> Result<CompiledCrd, rk_api_meta::validation::ErrorList> {
    let mut c = rk_crd::compile_crd(crd)?;
    c.established = effectively_established(crd, reserved);
    Ok(c)
}

/// `group/version/resource` is served by a built-in resource (the
/// built-in metrics API's included when `metrics` is enabled).
fn is_builtin(group: &str, version: &str, resource: &str, metrics: bool) -> bool {
    registry::lookup_with(group, version, resource, true).is_some()
        || (metrics && crate::metrics_api::is_metrics_resource(group, version, resource))
}

/// The catalog entry of custom resource version `v` of `crd`.
fn cr_resource_info(crd: &CompiledCrd, v: &CompiledVersion) -> ResourceInfo {
    let n = &crd.names;
    let mut subresources = Vec::new();
    if v.scale.is_some() {
        subresources.push(sub(
            "scale",
            "autoscaling",
            "v1",
            "Scale",
            &["get", "patch", "update"],
        ));
    }
    if v.status {
        subresources.push(sub("status", "", "", &n.kind, &["get", "patch", "update"]));
    }
    subresources.sort_by(|a, b| a.name.cmp(&b.name));
    ResourceInfo {
        resource: n.plural.clone(),
        singular: n.singular.clone(),
        kind: n.kind.clone(),
        list_kind: n.list_kind.clone(),
        namespaced: crd.namespaced,
        verbs: CRUD_VERBS.iter().map(|v| (*v).to_owned()).collect(),
        short_names: n.short_names.clone(),
        categories: n.categories.clone(),
        storage_version_hash: storage_version_hash(&crd.group, &crd.storage_version, &n.kind),
        subresources,
        // Upstream CR stores return a `Status` from `DELETE` (OpenAPI
        // `apiextensions-apiserver/pkg/controller/openapi/builder/builder.go:174`).
        delete_returns_object: false,
        json_only: false,
        schema: Some(Arc::from(v.openapi_bytes())),
    }
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves `apiextensions.k8s.io/v1` `customresourcedefinitions` and the
    /// custom resources they define (off by default: the built-in Phase-1
    /// catalog is unchanged unless enabled).
    #[must_use]
    pub fn with_crds(mut self) -> Self {
        self.crds = Some(Arc::new(CrdState::default()));
        let v = VersionInfo {
            version: "v1".to_owned(),
            resources: vec![builtin_resource(&registry::CUSTOMRESOURCEDEFINITIONS)],
        };
        self.catalog
            .install(rk_crd::GROUP, group_priority(rk_crd::GROUP), &v);
        self
    }

    /// Whether CRDs are served.
    #[must_use]
    pub fn crds_enabled(&self) -> bool {
        self.crds.is_some()
    }

    /// The current served custom-resource type snapshot (`None` when CRDs
    /// are disabled).
    #[must_use]
    pub fn crd_types(&self) -> Option<Arc<TypeRegistry>> {
        self.crds.as_ref().map(|s| s.registry.load())
    }

    /// The error of the last failed CRD reconcile (`None` when the last one
    /// succeeded or CRDs are disabled); a failed reconcile is retried by
    /// the next request.
    #[must_use]
    pub fn crd_reconcile_error(&self) -> Option<String> {
        self.crds.as_ref().and_then(|s| {
            s.last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// Startup recovery: reloads every persisted CRD into the type
    /// registry and the catalog and resumes interrupted finalizations
    /// (idempotent; also run lazily before the first request).
    pub async fn load_crds(&self) -> ApiResult<()> {
        self.reconcile_crds().await
    }

    /// Whether the CRD state still has work for the next real (non dry
    /// run) request: a failed / pending reconcile, or a change only a dry
    /// run observed (`false` when CRDs are disabled).
    #[must_use]
    pub fn crd_reconcile_pending(&self) -> bool {
        self.crds.as_ref().is_some_and(|s| s.is_dirty())
    }

    /// Cold path of every request while [`CrdState::needs_reconcile`]:
    /// retries the (initial) load; a failure is recorded and gates custom
    /// resource / discovery serving ([`Self::crd_ready`]). A `dryRun`
    /// request only loads ([`Self::load_crds_read_only`]).
    pub(crate) async fn ensure_crds_loaded_slow(&self, dry_run: bool) {
        let _recorded = self.crd_refresh(dry_run).await;
    }

    /// Follows persisted CRD changes: reconciles when the CRD watch saw an
    /// event, the last reconcile failed or nothing was loaded yet (a dry
    /// run only loads, leaving the reconcile to the next real request).
    ///
    /// Single flight on a task the pipeline owns ([`ApiPipeline::bind_self`]):
    /// requests await its outcome under their own deadline, and dropping
    /// a request never drops the refresh, so a consumed change notification
    /// is always followed. Cold initialization is awaited the same way.
    /// (An unbound pipeline refreshes inline; its pending work is recorded
    /// before the notification is consumed, so a dropped refresh leaves it
    /// pending.)
    pub(crate) async fn crd_refresh(&self, dry_run: bool) -> ApiResult<()> {
        let Some(st) = &self.crds else {
            return Ok(());
        };
        if !st.needs_reconcile() {
            st.poll_changed();
            if !st.needs_reconcile() {
                return Ok(());
            }
        }
        match self.me() {
            Some(me) if tokio::runtime::Handle::try_current().is_ok() => {
                // A flight that started before this request recorded its
                // change does not cover it: then one more.
                let mut out = Arc::clone(&me).crd_flight(dry_run).await;
                if out.is_ok() && !dry_run && st.needs_reconcile() {
                    out = me.crd_flight(false).await;
                }
                out
            }
            _ if dry_run => self.load_crds_read_only().await,
            _ => {
                // Keep the unbound, inline reconciliation future out of the
                // Send proof for every request that may refresh discovery.
                let refresh: std::pin::Pin<
                    Box<dyn std::future::Future<Output = ApiResult<()>> + Send + '_>,
                > = Box::pin(self.reconcile_crds());
                refresh.await
            }
        }
    }

    /// Records reconcile work (a CRD or a finalization-relevant custom
    /// resource changed): the next [`Self::crd_refresh`] runs it.
    pub(crate) fn request_crd_reconcile(&self) {
        if let Some(st) = &self.crds {
            st.mark_dirty();
        }
    }

    /// Joins the refresh in flight that covers a `dry_run` request (a
    /// reconcile covers every request, a read-only load only dry runs), or
    /// starts one on a task of its own; then awaits its outcome.
    async fn crd_flight(self: Arc<Self>, dry_run: bool) -> ApiResult<()>
    where
        S: 'static,
    {
        let Some(st) = self.crds.clone() else {
            return Ok(());
        };
        let mut done = {
            let mut slot = st.flight.lock().unwrap_or_else(PoisonError::into_inner);
            match slot.as_ref() {
                Some(f) if (dry_run || !f.read_only) && f.done.borrow().is_none() => f.done.clone(),
                _ => {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    let me = Arc::clone(&self);
                    drop(tokio::spawn(async move {
                        let out = if dry_run {
                            me.load_crds_read_only().await
                        } else {
                            me.reconcile_crds().await
                        };
                        let _no_waiter = tx.send(Some(out));
                    }));
                    *slot = Some(Flight {
                        read_only: dry_run,
                        done: rx.clone(),
                    });
                    rx
                }
            }
        };
        let settled = done.wait_for(Option::is_some).await;
        match settled.as_deref() {
            Ok(Some(out)) => out.clone(),
            // The task ended without an outcome (runtime shutdown).
            Ok(None) | Err(_) => Err(ApiError::unavailable(
                "the CustomResourceDefinition refresh was cancelled",
            )),
        }
    }

    /// The read-only load of a `dryRun=All` request that found the state
    /// cold or dirty: the persisted CRDs are listed and published into the
    /// in-memory type registry and catalog — **no** store write (no status,
    /// finalizer or custom resource change) — and the state stays dirty so
    /// the next real request runs the controllers.
    async fn load_crds_read_only(&self) -> ApiResult<()> {
        let Some(st) = self.crds.clone() else {
            return Ok(());
        };
        let _guard = st.sync.lock().await;
        self.arm_crd_watch(&st);
        let out = match self.list_all::<CustomResourceDefinition>("").await {
            Ok(crds) => {
                self.publish_crds(&st, &crds);
                st.loaded.store(true, Ordering::Release);
                Ok(())
            }
            Err(e) => {
                *st.last_error.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(e.message().to_owned());
                Err(e)
            }
        };
        st.mark_dirty();
        out
    }

    /// [`Self::crd_refresh`], then `503` until the first load succeeded.
    pub(crate) async fn crd_ready(&self, dry_run: bool) -> ApiResult<()> {
        let refreshed = self.crd_refresh(dry_run).await;
        match &self.crds {
            Some(st) if !st.is_loaded() => Err(ApiError::unavailable(format!(
                "CustomResourceDefinitions are not loaded yet: {}",
                refreshed
                    .err()
                    .map_or_else(String::new, |e| e.message().to_owned())
            ))),
            _ => Ok(()),
        }
    }

    /// Runs the naming, establishing and finalization controllers over
    /// every stored CRD until they converge (at most
    /// [`MAX_RECONCILE_ROUNDS`]), then publishes the type registry and the
    /// catalog. The outcome is recorded ([`Self::crd_reconcile_error`]); a
    /// failure — or running out of rounds while a round still had work
    /// (e.g. cleanup deletes losing their compare-and-swap every round) —
    /// leaves the state dirty so the next request resumes independently of
    /// further CRD writes.
    pub async fn reconcile_crds(&self) -> ApiResult<()> {
        let Some(st) = self.crds.clone() else {
            return Ok(());
        };
        let _guard = st.sync.lock().await;
        self.arm_crd_watch(&st);
        // Everything requested so far: a success covers it (work requested
        // while this runs stays pending).
        let start = st.pending.load(Ordering::Acquire);
        let mut out = Ok(());
        let mut converged = false;
        for _ in 0..MAX_RECONCILE_ROUNDS {
            match Box::pin(self.reconcile_once(&st)).await {
                Ok(true) => {}
                Ok(false) => {
                    converged = true;
                    break;
                }
                Err(e) => {
                    out = Err(e);
                    break;
                }
            }
        }
        st.record(&out, start);
        if !converged {
            // Unfinished work (a failure is dirty already): the next real
            // request resumes it.
            st.mark_dirty();
        }
        out
    }

    /// (Re)subscribes the CRD watch, or drains it: the list that follows
    /// observes everything the drained events announced. Drained events
    /// are recorded as pending first ([`CrdState::mark_dirty`]): a refresh
    /// dropped before it finished leaves them pending.
    fn arm_crd_watch(&self, st: &CrdState<S::Watch>) {
        let mut g = st.cursor.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = g.as_mut() {
            let mut drained = false;
            loop {
                match c.try_next() {
                    Ok(Some(_)) => drained = true,
                    Ok(None) => {
                        if drained {
                            st.mark_dirty();
                        }
                        return;
                    }
                    Err(_) => break,
                }
            }
        }
        st.mark_dirty();
        *g = self
            .store
            .subscribe(rk_crd::CRD_PREFIX.as_bytes(), self.store.current_revision())
            .ok();
    }

    /// One controller round; `true` when it wrote anything (re-run).
    async fn reconcile_once(&self, st: &CrdState<S::Watch>) -> ApiResult<bool> {
        let mut crds = self.list_all::<CustomResourceDefinition>("").await?;
        crds.sort_by(|a, b| {
            (a.metadata.creation_timestamp, &a.metadata.name)
                .cmp(&(b.metadata.creation_timestamp, &b.metadata.name))
        });
        let now = self.now();
        let mut wrote = false;
        for i in 0..crds.len() {
            let Some(cur) = crds.get(i) else {
                continue;
            };
            let mut next = cur.clone();
            if !reconcile_names(&mut next, crds.iter(), now, self.crd_reserved_names()) {
                continue;
            }
            wrote = true;
            match self.crd_write(next, UpdateMode::Status).await? {
                Some(out) => {
                    if let Some(slot) = crds.get_mut(i) {
                        *slot = out;
                    }
                }
                None => return Ok(true),
            }
        }
        let refusals = self.publish_crds(st, &crds);
        self.report_refusals(st, refusals).await;
        for crd in &crds {
            let finalizing = crd.metadata.deletion_timestamp.is_some()
                && crd
                    .metadata
                    .finalizers
                    .iter()
                    .any(|f| f == rk_crd::CLEANUP_FINALIZER);
            if finalizing && Box::pin(self.finalize_crd(st, crd.clone())).await? {
                wrote = true;
            }
        }
        Ok(wrote)
    }

    /// Internal CRD write (`Ok(None)` on a conflict / concurrent delete:
    /// the caller re-runs the round).
    async fn crd_write(
        &self,
        crd: CustomResourceDefinition,
        mode: UpdateMode,
    ) -> ApiResult<Option<CustomResourceDefinition>> {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let name = crd.metadata.name.clone();
        match Box::pin(self.update::<CustomResourceDefinition>("", &name, crd, mode, &w)).await {
            Ok((out, _)) => Ok(Some(out)),
            Err(e) if matches!(e.code(), 404 | 409) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Compiles changed CRDs into the type registry (all changes in one
    /// swap) and re-publishes the catalog. Every entry carries the exact
    /// `mod_revision` of its CRD (the write fence); a CRD whose served
    /// names are reserved by a built-in is never established. Returns the
    /// stored CRDs that did not compile (not served; [`Self::report_refusals`]
    /// says why).
    pub(crate) fn publish_crds(
        &self,
        st: &CrdState<S::Watch>,
        crds: &[CustomResourceDefinition],
    ) -> Vec<Refusal> {
        let reserved = self.crd_reserved_names();
        let snap = st.registry.load();
        let mut seen = BTreeSet::new();
        let mut upserts = Vec::new();
        let mut removes = Vec::new();
        let mut refusals = Vec::new();
        for crd in crds {
            seen.insert(crd.metadata.name.as_str());
            let cur = snap.get(&crd.metadata.name);
            if let Some(next) = cur.and_then(|c| refresh_compiled(c, crd, reserved)) {
                let unchanged = cur.is_some_and(|c| {
                    c.mod_rev == next.mod_rev
                        && c.established == next.established
                        && c.terminating == next.terminating
                });
                if !unchanged {
                    upserts.push(next);
                }
                continue;
            }
            match compile_served(crd, reserved) {
                Ok(c) => upserts.push(c),
                // A stored CRD this server cannot compile is not served.
                Err(e) => {
                    removes.push(crd.metadata.name.clone());
                    refusals.push(Refusal {
                        name: crd.metadata.name.clone(),
                        uid: crd.metadata.uid.clone(),
                        mod_rev: crd_mod_rev(crd),
                        message: bounded_diagnostic(&e, &version_names(crd)),
                    });
                }
            }
        }
        for c in snap.iter() {
            if !seen.contains(c.name.as_str()) {
                removes.push(c.name.clone());
            }
        }
        st.registry.apply(upserts, &removes);
        self.sync_crd_catalog(st);
        refusals
    }

    /// Reports each new [`Refusal`] once per CRD revision (F-320 audit2
    /// R4-3): a `WARN` log line with the CRD name and compile error, and a
    /// `Warning` Event on the CRD (a fixed name per revision, so a restart
    /// or another server finds it: `409` is fine). The CRD itself is never
    /// written. A failed Event write is only logged.
    async fn report_refusals(&self, st: &CrdState<S::Watch>, refusals: Vec<Refusal>) {
        let fresh: Vec<Refusal> = {
            let mut g = st.refused.lock().unwrap_or_else(PoisonError::into_inner);
            g.retain(|name, _| refusals.iter().any(|r| &r.name == name));
            refusals
                .into_iter()
                .filter(|r| g.insert(r.name.clone(), r.mod_rev) != Some(r.mod_rev))
                .collect()
        };
        for r in fresh {
            warn(
                "crd_not_served",
                format!(
                    "crd={} resourceVersion={} error={:?}",
                    r.name, r.mod_rev, r.message
                ),
            );
            let mut ev = rk_api_core::Event::default();
            ev.metadata.name = format!("{}.rk-not-served-{}", r.name, r.mod_rev);
            "default".clone_into(&mut ev.metadata.namespace);
            ev.involved_object = rk_api_core::ObjectReference {
                kind: "CustomResourceDefinition".to_owned(),
                api_version: "apiextensions.k8s.io/v1".to_owned(),
                name: r.name.clone(),
                uid: r.uid.clone(),
                resource_version: r.mod_rev.to_string(),
                ..rk_api_core::ObjectReference::default()
            };
            REASON_NOT_SERVED.clone_into(&mut ev.reason);
            ev.message = format!(
                "the stored custom resource definition does not compile on this server and is \
                 not served: {}",
                r.message
            );
            "apiextensions-apiserver".clone_into(&mut ev.source.component);
            "apiextensions-apiserver".clone_into(&mut ev.reporting_component);
            let now = self.now();
            ev.first_timestamp = now;
            ev.last_timestamp = now;
            ev.count = 1;
            "Warning".clone_into(&mut ev.type_);
            let id = controller_identity();
            let w = WriteOpts::new(&id, false);
            // `AlreadyExists`: another server (or this one before a
            // restart) reported this revision. A transient refusal (a
            // conflict such as a namespace that kept changing, `429`, a
            // `5xx`) is retried briefly; anything else is only logged.
            let mut attempt = 0_u32;
            loop {
                let res =
                    Box::pin(self.create::<rk_api_core::Event>("default", ev.clone(), &w)).await;
                let e = match res {
                    Ok(_) => break,
                    Err(e) if e.reason() == "AlreadyExists" => break,
                    Err(e) => e,
                };
                let transient = matches!(e.code(), 409 | 429 | 500..=599);
                attempt += 1;
                if !transient || attempt >= REFUSAL_EVENT_ATTEMPTS {
                    warn(
                        "crd_not_served_event_failed",
                        format!(
                            "crd={} code={} reason={} error={:?}",
                            r.name,
                            e.code(),
                            e.reason(),
                            e.message()
                        ),
                    );
                    break;
                }
                tokio::time::sleep(core::time::Duration::from_millis(100 << attempt)).await;
            }
        }
    }

    /// Merges the served custom resources of the current registry snapshot
    /// into the catalog **per resource**: a CRD in a built-in group-version
    /// (`coordination.k8s.io/v1`) adds / withdraws only its own resource,
    /// never the built-in ones next to it.
    fn sync_crd_catalog(&self, st: &CrdState<S::Watch>) {
        let metrics = self.metrics_api.is_some();
        let reg = st.registry.load();
        let mut want: BTreeMap<(String, String), Vec<ResourceInfo>> = BTreeMap::new();
        for crd in reg.iter().filter(|c| c.established) {
            for v in crd.versions.iter().filter(|v| v.served) {
                if is_builtin(&crd.group, &v.name, &crd.names.plural, metrics) {
                    continue;
                }
                want.entry((crd.group.clone(), v.name.clone()))
                    .or_default()
                    .push(cr_resource_info(crd, v));
            }
        }
        let mut installed = st.installed.lock().unwrap_or_else(PoisonError::into_inner);
        let keys: BTreeSet<(String, String)> =
            want.keys().chain(installed.keys()).cloned().collect();
        let snap = self.catalog.snapshot();
        for (g, v) in keys {
            let wanted = want.remove(&(g.clone(), v.clone())).unwrap_or_default();
            let names: BTreeSet<String> = wanted.iter().map(|r| r.resource.clone()).collect();
            let prev = installed.get(&(g.clone(), v.clone()));
            let remove: Vec<&str> = prev
                .into_iter()
                .flatten()
                .filter(|n| !names.contains(*n) && !is_builtin(&g, &v, n, metrics))
                .map(String::as_str)
                .collect();
            let upsert: Vec<ResourceInfo> = wanted
                .into_iter()
                .filter(|r| snap.resource(&g, &v, &r.resource) != Some(r))
                .collect();
            if !remove.is_empty() || !upsert.is_empty() {
                let priority = snap
                    .group(&g)
                    .map_or_else(|| group_priority(&g), |gi| gi.priority);
                self.catalog
                    .merge_resources(&g, priority, &v, &upsert, &remove);
            }
            if names.is_empty() {
                installed.remove(&(g, v));
            } else {
                installed.insert((g, v), names);
            }
        }
    }

    /// The finalization controller for one deleting CRD; `true` when it
    /// wrote the CRD (or must re-run the round).
    ///
    /// Creates can no longer commit: the deletion marking moved the CRD's
    /// `mod_revision`, which every custom resource write is fenced on.
    /// Every instance delete is fenced on exactly the revision of `crd`
    /// written here **and** on the instance's listed revision, so nothing
    /// is touched once the CRD changed (or was removed and recreated) —
    /// the round is re-run instead. A failed delete fails the round (the
    /// state stays dirty and the next request retries). `Terminating`
    /// moves `InstanceDeletionInProgress` → `InstanceDeletionCheck` once and
    /// stays there while finalizer-held instances remain (its message is
    /// only rewritten when the count changes), so a round in which every
    /// remaining instance is already deleting writes nothing and the
    /// controller stops until a custom resource write re-triggers it.
    ///
    /// Instances live only under the CRD's own isolated
    /// `/registry/crds/<group>/<plural>/` prefix. A CRD that is not
    /// `Established` **now** may still own instances there — its
    /// `Established` was revoked because a newer built-in reserved its served
    /// names after instances were created — so the prefix is probed and,
    /// when anything is stored, cleaned exactly like an established CRD's
    /// before the finalizer is removed: a recreated CRD of the same name
    /// never resurrects them. Only an empty prefix is `NeverEstablished`.
    async fn finalize_crd(
        &self,
        st: &CrdState<S::Watch>,
        mut crd: CustomResourceDefinition,
    ) -> ApiResult<bool> {
        let now = self.now();
        let mut wrote = false;
        let compiled = st
            .registry
            .load()
            .get(&crd.metadata.name)
            .filter(|c| c.uid == crd.metadata.uid)
            .cloned();
        let scan = match compiled {
            Some(c)
                if is_condition_true(&crd, condition::ESTABLISHED)
                    || Box::pin(self.has_custom_resources(&c)).await? =>
            {
                Some(c)
            }
            _ => None,
        };
        match scan {
            Some(c) => {
                let in_progress = find_condition(&crd, condition::TERMINATING).is_some_and(|t| {
                    t.status == "True"
                        && matches!(
                            t.reason.as_str(),
                            "InstanceDeletionInProgress" | "InstanceDeletionCheck"
                        )
                });
                if !in_progress
                    && set_condition(
                        &mut crd,
                        condition::TERMINATING,
                        "True",
                        "InstanceDeletionInProgress",
                        "CustomResource deletion is in progress",
                        now,
                    )
                {
                    wrote = true;
                    match self.crd_write(crd, UpdateMode::Status).await? {
                        Some(out) => crd = out,
                        None => return Ok(true),
                    }
                }
                // Fenced on exactly this revision of the terminating CRD.
                let mut fenced = CompiledCrd::clone(&c);
                fenced.mod_rev = crd_mod_rev(&crd);
                fenced.terminating = true;
                let out = Box::pin(self.delete_all_custom_resources(&Arc::new(fenced))).await?;
                if out.raced {
                    // The CRD or an instance changed since they were read:
                    // nothing more was touched; re-run the round.
                    return Ok(true);
                }
                let remaining = out.remaining;
                if remaining > 0 {
                    let msg = format!(
                        "could not confirm zero CustomResources remaining: {remaining} remaining"
                    );
                    if set_condition(
                        &mut crd,
                        condition::TERMINATING,
                        "True",
                        "InstanceDeletionCheck",
                        &msg,
                        now,
                    ) {
                        wrote = true;
                        let _ = self.crd_write(crd, UpdateMode::Status).await?;
                    }
                    return Ok(wrote);
                }
                set_condition(
                    &mut crd,
                    condition::TERMINATING,
                    "False",
                    "InstanceDeletionCompleted",
                    "removed all instances",
                    now,
                );
            }
            None => {
                set_condition(
                    &mut crd,
                    condition::TERMINATING,
                    "False",
                    "NeverEstablished",
                    "resource was never established",
                    now,
                );
            }
        }
        let Some(mut crd) = self.crd_write(crd, UpdateMode::Status).await? else {
            return Ok(true);
        };
        crd.metadata
            .finalizers
            .retain(|f| f != rk_crd::CLEANUP_FINALIZER);
        // Upstream `crd_finalizer.go:172-173`: `UpdateStatus`, so the
        // spec (and its defaults) is never re-validated on the way out.
        let _ = self.crd_write(crd, UpdateMode::Status).await?;
        Ok(true)
    }

    /// `ApiError` when `crd` cannot accept creates.
    pub(crate) fn check_not_terminating(crd: &CompiledCrd, verb: &str) -> ApiResult<()> {
        if !crd.terminating {
            return Ok(());
        }
        Err(terminating_error(crd, verb))
    }
}

/// `405`: `verb` is refused while `crd` is terminating.
#[cold]
#[inline(never)]
pub(crate) fn terminating_error(crd: &CompiledCrd, verb: &str) -> ApiError {
    let mut s = ApiError::method_not_supported(object::cr_gr(crd), verb).into_status();
    s.message = format!("{verb} not allowed while custom resource definition is terminating");
    ApiError::from_status(s)
}
