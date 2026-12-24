//! Legacy discovery (`/api`, `/apis`, `/api/v1`, `/apis/{g}`,
//! `/apis/{g}/{v}`) rendered from a [`CatalogSnapshot`], `/version` and the
//! `/healthz` / `/livez` / `/readyz` health endpoints.
//!
//! KEP-3352 aggregated discovery (`apidiscovery.k8s.io/v2`) lives in
//! [`crate::aggregated`]; both are built from the same catalog so they never
//! disagree. Resource lists follow the upstream installer exactly: entries
//! sorted by name (subresources as `pods/status` right after their parent),
//! `storageVersionHash` / `categories` / `shortNames` on main resources
//! only, and `group` / `version` only on subresources whose kind lives in
//! another group (`deployments/scale` → `autoscaling/v1.Scale`,
//! `pods/eviction` → `policy/v1.Eviction`).

use std::sync::{Arc, LazyLock};

use rk_api_meta::{
    APIGroup, APIGroupList, APIResource, APIResourceList, APIVersions, GroupVersionForDiscovery,
    TypeMeta,
};

use crate::catalog::{ApiCatalog, CatalogSnapshot, GroupInfo, ResourceInfo};
use crate::error::{ApiError, ApiResult};

/// Kubernetes version this server implements.
pub const KUBE_VERSION: &str = "v1.38.0";

const _: () = {
    let mut a = KUBE_VERSION.as_bytes();
    let mut b = rk_apiserver_openapi::KUBE_VERSION.as_bytes();
    assert!(
        a.len() == b.len(),
        "KUBE_VERSION drifted from rk-apiserver-openapi"
    );
    while let ([ah, at @ ..], [bh, bt @ ..]) = (a, b) {
        assert!(*ah == *bh, "KUBE_VERSION drifted from rk-apiserver-openapi");
        a = at;
        b = bt;
    }
};

/// The built-in catalog snapshot (for the snapshot-less helpers below).
static BUILTIN: LazyLock<Arc<CatalogSnapshot>> = LazyLock::new(|| ApiCatalog::builtin().snapshot());

/// Legacy `APIResource`s of one catalog resource (main + subresources).
fn api_resources(r: &ResourceInfo, out: &mut Vec<APIResource>) {
    out.push(APIResource {
        name: r.resource.clone(),
        singular_name: r.singular.clone(),
        namespaced: r.namespaced,
        kind: r.kind.clone(),
        verbs: Some(r.verbs.clone()),
        short_names: r.short_names.clone(),
        categories: r.categories.clone(),
        storage_version_hash: r.storage_version_hash.clone(),
        ..APIResource::default()
    });
    for s in &r.subresources {
        let mut name = String::with_capacity(r.resource.len() + s.name.len() + 1);
        name.push_str(&r.resource);
        name.push('/');
        name.push_str(&s.name);
        out.push(APIResource {
            name,
            singular_name: String::new(),
            namespaced: r.namespaced,
            group: s.group.clone(),
            version: s.version.clone(),
            kind: s.kind.clone(),
            verbs: Some(s.verbs.clone()),
            ..APIResource::default()
        });
    }
}

/// `group/version` (`version` alone for the core group).
#[must_use]
pub fn group_version_string(group: &str, version: &str) -> String {
    if group.is_empty() {
        version.to_owned()
    } else {
        let mut s = String::with_capacity(group.len() + version.len() + 1);
        s.push_str(group);
        s.push('/');
        s.push_str(version);
        s
    }
}

/// `/api/v1` or `/apis/{group}/{version}` of `snap`.
pub fn resource_list_of(
    snap: &CatalogSnapshot,
    group: &str,
    version: &str,
) -> ApiResult<APIResourceList> {
    let v = snap
        .served_version(group, version)
        .ok_or_else(ApiError::route_not_found)?;
    let mut resources = Vec::with_capacity(v.resources.len() * 2);
    for r in &v.resources {
        api_resources(r, &mut resources);
    }
    resources.sort_by(|a, b| a.name.cmp(&b.name));
    // Upstream `APIVersionHandler` omits `apiVersion` for legacy core `/api/v1`
    // while setting `apiVersion: "v1"` for named groups `/apis/{g}/{v}`.
    let api_version = if group.is_empty() { "" } else { "v1" };
    Ok(APIResourceList {
        type_meta: TypeMeta::new(api_version, "APIResourceList"),
        group_version: group_version_string(group, version),
        resources: Some(resources),
    })
}

/// `/api/v1` or `/apis/{group}/{version}` of the built-in catalog.
pub fn resource_list(group: &str, version: &str) -> ApiResult<APIResourceList> {
    resource_list_of(&BUILTIN, group, version)
}

fn api_group(g: &GroupInfo) -> APIGroup {
    let versions: Vec<GroupVersionForDiscovery> = g
        .versions
        .iter()
        .map(|v| GroupVersionForDiscovery {
            group_version: group_version_string(&g.name, &v.version),
            version: v.version.clone(),
        })
        .collect();
    APIGroup {
        type_meta: TypeMeta::default(),
        name: g.name.clone(),
        preferred_version: versions.first().cloned().unwrap_or_default(),
        versions: Some(versions),
        ..APIGroup::default()
    }
}

/// `/apis` of `snap` (groups in priority order).
#[must_use]
pub fn group_list_of(snap: &CatalogSnapshot) -> APIGroupList {
    APIGroupList {
        type_meta: TypeMeta::new("v1", "APIGroupList"),
        groups: Some(
            snap.served_groups()
                .iter()
                .filter(|g| !g.name.is_empty())
                .map(api_group)
                .collect(),
        ),
    }
}

/// `/apis` of the built-in catalog.
#[must_use]
pub fn group_list() -> APIGroupList {
    group_list_of(&BUILTIN)
}

/// `/apis/{group}` of `snap`.
pub fn group_of(snap: &CatalogSnapshot, name: &str) -> ApiResult<APIGroup> {
    let g = snap
        .served_group(name)
        .filter(|g| !g.name.is_empty())
        .ok_or_else(ApiError::route_not_found)?;
    let mut out = api_group(g);
    out.type_meta = TypeMeta::new("v1", "APIGroup");
    Ok(out)
}

/// `/apis/{group}` of the built-in catalog.
pub fn group(name: &str) -> ApiResult<APIGroup> {
    group_of(&BUILTIN, name)
}

/// `/api` of `snap`.
#[must_use]
pub fn api_versions_of(snap: &CatalogSnapshot) -> APIVersions {
    // Upstream `LegacyRootAPIHandler` sets `kind: "APIVersions"` with empty
    // `apiVersion` (omitted in JSON). `serverAddressByClientCIDRs` has no
    // `omitempty` and is required by the OpenAPI schema, so it must always be
    // a JSON array: `null` fails the generated Python (Pydantic) and Java
    // (`client-java`) models. Upstream fills it from `--advertise-address`;
    // an empty list is the schema-valid form without one.
    APIVersions {
        type_meta: TypeMeta::new("", "APIVersions"),
        versions: Some(
            snap.served_group("")
                .map(|g| g.versions.iter().map(|v| v.version.clone()).collect())
                .unwrap_or_default(),
        ),
        server_address_by_client_cidrs: Some(Vec::new()),
    }
}

/// `/api` of the built-in catalog.
#[must_use]
pub fn api_versions() -> APIVersions {
    api_versions_of(&BUILTIN)
}

/// Kubernetes platform spelling shared by `/version` and the build metric.
#[must_use]
pub fn platform() -> &'static str {
    static PLATFORM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PLATFORM.get_or_init(|| {
        format!(
            "{}/{}",
            std::env::consts::OS,
            go_arch(std::env::consts::ARCH)
        )
    })
}

/// `/version` body (`version.Info`).
#[must_use]
pub fn version_json() -> Vec<u8> {
    let v = serde_json::json!({
        "major": "1",
        "minor": "38",
        "emulationMajor": "1",
        "emulationMinor": "38",
        "minCompatibilityMajor": "1",
        "minCompatibilityMinor": "37",
        "gitVersion": KUBE_VERSION,
        "gitCommit": "rustkube",
        "gitTreeState": "clean",
        "buildDate": "1970-01-01T00:00:00Z",
        "goVersion": "rustc",
        "compiler": "rustc",
        "platform": platform(),
    });
    let mut out = serde_json::to_vec_pretty(&v).unwrap_or_default();
    out.push(b'\n');
    out
}

fn go_arch(a: &str) -> &str {
    match a {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Which health endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// `/healthz`.
    Healthz,
    /// `/livez`.
    Livez,
    /// `/readyz`.
    Readyz,
}

impl Health {
    const fn name(self) -> &'static str {
        match self {
            Self::Healthz => "healthz",
            Self::Livez => "livez",
            Self::Readyz => "readyz",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Healthz => 0,
            Self::Livez => 1,
            Self::Readyz => 2,
        }
    }

    /// The checks this endpoint runs, in upstream's order.
    const fn checks(self) -> &'static [Check] {
        match self {
            Self::Healthz | Self::Livez => &LIVEZ_CHECKS,
            Self::Readyz => &READYZ_CHECKS,
        }
    }
}

/// One named health check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    /// Always passes (`ping`, `log`, `loopback-serving-certificate`, and the
    /// post-start hooks: the shipped server only accepts connections once
    /// its startup sequence ran).
    Ok(&'static str),
    /// `etcd` / `etcd-readiness`: a live storage probe.
    Storage(&'static str),
    /// `informer-sync`: every startup gate passed.
    InformerSync,
    /// `shutdown`: no graceful drain began.
    Shutdown,
}

impl Check {
    const fn name(self) -> &'static str {
        match self {
            Self::Ok(n) | Self::Storage(n) => n,
            Self::InformerSync => "informer-sync",
            Self::Shutdown => "shutdown",
        }
    }

    /// `Err(reason)` when the check fails.
    fn run(self, state: &HealthState) -> Result<(), String> {
        match self {
            Self::Storage(_) => state.storage.clone().map_or(Ok(()), Err),
            Self::InformerSync if state.starting => {
                Err("informers not started yet: startup gates pending".to_owned())
            }
            // healthz.go:132 (NewShutdownHealthz).
            Self::Shutdown if state.shutting_down => Err("process is shutting down".to_owned()),
            Self::Ok(_) | Self::InformerSync | Self::Shutdown => Ok(()),
        }
    }
}

/// The post-start hooks a v1.37.3 kube-apiserver registers (in its
/// `/livez?verbose` / `/readyz?verbose` order), shared by every endpoint.
macro_rules! post_start_hooks {
    ($($head:expr),* ; $($tail:expr),*) => {
        [
            $($head,)*
            Check::Ok("poststarthook/start-apiserver-admission-initializer"),
            Check::Ok("poststarthook/generic-apiserver-start-informers"),
            Check::Ok("poststarthook/priority-and-fairness-config-consumer"),
            Check::Ok("poststarthook/priority-and-fairness-filter"),
            Check::Ok("poststarthook/storage-object-count-tracker-hook"),
            Check::Ok("poststarthook/start-apiextensions-informers"),
            Check::Ok("poststarthook/start-apiextensions-controllers"),
            Check::Ok("poststarthook/crd-informer-synced"),
            Check::Ok("poststarthook/start-system-namespaces-controller"),
            Check::Ok("poststarthook/peer-endpoint-reconciler-controller"),
            Check::Ok("poststarthook/start-cluster-authentication-info-controller"),
            Check::Ok("poststarthook/start-kube-apiserver-identity-lease-controller"),
            Check::Ok("poststarthook/start-kube-apiserver-identity-lease-garbage-collector"),
            Check::Ok("poststarthook/storage-readiness"),
            Check::Ok("poststarthook/start-legacy-token-tracking-controller"),
            Check::Ok("poststarthook/start-service-ip-repair-controllers"),
            Check::Ok("poststarthook/rbac/bootstrap-roles"),
            Check::Ok("poststarthook/scheduling/bootstrap-system-priority-classes"),
            Check::Ok("poststarthook/priority-and-fairness-config-producer"),
            Check::Ok("poststarthook/bootstrap-controller"),
            Check::Ok("poststarthook/start-kubernetes-service-cidr-controller"),
            Check::Ok("poststarthook/start-kube-aggregator-informers"),
            Check::Ok("poststarthook/apiservice-status-local-available-controller"),
            Check::Ok("poststarthook/apiservice-status-remote-available-controller"),
            Check::Ok("poststarthook/apiservice-registration-controller"),
            Check::Ok("poststarthook/apiservice-discovery-controller"),
            Check::Ok("poststarthook/kube-apiserver-autoregistration"),
            Check::Ok("autoregister-completion"),
            Check::Ok("poststarthook/apiservice-openapi-controller"),
            Check::Ok("poststarthook/apiservice-openapiv3-controller"),
            $($tail,)*
        ]
    };
}

/// `/healthz` and `/livez` (generic `ping`, `log`,
/// `loopback-serving-certificate`; `etcd` from
/// staging/src/k8s.io/apiserver/pkg/server/options/etcd.go:426).
const LIVEZ_CHECKS: [Check; 34] = post_start_hooks!(
    Check::Ok("ping"),
    Check::Ok("log"),
    Check::Ok("loopback-serving-certificate"),
    Check::Storage("etcd");
);

/// `/readyz` (`etcd-readiness` from options/etcd.go:434, `informer-sync`
/// from healthz.go `NewInformerSyncHealthz`, `shutdown` last from
/// server/healthz.go:121).
const READYZ_CHECKS: [Check; 36] = post_start_hooks!(
    Check::Ok("ping"),
    Check::Ok("log"),
    Check::Storage("etcd"),
    Check::Storage("etcd-readiness"),
    Check::InformerSync;
    Check::Shutdown
);

/// Live inputs of the dynamic health checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthState {
    /// The storage probe's error (`etcd`, `etcd-readiness`); `None` = ok.
    pub storage: Option<String>,
    /// Startup gates still pending (`informer-sync` fails).
    pub starting: bool,
    /// Graceful drain began (`shutdown` fails).
    pub shutting_down: bool,
}

/// A rendered health response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReply {
    /// HTTP status.
    pub code: u16,
    /// `text/plain; charset=utf-8` body.
    pub body: String,
    /// Whether upstream sets `X-Content-Type-Options: nosniff` (the root
    /// handler and `http.Error` responses; not a single check's `ok`).
    pub nosniff: bool,
}

/// Percent / `+` decoding of one `application/x-www-form-urlencoded`
/// component (Go `url.QueryUnescape`); `None` on a malformed escape.
fn query_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            _ => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// `(verbose, exclude)` of a raw query string (Go `url.Query()`: a key
/// counts when present with any value; malformed pairs are dropped).
fn health_query(query: &str) -> (bool, Vec<String>) {
    let mut verbose = false;
    let mut exclude = Vec::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else {
            continue;
        };
        match k.as_str() {
            "verbose" => verbose = true,
            "exclude" => exclude.push(v),
            _ => {}
        }
    }
    (verbose, exclude)
}

/// Renders a health endpoint like upstream's
/// staging/src/k8s.io/apiserver/pkg/server/healthz/healthz.go
/// `handleRootHealth` (:257-317) / `adaptCheckToHandler` (:320-329).
///
/// * `sub` is the single-check path (`/livez/ping` → `ping`): `ok`, or
///   `500 internal server error: <reason>`; an unknown check is `404`.
/// * `query` is the raw query string: `?verbose` (any value) lists every
///   check, and each `?exclude=<name>` reports `[+]<name> excluded: ok`
///   instead of running it; excludes matching no check append
///   `warn: some health checks cannot be excluded: no matches for "a","b"`
///   (sorted). Any failure is always verbose: `500` with `[-]<name>
///   failed: reason withheld` and `<endpoint> check failed`.
/// * Every root run records the `kubernetes_healthcheck` /
///   `kubernetes_healthchecks_total` SLIs ([`health_slis`]).
///
/// During a graceful drain (`state.shutting_down`) `/readyz` fails on its
/// `shutdown` check while `/livez` and `/healthz` keep answering `200 ok`
/// so the process is not restarted mid-drain.
#[must_use]
pub fn health(kind: Health, sub: &str, query: &str, state: &HealthState) -> HealthReply {
    use std::fmt::Write as _;
    let checks = kind.checks();
    if !sub.is_empty() {
        return match checks.iter().find(|c| c.name() == sub) {
            Some(c) => match c.run(state) {
                Ok(()) => HealthReply {
                    code: 200,
                    body: "ok".to_owned(),
                    nosniff: false,
                },
                Err(e) => HealthReply {
                    code: 500,
                    body: format!("internal server error: {e}\n"),
                    nosniff: true,
                },
            },
            None => HealthReply {
                code: 404,
                body: "404 page not found\n".to_owned(),
                nosniff: true,
            },
        };
    }
    let (verbose, exclude) = health_query(query);
    let mut unknown: std::collections::BTreeSet<&str> =
        exclude.iter().map(String::as_str).collect();
    let mut body = String::new();
    let mut failed = false;
    for (i, c) in checks.iter().enumerate() {
        let name = c.name();
        if exclude.iter().any(|e| e == name) {
            unknown.remove(name);
            body.push_str("[+]");
            body.push_str(name);
            body.push_str(" excluded: ok\n");
            continue;
        }
        let ok = c.run(state).is_ok();
        sli_observe(kind, i, ok);
        if ok {
            body.push_str("[+]");
            body.push_str(name);
            body.push_str(" ok\n");
        } else {
            failed = true;
            body.push_str("[-]");
            body.push_str(name);
            body.push_str(" failed: reason withheld\n");
        }
    }
    if !unknown.is_empty() {
        body.push_str("warn: some health checks cannot be excluded: no matches for ");
        for (i, n) in unknown.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            // `fmt::Write` on `String` is infallible.
            #[allow(clippy::let_underscore_must_use)]
            let _ = write!(body, "{n:?}");
        }
        body.push('\n');
    }
    body.push_str(kind.name());
    if failed {
        body.push_str(" check failed\n");
        return HealthReply {
            code: 500,
            body,
            nosniff: true,
        };
    }
    if !verbose {
        "ok".clone_into(&mut body);
    } else {
        body.push_str(" check passed\n");
    }
    HealthReply {
        code: 200,
        body,
        nosniff: true,
    }
}

/// Whether [`health`] of `kind` / `sub` / `query` runs a storage check
/// (so the caller probes the store only then, like upstream, which never
/// runs an excluded or unrequested check).
#[must_use]
pub fn health_uses_storage(kind: Health, sub: &str, query: &str) -> bool {
    let mut storage = kind
        .checks()
        .iter()
        .filter(|c| matches!(c, Check::Storage(_)));
    if !sub.is_empty() {
        return storage.any(|c| c.name() == sub);
    }
    let (_, exclude) = health_query(query);
    storage.any(|c| !exclude.iter().any(|e| e == c.name()))
}

// --------------------------------------------------------------- /metrics/slis

/// One SLI series slot: gauge (`0` unset, `1` error, `2` success) and the
/// `success` / `error` counters.
#[derive(Debug)]
struct SliSlot {
    gauge: std::sync::atomic::AtomicU8,
    success: std::sync::atomic::AtomicU64,
    error: std::sync::atomic::AtomicU64,
}

impl SliSlot {
    const fn new() -> Self {
        Self {
            gauge: std::sync::atomic::AtomicU8::new(0),
            success: std::sync::atomic::AtomicU64::new(0),
            error: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

const SLI_SLOTS: usize = READYZ_CHECKS.len();

/// Process-wide SLI state per endpoint (`healthz`, `livez`, `readyz`) and
/// check index (component-base `slis.Registry`, a process global upstream
/// too).
static SLIS: [[SliSlot; SLI_SLOTS]; 3] = [const { [const { SliSlot::new() }; SLI_SLOTS] }; 3];

/// component-base/metrics/prometheus/slis/metrics.go:66
/// `ObserveHealthcheck`.
fn sli_observe(kind: Health, i: usize, ok: bool) {
    use std::sync::atomic::Ordering::Relaxed;
    let Some(slot) = SLIS.get(kind.index()).and_then(|r| r.get(i)) else {
        return;
    };
    slot.gauge.store(if ok { 2 } else { 1 }, Relaxed);
    if ok {
        slot.success.fetch_add(1, Relaxed);
    } else {
        slot.error.fetch_add(1, Relaxed);
    }
}

/// Go `strconv.FormatFloat(v, 'g', -1, 64)` (Prometheus text samples).
fn go_float(v: f64) -> String {
    let e = format!("{v:e}");
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        return format!("{v}");
    }
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{mant}e{sign}{:02}", exp.unsigned_abs())
}

/// The process start time (seconds since the epoch) like the Prometheus
/// procfs collector: `/proc/self/stat` `starttime` / `USER_HZ` + `btime`.
fn process_start_time() -> Option<f64> {
    static START: LazyLock<Option<f64>> = LazyLock::new(|| {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        // Fields after the parenthesized comm; `starttime` is field 22.
        let rest = stat.get(stat.rfind(')')? + 1..)?;
        let ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
        let btime: u64 = std::fs::read_to_string("/proc/stat")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()?;
        // USER_HZ is 100 on every Linux ABI rustkube ships for.
        #[allow(clippy::cast_precision_loss)]
        Some(ticks as f64 / 100.0 + btime as f64)
    });
    *START
}

/// Whole seconds of [`process_start_time`] (the `Process-Start-Time-Unix`
/// response header client_golang's `promhttp` adds).
#[must_use]
pub fn process_start_unix() -> Option<u64> {
    // Truncation toward zero, like Go `int64(float64)`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    process_start_time().map(|t| t as u64)
}

/// The `/metrics/slis` exposition (component-base
/// metrics/prometheus/slis/routes.go:42, `Register` metrics.go:52): the
/// `[STABLE]` `kubernetes_healthcheck{name,type}` gauge and
/// `kubernetes_healthchecks_total{name,status,type}` counter of every
/// health check run so far, plus `process_start_time_seconds`, sorted like
/// the Prometheus registry.
#[must_use]
#[allow(clippy::let_underscore_must_use)] // `fmt::Write` on `String` is infallible.
pub fn health_slis() -> String {
    use std::fmt::Write as _;
    use std::sync::atomic::Ordering::Relaxed;
    // (name, type) -> slot, deduplicated (healthz and livez share names).
    let mut series: std::collections::BTreeMap<(&str, &str), &SliSlot> =
        std::collections::BTreeMap::new();
    for kind in [Health::Healthz, Health::Livez, Health::Readyz] {
        let Some(row) = SLIS.get(kind.index()) else {
            continue;
        };
        for (c, slot) in kind.checks().iter().zip(row) {
            series.insert((c.name(), kind.name()), slot);
        }
    }
    let mut out = String::new();
    let gauges: Vec<_> = series
        .iter()
        .filter_map(|(k, s)| match s.gauge.load(Relaxed) {
            0 => None,
            g => Some((k, u8::from(g == 2))),
        })
        .collect();
    if !gauges.is_empty() {
        out.push_str("# HELP kubernetes_healthcheck [STABLE] This metric records the result of a single healthcheck.\n");
        out.push_str("# TYPE kubernetes_healthcheck gauge\n");
        for ((name, ty), v) in gauges {
            let _ = writeln!(
                out,
                "kubernetes_healthcheck{{name={name:?},type={ty:?}}} {v}"
            );
        }
    }
    // Label order name, status, type; "error" sorts before "success".
    let mut counters = Vec::new();
    for ((name, ty), s) in &series {
        for (status, n) in [
            ("error", s.error.load(Relaxed)),
            ("success", s.success.load(Relaxed)),
        ] {
            if n > 0 {
                counters.push((*name, status, *ty, n));
            }
        }
    }
    counters.sort_unstable();
    if !counters.is_empty() {
        out.push_str("# HELP kubernetes_healthchecks_total [STABLE] This metric records the results of all healthcheck.\n");
        out.push_str("# TYPE kubernetes_healthchecks_total counter\n");
        for (name, status, ty, n) in counters {
            #[allow(clippy::cast_precision_loss)]
            let v = go_float(n as f64);
            let _ = writeln!(
                out,
                "kubernetes_healthchecks_total{{name={name:?},status={status:?},type={ty:?}}} {v}"
            );
        }
    }
    if let Some(t) = process_start_time() {
        out.push_str("# HELP process_start_time_seconds [ALPHA] Start time of the process since unix epoch in seconds.\n");
        out.push_str("# TYPE process_start_time_seconds gauge\n");
        let _ = writeln!(out, "process_start_time_seconds {}", go_float(t));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_documents() {
        let core = resource_list("", "v1").unwrap();
        let names: Vec<&str> = core
            .resources
            .as_deref()
            .unwrap()
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        for n in [
            "pods",
            "pods/binding",
            "pods/ephemeralcontainers",
            "pods/eviction",
            "pods/status",
            "namespaces/finalize",
        ] {
            assert!(names.contains(&n), "{n}");
        }
        assert!(resource_list("nope", "v1").is_err());
        assert_eq!(
            group("apps").unwrap().preferred_version.group_version,
            "apps/v1"
        );
        assert!(
            group_list()
                .groups
                .unwrap()
                .iter()
                .all(|g| !g.name.is_empty())
        );
        let apps = resource_list("apps", "v1").unwrap();
        let rs = apps.resources.unwrap();
        let names: Vec<&str> = rs.iter().map(|r| r.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        let scale = rs.iter().find(|r| r.name == "deployments/scale").unwrap();
        assert_eq!(
            (scale.group.as_str(), scale.kind.as_str()),
            ("autoscaling", "Scale")
        );
        let dep = rs.iter().find(|r| r.name == "deployments").unwrap();
        assert_eq!(dep.categories, ["all"]);
        assert_eq!(dep.storage_version_hash, "8aSe+NMegvE=");
        assert_eq!(group_list().groups.unwrap()[0].name, "apps");
        assert!(
            String::from_utf8(version_json())
                .unwrap()
                .contains("v1.38.0")
        );
    }

    /// DO7: bodies, check lists and `?exclude` / `?verbose` handling
    /// byte-identical to upstream v1.37.3 (lengths are the live server's
    /// `Content-Length`s for the same requests).
    #[test]
    fn health_bodies() {
        let ok = HealthState::default();
        let len = |k, q| {
            let r = health(k, "", q, &HealthState::default());
            assert_eq!(r.code, 200, "{q}");
            r.body.len()
        };
        assert_eq!(
            health(Health::Livez, "", "", &ok),
            HealthReply {
                code: 200,
                body: "ok".to_owned(),
                nosniff: true
            }
        );
        assert_eq!(len(Health::Healthz, "verbose"), 1713);
        assert_eq!(len(Health::Livez, "verbose"), 1711);
        assert_eq!(len(Health::Readyz, "verbose"), 1733);
        assert_eq!(
            len(
                Health::Readyz,
                "verbose&exclude=etcd&exclude=bogus&exclude=zz"
            ),
            1816
        );
        assert_eq!(len(Health::Livez, "verbose=false&exclude=ping"), 1721);
        assert_eq!(len(Health::Readyz, "exclude=bogus"), 2);
        let v = health(
            Health::Readyz,
            "",
            "verbose&exclude=etcd&exclude=zz&exclude=bogus",
            &ok,
        )
        .body;
        assert!(
            v.starts_with("[+]ping ok\n[+]log ok\n[+]etcd excluded: ok\n[+]etcd-readiness ok\n")
        );
        assert!(v.ends_with(
            "[+]shutdown ok\nwarn: some health checks cannot be excluded: no matches for \"bogus\",\"zz\"\nreadyz check passed\n"
        ));
        let l = health(Health::Livez, "", "verbose", &ok).body;
        assert!(l.starts_with(
            "[+]ping ok\n[+]log ok\n[+]loopback-serving-certificate ok\n[+]etcd ok\n"
        ));
        assert!(l.ends_with(
            "[+]poststarthook/apiservice-openapiv3-controller ok\nlivez check passed\n"
        ));
        // Per-check paths.
        assert_eq!(health(Health::Readyz, "etcd", "", &ok).body, "ok");
        assert!(!health(Health::Readyz, "shutdown", "", &ok).nosniff);
        let nf = health(Health::Livez, "bogus", "", &ok);
        assert_eq!((nf.code, nf.body.as_str()), (404, "404 page not found\n"));
        assert_eq!(health(Health::Livez, "informer-sync", "", &ok).code, 404);
    }

    /// DO7: the real dynamic checks (storage probe, informer sync,
    /// shutdown) fail like upstream's.
    #[test]
    fn health_dynamic_checks() {
        let down = HealthState {
            storage: Some("context deadline exceeded".to_owned()),
            ..HealthState::default()
        };
        let e = health(Health::Readyz, "etcd-readiness", "", &down);
        assert_eq!(
            (e.code, e.body.as_str()),
            (500, "internal server error: context deadline exceeded\n")
        );
        let r = health(Health::Livez, "", "", &down);
        assert_eq!(r.code, 500);
        assert!(r.body.contains(
            "[+]log ok\n[+]loopback-serving-certificate ok\n[-]etcd failed: reason withheld\n"
        ));
        assert!(r.body.ends_with("livez check failed\n"));
        assert_eq!(health(Health::Livez, "", "exclude=etcd", &down).code, 200);
        let starting = HealthState {
            starting: true,
            ..HealthState::default()
        };
        let r = health(Health::Readyz, "", "", &starting);
        assert!(
            r.code == 500
                && r.body
                    .contains("[-]informer-sync failed: reason withheld\n")
        );
        assert_eq!(health(Health::Livez, "", "", &starting).code, 200);
        let draining = HealthState {
            shutting_down: true,
            ..HealthState::default()
        };
        let r = health(Health::Readyz, "", "", &draining);
        assert!(
            r.code == 500
                && r.body.contains("[-]shutdown failed")
                && r.body.ends_with("readyz check failed\n")
        );
        assert_eq!(health(Health::Healthz, "", "", &draining).code, 200);
        assert!(health_uses_storage(Health::Readyz, "", ""));
        assert!(!health_uses_storage(
            Health::Readyz,
            "",
            "exclude=etcd&exclude=etcd-readiness"
        ));
        assert!(!health_uses_storage(Health::Livez, "ping", ""));
        assert!(health_uses_storage(Health::Livez, "etcd", ""));
    }

    /// DO8: `/metrics/slis` families, label order and sorting like
    /// component-base's registry.
    #[test]
    fn health_slis_render_like_upstream() {
        let ok = HealthState::default();
        assert_eq!(health(Health::Livez, "", "", &ok).code, 200);
        let down = HealthState {
            storage: Some("x".to_owned()),
            ..HealthState::default()
        };
        assert_eq!(health(Health::Livez, "", "", &down).code, 500);
        let m = health_slis();
        assert!(m.starts_with(
            "# HELP kubernetes_healthcheck [STABLE] This metric records the result of a single healthcheck.\n\
             # TYPE kubernetes_healthcheck gauge\n"
        ));
        // (other tests flip the shared `etcd` gauge concurrently)
        assert!(
            m.contains("kubernetes_healthcheck{name=\"etcd\",type=\"livez\"} "),
            "{m}"
        );
        assert!(m.contains("kubernetes_healthcheck{name=\"ping\",type=\"livez\"} 1\n"));
        assert!(m.contains(
            "# HELP kubernetes_healthchecks_total [STABLE] This metric records the results of all healthcheck.\n\
             # TYPE kubernetes_healthchecks_total counter\n"
        ));
        assert!(m.contains(
            "kubernetes_healthchecks_total{name=\"etcd\",status=\"error\",type=\"livez\"} "
        ));
        assert!(m.contains(
            "kubernetes_healthchecks_total{name=\"etcd\",status=\"success\",type=\"livez\"} "
        ));
        assert!(m.contains("# TYPE process_start_time_seconds gauge\nprocess_start_time_seconds "));
    }
}
