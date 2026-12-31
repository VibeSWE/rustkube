//! Scrape-only collectors for the HTTPS metrics endpoint. Host I/O never
//! runs in the request counter or in the synchronous metrics kernel.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rk_apiserver::RestResponse;
use rk_apiserver::registry::{ALL, ResourceDef};
use rk_metrics::{
    Counter, FlushSink, Format, MetricType, MetricWriter, MetricsEncoder, PROMETHEUS_CONTENT_TYPE,
    Subsystem,
};
use rk_mvcc_cacher::{Snapshot, WatchActivity};

/// Producer of scrape-time storage controller gauges (controller-manager listener).
pub(crate) type MetricsSnapshotProvider =
    Arc<dyn Fn() -> Option<rk_metrics::StorageSnapshot> + Send + Sync>;

/// Scrape-time configuration passed from HTTPS listeners to `/metrics`.
#[derive(Clone, Default)]
pub(crate) struct ScrapeConfig {
    /// Optional storage controller gauge snapshot producer.
    pub(crate) storage_controller: Option<MetricsSnapshotProvider>,
    /// Optional on-disk storage directory (`<data-dir>/store` or `<data-dir>/ha`)
    /// containing `wal/` and `checkpoints/` subdirectories.
    pub(crate) storage_dir: Option<PathBuf>,
    /// Memory-footprint tuning preset applied to per-connection HTTP/2 buffers.
    pub(crate) memory_profile: crate::memory_profile::MemoryProfile,
}

impl ScrapeConfig {
    #[must_use]
    pub(crate) fn with_storage_dir(storage_dir: PathBuf) -> Self {
        Self {
            storage_controller: None,
            storage_dir: Some(storage_dir),
            memory_profile: crate::memory_profile::MemoryProfile::Default,
        }
    }

    #[must_use]
    pub(crate) fn with_memory_profile(
        mut self,
        memory_profile: crate::memory_profile::MemoryProfile,
    ) -> Self {
        self.memory_profile = memory_profile;
        self
    }
}

/// Per-scrape storage sizing inputs collected on the blocking pool.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScrapeStoreContext {
    /// Charged MVCC watch-history ring bytes (`MvccStats::ring_bytes`).
    pub(crate) ring_bytes: u64,
    /// Optional on-disk storage root (`wal/` + `checkpoints/`).
    pub(crate) storage_dir: Option<PathBuf>,
}

struct CacheCounters {
    initial: Counter,
    terminated: Counter,
}

// Fixed slots avoid allocation, locks and label registration on an overflow.
// Unknown and mixed-resource subscriptions are never attributed to an
// arbitrary kind. Namespace, name and storage keys never become labels.
static WATCH: [CacheCounters; ALL.len()] = [const {
    CacheCounters {
        initial: Counter::new(),
        terminated: Counter::new(),
    }
}; ALL.len()];

// Unified MVCC watch cache initialization count (startup plus any HA snapshot
// replacement). Reported across every deduplicated resource prefix to match
// upstream `apiserver_watch_cache_initializations_total{group,resource}`.
static WATCH_INITIALIZATIONS: Counter = Counter::new();

pub(crate) fn install_watch_metrics() {
    let _installed = rk_mvcc_cacher::set_watch_observer(on_watch_activity);
}

pub(crate) fn reset_watch_metrics() {
    WATCH_INITIALIZATIONS.reset();
    for counters in &WATCH {
        counters.initial.reset();
        counters.terminated.reset();
    }
}

fn find_watch_counters(prefixes: &[bytes::Bytes]) -> Option<&'static CacheCounters> {
    if prefixes.is_empty() {
        return None;
    }
    ALL.iter()
        .zip(&WATCH)
        .find(|(def, _)| {
            prefixes.iter().all(|p| {
                p.starts_with(def.prefix.as_bytes())
                    || def
                        .legacy_prefix()
                        .is_some_and(|old| p.starts_with(old.as_bytes()))
            })
        })
        .map(|(_, counters)| counters)
}

fn on_watch_activity(prefixes: &[bytes::Bytes], activity: WatchActivity) {
    match activity {
        WatchActivity::Initialized => WATCH_INITIALIZATIONS.inc(),
        WatchActivity::InitialEvents(n) => {
            if let Some(counters) = find_watch_counters(prefixes) {
                counters.initial.inc_by(n as u64);
            }
        }
        WatchActivity::QueueFull => {
            if let Some(counters) = find_watch_counters(prefixes) {
                counters.terminated.inc();
            }
        }
    }
}

/// Write directly into the response buffer. A single encoder owns the final
/// OpenMetrics EOF marker, including when a process sample is unavailable.
#[cfg(test)]
pub(crate) fn encode(format: Format, snapshot: &Snapshot) -> Vec<u8> {
    encode_with_apf(format, snapshot, None)
}

/// [`Self::encode`] plus live API Priority and Fairness per-priority-level
/// concurrency gauges.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn encode_with_apf(
    format: Format,
    snapshot: &Snapshot,
    apf: Option<&rk_apf::ApfController>,
) -> Vec<u8> {
    encode_with_apf_and_storage(format, snapshot, apf, None, &ScrapeStoreContext::default())
}

/// Builds the HTTP `/metrics` response payload for an authorized request.
///
/// On `delete`, resets the metrics registry and returns `"metrics reset\n"`.
/// Any other authorized method serves the Prometheus/OpenMetrics scrape
/// (non-canonical `head` spellings skip encoding altogether).
#[allow(clippy::too_many_arguments)]
pub(crate) fn metrics_rest_response(
    snapshot: impl FnOnce() -> Arc<Snapshot>,
    apf: Option<&rk_apf::ApfController>,
    storage_controller: Option<&rk_metrics::StorageSnapshot>,
    store_ctx: &ScrapeStoreContext,
    raw_method: &str,
    verb: &str,
    accept: &str,
) -> RestResponse {
    if verb == "delete" {
        rk_metrics::global().reset();
        reset_watch_metrics();
        return RestResponse {
            code: 200,
            content_type: "text/plain; charset=utf-8",
            body: b"metrics reset\n".to_vec(),
            ..RestResponse::default()
        };
    }
    let want_proto = crate::metrics_proto::negotiate_proto(accept);
    let format = if !want_proto && accept.contains("application/openmetrics-text") {
        Format::OpenMetrics100
    } else {
        Format::PrometheusText004
    };
    let content_type = if want_proto {
        crate::metrics_proto::PROMETHEUS_PROTO_CONTENT_TYPE
    } else if format == Format::OpenMetrics100 {
        rk_metrics::OPENMETRICS_CONTENT_TYPE
    } else {
        PROMETHEUS_CONTENT_TYPE
    };
    let body = if verb == "head" && raw_method != "HEAD" {
        Vec::new()
    } else {
        let rendered =
            encode_with_apf_and_storage(format, &snapshot(), apf, storage_controller, store_ctx);
        if want_proto {
            crate::metrics_proto::prometheus_text_to_proto(&rendered)
        } else {
            rendered
        }
    };
    RestResponse {
        code: 200,
        content_type,
        body,
        ..RestResponse::default()
    }
}

/// Asynchronous `/metrics` builder that offloads Prometheus/OpenMetrics
/// exposition and `Accept-Encoding` (`zstd` / `gzip`) compression onto Tokio's
/// blocking pool so large scrapes never stall the async runtime worker.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn metrics_rest_response_async(
    snapshot: impl FnOnce() -> Arc<Snapshot>,
    apf: Option<Arc<rk_apf::ApfController>>,
    storage_controller: Option<rk_metrics::StorageSnapshot>,
    store_ctx: ScrapeStoreContext,
    raw_method: &str,
    verb: &str,
    accept: &str,
    accept_encoding: &str,
) -> RestResponse {
    if verb == "delete"
        && rk_apiserver::httpcache::negotiate_encoding(
            accept_encoding,
            b"metrics reset\n".len(),
            true,
        )
        .is_none()
    {
        return not_acceptable_metrics(accept);
    }
    if verb == "delete" || (verb == "head" && raw_method != "HEAD") {
        let mut resp = metrics_rest_response(
            snapshot,
            apf.as_deref(),
            storage_controller.as_ref(),
            &store_ctx,
            raw_method,
            verb,
            accept,
        );
        apply_metrics_encoding(&mut resp, accept_encoding, accept);
        return resp;
    }
    let snap = snapshot();
    let raw_method = raw_method.to_owned();
    let verb = verb.to_owned();
    let accept_owned = accept.to_owned();
    let ae_owned = accept_encoding.to_owned();
    match tokio::task::spawn_blocking(move || {
        let mut resp = metrics_rest_response(
            || snap,
            apf.as_deref(),
            storage_controller.as_ref(),
            &store_ctx,
            &raw_method,
            &verb,
            &accept_owned,
        );
        apply_metrics_encoding(&mut resp, &ae_owned, &accept_owned);
        resp
    })
    .await
    {
        Ok(resp) => resp,
        Err(e) => rk_apiserver::rest::error_response(
            accept,
            &rk_apiserver::ApiError::internal(format!("metrics scrape task failed: {e}")),
        ),
    }
}

fn not_acceptable_metrics(accept: &str) -> RestResponse {
    let mut err = rk_apiserver::rest::error_response(
        accept,
        &rk_apiserver::ApiError::from_status(rk_api_meta::Status::failure(
            406,
            "NotAcceptable",
            "none of the requested content-codings are supported",
        )),
    );
    err.headers.push(("Vary", "Accept-Encoding".to_owned()));
    err
}

fn apply_metrics_encoding(resp: &mut RestResponse, accept_encoding: &str, accept: &str) {
    use rk_apiserver::httpcache::{self, ContentEncoding};
    let Some(enc) = httpcache::negotiate_encoding(accept_encoding, resp.body.len(), true) else {
        *resp = not_acceptable_metrics(accept);
        return;
    };
    match enc {
        ContentEncoding::Zstd => {
            resp.body = httpcache::zstd_compress(&resp.body);
            resp.headers.push(("Content-Encoding", "zstd".to_owned()));
            resp.headers.push(("Vary", "Accept-Encoding".to_owned()));
        }
        ContentEncoding::Gzip => {
            resp.body = httpcache::gzip_fast(&resp.body);
            resp.headers.push(("Content-Encoding", "gzip".to_owned()));
            resp.headers.push(("Vary", "Accept-Encoding".to_owned()));
        }
        ContentEncoding::Identity => {
            if resp.body.len() >= httpcache::GZIP_MIN_BYTES {
                resp.headers.push(("Vary", "Accept-Encoding".to_owned()));
            }
        }
    }
}

/// [`Self::encode_with_apf`] plus optional storage-controller scrape-time gauges
/// (used by the controller-manager metrics listener).
pub(crate) fn encode_with_apf_and_storage(
    format: Format,
    snapshot: &Snapshot,
    apf: Option<&rk_apf::ApfController>,
    storage_controller: Option<&rk_metrics::StorageSnapshot>,
    store_ctx: &ScrapeStoreContext,
) -> Vec<u8> {
    encode_registry(
        rk_metrics::global(),
        format,
        snapshot,
        apf,
        storage_controller,
        store_ctx,
    )
}

fn encode_registry(
    reg: &rk_metrics::MetricsRegistry,
    format: Format,
    snapshot: &Snapshot,
    apf: Option<&rk_apf::ApfController>,
    storage_controller: Option<&rk_metrics::StorageSnapshot>,
    store_ctx: &ScrapeStoreContext,
) -> Vec<u8> {
    let rows = collect_storage_rows(snapshot);
    let live_bytes = rows
        .iter()
        .fold(0u64, |acc, (_, _, bytes, _)| acc.saturating_add(*bytes));
    let cacher_bytes = live_bytes.saturating_add(store_ctx.ring_bytes);
    let disk_bytes = store_ctx
        .storage_dir
        .as_deref()
        .map_or(0, storage_dir_bytes);
    let db_bytes = if disk_bytes > 0 {
        disk_bytes
    } else {
        cacher_bytes
    };

    reg.etcd()
        .set_db_size_bytes(i64::try_from(db_bytes).unwrap_or(i64::MAX));
    let cacher_i64 = i64::try_from(cacher_bytes).unwrap_or(i64::MAX);
    reg.rustkube()
        .set_memory_bytes(Subsystem::Cacher, cacher_i64);

    #[cfg(target_os = "linux")]
    let proc_sample = process_sample();
    #[cfg(target_os = "linux")]
    if let Some((_, rss)) = proc_sample {
        reg.rustkube()
            .set_memory_bytes(Subsystem::Apiserver, rss.saturating_sub(cacher_i64).max(0));
    }

    let mut body = Vec::new();
    let mut encoder = MetricsEncoder::new().with_format(format);
    #[allow(clippy::expect_used)] // writing to Vec<u8> is infallible
    encoder
        .encode_custom_to_io(&mut body, |w| {
            reg.encode(w)?;
            if let Some(storage_controller) = storage_controller {
                rk_metrics::encode_storage_snapshot(w, storage_controller)?;
            }
            write_storage_gauges(w, &rows)?;
            flowcontrol_gauges(w, apf)?;
            let version = rk_apiserver::KUBE_VERSION;
            let mut parts = version.trim_start_matches('v').split('.');
            w.write_header(
                "kubernetes_build_info",
                "Kubernetes compatibility version and server platform.",
                MetricType::Gauge,
            )?;
            w.write_gauge_sample(
                "kubernetes_build_info",
                &[
                    ("major", parts.next().unwrap_or_default()),
                    ("minor", parts.next().unwrap_or_default()),
                    ("git_version", version),
                    ("compiler", "rustc"),
                    ("platform", rk_apiserver::discovery::platform()),
                ],
                1,
            )?;
            #[cfg(target_os = "linux")]
            if let Some((cpu, rss)) = proc_sample {
                w.write_header(
                    "process_cpu_seconds_total",
                    "Total user and system CPU time in seconds.",
                    MetricType::Counter,
                )?;
                // The header declares a counter. Its value includes fractional seconds.
                w.write_float_gauge_sample("process_cpu_seconds_total", &[], cpu)?;
                w.write_header(
                    "process_resident_memory_bytes",
                    "Resident memory size in bytes.",
                    MetricType::Gauge,
                )?;
                w.write_gauge_sample("process_resident_memory_bytes", &[], rss)?;
            }
            #[cfg(target_os = "linux")]
            if let Some(memory) = crate::heap_trim::AnonMemory::read() {
                write_anon_memory(w, memory)?;
            }
            Ok(())
        })
        .expect("writing to Vec<u8> is infallible");
    body
}

#[cfg(any(test, target_os = "linux"))]
fn write_anon_memory<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    memory: crate::heap_trim::AnonMemory,
) -> Result<(), S::Error> {
    for (name, help, value) in [
        (
            "process_anonymous_resident_memory_bytes",
            "Resident anonymous memory in bytes.",
            Some(memory.resident),
        ),
        (
            "process_swap_memory_bytes",
            "Swapped private anonymous memory in bytes.",
            memory.swap,
        ),
    ] {
        if let Some(bytes) = value.and_then(|v| i64::try_from(v).ok()) {
            w.write_header(name, help, MetricType::Gauge)?;
            w.write_gauge_sample(name, &[], bytes)?;
        }
    }
    Ok(())
}

/// Sums regular file sizes in `<storage_dir>/wal` and `<storage_dir>/checkpoints`
/// without following symlinks. Runs only during scrape on the blocking pool.
fn storage_dir_bytes(storage_dir: &Path) -> u64 {
    let mut total = 0u64;
    for sub in ["wal", "checkpoints"] {
        let dir = storage_dir.join(sub);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Collect each built-in storage prefix once, even when discovery serves
/// multiple versions (HPA) or groups (Events) for the same objects. Include
/// pre-upgrade keys in the canonical collection, without decoding any values.
fn collect_storage_rows(
    snapshot: &Snapshot,
) -> Vec<(&'static ResourceDef, usize, u64, &'static CacheCounters)> {
    let mut rows: Vec<(&'static ResourceDef, usize, u64, &'static CacheCounters)> =
        Vec::with_capacity(ALL.len());
    for (def, counters) in ALL.iter().zip(&WATCH) {
        if rows.iter().any(|(prev, ..)| prev.prefix == def.prefix) {
            continue;
        }
        let (mut count, mut bytes) = snapshot.prefix_storage_estimate(def.prefix.as_bytes());
        if let Some(legacy) = def.legacy_prefix() {
            let (n, b) = snapshot.prefix_storage_estimate(legacy.as_bytes());
            count = count.saturating_add(n);
            bytes = bytes.saturating_add(b);
        }
        rows.push((def, count, bytes, counters));
    }
    rows
}

fn write_storage_gauges<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    rows: &[(&ResourceDef, usize, u64, &CacheCounters)],
) -> Result<(), S::Error> {
    let objects = "apiserver_resource_objects";
    w.write_header(
        objects,
        "Number of stored objects by API group and resource.",
        MetricType::Gauge,
    )?;
    for (def, count, _, _) in rows {
        w.write_gauge_sample(
            objects,
            &[("group", def.group), ("resource", def.resource)],
            i64::try_from(*count).unwrap_or(i64::MAX),
        )?;
    }
    let size = "apiserver_resource_size_estimate_bytes";
    w.write_header(
        size,
        "Estimated stored value bytes by API group and resource.",
        MetricType::Gauge,
    )?;
    for (def, _, bytes, _) in rows {
        w.write_gauge_sample(
            size,
            &[("group", def.group), ("resource", def.resource)],
            i64::try_from(*bytes).unwrap_or(i64::MAX),
        )?;
    }
    let initial = "apiserver_init_events_total";
    w.write_header(
        initial,
        "Events processed during watch snapshot and history replay.",
        MetricType::Counter,
    )?;
    for (def, _, _, counters) in rows {
        w.write_counter_sample(
            initial,
            &[("group", def.group), ("resource", def.resource)],
            counters.initial.get(),
        )?;
    }
    let terminated = "apiserver_terminated_watchers_total";
    w.write_header(
        terminated,
        "Watchers terminated because their own queue filled.",
        MetricType::Counter,
    )?;
    for (def, _, _, counters) in rows {
        w.write_counter_sample(
            terminated,
            &[("group", def.group), ("resource", def.resource)],
            counters.terminated.get(),
        )?;
    }
    let initializations = "apiserver_watch_cache_initializations_total";
    let init_count = WATCH_INITIALIZATIONS.get();
    w.write_header(
        initializations,
        "Counter of watch cache initializations broken by resource type.",
        MetricType::Counter,
    )?;
    for (def, _, _, _) in rows {
        w.write_counter_sample(
            initializations,
            &[("group", def.group), ("resource", def.resource)],
            init_count,
        )?;
    }
    Ok(())
}

/// Upstream `apiserver/pkg/util/flowcontrol/metrics` per-priority-level
/// concurrency gauges (`SetPriorityLevelConfiguration`).
fn flowcontrol_gauges<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    apf: Option<&rk_apf::ApfController>,
) -> Result<(), S::Error> {
    let Some(apf) = apf else {
        return Ok(());
    };
    let snapshot = apf.snapshot();
    let levels = snapshot.classifier().priority_levels();
    type GaugeFn = fn(&rk_apf::PriorityLevelStats) -> u32;
    let gauges: [(&str, &str, GaugeFn); 3] = [
        (
            "apiserver_flowcontrol_nominal_limit_seats",
            "Nominal number of execution seats configured for each priority level",
            |s| s.nominal_cl,
        ),
        (
            "apiserver_flowcontrol_lower_limit_seats",
            "Configured lower bound on number of execution seats available to each priority level",
            |s| s.min_cl,
        ),
        (
            "apiserver_flowcontrol_upper_limit_seats",
            "Configured upper bound on number of execution seats available to each priority level",
            |s| s.max_cl,
        ),
    ];
    for (name, help, pick) in gauges {
        w.write_header(name, help, MetricType::Gauge)?;
        for pl in levels {
            let value = apf.level_stats(&pl.name).map_or(0, |s| pick(&s));
            w.write_gauge_sample(
                name,
                &[("priority_level", pl.name.as_ref())],
                i64::from(value),
            )?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn process_sample() -> Option<(f64, i64)> {
    let stat = std::fs::read("/proc/self/stat").ok()?;
    parse_stat(
        &stat,
        rustix::param::clock_ticks_per_second(),
        rustix::param::page_size(),
    )
}

#[cfg(any(test, target_os = "linux"))]
fn parse_stat(stat: &[u8], ticks_per_second: u64, page_size: usize) -> Option<(f64, i64)> {
    if ticks_per_second == 0 || page_size == 0 {
        return None;
    }
    // The comm field can contain spaces, parentheses, and arbitrary bytes.
    // After its final ')' the first token is field 3 (state).
    let (_, tail) = stat.split_at_checked(stat.iter().rposition(|&b| b == b')')? + 1)?;
    let mut fields = std::str::from_utf8(tail).ok()?.split_ascii_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?; // 14
    let system = fields.next()?.parse::<u64>().ok()?; // 15
    let pages = fields.nth(8)?.parse::<u64>().ok()?; // 24
    let bytes = pages.checked_mul(u64::try_from(page_size).ok()?)?;
    Some((
        user.checked_add(system)? as f64 / ticks_per_second as f64,
        i64::try_from(bytes).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_uses_the_host_clock_and_page_size() {
        let stat =
            b"42 (two ) \xff words) S 4 5 6 7 8 9 10 11 12 13 250 75 16 17 18 19 20 21 22 23 7 25";
        assert_eq!(parse_stat(stat, 100, 4096), Some((3.25, 28672)));
        assert_eq!(parse_stat(stat, 0, 4096), None);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(parse_stat(stat, 100, usize::MAX), None);
        assert_eq!(parse_stat(b"1 (incomplete) R", 100, 4096), None);
    }

    #[test]
    fn storage_gauges_count_live_values_and_coalesce_shared_prefixes() {
        let store = rk_mvcc_cacher::MvccCacher::new();
        for key in [
            "/registry/events/ns/current",
            "/registry/events.k8s.io/events/ns/old",
            "/registry/horizontalpodautoscalers/ns/hpa",
            "/registry/configmaps/ns/example",
        ] {
            store
                .txn_sync(rk_store_api::TxnRequest::put(key, "data"))
                .unwrap();
        }
        let body = String::from_utf8(encode(Format::PrometheusText004, &store.snapshot())).unwrap();
        for (resource, group, count) in [
            ("configmaps", "", 1),
            ("pods", "", 0),
            ("horizontalpodautoscalers", "autoscaling", 1),
            ("events", "", 2),
        ] {
            for (name, value) in [
                ("apiserver_resource_objects", count),
                ("apiserver_resource_size_estimate_bytes", 4 * count),
            ] {
                let expected =
                    format!(r#"{name}{{group="{group}",resource="{resource}"}} {value}"#);
                assert_eq!(
                    body.lines().filter(|line| *line == expected).count(),
                    1,
                    "{expected}"
                );
            }
        }
    }

    #[test]
    fn metrics_include_apf_nominal_limit_seats_per_priority_level() {
        let apf = rk_apf::ApfController::with_bootstrap(rk_apf::ApfConfig::default());
        let body = String::from_utf8(encode_with_apf(
            Format::PrometheusText004,
            &rk_mvcc_cacher::MvccCacher::new().snapshot(),
            Some(&apf),
        ))
        .unwrap();
        assert!(
            body.lines().any(|l| {
                l.starts_with("apiserver_flowcontrol_nominal_limit_seats{priority_level=")
                    && !l.ends_with(" 0")
            }),
            "nominal seats gauge missing: {body}"
        );
    }

    #[test]
    fn anonymous_memory_gauges_distinguish_missing_swap_from_zero() {
        for format in [Format::PrometheusText004, Format::OpenMetrics100] {
            for swap in [None, Some(0), Some(8192)] {
                let mut body = Vec::new();
                MetricsEncoder::new()
                    .with_format(format)
                    .encode_custom_to_io(&mut body, |w| {
                        write_anon_memory(
                            w,
                            crate::heap_trim::AnonMemory {
                                resident: 4096,
                                swap,
                            },
                        )
                    })
                    .unwrap();
                let body = String::from_utf8(body).unwrap();
                assert!(body.contains("# TYPE process_anonymous_resident_memory_bytes gauge\n"));
                assert!(body.contains("\nprocess_anonymous_resident_memory_bytes 4096\n"));
                if let Some(bytes) = swap {
                    assert!(body.contains("# TYPE process_swap_memory_bytes gauge\n"));
                    assert!(body.contains(&format!("\nprocess_swap_memory_bytes {bytes}\n")));
                } else {
                    assert!(!body.contains("process_swap_memory_bytes"));
                }
            }
        }
    }

    #[test]
    fn endpoint_includes_build_and_process_in_one_exposition() {
        for format in [Format::PrometheusText004, Format::OpenMetrics100] {
            let body = String::from_utf8(encode(
                format,
                &rk_mvcc_cacher::MvccCacher::new().snapshot(),
            ))
            .unwrap();
            let info = body
                .lines()
                .find(|l| l.starts_with("kubernetes_build_info{"))
                .unwrap();
            assert!(info.contains(&format!("git_version=\"{}\"", rk_apiserver::KUBE_VERSION)));
            assert!(info.contains("major=\"1\"") && info.contains("minor=\"38\""));
            assert!(info.ends_with(" 1"));
            assert_eq!(
                body.matches("# EOF\n").count(),
                usize::from(format == Format::OpenMetrics100)
            );
            if format == Format::OpenMetrics100 {
                assert!(body.ends_with("# EOF\n"));
            }
            #[cfg(target_os = "linux")]
            if let Some(memory) = crate::heap_trim::AnonMemory::read() {
                assert_eq!(
                    body.matches("\nprocess_anonymous_resident_memory_bytes ")
                        .count(),
                    1
                );
                assert_eq!(
                    body.matches("\nprocess_swap_memory_bytes ").count(),
                    usize::from(memory.swap.is_some())
                );
            }
            #[cfg(target_os = "linux")]
            if process_sample().is_some() {
                assert!(
                    body.lines()
                        .any(|l| l.starts_with("process_cpu_seconds_total "))
                );
                assert!(
                    body.lines()
                        .any(|l| l.starts_with("process_resident_memory_bytes "))
                );
            }
        }
    }

    #[tokio::test]
    async fn metrics_async_negotiates_encoding() {
        let snap = rk_mvcc_cacher::MvccCacher::new().snapshot();
        let plain = metrics_rest_response_async(
            || Arc::clone(&snap),
            None,
            None,
            ScrapeStoreContext::default(),
            "GET",
            "get",
            "text/plain",
            "identity",
        )
        .await;
        assert_eq!(plain.code, 200);
        assert!(
            !plain
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Encoding"))
        );

        let gz = metrics_rest_response_async(
            || Arc::clone(&snap),
            None,
            None,
            ScrapeStoreContext::default(),
            "GET",
            "get",
            "text/plain",
            "gzip, identity;q=0",
        )
        .await;
        assert_eq!(gz.code, 200);
        assert!(
            gz.headers
                .iter()
                .any(|(k, v)| *k == "Content-Encoding" && v == "gzip")
        );
        assert!(
            gz.headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
        );
        // Other tests update the global counters between requests. Check the
        // async payload against the same build, then round-trip one fixed scrape.
        let decoded = rk_apiserver::httpcache::gunzip(&gz.body, 4 * 1024 * 1024);
        let build = |body: &[u8]| {
            std::str::from_utf8(body)
                .unwrap()
                .lines()
                .find(|line| line.starts_with("kubernetes_build_info{"))
                .expect("missing build info")
                .to_owned()
        };
        assert_eq!(build(&decoded), build(&plain.body));
        let mut replay = plain;
        let expected = replay.body.clone();
        apply_metrics_encoding(&mut replay, "gzip, identity;q=0", "text/plain");
        assert_eq!(
            rk_apiserver::httpcache::gunzip(&replay.body, 4 * 1024 * 1024),
            expected
        );

        let rejected = metrics_rest_response_async(
            || Arc::clone(&snap),
            None,
            None,
            ScrapeStoreContext::default(),
            "GET",
            "get",
            "text/plain",
            "identity;q=0",
        )
        .await;
        assert_eq!(rejected.code, 406);
        assert!(
            rejected
                .headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
        );

        let before = WATCH[0].initial.get();
        WATCH[0].initial.inc_by(5);
        let del_rejected = metrics_rest_response_async(
            || Arc::clone(&snap),
            None,
            None,
            ScrapeStoreContext::default(),
            "DELETE",
            "delete",
            "text/plain",
            "identity;q=0",
        )
        .await;
        assert_eq!(del_rejected.code, 406);
        assert!(
            WATCH[0].initial.get() >= before + 5,
            "406 DELETE /metrics must not reset counters"
        );
    }

    #[test]
    fn watch_cache_initializations_increments_and_exposes_per_resource() {
        install_watch_metrics();
        let snap = rk_mvcc_cacher::MvccCacher::new().snapshot();
        let scrape = |accept: &str| {
            let resp = metrics_rest_response(
                || Arc::clone(&snap),
                None,
                None,
                &ScrapeStoreContext::default(),
                "GET",
                "get",
                accept,
            );
            assert_eq!(resp.code, 200);
            String::from_utf8(resp.body).unwrap()
        };
        let parse_all = |body: &str| -> u64 {
            assert!(
                body.lines().any(|l| {
                    l == "# HELP apiserver_watch_cache_initializations_total \
                          Counter of watch cache initializations broken by resource type."
                }),
                "missing HELP header"
            );
            assert!(
                body.lines()
                    .any(|l| l == "# TYPE apiserver_watch_cache_initializations_total counter"),
                "missing TYPE header"
            );
            let mut expected = None;
            for (group, resource) in [
                ("", "pods"),
                ("apps", "deployments"),
                ("", "events"),
                ("autoscaling", "horizontalpodautoscalers"),
            ] {
                let prefix = format!(
                    r#"apiserver_watch_cache_initializations_total{{group="{group}",resource="{resource}"}} "#
                );
                let mut matches = body.lines().filter_map(|l| l.strip_prefix(&prefix));
                let val: u64 = matches
                    .next()
                    .unwrap_or_else(|| panic!("missing sample for {prefix}"))
                    .parse()
                    .unwrap();
                assert!(matches.next().is_none(), "duplicate sample for {prefix}");
                if let Some(prev) = expected {
                    assert_eq!(val, prev, "scrape must report one consistent count");
                } else {
                    expected = Some(val);
                }
            }
            expected.unwrap()
        };

        let before = parse_all(&scrape("text/plain"));
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (raft, _) = rk_raft_store::RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap();
        let after_open = parse_all(&scrape("text/plain"));
        assert!(
            after_open > before,
            "RaftStore::open must increment watch cache initializations: {before} -> {after_open}"
        );
        raft.shutdown();

        let replacement = rk_mvcc_cacher::MvccCacher::new();
        replacement.record_initialized();
        let after_reinit = parse_all(&scrape("text/plain"));
        assert!(
            after_reinit > after_open,
            "re-initialization must increment watch cache initializations: {after_open} -> {after_reinit}"
        );

        let om = scrape("application/openmetrics-text; version=1.0.0");
        assert!(
            om.lines().any(|l| {
                l.starts_with(
                    r#"apiserver_watch_cache_initializations_total{group="",resource="pods"} "#,
                )
            }),
            "OpenMetrics scrape missing sample"
        );
    }

    #[test]
    fn metrics_rest_response_serves_delimited_protobuf_on_accept() {
        rk_metrics::global().apiserver().record_request(
            rk_metrics::ApiRequestLabels {
                verb: rk_metrics::ApiVerb::Get,
                dry_run: "",
                group: "",
                version: "v1",
                resource: "pods",
                subresource: "",
                scope: rk_metrics::RequestScope::Namespace,
                component: rk_metrics::DEFAULT_APISERVER_COMPONENT,
            },
            rk_metrics::HttpCode::Ok,
            std::time::Duration::from_millis(12),
        );
        let snap = rk_mvcc_cacher::MvccCacher::new().snapshot();
        let resp = metrics_rest_response(
            || Arc::clone(&snap),
            None,
            None,
            &ScrapeStoreContext::default(),
            "GET",
            "get",
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited",
        );
        assert_eq!(resp.code, 200);
        assert_eq!(
            resp.content_type,
            crate::metrics_proto::PROMETHEUS_PROTO_CONTENT_TYPE
        );
        assert!(!resp.body.is_empty());
        let mut pos = 0;
        let mut found_duration = false;
        while pos < resp.body.len() {
            let mut len = 0_usize;
            let mut shift = 0_u32;
            loop {
                let b = *resp.body.get(pos).expect("frame varint byte");
                pos += 1;
                len |= usize::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
            let frame = resp.body.get(pos..pos + len).expect("frame payload");
            pos += len;
            if frame
                .windows(b"apiserver_request_duration_seconds".len())
                .any(|w| w == b"apiserver_request_duration_seconds")
            {
                found_duration = true;
            }
        }
        assert_eq!(pos, resp.body.len());
        assert!(found_duration, "missing apiserver_request_duration_seconds");
    }

    #[test]
    fn scrape_populates_storage_db_size_and_subsystem_memory_gauges() {
        let store = rk_mvcc_cacher::MvccCacher::new();
        store
            .txn_sync(rk_store_api::TxnRequest::put(
                "/registry/configmaps/default/sample",
                "payload-bytes-1234",
            ))
            .unwrap();
        let snap = store.snapshot();
        let ring_bytes = store.stats().ring_bytes as u64;

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("checkpoints")).unwrap();
        std::fs::write(dir.path().join("wal/seg-0001.wal"), vec![0u8; 4096]).unwrap();
        std::fs::write(dir.path().join("checkpoints/ckpt-1.bin"), vec![1u8; 1024]).unwrap();

        // A concurrent scrape must not overwrite the fixture's storage gauges.
        static REGISTRY: rk_metrics::MetricsRegistry = rk_metrics::MetricsRegistry::new();
        let body = String::from_utf8(encode_registry(
            &REGISTRY,
            Format::PrometheusText004,
            &snap,
            None,
            None,
            &ScrapeStoreContext {
                ring_bytes,
                storage_dir: Some(dir.path().to_path_buf()),
            },
        ))
        .unwrap();

        assert!(
            body.lines()
                .any(|l| l == "apiserver_storage_db_total_size_in_bytes 5120"),
            "missing db total size gauge: {body}"
        );
        assert!(
            body.lines().any(|l| l
                == r#"apiserver_storage_size_bytes{storage_cluster_id="rustkube-local"} 5120"#),
            "missing storage size gauge: {body}"
        );
        let expected_cacher = 18u64 + ring_bytes;
        assert!(
            body.lines().any(|l| {
                l == format!(r#"rustkube_memory_bytes{{subsystem="cacher"}} {expected_cacher}"#)
            }),
            "missing cacher memory gauge: {body}"
        );
        #[cfg(target_os = "linux")]
        if process_sample().is_some() {
            assert!(
                body.lines().any(|l| {
                    l.starts_with(r#"rustkube_memory_bytes{subsystem="apiserver"} "#)
                        && !l.ends_with(" 0")
                }),
                "apiserver memory gauge should be populated from RSS: {body}"
            );
        }
    }
}
