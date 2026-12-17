//! Scrape-only collectors for the HTTPS metrics endpoint. Host I/O never
//! runs in the request counter or in the synchronous metrics kernel.

use std::sync::Arc;

use rk_apiserver::RestResponse;
use rk_apiserver::registry::{ALL, ResourceDef};
use rk_metrics::{
    Counter, FlushSink, Format, MetricType, MetricWriter, MetricsEncoder, PROMETHEUS_CONTENT_TYPE,
};
use rk_mvcc_cacher::{Snapshot, WatchActivity};

/// Producer of scrape-time storage controller gauges (controller-manager listener).
pub(crate) type MetricsSnapshotProvider =
    Arc<dyn Fn() -> Option<rk_metrics::StorageSnapshot> + Send + Sync>;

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

pub(crate) fn install_watch_metrics() {
    let _installed = rk_mvcc_cacher::set_watch_observer(on_watch_activity);
}

pub(crate) fn reset_watch_metrics() {
    for counters in &WATCH {
        counters.initial.reset();
        counters.terminated.reset();
    }
}

fn on_watch_activity(prefixes: &[bytes::Bytes], activity: WatchActivity) {
    if prefixes.is_empty() {
        return;
    }
    let Some((_, counters)) = ALL.iter().zip(&WATCH).find(|(def, _)| {
        prefixes.iter().all(|p| {
            p.starts_with(def.prefix.as_bytes())
                || def
                    .legacy_prefix()
                    .is_some_and(|old| p.starts_with(old.as_bytes()))
        })
    }) else {
        return;
    };
    match activity {
        WatchActivity::InitialEvents(n) => counters.initial.inc_by(n as u64),
        WatchActivity::QueueFull => counters.terminated.inc(),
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
    encode_with_apf_and_storage(format, snapshot, apf, None)
}

/// Builds the HTTP `/metrics` response payload for an authorized request.
///
/// On `delete`, resets the metrics registry and returns `"metrics reset\n"`.
/// Any other authorized method serves the Prometheus/OpenMetrics scrape
/// (non-canonical `head` spellings skip encoding altogether).
pub(crate) fn metrics_rest_response(
    snapshot: impl FnOnce() -> Arc<Snapshot>,
    apf: Option<&rk_apf::ApfController>,
    storage_controller: Option<&rk_metrics::StorageSnapshot>,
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
    let format = if accept.contains("application/openmetrics-text") {
        Format::OpenMetrics100
    } else {
        Format::PrometheusText004
    };
    let content_type = if format == Format::OpenMetrics100 {
        rk_metrics::OPENMETRICS_CONTENT_TYPE
    } else {
        PROMETHEUS_CONTENT_TYPE
    };
    let body = if verb == "head" && raw_method != "HEAD" {
        Vec::new()
    } else {
        encode_with_apf_and_storage(format, &snapshot(), apf, storage_controller)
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
pub(crate) async fn metrics_rest_response_async(
    snapshot: impl FnOnce() -> Arc<Snapshot>,
    apf: Option<Arc<rk_apf::ApfController>>,
    storage_controller: Option<rk_metrics::StorageSnapshot>,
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
) -> Vec<u8> {
    let mut body = Vec::new();
    let mut encoder = MetricsEncoder::new().with_format(format);
    #[allow(clippy::expect_used)] // writing to Vec<u8> is infallible
    encoder
        .encode_custom_to_io(&mut body, |w| {
            rk_metrics::global().encode(w)?;
            if let Some(storage_controller) = storage_controller {
                rk_metrics::encode_storage_snapshot(w, storage_controller)?;
            }
            storage_gauges(w, snapshot)?;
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
            if let Some((cpu, rss)) = process_sample() {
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
            Ok(())
        })
        .expect("writing to Vec<u8> is infallible");
    body
}

/// Report each built-in storage prefix once, even when discovery serves
/// multiple versions (HPA) or groups (Events) for the same objects. Include
/// pre-upgrade keys in the canonical collection, without decoding any values.
fn storage_gauges<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    snapshot: &Snapshot,
) -> Result<(), S::Error> {
    let mut rows: Vec<(&ResourceDef, usize, u64, &CacheCounters)> = Vec::with_capacity(ALL.len());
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
    let objects = "apiserver_resource_objects";
    w.write_header(
        objects,
        "Number of stored objects by API group and resource.",
        MetricType::Gauge,
    )?;
    for (def, count, _, _) in &rows {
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
    for (def, _, bytes, _) in &rows {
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
    for (def, _, _, counters) in &rows {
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
    for (def, _, _, counters) in &rows {
        w.write_counter_sample(
            terminated,
            &[("group", def.group), ("resource", def.resource)],
            counters.terminated.get(),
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
            assert!(info.contains("major=\"1\"") && info.contains("minor=\"37\""));
            assert!(info.ends_with(" 1"));
            assert_eq!(
                body.matches("# EOF\n").count(),
                usize::from(format == Format::OpenMetrics100)
            );
            if format == Format::OpenMetrics100 {
                assert!(body.ends_with("# EOF\n"));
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
        let stable_lines = |raw: &[u8]| -> Vec<String> {
            String::from_utf8(raw.to_vec())
                .unwrap()
                .lines()
                .filter(|l| {
                    !l.starts_with("process_cpu_seconds_total ")
                        && !l.starts_with("process_resident_memory_bytes ")
                })
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            stable_lines(&rk_apiserver::httpcache::gunzip(&gz.body, 4 * 1024 * 1024)),
            stable_lines(&plain.body)
        );

        let rejected = metrics_rest_response_async(
            || Arc::clone(&snap),
            None,
            None,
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
}
