//! Observability counters, gauges, and optional `/healthz` + `/metrics` HTTP
//! endpoint backed by `rk-metrics`.

use core::convert::Infallible;
use core::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rk_informer::ShutdownSignal;
use rk_metrics::{Counter, Gauge, PROMETHEUS_CONTENT_TYPE};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::error::MirrorError;

/// Lock-free atomic observability state for one shadow-mirror instance.
#[derive(Debug, Default)]
pub struct MirrorMetrics {
    /// Total target object creates replayed.
    pub creates_total: Counter,
    /// Total target object updates replayed.
    pub updates_total: Counter,
    /// Total target object deletes replayed.
    pub deletes_total: Counter,
    /// Total target `/status` subresource updates replayed.
    pub status_updates_total: Counter,
    /// Total full relists performed (initial, `410 Gone`, or periodic reconcile).
    pub relists_total: Counter,
    /// Total target orphan objects pruned after relist reconciliation.
    pub orphan_prunes_total: Counter,
    /// Total transient or replay errors observed.
    pub errors_total: Counter,
    /// Total read-only HTTP `GET` operations issued against the source cluster.
    pub source_gets_total: Counter,
    /// Total watch bookmarks observed from the source cluster.
    pub bookmarks_total: Counter,
    /// Total owner-triggered dependent repairs executed by the dependent
    /// collection's single writer.
    pub owner_repairs_total: Counter,
    /// Total relists of a collection (or `--once` retry rounds) run to
    /// re-evaluate HELD objects (R18) — separate from owner repairs.
    pub held_retries_total: Counter,
    /// Total objects deferred (held) because the target object kept changing
    /// under every bounded provenance-pinned write attempt — live target-side
    /// churn such as a Node heartbeat — instead of aborting the pass.
    pub contended_deferrals_total: Counter,
    /// Current number of mirrored CRDs established on target.
    pub crds_mirrored: Gauge,
    /// Current number of GVRs that completed initial sync.
    pub synced_gvrs: Gauge,
    /// Current number of active per-GVR watch tasks.
    pub active_watchers: Gauge,
    /// Current number of incomplete items (failed discovery group/versions,
    /// source GVRs missing on target, and CR watchers awaiting retry).
    /// `/readyz` stays `503` until this is `0`.
    pub pending_gvrs: Gauge,
    /// Current number of objects the mirror HOLDS instead of writing: an
    /// exclusion conflict, an unmet excluded prerequisite, or a Pod whose
    /// ephemeral containers the target cannot take yet. `/readyz` stays
    /// `503` until this is `0`.
    pub held_objects: Gauge,
    /// Current number of active per-GVR watchers unable to classify, watch, or
    /// relist their collection (e.g. persistent `403`/`503` on live CRD probe
    /// or relist, R22 P1-9). `/readyz` stays `503` until this is `0`.
    pub unhealthy_watchers: Gauge,
    /// On-demand held-object report source (P2-3: recording a hold updates only
    /// the O(1) `held_objects` atomic gauge; formatting happens only when
    /// `/readyz` or a caller requests [`Self::held_report`]).
    held_source: std::sync::Mutex<Option<Arc<crate::engine::HeldObjects>>>,
    /// Optional fallback static report (used only when no `HeldObjects` source
    /// is attached).
    held_report: std::sync::Mutex<String>,
    bootstrap_complete: AtomicBool,
}

/// Point-in-time JSON-serializable snapshot of [`MirrorMetrics`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    /// Whether phased bootstrap (CRDs -> Namespaces -> initial GVR sync) completed.
    pub bootstrap_complete: bool,
    /// Total target creates.
    pub creates_total: u64,
    /// Total target updates.
    pub updates_total: u64,
    /// Total target deletes.
    pub deletes_total: u64,
    /// Total target `/status` updates.
    pub status_updates_total: u64,
    /// Total relists performed.
    pub relists_total: u64,
    /// Total target orphans pruned.
    pub orphan_prunes_total: u64,
    /// Total errors observed.
    pub errors_total: u64,
    /// Total source HTTP `GET` operations issued.
    pub source_gets_total: u64,
    /// Total watch bookmarks received.
    pub bookmarks_total: u64,
    /// Total owner-triggered dependent repairs executed.
    pub owner_repairs_total: u64,
    /// Total held-object retry relists.
    pub held_retries_total: u64,
    /// Total objects deferred because the target object kept changing.
    pub contended_deferrals_total: u64,
    /// Mirrored CRD count.
    pub crds_mirrored: i64,
    /// Synced GVR count.
    pub synced_gvrs: i64,
    /// Active watcher count.
    pub active_watchers: i64,
    /// Incomplete discovery / missing-GVR / watcher-retry items.
    pub pending_gvrs: i64,
    /// Objects held (not fully mirrored) awaiting an operator or the target.
    pub held_objects: i64,
    /// Active per-GVR watchers currently unhealthy (probe/watch/relist outage).
    pub unhealthy_watchers: i64,
}

impl MirrorMetrics {
    /// Allocates a new zero-initialized [`MirrorMetrics`] handle.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Marks phased bootstrap complete (flips `/healthz` readiness state).
    pub fn set_bootstrap_complete(&self, ready: bool) {
        self.bootstrap_complete.store(ready, Ordering::Release);
    }

    /// Whether phased bootstrap has completed.
    #[must_use]
    pub fn is_bootstrap_complete(&self) -> bool {
        self.bootstrap_complete.load(Ordering::Acquire)
    }

    /// Ready = bootstrap complete AND every non-excluded GVR discovered,
    /// served on target, and watched (`pending_gvrs == 0`) AND no object
    /// held back (`held_objects == 0`) AND no active watcher unhealthy
    /// (`unhealthy_watchers == 0`, R22 P1-9).
    ///
    /// [`Self::held_report`] says which objects are held, and why.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.is_bootstrap_complete()
            && self.pending_gvrs.get() == 0
            && self.held_objects.get() == 0
            && self.unhealthy_watchers.get() == 0
    }

    /// Attaches the live [`crate::engine::HeldObjects`] registry so
    /// [`Self::held_report`] renders a snapshot on demand in O(N) only when
    /// queried, keeping each hold/release O(1) for the gauge (P2-3).
    pub(crate) fn attach_held_source(&self, held: Arc<crate::engine::HeldObjects>) {
        *self
            .held_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(held);
    }

    /// Replaces the fallback held-object report (used only when no live
    /// [`crate::engine::HeldObjects`] registry is attached).
    pub fn set_held_report(&self, report: String) {
        *self
            .held_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = report;
    }

    /// The current held-object report: empty when nothing is held,
    /// otherwise one `held: <gvr> <name> is held: <reason>` line per object.
    /// Rendered on demand from the attached held registry (P2-3).
    #[must_use]
    pub fn held_report(&self) -> String {
        let source = self
            .held_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(held) = source {
            return held.render_report();
        }
        self.held_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Captures a point-in-time snapshot of all counters and gauges.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            bootstrap_complete: self.is_bootstrap_complete(),
            creates_total: self.creates_total.get(),
            updates_total: self.updates_total.get(),
            deletes_total: self.deletes_total.get(),
            status_updates_total: self.status_updates_total.get(),
            relists_total: self.relists_total.get(),
            orphan_prunes_total: self.orphan_prunes_total.get(),
            errors_total: self.errors_total.get(),
            source_gets_total: self.source_gets_total.get(),
            bookmarks_total: self.bookmarks_total.get(),
            owner_repairs_total: self.owner_repairs_total.get(),
            held_retries_total: self.held_retries_total.get(),
            contended_deferrals_total: self.contended_deferrals_total.get(),
            crds_mirrored: self.crds_mirrored.get(),
            synced_gvrs: self.synced_gvrs.get(),
            active_watchers: self.active_watchers.get(),
            pending_gvrs: self.pending_gvrs.get(),
            held_objects: self.held_objects.get(),
            unhealthy_watchers: self.unhealthy_watchers.get(),
        }
    }

    /// Renders metrics in Prometheus 0.0.4 text exposition format.
    #[must_use]
    pub fn encode_prometheus(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(2048);
        write_counter(
            &mut out,
            "rk_shadow_mirror_creates_total",
            "Total target object creates replayed by rk-shadow-mirror.",
            snap.creates_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_updates_total",
            "Total target object updates replayed by rk-shadow-mirror.",
            snap.updates_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_deletes_total",
            "Total target object deletes replayed by rk-shadow-mirror.",
            snap.deletes_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_status_updates_total",
            "Total target /status subresource updates replayed by rk-shadow-mirror.",
            snap.status_updates_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_relists_total",
            "Total full relists performed by rk-shadow-mirror.",
            snap.relists_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_orphan_prunes_total",
            "Total target orphan objects pruned after relist reconciliation.",
            snap.orphan_prunes_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_errors_total",
            "Total transient or replay errors observed by rk-shadow-mirror.",
            snap.errors_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_source_gets_total",
            "Total read-only GET operations issued against the source cluster.",
            snap.source_gets_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_bookmarks_total",
            "Total watch BOOKMARK frames observed from the source cluster.",
            snap.bookmarks_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_owner_repairs_total",
            "Total owner-triggered dependent repairs executed by the dependent's single writer.",
            snap.owner_repairs_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_held_retries_total",
            "Total relists run to re-evaluate held objects (separate from owner repairs).",
            snap.held_retries_total,
        );
        write_counter(
            &mut out,
            "rk_shadow_mirror_contended_deferrals_total",
            "Total objects deferred (held) because the target object kept changing under every bounded write attempt.",
            snap.contended_deferrals_total,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_crds_mirrored",
            "Current number of CRDs mirrored and established on target.",
            snap.crds_mirrored,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_synced_gvrs",
            "Current number of GVRs that completed initial synchronization.",
            snap.synced_gvrs,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_active_watchers",
            "Current number of active per-GVR watch tasks.",
            snap.active_watchers,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_pending_gvrs",
            "Failed discovery groups, GVRs missing on target, and watchers awaiting retry.",
            snap.pending_gvrs,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_held_objects",
            "Objects held back (exclusion conflict, unmet excluded prerequisite, or pending subresource).",
            snap.held_objects,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_unhealthy_watchers",
            "Active per-GVR watchers unable to classify, watch, or relist their collection.",
            snap.unhealthy_watchers,
        );
        write_gauge(
            &mut out,
            "rk_shadow_mirror_bootstrap_complete",
            "1 when initial phased bootstrap has completed, 0 otherwise.",
            i64::from(snap.bootstrap_complete),
        );
        out
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _r1 = writeln!(out, "# HELP {name} {help}");
    let _r2 = writeln!(out, "# TYPE {name} counter");
    let _r3 = writeln!(out, "{name} {value}");
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: i64) {
    let _r1 = writeln!(out, "# HELP {name} {help}");
    let _r2 = writeln!(out, "# TYPE {name} gauge");
    let _r3 = writeln!(out, "{name} {value}");
}

/// Running handle for the optional `/healthz` + `/metrics` observability server.
#[derive(Debug)]
pub struct StatusServerHandle {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl StatusServerHandle {
    /// Bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Waits for the server task to finish after shutdown is signaled.
    pub async fn join(self) {
        drop(self.task.await);
    }
}

/// Binds and spawns the optional HTTP `/healthz`, `/readyz`, and `/metrics`
/// observability server.
pub async fn spawn_status_server(
    addr: SocketAddr,
    metrics: Arc<MirrorMetrics>,
    mut shutdown: ShutdownSignal,
) -> Result<StatusServerHandle, MirrorError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| MirrorError::status_server(format!("bind {addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| MirrorError::status_server(format!("local_addr: {e}")))?;

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    serve_status_connection(stream, Arc::clone(&metrics));
                }
            }
        }
    });

    Ok(StatusServerHandle {
        addr: local_addr,
        task,
    })
}

fn serve_status_connection(stream: tokio::net::TcpStream, metrics: Arc<MirrorMetrics>) {
    drop(tokio::spawn(async move {
        let io = TokioIo::new(stream);
        let svc = service_fn(move |req: Request<Incoming>| {
            let m = Arc::clone(&metrics);
            async move { Ok::<_, Infallible>(handle_status_request(&req, &m)) }
        });
        drop(http1::Builder::new().serve_connection(io, svc).await);
    }));
}

fn handle_status_request(
    req: &Request<Incoming>,
    metrics: &MirrorMetrics,
) -> Response<Full<Bytes>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    }
    let wants_json = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));

    match req.uri().path() {
        "/healthz" | "/livez" => {
            if wants_json {
                json_response(StatusCode::OK, &metrics.snapshot())
            } else {
                text_response(StatusCode::OK, "ok\n")
            }
        }
        "/readyz" => {
            let status = if metrics.is_ready() {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            if wants_json {
                json_response(status, &metrics.snapshot())
            } else if status == StatusCode::OK {
                text_response(StatusCode::OK, "ok\n")
            } else {
                // R18 P1-9: say WHICH objects are held and why (a Service
                // address outside the target's range, ...).
                let mut body = "not ready\n".to_owned();
                body.push_str(&metrics.held_report());
                let mut resp = text_response(StatusCode::SERVICE_UNAVAILABLE, "");
                *resp.body_mut() = Full::new(Bytes::from(body));
                resp
            }
        }
        "/metrics" => {
            if wants_json {
                json_response(StatusCode::OK, &metrics.snapshot())
            } else {
                let body = metrics.encode_prometheus();
                let mut resp = Response::new(Full::new(Bytes::from(body)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
                );
                resp
            }
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found\n"),
    }
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, snap: &MetricsSnapshot) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(snap).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}
