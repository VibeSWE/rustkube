//! Online streaming `POST /raft/snapshot` handler (HA + single-node).
//!
//! Captures an atomic point-in-time MVCC snapshot (after a linearizable `ReadIndex`
//! barrier by default in HA mode, or local `serializable` state when explicitly
//! requested) and streams a portable `RKSNAP` archive off-loop without writing to
//! `CheckpointStore` or buffering the full snapshot in memory.
//!
//! At-rest encrypted values (`k8s:enc:`) are copied verbatim from the underlying raw
//! store; no KMS or AEAD key is consulted.

use std::io::{self, Write as _};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use http::{Response, StatusCode};
use rk_apiserver::rest::error_response;
use rk_apiserver::{ApiError, Authorizer, AuthzAttributes, Decision};
use rk_client_api::Identity;
use rk_raft_store::RaftStore;
use rk_raft_store::ha::{HaRaftStore, ReadConsistency, Role};
use rk_raft_store_snapshot::{CaptureMeta, SourceIdentity, SourceKind, write_mvcc_snapshot};
use rk_store_api::{KvStore as _, Revision};
use rk_wire::Method;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::{ResBody, full};

/// Maximum number of concurrent online snapshot streams per API listener.
pub(super) const MAX_CONCURRENT_SNAPSHOTS: usize = 2;
/// Outbound streaming chunk size (64 KiB).
const SNAPSHOT_CHUNK_BYTES: usize = 64 * 1024;
/// Bounded channel depth between the blocking encoder and HTTP writer (~512 KiB peak).
const SNAPSHOT_STREAM_CHUNKS: usize = 8;
/// Maximum wait for `ReadIndex` + atomic capture on the store event loop.
const SNAPSHOT_CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time a chunk may wait for a slow client before aborting and dropping the
/// pinned `Arc<Snapshot>`.
const SNAPSHOT_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Media type returned for streamed `RKSNAP` archives.
const SNAPSHOT_CONTENT_TYPE: &str = "application/octet-stream";

#[derive(Clone, Copy, Debug)]
struct SnapshotQuery {
    consistency: ReadConsistency,
    min_revision: Option<Revision>,
}

fn parse_query(query: Option<&str>) -> Result<SnapshotQuery, String> {
    let mut consistency = ReadConsistency::Linearizable;
    let mut min_revision = None;
    let Some(raw) = query else {
        return Ok(SnapshotQuery {
            consistency,
            min_revision,
        });
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "consistency" => {
                consistency = match v {
                    "" | "linearizable" => ReadConsistency::Linearizable,
                    "serializable" => ReadConsistency::Serializable,
                    other => {
                        return Err(format!(
                            "invalid consistency {other:?}: expected linearizable or serializable"
                        ));
                    }
                };
            }
            "minRevision" => {
                let n = v.parse::<u64>().map_err(|_err| {
                    format!("invalid minRevision {v:?}: expected an unsigned integer")
                })?;
                min_revision = Some(Revision(n));
            }
            _ => {}
        }
    }
    Ok(SnapshotQuery {
        consistency,
        min_revision,
    })
}

#[cold]
#[inline(never)]
fn status_err(
    accept: &str,
    code: u16,
    reason_key: &str,
    msg: String,
    retry_after: Option<&'static str>,
) -> (Response<ResBody>, u16, String) {
    let mut resp = full(error_response(
        accept,
        &ApiError::from_status(rk_api_meta::Status::failure(
            i32::from(code),
            reason_key,
            msg.clone(),
        )),
    ));
    if let Some(secs) = retry_after {
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static(secs));
    }
    (resp, code, msg)
}

/// Bridges `std::io::Write` on a blocking thread into a bounded `mpsc` channel with a
/// per-chunk stall timeout so a slow client cannot pin an `Arc<Snapshot>` indefinitely.
struct ChannelWriter {
    buf: BytesMut,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    handle: tokio::runtime::Handle,
    stall_timeout: Duration,
}

impl ChannelWriter {
    fn new(
        tx: mpsc::Sender<Result<Bytes, io::Error>>,
        handle: tokio::runtime::Handle,
        stall_timeout: Duration,
    ) -> Self {
        Self {
            buf: BytesMut::with_capacity(SNAPSHOT_CHUNK_BYTES),
            tx,
            handle,
            stall_timeout,
        }
    }

    fn send_chunk(&mut self, chunk: Bytes) -> io::Result<()> {
        match self.handle.block_on(tokio::time::timeout(
            self.stall_timeout,
            self.tx.send(Ok(chunk)),
        )) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snapshot client disconnected",
            )),
            Err(_) => {
                drop(self.tx.try_send(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "snapshot client stalled",
                ))));
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "snapshot client stalled",
                ))
            }
        }
    }
}

impl io::Write for ChannelWriter {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(src);
        while self.buf.len() >= SNAPSHOT_CHUNK_BYTES {
            let chunk = self.buf.split_to(SNAPSHOT_CHUNK_BYTES).freeze();
            self.send_chunk(chunk)?;
        }
        Ok(src.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = self.buf.split().freeze();
            self.send_chunk(chunk)?;
        }
        Ok(())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn spawn_stream(
    permit: OwnedSemaphorePermit,
    capture: rk_raft_store::StoreCapture,
    meta: CaptureMeta,
    identity: SourceIdentity,
    linearizable: bool,
    caller: String,
) -> Response<ResBody> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(SNAPSHOT_STREAM_CHUNKS);
    let handle = tokio::runtime::Handle::current();
    let created = unix_now();
    let head_rev = meta.head_rev.get();
    let consistency_hdr = if linearizable {
        "linearizable"
    } else {
        "serializable"
    };
    tokio::task::spawn_blocking(move || {
        // Hold `permit` and `capture` until encoding finishes or the client disconnects.
        let _permit = permit;
        let tx_err = tx.clone();
        let mut cw = ChannelWriter::new(tx, handle, SNAPSHOT_WRITE_STALL_TIMEOUT);
        let res =
            write_mvcc_snapshot(&mut cw, &capture, &meta, &identity, created).and_then(|_| {
                cw.flush().map_err(|e| {
                    rk_raft_store_snapshot::Error::new(
                        rk_raft_store_snapshot::ErrorKind::Io,
                        format!("flush snapshot stream: {e}"),
                    )
                })
            });
        if let Err(e) = res {
            drop(tx_err.try_send(Err(io::Error::other(e.to_string()))));
            let _ = (&caller, head_rev);
        }
        drop(cw);
        drop(capture);
    });
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static(SNAPSHOT_CONTENT_TYPE),
        )
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(
            "x-rustkube-snapshot-consistency",
            HeaderValue::from_static(consistency_hdr),
        );
    if let Ok(rev_val) = HeaderValue::from_str(&head_rev.to_string()) {
        builder = builder.header("x-rustkube-snapshot-revision", rev_val);
    }
    builder
        .body(ResBody::FallibleChannel(rx))
        .unwrap_or_else(|_| Response::new(ResBody::Full(Some(Bytes::new()))))
}

/// Handles `POST /raft/snapshot` on the authenticated API listener.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn handle_raft_snapshot(
    ha_store: Option<&Arc<HaRaftStore>>,
    single_store: Option<&RaftStore>,
    snapshot_slots: &Arc<Semaphore>,
    shutting_down: bool,
    authz: &dyn Authorizer,
    identity: &Identity,
    method: Method,
    query: Option<&str>,
    accept: &str,
) -> (Response<ResBody>, u16, String) {
    if method != Method::Post {
        let msg = "only POST is allowed on /raft/snapshot".to_owned();
        let (mut resp, code, reason) = status_err(accept, 405, "MethodNotAllowed", msg, None);
        resp.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("POST"));
        return (resp, code, reason);
    }
    let attrs = AuthzAttributes {
        identity,
        verb: "create",
        resource_request: false,
        api_group: "",
        api_version: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path: "/raft/snapshot",
        field_selector: "",
        label_selector: "",
    };
    if let Decision::Deny(reason) = authz.authorize(&attrs) {
        let msg = if reason.is_empty() {
            format!(
                "forbidden: User {:?} cannot create path \"/raft/snapshot\"",
                identity.username
            )
        } else {
            format!(
                "forbidden: User {:?} cannot create path \"/raft/snapshot\": {reason}",
                identity.username
            )
        };
        return status_err(accept, 403, "Forbidden", msg, None);
    }
    if shutting_down {
        return status_err(
            accept,
            503,
            "ServiceUnavailable",
            "server is shutting down".to_owned(),
            Some("2"),
        );
    }
    let parsed = match parse_query(query) {
        Ok(q) => q,
        Err(msg) => return status_err(accept, 400, "BadRequest", msg, None),
    };
    if ha_store.is_none() && single_store.is_none() {
        return status_err(
            accept,
            501,
            "NotImplemented",
            "online snapshots are not supported by this storage backend".to_owned(),
            None,
        );
    }
    let Ok(permit) = Arc::clone(snapshot_slots).try_acquire_owned() else {
        return status_err(
            accept,
            503,
            "ServiceUnavailable",
            "too many concurrent snapshot streams".to_owned(),
            Some("2"),
        );
    };

    let (store_capture, meta, src_identity, linearizable) = if let Some(ha) = ha_store {
        let captured = match tokio::time::timeout(
            SNAPSHOT_CAPTURE_TIMEOUT,
            ha.capture_with(parsed.consistency),
        )
        .await
        {
            Ok(Ok(cap)) => cap,
            Ok(Err(e)) => {
                return status_err(
                    accept,
                    503,
                    "ServiceUnavailable",
                    format!("HA snapshot capture failed: {e}"),
                    Some("1"),
                );
            }
            Err(_) => {
                return status_err(
                    accept,
                    504,
                    "Timeout",
                    "timed out waiting for HA snapshot capture".to_owned(),
                    Some("2"),
                );
            }
        };
        let head = captured.capture.snapshot.revision();
        let meta = CaptureMeta {
            head_rev: head,
            compacted_rev: captured.capture.compacted_rev.min(head),
            term: captured.term,
            applied_index: captured.applied_index,
            source: SourceKind::Live,
        };
        let src_identity = SourceIdentity {
            cluster_id: if captured.cluster_id != 0 {
                format!("{:016x}", captured.cluster_id)
            } else {
                String::new()
            },
            node_id: captured.node_id.to_string(),
            voters: captured
                .membership
                .voters()
                .iter()
                .map(ToString::to_string)
                .collect(),
        };
        (captured.capture, meta, src_identity, captured.linearizable)
    } else if let Some(single) = single_store {
        if single.is_fenced() {
            return status_err(
                accept,
                503,
                "ServiceUnavailable",
                "store is shut down or poisoned".to_owned(),
                Some("1"),
            );
        }
        let cloned = single.clone();
        let captured = match tokio::time::timeout(
            SNAPSHOT_CAPTURE_TIMEOUT,
            tokio::task::spawn_blocking(move || cloned.capture_blocking()),
        )
        .await
        {
            Ok(Ok(Ok(cap))) => cap,
            Ok(Ok(Err(e))) => {
                return status_err(
                    accept,
                    503,
                    "ServiceUnavailable",
                    format!("snapshot capture failed: {e}"),
                    Some("1"),
                );
            }
            Ok(Err(_)) => {
                return status_err(
                    accept,
                    500,
                    "InternalError",
                    "snapshot capture task aborted".to_owned(),
                    None,
                );
            }
            Err(_) => {
                return status_err(
                    accept,
                    504,
                    "Timeout",
                    "timed out waiting for snapshot capture".to_owned(),
                    Some("2"),
                );
            }
        };
        let head = captured.snapshot.revision();
        let meta = CaptureMeta {
            head_rev: head,
            compacted_rev: captured.compacted_rev.min(head),
            term: 0,
            applied_index: 0,
            source: SourceKind::Live,
        };
        (captured, meta, SourceIdentity::default(), true)
    } else {
        return status_err(
            accept,
            501,
            "NotImplemented",
            "online snapshots are not supported by this storage backend".to_owned(),
            None,
        );
    };

    if let Some(min_rev) = parsed.min_revision {
        if meta.head_rev < min_rev {
            return status_err(
                accept,
                409,
                "Conflict",
                format!(
                    "snapshot head revision {} is below minRevision {}",
                    meta.head_rev.get(),
                    min_rev.get()
                ),
                None,
            );
        }
    }

    let resp = spawn_stream(
        permit,
        store_capture,
        meta,
        src_identity,
        linearizable,
        identity.username.clone(),
    );
    (resp, 200, String::new())
}

/// Handles `GET /raft/status` on the authenticated API listener.
pub(super) async fn handle_raft_status(
    ha: &Arc<HaRaftStore>,
    authz: &dyn Authorizer,
    identity: &Identity,
    method: Method,
    accept: &str,
) -> (Response<ResBody>, u16, String) {
    if method != Method::Get {
        let msg = "only GET is allowed on /raft/status".to_owned();
        let resp = full(error_response(
            accept,
            &ApiError::from_status(rk_api_meta::Status::failure(
                405,
                "MethodNotAllowed",
                msg.clone(),
            )),
        ));
        return (resp, 405, msg);
    }
    let attrs = AuthzAttributes {
        identity,
        verb: "get",
        resource_request: false,
        api_group: "",
        api_version: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path: "/raft/status",
        field_selector: "",
        label_selector: "",
    };
    if let Decision::Deny(reason) = authz.authorize(&attrs) {
        let msg = if reason.is_empty() {
            format!(
                "forbidden: User {:?} cannot get path \"/raft/status\"",
                identity.username
            )
        } else {
            format!(
                "forbidden: User {:?} cannot get path \"/raft/status\": {reason}",
                identity.username
            )
        };
        let resp = full(error_response(
            accept,
            &ApiError::from_status(rk_api_meta::Status::failure(403, "Forbidden", msg.clone())),
        ));
        return (resp, 403, msg);
    }
    let store = Arc::clone(ha);
    let sampled = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || store.status()),
    )
    .await;
    let st = match sampled {
        Ok(Ok(Ok(st))) => Some(st),
        _ => None,
    };
    let (commit, applied) = ha.raft_indices();
    let role = st.as_ref().map_or("unknown", |s| match s.role {
        Role::Follower => "follower",
        Role::PreCandidate => "pre-candidate",
        Role::Candidate => "candidate",
        Role::Leader => "leader",
    });
    let payload = serde_json::json!({
        "id": ha.id(),
        "role": role,
        "term": st.as_ref().map_or_else(|| ha.term_hint(), |s| s.term),
        "leader": st.as_ref().map_or_else(|| ha.leader_hint(), |s| s.leader),
        "commit": st.as_ref().map_or(commit, |s| s.commit),
        "applied": st.as_ref().map_or(applied, |s| s.applied),
        "revision": ha.current_revision().get(),
        "poisoned": st.as_ref().is_some_and(|s| s.poisoned) || ha.is_closed(),
        "poison_reason": ha.poison_reason(),
        "wal_v3_missing": st.as_ref().map_or_else(Vec::new, |s| s.wal_v3_missing.clone()),
    });
    let resp = full(rk_apiserver::RestResponse {
        code: 200,
        content_type: "application/json",
        body: payload.to_string().into_bytes(),
        ..rk_apiserver::RestResponse::default()
    });
    (resp, 200, String::new())
}
