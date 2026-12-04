//! `rk-apiserver` integration suite (one test binary).
//!
//! * [`compat`] — all 7 upstream golden transcripts + `K8sModelOracle`
//!   differential sweep over `MvccCacher` and `SimKvStore`.
//! * [`semantics`] — REST-level v1.37 semantics.
//! * [`loopback`] — in-process `RkClient`.
//! * [`http`] — hyper HTTP/1.1 + HTTP/2 (+ TLS / mTLS) end-to-end.
//! * [`conformance`] — regression tests for the upstream-conformance and
//!   security fixes (authn/authz, admission, lifecycle, strategies).
//! * [`r3`] — regression tests for the R3 review findings (pinned RBAC
//!   snapshots, eviction reconciliation, shared-storage Service
//!   allocation, watch options, status invariants, legacy Secrets).
//! * [`r4`] — regression tests for the R4 review findings (atomic Service
//!   reservations under `UncertainWrite` / cancellation, IPv6 ClusterIPs,
//!   NodePort seeding, eviction UID pinning and PDB pagination, encoded
//!   watch keys, PVC class names).
//! * [`r5`] — regression tests for the R5 review findings (one conditional
//!   `batch_txn` per Service write: queued / cancelled / concurrent / stale
//!   writes, `UncertainWrite`, legacy reservation owners, cross-UID updates;
//!   PDB re-checks on (dry-run) eviction retries; explicit and TCP + UDP
//!   shared NodePorts).
//! * [`r6`] — regression tests for the R6 review findings (a create never
//!   adopts a legacy reservation, one-time orphan reclaim, update racing a
//!   re-create onto its port, dry-run eviction charges, per-protocol
//!   automatic NodePort sharing, client field paths of lost values).
//! * [`r7`] — regression tests for the R7 review findings (a same-owner
//!   orphan reservation newly held on update is preconditioned, conflict
//!   diagnosis at one pinned revision, `spec.clusterIP` vs
//!   `spec.clusterIPs[0]` field paths of a lost ClusterIP).
//! * [`ssa`] — server-side apply and `managedFields` tracking (conflicts,
//!   `force`, pruning, status / scale isolation, create-on-apply RBAC,
//!   option and YAML validation, protobuf round trips).
//! * [`ssa_r1`] — regression tests for the SSA R1 review findings (pinned
//!   apply revisions, uid on create, `before-first-apply`, Secret
//!   `stringData`, `/scale` apply, `/status` metadata, typed retries).
//! * [`ssa_r2`] — regression tests for the SSA R2 review findings (explicit
//!   resourceVersions checked against the merge input, Service `/status`
//!   finalization, `/scale` namespace / ownership / timestamps, upstream
//!   `/status` metadata strategies, escaped `managedFields: []`).
//! * [`discovery_openapi`] — legacy + aggregated (v2) discovery and OpenAPI
//!   v2 / v3 serving: negotiation, ETag / `304`, gzip, gnostic protobuf,
//!   `?hash=` caching, `openapi.gz` bundles, live catalog invalidation and
//!   non-resource RBAC.
//! * [`node_proxy`] — `pods/{log,exec,attach,portforward,proxy}`,
//!   `services/proxy`, `nodes/proxy` through a real mTLS
//!   `rk-kubelet-streaming` kubelet (WebSocket v5 + SPDY/3.1 tunnels,
//!   kubelet certificate verification, exact subresource RBAC).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::large_futures,
    clippy::needless_pass_by_value,
    clippy::format_push_string,
    unreachable_pub,
    missing_docs
)]

mod common;
mod compat;
mod conformance;
mod discovery_openapi;
mod http;
mod loopback;
mod node_proxy;
mod r3;
mod r4;
mod r5;
mod r6;
mod r7;
mod semantics;
mod ssa;
mod ssa_r1;
mod ssa_r2;
