//! `rk-apiserver` integration suite (one test binary).
//!
//! * [`audit2_meta`] — round-2 audit batch A2-P2-META (finalizer names,
//!   PUT uid preconditions, ControllerRevision validation, StatefulSet
//!   claim-template type meta, DaemonSet template generation).
//! * [`admission_policy_webhooks`] — admission / conversion webhooks over
//!   real mTLS mock servers and `Validating` / `MutatingAdmissionPolicy`.
//! * [`admission_prefetch`] — admission snapshot reads follow each
//!   plugin's declared state needs (Pod status / resize / ephemeral writes).
//! * [`admission_psa_quota`] — Pod Security Admission, `ResourceQuota`
//!   (atomic accounting, no overshoot under concurrency) and `LimitRanger`
//!   through the REST layer.
//! * [`compat`] — all 7 upstream golden transcripts + `K8sModelOracle`
//!   differential sweep over `MvccCacher` and `SimKvStore`.
//! * [`semantics`] — REST-level v1.37 semantics.
//! * [`sharding`] — `shardSelector` LIST / WATCH / DELETECOLLECTION.
//! * [`prop_api_semantics`] — seeded DST sweeps: writes and dry-run against
//!   a model, paginated selector lists as one snapshot, concurrent patches.
//! * [`patch_retry`] — F-297: a PATCH without a resourceVersion precondition
//!   re-applies itself to the latest object after lost write races (bounded
//!   by the request deadline); pinned / replaced objects still fail.
//! * [`loopback`] — in-process `RkClient`.
//! * [`http`] — hyper HTTP/1.1 + HTTP/2 (+ TLS / mTLS) end-to-end.
//! * [`pod_certificate`] — `PodCertificateRequest` proof of possession,
//!   `sign`-gated issuance checks, `ClusterTrustBundle` `attest`, and the
//!   Pod `podCertificate` `maxExpirationSeconds` / `userAnnotations` bounds.
//! * [`list_delete_p2`] — round-2 audit P2 list / delete divergences
//!   (field-label acceptance, selector error text, namespace routing,
//!   `DELETE` replies).
//! * [`conformance`] — regression tests for the upstream-conformance and
//!   security fixes (authn/authz, admission, lifecycle, strategies).
//! * [`core_v138`] — `core/v1` strategy behaviour that v1.38 changed.
//! * [`create_on_update`] — `PUT` on a missing object creates it for every
//!   upstream `AllowCreateOnUpdate` kind, through the full create path
//!   (allocation, RBAC escalation / bind, admission as `CREATE`).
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
//! * [`flowcontrol`] — `flowcontrol.apiserver.k8s.io/v1` serving, bootstrap
//!   maintenance (upstream ensurer rules) and live APF reload / PF headers.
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
//! * [`crd`] — `apiextensions.k8s.io/v1` CRDs and dynamic custom
//!   resources (discovery / OpenAPI publication, CRUD, watch, SSA,
//!   `/status`, `/scale`, Tables, conversion, finalization, reload).
//! * [`crd_r2`] — regression tests for the `rk-crd` R1 review findings
//!   (apply-create authorization, admission of custom resources, reserved
//!   names and isolated storage, cross-pipeline CRD following, finalizer
//!   write economy, per-resource catalog merging, watch cancellation,
//!   storage splicing, CEL / selectable-field / scale validation, patch
//!   ordering and retries, atomic SSA maps, metadata-only watches).
//! * [`crd_r3`] — regression tests for the `rk-crd` R2 review findings
//!   (full `Scale` admission, cleanup fenced on the CRD key, complete
//!   built-in name reservation, dry runs never reconcile, OpenAPI merged
//!   into bundled documents, exact-key CRD watch binding, storage-only
//!   status fields, pinned JSON patches).
//! * [`crd_r4`] — regression tests for the `rk-crd` R3 review findings.
//! * [`crd_r5`] — regression tests for the `rk-crd` R4 review findings
//!   (CRD-binding overflow recovery without a WatchList snapshot, `$ref`s
//!   of retained operations into regenerated bundled CRD paths, `{ns}`
//!   namespace templates, linear `/status` list correlation).
//! * [`crd_r6`] — regression tests for the `rk-crd` R5 review findings
//!   (`$ref`s into pruned `/status` paths, unbounded `$ref` chains,
//!   `namespaces/{name}/<plural>` templates, literal `$ref` data).
//! * `tests/node_proxy.rs` (separate binary to keep `rustc` RSS bounded) —
//!   `pods/{log,exec,attach,portforward,proxy}`, `services/proxy`,
//!   `nodes/proxy` through a real mTLS `rk-kubelet-streaming` kubelet.
//! * [`pod_subresources`] — `pods/resize`, `pods/ephemeralcontainers` and
//!   `hostUsers`: upstream strategies, defaulting and 422 causes.
//! * [`aggregation`] — `apiregistration.k8s.io/v1` `APIService`s and the
//!   aggregation layer in front of real mTLS mock extension servers
//!   (`sample-apiserver` + KEDA external metrics): front-proxy identity,
//!   availability reasons, streaming proxying, merged discovery / OpenAPI;
//!   its child `aggregation::metrics_api` covers the built-in
//!   `metrics.k8s.io/v1beta1` (`rk-metrics-api`) over HTTPS: RBAC, APF,
//!   discovery / OpenAPI, selectors, Tables, zero storage writes, a
//!   kubelet mTLS scrape, and metrics-server takeover / fallback.
//! * [`dra_r4`] — regression tests for the `rk-scheduler-preemption-dra` R4
//!   review findings on `resource.k8s.io/v1` (create / update / `/status`
//!   validation, generation tracking, `ResourceSlice` field selectors).
//! * [`dra_taint_rules`] — `resource.k8s.io/v1` `devicetaintrules` and
//!   `devicetaintrules/status` (KEP-5055): discovery, CRUD, generation and
//!   `timeAdded` tracking, status-only `/status` writes and validation.
//! * [`dra_v138`] — `resource.k8s.io/v1` fields behind the v1.38 gates.
//! * [`storage_version_migrations`] — `storagemigration.k8s.io/v1`
//!   `storageversionmigrations` and `/status` (KEP-4192): discovery, CRUD,
//!   watch, immutable `spec.resource`, status-only `/status` writes and the
//!   upstream status-update rules.
//! * [`controllers_rest_r8`] — regression tests for the Astra R7 review of
//!   `rk-controllers-rest` (single pinned namespace read for create
//!   admission + commit, for built-in AND custom-resource creates; the
//!   GC-only RBAC writer can neither make an owner reference blocking nor
//!   change `managedFields`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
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

mod admission_n4_w5;
mod admission_policy_webhooks;
mod admission_prefetch;
mod admission_psa_quota;
mod aggregation;
mod audit2_meta;
mod common;
mod compat;
mod conformance;
mod controllers_rest_r8;
mod core_v138;
mod crd;
mod crd_r2;
mod crd_r3;
mod crd_r4;
mod crd_r5;
mod crd_r6;
mod create_on_update;
mod csr_signer;
mod discovery_openapi;
mod dra_r4;
mod dra_r5;
mod dra_smp;
mod dra_taint_rules;
mod dra_v138;
mod dra_v1beta2;
mod evictions_w5b;
mod flowcontrol;
mod header_count;
mod http;
mod list_delete_p2;
mod loopback;
mod not_found;
mod patch_retry;
mod pod_certificate;
mod pod_subresources;
mod prop_api_semantics;
mod r3;
mod r4;
mod r5;
mod r6;
mod r7;
mod request_deadline_r10;
mod semantics;
mod served_r2;
mod sharding;
mod smp_restore_errors;
mod ssa;
mod ssa_r1;
mod ssa_r2;
mod status_rv;
mod storage_version_migrations;
#[path = "../../src/test_cert.rs"]
mod test_cert;
mod test_cmd_parity;
mod watch_parity;
mod write_retry;
mod x509_conn_cache;
