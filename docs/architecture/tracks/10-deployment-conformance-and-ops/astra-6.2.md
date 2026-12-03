# RFC 10 · Deploying and qualifying RustKube

**Status** — Proposed. Resource numbers below are acceptance targets awaiting measurement.
**Scope** — Linux edge installations and split or converged HA. Both expose the same Kubernetes API.
**Decision** — Give components a typed Kubernetes client. Only the API service owns storage credentials.
Select a local dispatcher or HTTPS adapter at startup. Placement changes transport, never API semantics.

## What to keep from Rusternetes

Paths in this section are relative to `rusternetes/`.

- `Cargo.toml` separates ten crates, including the individual daemons and an assembly binary.
  Keep daemon logic linkable as libraries. Its workspace-wide Tokio setting enables `full`.
  Declare only the runtime capabilities each consuming package needs.
- `crates/rusternetes/Cargo.toml` forwards SQLite, Redis and redb features through six packages each.
  Changing persistence should rebuild the storage adapter and final executable, with no scheduler dependency.
- `crates/rusternetes/src/main.rs` puts five components on one Tokio runtime with shared storage.
  Keep the inexpensive task boundaries. Its worker mode can connect directly to the store.
  Route worker traffic through authenticated Kubernetes operations so RBAC and admission apply.
- The same CLI defaults to skipping authentication. Generate a local CA and scoped kubeconfig on first boot.
  Exercise authenticated access from the first integration test through production.
- `tests/scripts/test-basic-conformance.sh` uses the project's kubectl with TLS verification disabled.
  Use upstream binaries and a verified CA to catch bugs shared by an implementation and its client.
- `scripts/run-conformance.sh` patches node labels and repairs DNS before starting Sonobuoy.
  Make both properties install acceptance criteria. A broken install should leave a reproducible failure.
- `docs/CONFORMANCE.md` records a drop from roughly 422/441 to 263/441 between rounds 107 and 108.
  Preserve immutable full-run artifacts for every candidate. A historical pass count cannot qualify a release.

## Workspace and rebuild boundaries

Edges below point from consumer to dependency. Grouped peers compile independently.

~~~text
api-types/{meta,core,apps,...} -> meta where required
api-ports -> meta                         # identity, request envelope, watch/error contracts
store-port -> meta                        # revisions, conditional transactions, compaction
store-{sqlite,etcd} -> store-port
api-engine -> api-ports, api-types, store-port
wire-{json,protobuf} -> api-types, api-ports
ingress -> api-engine, wire-*, TLS
client-local -> api-engine, api-ports
client-https -> api-ports, wire-*, TLS
scheduler, controllers -> api-ports, relevant api-types
node, service-proxy -> api-ports, relevant api-types, platform adapters
resource-provider -> api-ports, resource metrics types
all runnable services -> telemetry-core
telemetry-export -> telemetry-core, selected encoders/exporters
cmd/{edge,server,agent} -> selected libraries and concrete adapters
~~~

- Split generated types by API group when incremental timings justify the boundary.
  Share metadata and quantity representations. Retain unknown CRDs as unstructured objects.
  Keep generated source deterministic and pinned to the target upstream tag.
- Keep CRI, CNI integration and host networking out of scheduler/controller builds.
  Keep etcd, SQLite, OTLP and collector SDKs out of component interfaces.
- Use a virtual workspace, a pinned toolchain, a committed lockfile and explicit package builds.
  Disable dependency defaults selectively. Separate Cargo invocations isolate unified features per artifact.
- Use a concrete client enum at assembly or thin type-erased handles at long-lived service boundaries.
  Keep large reconcile bodies independent of adapter type to limit duplicate machine code.
- Profile dev incrementally with normal parallel codegen. Test release thin LTO and stripped symbols
  against size-optimized builds on both architectures. Keep detached symbols indexed by build ID.
- CI records Cargo timings, feature trees and stripped sizes. A scheduler-only edit must leave storage,
  generated models and TLS fingerprint-fresh. Compare warm rebuild time on the same CI runner.

## One operation pipeline

1. Remote ingress authenticates TLS or bearer credentials and decodes a Kubernetes request.
   The local adapter receives a component-specific identity capability from the startup authority.
   Only that authority can mint identities. Clients cannot supply groups or bypass impersonation checks.
2. Both construct the same operation envelope carrying verb, resource, namespace, subresource,
   options, deadline and audit context. The engine performs authorization and the verb's normal
   conversion, defaulting, admission, validation, field management and optimistic transaction.
3. Both return identical semantic outcomes, including audit events, Status reasons, warnings,
   dry-run effects and resource versions. Webhooks still receive their configured wire protocol.
4. Local reads share immutable typed snapshots behind Arc. Local patches retain their patch type
   and original payload. Explicit patches and webhook calls may still incur encoding costs.
5. Both transports use one list/watch engine with snapshot pagination, bookmarks when requested,
   bounded per-watch queues and cancellation. Close lagged streams at their last delivered revision.
   Resume when history permits and return 410 for expired history so informers can relist.
6. Differential tests replay operations against isolated stores seeded identically, normalize clocks
   and generated IDs, and compare responses, persisted state, audit identity and watch ordering.

## Deployment profiles and failure domains

| Profile | Placement | Durable state |
|---|---|---|
| Edge | One RustKube executable, one runtime, local clients for scheduler/controllers | SQLite WAL on local disk |
| Converged HA | Three or more hosts run API, controller candidates and worker roles | Three voting etcd members on distinct hosts |
| Split HA | Replicated API behind a stable endpoint, scheduler/controller candidates, separate agents | Same quorum, isolated from worker credentials |

Single binary describes RustKube distribution. The host still supplies a CRI runtime, CNI plugins and kernel facilities.
The edge installer deploys DNS and configures service routing. Publish a dependency manifest with each artifact.
Ship etcd as a separately supervised, pinned upstream process in HA. Include it in all HA budget comparisons.
A fourth compute node need not add an etcd voter. Use mTLS for peer and client traffic across Tailscale.

Converged components can use the local adapter while their API is ready. Standalone components use HTTPS.
Agents use the stable API endpoint and node-scoped credentials in HA. Support CA rotation and endpoint failover.
Run independent Lease elections for scheduler and controller manager. Cancel work promptly on lease loss.
Precondition binding and writes on current object state. Reconcile idempotently after ambiguous timeouts.
Leases alone cannot fence a paused former leader's external side effects. Require idempotency keys where applicable.

On shutdown fail readiness, drain admission and watches within a deadline, stop role loops and close storage.
Bound blocking CRI/filesystem work separately from API tasks. A critical task exit fails its process readiness.
Verify quorum loss fails writes and that recovery preserves acknowledged writes under one voter loss.
Exercise rolling restart, certificate renewal and API endpoint failover over the actual overlay.

## Observability and resource metrics

- Pre-register a finite metric family indexed by operation class, component and outcome.
  Record with integer IDs, relaxed atomic counters and fixed histogram buckets. Cap per-core shards.
  Aggregate snapshots at scrape time. Never use usernames, object names or raw URLs as metric labels.
- Target zero heap allocations **per hot-path observation after initialization**. Emit sampled span records
  into preallocated bounded rings using fixed-size IDs, timestamps and enum attributes.
  Increment a drop counter on saturation. Attach incoming trace context before selecting samples.
- Export Prometheus text on authenticated `/metrics`; batch OTLP traces and metrics asynchronously.
  Registration, encoding, TLS and SDK export have separate memory budgets. Disable export under load
  in a test and verify reconcile throughput and bounded memory with a stalled collector.
- Verify recording with a counting allocator on isolated benchmark threads for sampled and unsampled
  paths, including queue-full handling. Scrape/export concurrently and measure observer CPU.
- Expose `/livez` and dependency-aware `/readyz`. Log structured audit events separately from sampled
  telemetry. Restrict access to sensitive audit records and avoid logging Secret bodies.
- On each node expose authenticated kubelet-compatible `/metrics/resource` with timestamped node,
  pod and container CPU-seconds counters and memory working-set bytes from CRI/cgroups.
  Publish Node addresses and kubelet port, CA-signed serving certificates and webhook authn/authz.
- Provide an optional bundled resource provider registering `v1beta1.metrics.k8s.io` via APIService.
  Sample at 15 s by default. Derive CPU from two cumulative samples over the actual elapsed window.
  Return timestamp, window, Kubernetes quantities and per-container usage. Discard counter-reset
  windows and expire stale samples. Bound this identity-indexed cache by live pods and nodes.
- Let operators select bundled or upstream metrics-server as sole APIService owner. Exercise aggregation
  TLS, delegated authorization, HPA and stock kubectl top with both. Verify values against a controlled
  CPU burner and memory workload. [Upstream metrics-server requirements](https://github.com/kubernetes-sigs/metrics-server#requirements)

## Resource budgets and measurement

| Gate | Proposed target |
|---|---|
| Stripped Linux release, amd64 and arm64 | Edge ≤45 MiB, server ≤65 MiB, agent ≤30 MiB each |
| Edge steady state, DNS and ten idle pods | RustKube process PSS ≤100 MiB |
| Converged HA at supplied workload | Cluster sum of RustKube processes and etcd PSS ≤1.20 GiB |
| Observer overhead | ≤2% additional CPU at fixed throughput, zero hot-path recording allocations |
| API responsiveness | p99 GET and conditional write ≤ matched K3s p99 at the same offered load |

The supplied K3s v1.37.2+k3s1 baseline has 59 pods, 43 services and 28 CRDs on three nodes.
Assume the supplied 2.38 GiB server and 1.4–1.5 GiB runtime/shim figures are cluster sums.
Verify accounting on the reference cluster before treating this projection as a comparison.
At 1.20 GiB for RustKube plus etcd, projected savings are 1.18 GiB, about 50% of server memory.
With runtime costs held constant, the combined projection is 2.60–2.70 GiB, about 30–31% lower.
No runtime saving is assumed. Report any moved helper, add-on or kernel cost alongside those totals.

Replay identical object inventory including CR instances, workload requests, watch clients and churn.
Use matched hosts, kernel, overlay, runtime, DNS, CNI, storage durability and observability settings.
Collect per-process smaps_rollup PSS and cgroup memory.current/peak separately. Record 30 minutes
after warmup over three fresh runs, then repeat with a relist storm and a lost voter. Publish raw series.
Count allocations and encoded bytes per local operation. Expect no HTTP body for typed list/watch/bind.
Benchmark local versus loopback HTTPS under identical admission and audit policy to isolate transport gains.

## Delivery, interoperability and release evidence

1. **M0 · Establish the oracle.** Pin the upstream Kubernetes minor, patch, e2e image digest,
   Sonobuoy and complete installation manifest. Map the supplied K3s suffix to its upstream version.
   Verify the artifacts exist before locking them. Inventory discovery, OpenAPI, enabled APIs and CRDs.
2. **M1 · API parity.** Run storage and transport contract suites on every PR. Exercise conflict,
   compaction, pagination, status, subresources, server-side apply and watch reconnect.
   Install real charts with stock Helm, roll back upgrades and exercise Headlamp discovery, logs and RBAC.
3. **M2 · Working node.** Bootstrap an edge node with stock kubectl, DNS, CRI and service networking.
   Verify exec, logs, port-forward, service account tokens, volumes and both resource providers.
   Gate merges on focused upstream e2e slices. Attribute every failure to an owning track and test name.
4. **M3 · HA qualification.** Run full upstream conformance nightly on fresh converged HA and before
   release on split HA. Run edge-applicable cases on edge and publish topology limitations separately.
   Test scheduler failover, Tailscale partition/heal, backup restore and upgrade under load independently.
5. **M4 · Release gate.** Run Sonobuoy explicitly with `--mode certified-conformance` on a dedicated
   cluster and the matching official e2e image. Reconcile executed case IDs with the upstream selection.
   Require all selected cases to pass in a complete run with stock settings and no custom skip filters.
   Archive the original results tarball, JUnit, logs, installer inputs, image digests and commit together.
   Retain failed runs and classify flakes. A focused retry diagnoses failure; qualification requires a new full run.
   Follow the program's current participation and submission instructions for the claimed version and product.
   Publish certification status only following acceptance. [Sonobuoy modes](https://sonobuoy.io/docs/main/e2eplugin/) · [CNCF submission instructions](https://github.com/cncf/k8s-conformance/blob/master/instructions.md)
6. **M5 · K3s migration rehearsal.** Restore a K3s snapshot into isolated K3s and validate it first.
   Stand up a parallel RustKube cluster with independent identity, storage and non-overlapping networks.
   Inventory K3s-packaged controllers, ingress, load balancer, storage classes and local-path PV placement.
   Reinstall CRDs, operators, webhooks and RBAC in dependency order before importing desired-state objects.
   Reconcile generated UIDs, owner references, Service addresses, credentials and Helm release state.
   Move volumes with application-consistent snapshots or replication. Validate data and chart upgrades.
   Canary stateless traffic first. Freeze stateful writes at cutover and verify replication checkpoints.
   Keep the old cluster fenced and recoverable. Post-cutover rollback requires reverse sync or an explicit
   recovery-point decision before directing writes back. Rehearse this on a clone of the 59-pod inventory.

## Principal risks and decisions to revisit

- Local dispatch can drift when a new API feature lands only in ingress. Require adapter parity for each verb.
- SQLite watch history and etcd compaction have different failure modes. Gate both on the same revision contract.
- One process shares a failure domain. Split node and control-plane services where independent recovery matters.
- Watch caches can erase transport memory savings. Set byte caps, test slow readers and expose relist pressure.
- Certification covers a particular release and tested configuration. Track ecosystem, HA and migration results
  alongside upstream results so operators can identify the evidence for their deployment.
