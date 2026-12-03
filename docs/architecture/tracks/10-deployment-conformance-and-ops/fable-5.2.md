# Track 10 — Workspace Topology, Single-Binary vs Modular HA, Observability & Conformance

- **Author:** Claude Fable 5.2 (architect 1 of 3) · **Date:** 2026-12-03 · **Status:** Draft RFC
- **Scope:** Cargo workspace and crate DAG, component wiring (in-process vs networked), observability, binary/memory budgets, CNCF conformance, K3s migration.
- **Out of scope (owned elsewhere):** store/consensus internals (T1), wire codecs and watch cache (T2), type generation (T3), shim/runtime (T7), CNI (T8). This track sets the *constraints* those tracks must satisfy to be composable.
- **Numbers:** every figure in §4 is a design target to be enforced in CI, not a measurement. Crate names are illustrative.

## 1. Lessons from Rusternetes

Studied at `rusternetes (https://github.com/calfonso/rusternetes)` (10 crates, ~254k lines of Rust, 619 packages in `Cargo.lock`).

| # | Observation (file) | Consequence | RustKube rule |
|---|---|---|---|
| L1 | `crates/rusternetes/src/main.rs` spawns every component as a tokio task and hands each one the same `Arc<StorageBackend>`; `rusternetes_scheduler::run(storage, …)`, `controller_manager::run(storage, …)` and `kubelet::run(storage, …)` read and write the store directly. | Single-binary mode is cheap, but components bypass authn/authz, admission, validation, defaulting and audit. Behaviour differs between "embedded" and "via API", and a worker node needs raw store access (`--serve-etcd`, plaintext etcd v3). | Components may only talk to the cluster through an API-client trait. Skipping *serialization* is allowed; skipping the *request pipeline* is not. |
| L2 | `crates/rusternetes/Cargo.toml` threads `sqlite`/`redis`/`redb` features through six crates each; `Scheduler<S>` is generic over storage. | Every backend choice recompiles the whole graph and feature unification is fragile. | Features exist only on leaf backend crates and the final binary crate. |
| L3 | `crates/common` holds types, auth, CEL, TLS, tracing, observability, leader election, and depends on `etcd-client`, `reqwest`, `prometheus`, `jsonwebtoken`, `rcgen`. | Any edit to a shared helper rebuilds all ten crates; the kubelet links a CEL interpreter and an etcd client. | No `common` crate. Layered DAG with a dependency-direction lint (§2.1). |
| L4 | `main.rs` uses `tokio::time::sleep(1s)` to wait for the API server, and exposes `--sync-interval 5`, `--scheduler-interval 2`, `--kubelet-sync-interval 3`, `--proxy-sync-interval 1`. | Startup is racy; steady-state is poll-driven, so idle CPU and reaction latency both scale with the interval. | Readiness is a typed signal between components; all loops are watch-driven with resync only as a safety net. |
| L5 | `common/src/async_runtime.rs` raises worker stacks to 8 MiB because `Kubelet::sync_pod` (one `async fn`, >130 await points, 4,734-line `kubelet.rs`) produces a 1.6 MiB future in debug builds. | Giant futures are a memory and correctness hazard that scales with task count. | CI lint on future size (`clippy::large_futures`, threshold 16 KiB); large state machines are boxed at phase boundaries. |
| L6 | `common/src/observability.rs` uses the `prometheus` crate with a per-component `Registry` passed around in `Arc`; label values are looked up by string per observation. Resource metrics are served by `api-server/src/handlers/metrics.rs` from objects the kubelet *writes into storage*. | Hot-path allocation and hashing per request; metrics samples generate store writes and watch events. | Static, index-addressed metrics (§2.3). Usage samples never enter the store. |
| L7 | `docs/CONFORMANCE.md`: pass rate went 96% (round 107) → 60% (round 108) → 94.1% (round 160, 415/441 on v1.35). `scripts/run-conformance.sh:80` forces `--kube-api-content-type=application/json`; runs are on Docker Desktop, where emptyDir mode bits fail. | Conformance was a periodic manual event, so fixes regressed each other; the protobuf path was never exercised by e2e; the environment itself caused failures. | Conformance is a per-PR ratchet (§3.2), run with stock flags on real Linux nodes. |
| L8 | `Cargo.toml` release profile: `lto = "thin"`, `codegen-units = 1`, `opt-level = 3`, `strip`; tokio `features = ["full"]`; AWS SDK crates in workspace dependencies. | Reasonable defaults, no size discipline; cloud SDKs inflate lockfile and link time. | Per-crate opt levels, size budget gate, cloud providers out-of-tree (§2.4). |

What to keep: one `run(config)` entry point per component library, a `--components` selector, and a single binary as the default artifact.

## 2. First-Principles Architecture

### 2.1 Workspace and crate DAG

Three forces shape the graph: (a) the API type crate is the largest and slowest to compile, so it must change least and sit at the bottom; (b) the edit-compile-test loop for one component must not rebuild the others; (c) the agent must not link control-plane code.

```
L0 leaf, no async runtime   rk-metrics   rk-api-meta   rk-api-{core,apps,batch,rbac,…}   rk-errors
L1 protocol                 rk-wire (json/proto/cbor codecs)     rk-store-api (trait only)
L2 access                   rk-client  ── transport enum: Loopback | Remote ──   rk-informer
L3 components (libraries)   rk-apiserver  rk-scheduler  rk-controllers  rk-agent  rk-netproxy  rk-metrics-api
L3 backends (leaf)          rk-store-raft  rk-store-local  rk-cri  rk-otlp
L4 binary                   rustkube  (multi-call: server | agent | ctl | migrate | check)
tools (never linked)        xtask  rk-sim (fake nodes)  rk-conformance (ledger + shard runner)
```

Rules, enforced by an `xtask deps` check in CI (parses `cargo metadata`):

1. Edges only point downward. No L3 crate depends on another L3 crate, except the binary.
2. Only `rk-apiserver` may depend on `rk-store-api`. Scheduler, controllers, agent and proxy see `rk-client` and nothing else (fixes L1).
3. L0 crates have no dependency on tokio, hyper, tonic or rustls. API types are split per API group so a change to `rk-api-batch` does not rebuild the agent.
4. Generated code is checked in, produced by `xtask codegen`. No `build.rs` code generation and no workspace-wide proc macros beyond `serde`/`prost` derives.
5. Features live on the binary crate and on backend leaves. `rustkube` features: `ha` (raft store), `otlp`, `agent`, `server`. `cargo hakari` keeps third-party feature sets unified so `cargo test -p rk-scheduler` reuses the same artifacts as a full build.
6. Banned in the default graph (`cargo deny`): `openssl-sys`, `reqwest`, cloud SDKs, a second TLS or HTTP stack, `tokio/full`.

Build settings:

| Profile | Settings | Purpose |
|---|---|---|
| `dev` | `debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, mold linker, dependencies at `opt-level = 1` | incremental rebuild of one component in < 10 s |
| `release` | fat LTO, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`; `opt-level = 3` for wire/store/scheduler/informer, `"s"` for CLI, config, migrate, bootstrap | size and hot-path speed |
| `edge` | inherits `release`, `opt-level = "z"` default, features `server,agent` only | smallest artifact |

`panic = "abort"` is deliberate: the process is crash-only, restarted by systemd or the supervisor, and containers outlive it. It removes unwinding tables (roughly 10% of text) and removes the class of bugs where a poisoned lock leaves a half-alive control plane.

### 2.2 Component wiring: one client API, two transports

Every component is written against `rk_client::Api`, which exposes typed verbs and watches. The transport is a closed enum rather than a generic parameter or a trait object, so components are compiled once and dispatch costs one predictable branch.

```rust
pub enum Transport {
    Loopback(Arc<rk_apiserver::Pipeline>), // same process
    Remote(RemotePool),                    // HTTP/2 + mTLS, protobuf, client-side LB over all servers
}

pub struct Api { transport: Transport, identity: Identity /* e.g. system:kube-scheduler */ }

impl Api {
    pub async fn get<K: Kind>(&self, key: &ObjectKey) -> Result<Arc<K>>;
    pub async fn update<K: Kind>(&self, obj: K, pre: Preconditions) -> Result<Arc<K>>;
    pub async fn patch_status<K: Kind>(&self, key: &ObjectKey, f: impl FnOnce(&mut K::Status)) -> Result<Arc<K>>;
    pub fn watch<K: Kind>(&self, sel: Selector, from: ResourceVersion) -> WatchStream<Arc<K>>;
}
```

**Loopback semantics.** A loopback call enters the API server pipeline *after* TLS, HTTP parsing and body decoding, and *before* authorization. It still runs authz (as the component's real identity), admission, defaulting, validation, managed-fields bookkeeping, audit and priority-and-fairness. What it skips: TLS, HTTP/2 framing, JSON/protobuf encode and decode, and the copy into a second cache. This is what keeps single-binary behaviour identical to HA behaviour, and why the same e2e suite validates both.

**Shared objects.** The API server's watch cache holds `Arc<K>` in decoded form. A loopback watch hands out clones of that `Arc`. `rk-informer` in loopback mode is a view over the watch cache with its own indexes, not a second store. Stock Kubernetes holds the same pod in etcd, in the apiserver watch cache, and in each of the scheduler, controller-manager and kubelet informer caches; a converged RustKube node holds it once decoded plus once in the store's encoded form. Objects are immutable behind the `Arc`; mutation is copy-on-write through `update`/`patch_status`.

**Remote semantics.** `Remote` speaks the public Kubernetes API with protobuf, HTTP/2 multiplexing, watch bookmarks and `WatchList` streaming. No private RPC protocol exists between RustKube components. Consequences: stock `kube-scheduler`, `kube-controller-manager` or `kubelet` can be pointed at a RustKube API server, and RustKube components can be pointed at a stock `kube-apiserver`. This component-swap property is the main debugging and migration tool in §3.

**Topologies** (one binary, selected by subcommand and `--components`):

| Mode | Processes | Wiring |
|---|---|---|
| Edge / dev | `rustkube server` (store-local + apiserver + scheduler + controllers + agent + proxy) | all Loopback, no listener required except :6443 and :10250 |
| Converged HA (K3s-style, 3+ servers) | `rustkube server --cluster-join …` on each server, agent embedded | apiserver on every server; scheduler and controllers on every server but active only on the Lease holder; active ones use Loopback to the co-located apiserver; raft store between servers |
| Split | `rustkube server --components=apiserver,store` ×3, `--components=scheduler,controllers` ×2, `rustkube agent` ×N | Remote everywhere; identical to a stock control plane layout |
| Worker | `rustkube agent --server https://a,https://b,https://c` | Remote with client-side load balancing and failover across servers; no in-cluster VIP or HAProxy needed |

Leader election uses standard `coordination.k8s.io` Leases (`kube-scheduler`, `kube-controller-manager` names) so `kubectl` and dashboards show the usual objects, and so a stock component can participate during migration. Startup ordering is expressed as awaited readiness handles (`store.ready() → apiserver.ready() → informers.synced()`), never sleeps (L4). Join uses a K3s-style shared token to obtain the cluster CA bundle, then standard kubelet TLS bootstrap via the CSR API.

**Runtime layout.** One multi-thread tokio runtime for API serving and controllers; a dedicated thread for store fsync/apply (T1); the agent's runtime-event and cgroup readers on a `current_thread` runtime so node-level stalls cannot starve API serving. Edge mode caps worker threads at `min(cores, 4)`.

### 2.3 Observability

**Metrics (`rk-metrics`, L0, no dependencies).** Goal: zero heap allocation and zero hashing on the record path.

- Metrics are `static` items declared by macro and collected into a link-time registry (`linkme` distributed slice). No `Arc<Registry>` plumbing.
- Label sets with fixed domains (verb, code class, component, result) are enums; the series is an array index computed at compile time. Label sets with open domains (resource, CRD kind, node) are interned to a `u16` at registration (CRD install, node join), indexing an append-only segmented array that never reallocates.
- A counter increment is one relaxed atomic add on a cache-padded per-core shard. A histogram observation is a branchless search over a `const` bucket array plus two atomic adds.
- Scrape encodes into a reused buffer with pre-rendered `name{labels} ` prefixes and `itoa`/`ryu`; cost is proportional to live series and does not allocate after warm-up. Text and OpenMetrics formats are supported (exemplars carry the trace id of sampled requests).
- Metric names, labels and buckets match upstream for everything kube-prometheus dashboards and alerts consume (`apiserver_request_duration_seconds`, `scheduler_pod_scheduling_sli_duration_seconds`, `workqueue_*`, `kubelet_*`, `etcd_request_duration_seconds` mapped onto the native store). An upstream-name allowlist is checked in and diffed in CI. RustKube-specific series live under `rustkube_*`, including `rustkube_memory_bytes{subsystem}` for self-reported cache sizes.
- In converged mode `/metrics` on :6443 and :10250 serves the union; ports 10257/10259 are opt-in listeners for scrape configs that expect them.

**Resource metrics, built in.** Stock metrics-server costs a Deployment, a pod sandbox and tens of MiB to compute a rate from two samples per container. RustKube provides the same API natively and keeps the stock one working:

- The agent reads cgroup v2 files directly (`cpu.stat`, `memory.current`, `memory.stat`, `io.stat`, PSI) per pod and container from pre-opened file descriptors with `pread` into a stack buffer. It serves the endpoints the ecosystem scrapes: `/metrics/resource` (metrics-server), `/stats/summary` (OTel `kubeletstats` receiver), `/metrics/cadvisor` with the commonly used cAdvisor series (Prometheus, Headlamp plugins), `/metrics/probes`.
- `rk-metrics-api` in the API server serves `metrics.k8s.io/v1beta1` as a built-in local API group. It keeps two samples per container in a fixed-size table (about 64 bytes per container) and computes rates on read. In converged mode samples arrive in-process; otherwise it scrapes agents' `/metrics/resource` every 15 s, the same contract metrics-server uses. Samples never touch the store (L6).
- If a user installs stock metrics-server, its `APIService` object for `v1beta1.metrics.k8s.io` takes precedence and the built-in group steps aside. `kubectl top`, HPA and Headlamp work in both cases.

**Tracing and logs.** `tracing` with compile-time max level `debug` in release. Spans are created only for sampled requests (W3C `traceparent` honoured, parent-based sampling, default 0 for edge and 1% for HA), so the unsampled path is a single branch. OTLP/gRPC export is behind the `otlp` feature and reuses the tonic stack already needed for CRI/CSI. Configuration accepts the upstream `TracingConfiguration` shape. Logs are structured JSON with klog-compatible verbosity (`-v`). `/debug/pprof/heap` and `/debug/pprof/profile` are served in pprof format from the allocator's profiler so existing tooling works.

**Health.** `/livez`, `/readyz`, `/healthz` with `?verbose` and per-check paths matching upstream names; `/version` reports `v1.37.x+rustkube.N` so Helm `kubeVersion` constraints and e2e skew checks parse it.

### 2.4 Resource budgets

Binary (x86_64 and aarch64, static musl, stripped):

| Artifact | Budget | Gate |
|---|---|---|
| `rustkube` full (`server,agent,ha,otlp`) | ≤ 40 MB | `xtask size` fails the PR on > 1% growth without a waiver; `cargo bloat` report attached |
| `rustkube` edge profile | ≤ 22 MB | same |
| agent-only build | ≤ 14 MB | same |

Memory (RSS, steady state; allocator is jemalloc with background purging and a bounded arena count):

| Scenario | Budget |
|---|---|
| Edge, empty cluster, all components in one process | ≤ 60 MiB |
| Edge, 60 pods / 45 services / 30 CRDs (baseline-shaped) | ≤ 120 MiB excluding runtime and shims |
| HA server, baseline-shaped cluster | ≤ 180 MiB per server |
| Agent only, 30 pods | ≤ 35 MiB |
| Marginal cost per additional pod object, control plane | ≤ 12 KiB |

Budgets are enforced by `rk-sim`: a scenario replays the baseline inventory (59 pods, 43 services, 28 CRDs, 3 nodes) with simulated agents and asserts RSS, idle CPU and p99 latencies. It runs nightly and on PRs touching L0–L2.

## 3. Kubernetes Compatibility & CNCF Conformance Roadmap

### 3.1 Compatibility contract

Target one upstream minor at a time, starting with v1.37 to match the baseline cluster. "Compatible" is defined by tests in this order of authority: the upstream e2e conformance suite, upstream OpenAPI/discovery documents, upstream serialization fixtures, then ecosystem smoke tests.

### 3.2 Verification pyramid

1. **Serialization fixtures (seconds, every PR).** Round-trip upstream `k8s.io/api/testdata` JSON, YAML and protobuf fixtures for every served group/version byte-for-byte.
2. **Differential API testing (minutes, every PR).** Replay recorded request sequences against RustKube and a real `kube-apiserver` v1.37 binary; diff status codes, bodies (normalised for UIDs, timestamps, resourceVersions), discovery, OpenAPI v2/v3 and watch event ordering. Recordings are taken from `kubectl`, Helm, client-go informers and the e2e suite itself.
3. **Component swap matrix (nightly).** Stock scheduler, controller-manager and kubelet against the RustKube API server, and RustKube components against stock `kube-apiserver`. A conformance failure that disappears when one component is swapped is localised to that component without reading logs.
4. **Conformance ledger (per PR, sharded).** `conformance/ledger.toml` lists every `[Conformance]` test with status `pass | fail | flaky` and an owning track. CI runs `e2e.test` in parallel shards on real Linux VMs (3 nodes, cgroup v2), with default content type (protobuf) and no extra arguments. A PR may move tests toward `pass` but never away from it; this is the direct answer to L7. `[Serial]` and `[Disruptive]` shards run nightly.
5. **Official run (per release).** Unmodified `sonobuoy run --mode=certified-conformance` on converged HA and on edge single-node plus one agent; artifacts (`e2e.log`, `junit_01.xml`, `PRODUCT.yaml`) submitted to `cncf/k8s-conformance`.
6. **Ecosystem smoke (nightly).** Helm install/upgrade/rollback of a chart corpus, stock metrics-server, OTel Collector (`k8sattributes`, `kubeletstats`, `k8s_cluster`, Prometheus receiver), Headlamp (including exec over WebSocket), cert-manager, and the 28 CRDs plus their controllers from the target cluster.

### 3.3 Conformance phases

| Phase | Exit criterion | Dominant work (owning tracks) |
|---|---|---|
| C0 | Fixtures and discovery/OpenAPI diffs clean; `kubectl` CRUD/apply/watch works | T2, T3 |
| C1 | 60% of ledger: API machinery, namespaces, secrets/configmaps, basic pods, RBAC | T2, T4, T7 |
| C2 | 85%: workloads controllers, GC, quota, services, DNS, probes, lifecycle hooks, exec/attach/port-forward | T6, T7, T8 |
| C3 | 97%: CRD publishing and conversion, admission webhooks, aggregator, scheduling preemption, session affinity, HostPort | T3, T4, T5, T8 |
| C4 | 100% on both topologies for three consecutive nightly runs; certified submission | all |
| C5 | Track upstream minors within 60 days of release; n and n-1 certified | T10 |

Rusternetes' remaining failures (CRD OpenAPI publishing, webhooks, session affinity, aggregator) are exactly the C3 set, so C3 is planned as the longest phase.

### 3.4 K3s interop and migration

Designed so the 3-node baseline cluster can move without a flag day, with rollback at every step.

| Step | Action | Rollback |
|---|---|---|
| M-A Shadow | `rustkube migrate import --etcd-snapshot <k3s snapshot>` loads the standard `/registry` keyspace (storage protobuf, encryption-at-rest config honoured) into a throwaway RustKube server with controllers disabled. Run differential reads against the live K3s API. | Delete the shadow. |
| M-B Agent first | Replace `k3s agent` on one worker with `rustkube agent` joined to the K3s API server through standard kubelet TLS bootstrap, reusing the node's containerd and CNI. Validates T7/T8 against a known-good control plane. | Reinstall `k3s agent`; node name and labels unchanged. |
| M-C Component swap | Run RustKube scheduler and controllers against the K3s API server with the K3s ones stopped, taking over the same Leases. | Stop them; K3s components reacquire the Leases. |
| M-D Control-plane cutover | Final K3s etcd snapshot, import, start RustKube servers reusing the cluster CA, service-account signing keys, cluster/service CIDRs, cluster DNS IP and node names, so kubeconfigs, service-account tokens and running pods remain valid. Agents re-point to the new servers. | `rustkube migrate export --etcd-snapshot` writes an etcd-format snapshot that K3s can restore; the pre-cutover snapshot is also retained. |
| M-E Converge | Remove K3s; adopt built-in resource metrics; drop bundled metrics-server pod. | n/a |

Configuration accepts a K3s-style `config.yaml` (`tls-san`, `cluster-cidr`, `service-cidr`, `node-label`, `disable`, `token`) and a mapped subset of `kube-apiserver`/`kubelet` flags; unknown flags fail with the supported alternative named.

## 4. Performance Budget & Expected Gains

Baseline as reported: 3-node HA K3s v1.37.2, embedded etcd over Tailscale, 59 pods, 43 services, 28 CRDs; about 2.38 GiB for `k3s server` and 1.4–1.5 GiB for containerd and shims. This RFC reads those as cluster-wide totals (roughly 790 MiB per server). If they are per-node figures, the ratios below improve by 3×.

| Dimension | K3s baseline | RustKube target | Mechanism |
|---|---|---|---|
| Control-plane RSS, 3 servers | ~2.38 GiB | ≤ 540 MiB (≥ 4.4× less) | one decoded copy per object (§2.2), no GC headroom, native store instead of etcd + kine layers, no in-process duplicate informers |
| Runtime + shim RSS | ~1.4–1.5 GiB | ≤ 400 MiB (T7 budget; this track only gates it) | shim consolidation is T7's work; `rk-sim` and the soak test report it |
| metrics-server | separate pod and sandbox | 0 pods; < 1 MiB in-process table | §2.3 |
| Intra-control-plane serialization (converged) | every scheduler/controller read and write encoded, sent over loopback TLS, decoded | none | Loopback transport |
| Idle CPU, whole cluster | not yet measured; capture before M1 | ≤ 1% of one core per server, ≤ 0.5% per agent | watch-driven loops, event-driven pod lifecycle, no interval polling |
| Cold start to Ready, single node | not yet measured | ≤ 3 s to API ready, ≤ 8 s to node Ready | readiness handles, no sleeps, no bundled-manifest extraction |
| Pod schedule-to-bind latency, converged | not yet measured | p99 ≤ 5 ms excluding store commit | in-process watch delivery and bind |
| Metrics record cost | Go client: map lookup + allocation on label miss | ≤ 10 ns, 0 allocations | static indexed series |
| Binary | single K3s binary with bundled components | ≤ 40 MB full, ≤ 22 MB edge | §2.4 |

Two baseline gaps to close before M1: capture idle CPU, API p99 and raft/etcd fsync and peer round-trip latencies on the Tailscale links from the existing cluster, so gains are compared against measurements rather than estimates.

## 5. Risks, Trade-offs & Phased Delivery

### 5.1 Risks and trade-offs

| Risk / trade-off | Position |
|---|---|
| Loopback and Remote paths drift apart semantically | Loopback enters the same `Pipeline` type the HTTP handlers call; the full ledger runs in both topologies; a property test replays identical operations through both transports and compares resulting store state. |
| Shared `Arc<K>` objects pin memory if a slow consumer holds old versions | Informer views hold keys plus latest `Arc` only; watch buffers are bounded and drop to relist, as upstream does. `rustkube_memory_bytes{subsystem}` exposes retention. |
| `panic = "abort"` turns any component bug into a full control-plane restart in converged mode | Accepted: restart target is under 3 s, pods are unaffected, and HA has two other servers. Split mode exists for operators who want process isolation. |
| Closed `Transport` enum blocks third-party transports | Accepted. Two transports are the whole design; the public Kubernetes API is the extension point. |
| Built-in `metrics.k8s.io` diverges from metrics-server results | Same input endpoint and the same rate computation; a nightly test compares both against one cluster within a tolerance. Stock metrics-server always overrides. |
| Upstream metric-name compatibility is a large, moving surface | Allowlist driven by what kube-prometheus rules and dashboards reference, not by full parity. |
| Hand-rolled metrics crate instead of `prometheus`/OTel SDK | About 1,500 lines owned in exchange for the zero-allocation path and a dependency-free L0. OTel metrics export is provided by letting a collector scrape `/metrics`. |
| Fat LTO link time (minutes) | Used for release artifacts only; CI test jobs build with thin LTO. |
| Tailscale links add latency and jitter under the consensus layer | Store timeouts are configurable and exported as histograms; T1 owns tuning. This track adds a `rustkube check` preflight that measures peer round-trip and fsync latency and refuses clearly unsafe configurations. |
| K3s agent replacement (M-B) depends on interoperating with K3s's embedded flannel and its node-join flow | Highest-uncertainty migration step; needs a spike against the real cluster before the plan is committed. Fallback is cutover by adding fresh RustKube-agent nodes and draining K3s ones. |
| Conformance tail is long (rusternetes spent ~60 rounds between 90% and 94%) | Ledger ratchet plus component swap bisecting; C3 budgeted as the longest phase. |
| Upstream minor releases every four months | Checked-in codegen from upstream OpenAPI and protos; differential tests against the new `kube-apiserver` binary surface the delta on day one. |

### 5.2 Milestones

| Milestone | Deliverable | Exit gate |
|---|---|---|
| M0 Skeleton | Workspace with L0–L4 crates, `xtask deps/size/codegen`, CI profiles, `rk-metrics`, `rk-client` with both transports against a stub pipeline | DAG lint and size gate green; record-path benchmark shows 0 allocations |
| M1 Edge alpha | `rustkube server` single node, Loopback wiring, health/metrics/version endpoints; baseline measurements captured from the K3s cluster | C0; `kubectl` and Helm basic flows; empty-cluster RSS ≤ 60 MiB |
| M2 Conformance engine | Ledger, sharded runner, differential harness, component swap matrix | C1; ratchet enforced on every PR |
| M3 Observability complete | Agent stats endpoints, built-in `metrics.k8s.io`, OTLP tracing, pprof | `kubectl top`, HPA, stock metrics-server, OTel Collector and Headlamp smoke tests green |
| M4 HA beta | Converged 3-server mode, Lease-based election, agent client-side LB, join flow, `rustkube check` | C2 on HA; server-kill and partition tests pass; per-server RSS ≤ 180 MiB under `rk-sim` baseline |
| M5 Migration | `migrate import/export`, M-A through M-C exercised on a clone of the baseline cluster | Shadow diff clean; agent and component swap reversible |
| M6 Certified | C3 then C4 on both topologies; M-D cutover of the baseline cluster | Sonobuoy certified-conformance submission accepted; §4 targets met on the real cluster |
| M7 Sustain | C5 cadence, n/n-1 skew tests, split-mode hardening | Second upstream minor certified within 60 days |

### 5.3 Open questions for cross-track review

1. T2: can the watch cache expose decoded `Arc<K>` to loopback watchers and lazily encoded bytes to remote watchers from the same entry, with encodings cached per content type?
2. T1: does the native store support import and export of the etcd `/registry` keyspace with revision continuity, or must resourceVersions restart at cutover (forcing client relists)?
3. T7: do agent-adopted containerd sandboxes survive the M-B swap without pod restarts?
4. T4: is the built-in `metrics.k8s.io` group authorised through the same RBAC rules (`nodes/metrics`, `pods` in `metrics.k8s.io`) that metrics-server relies on?
