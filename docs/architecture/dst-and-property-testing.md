# Deterministic Simulation Testing (DST) & Kubernetes Compatibility Property Testing

*Phase 0 foundation. Code: `crates/rk-dst` (test tooling), `crates/rk-store-api` and `crates/rk-meta-soa` (Tier 0 contracts under test).*

RustKube's hardest correctness claims cannot be proven with example-based tests: that zero acknowledged writes are lost across power cuts (ADR-001), that no two control-plane nodes act as Lease holder at once (ADR-017), that watches never skip or duplicate an event across resumes and compactions (ADR-013), and that every one of these behaves exactly like upstream Kubernetes (ADR-012). This document describes the harness that checks them. Every run is deterministic, every failure can be replayed from its seed, and a test whose injected faults never fired fails instead of passing vacuously.

---

## 1. Design principles

| Principle | Mechanism |
| :--- | :--- |
| **One seed determines everything** | A single `u64` seeds a SplitMix64 [`DstRng`]. Components get independent streams via `DstRng::fork(salt)`, so adding a component does not perturb the others. |
| **No OS nondeterminism** | [`ActorScheduler`] is a single-threaded executor. Each *round* it polls every live actor once, in a seeded permutation, using a no-op waker. Simulated operations yield for seeded numbers of logical ticks (`yield_ticks`). Interleavings never depend on threads, wall time or wakers. |
| **Simulated time** | [`SimClock`] implements `rk_store_api::Clock`. Monotonic time advances only through scheduler tick hooks. Wall time can be stepped (NTP jumps) or skewed (`ppm` drift) independently. |
| **Faults are data** | A [`FaultPlan`] (one-shot or seeded-rate) is consulted at fault points (read, write, fsync, crash, send). A component counts a fault in the trace only when it actually applies it. Queued faults never count. |
| **Antithesis-style properties** | `dst_always!` (safety), `dst_sometimes!` (anti-vacuity), `dst_reachable!` and `dst_unreachable!`, aggregated across the whole seed sweep. |
| **Bytes-only, zero-box contract under test** | Simulators implement the real `rk_store_api::KvStore` trait (RPITIT `impl Future + Send`, no `#[async_trait]`, no runtime). The production store will slot into the same scenarios. |

Dependency footprint: `rk-store-api` → `bytes`; `rk-meta-soa` → nothing; `rk-dst` → `bytes`, `serde`, `serde_json` (transcripts), plus `proptest` as a dev-dependency only. No Tokio, no `futures`, no `async-trait`.

---

## 2. Running sweeps and replays

```sh
export PATH="$HOME/.cargo/bin:$PATH"

cargo test --workspace                                   # default sweep: seeds 0..32 per scenario
DST_ITERS=64 cargo test -p rk-dst -- --nocapture         # wider sweep + DST_COVERAGE tables
DST_SEED=100000 DST_ITERS=500 cargo test -p rk-dst       # a different 500-seed window
DST_SEED=17 DST_ITERS=1 cargo test -p rk-dst dst_lease_fencing -- --nocapture   # replay one seed
```

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `DST_SEED` | `0` | First seed of the sweep (`u64`). |
| `DST_ITERS` | `32` | Number of consecutive seeds. |
| `DST_REQUIRE_COVERAGE` | auto | `1` forces the `sometimes`/`reachable` gate. `0` disables it. By default it is enforced when `DST_ITERS >= 8`, so single-seed replays still run. |

Scenario names equal test function names, so the printed replay command filters to exactly the failing scenario. A replay needs the same source revision: adding or reordering RNG calls changes the corpus. Preserve important historical failures as explicit fixtures. Don't assume old seeds still reproduce them.

### Failure dump

The first failing seed aborts the sweep and prints:

```text
==================== DST FAILURE ====================
scenario : dst_lease_fencing
seed     : 6 (sweep first_seed=0 iters=32, failing iteration 6)
error    : DST always!(no split brain: leadership tenures never overlap) violated: Err("split brain: node 1 (token 2) leads from t=48 while node 0 (token 1) leads unti...
replay   : DST_SEED=6 DST_ITERS=1 cargo test -p rk-dst dst_lease_fencing -- --nocapture
counters : {"ntp_jumps": 4, "packet_drop": 1, "packet_reorder": 1, "transient_read": 3}
--- last 55 of 55 operations ---
  #1     t=0     net 0->3 send #1 eta=3 GetLease { req: 1 }
  #2     t=0     net 1->3 send #2 eta=2 GetLease { req: 2 }
  ...
  #52    t=44    net 3->1 send #31 eta=4 CasResp { req: 16, result: Committed(Revision(1000000000003)) }
  #53    t=45    get /registry/leases/kube-system/kube-controller-manager -> FAULT transient_read
  #54    t=45    net 3->0 send #32 eta=4 LeaseResp { req: 17, lease: None }
  #55    t=45    net 2->3 send #33 eta=4 CasLease { req: 18, expect: Some(Revision(1000000000002)), record: LeaseRecord { holder: 2, lease_duration_ticks: 30, renew_wa...
=====================================================
```

(Real output, abridged, from the §6 mutant in which candidates judge Lease expiry by the wall clock.)

### `DST_COVERAGE`

With `--nocapture`, every sweep prints one summary line of summed trace counters, followed by one line per property (real output, `DST_ITERS=64`, abridged):

```text
DST_COVERAGE scenario=dst_mvcc_cas first_seed=0 iters=64 committed_then_error=124 reordered_rounds=1360 rounds=2425 transient_read=197 uncertain_not_committed=32 write_not_committed=102
DST_PROPERTY sometimes   ok        evals=1172    sat=41      seeds=23/64 ambiguous write resolved as not committed by re-read
DST_PROPERTY always      ok        evals=864     sat=864     seeds=64/64 zero lost updates
```

`seeds=k/n` is the number of seeds in which a property was satisfied at least once. Status is `ok`, `FAIL`, `UNCOVERED` (a `sometimes`/`reachable` property that was never satisfied) or `UNEVALUATED` (a declared `always` that never ran).

---

## 3. Antithesis-style properties

| Macro | Passes the sweep when… | Fails the seed immediately when… |
| :--- | :--- | :--- |
| `dst_always!(cond, "name", fmt…)` | it was evaluated and never false | `cond` is false |
| `dst_sometimes!(cond, "name")` | `cond` was true at least once **across the sweep** | never |
| `dst_reachable!("name")` | the point was reached at least once | never |
| `dst_unreachable!("name", fmt…)` | the point was never reached | it is reached |

The registry is thread-local: each `#[test]` runs on its own thread and the executor is single-threaded, so the macros need no context argument. `Sweep::expect_sometimes(&[...])`, `expect_reachable` and `expect_always` pre-declare properties. A property whose code path never even runs is then reported as uncovered instead of silently missing.

**Why `sometimes` matters.** Without it, a fault-injection test whose fault never fires, or whose race never occurs, passes and proves nothing. In this repo the gate has already caught one: the first version of `dst_lease_fencing` never produced a stale-leader write, so the fencing check was never exercised. The sweep failed with `sometimes!(stale leader write rejected by fencing token) was never satisfied (242 evaluations) — vacuous test?`. The fix was to model the hazard that makes fencing necessary: a stop-the-world process pause between the leader's clock check and the write leaving the process.

---

## 4. Simulators and fault catalogue

| Component | Models | Faults |
| :--- | :--- | :--- |
| `SimKvStore` (`sim_store.rs`) | Full MVCC version chains. Dense revisions from `10^12` (13 fixed digits, ADR-013). Single-key CAS txns (`ExpectRev::{Any, Absent, Exact}`). Revision-pinned paginated `list_page`. Compaction floor → `StoreError::Compacted` (`410`). Watches with `prev` on `Modified`/`Deleted`. `watch_list` = `sendInitialEvents` + `initial-events-end` `Bookmark`. Seeded pre- and post-commit latency. Never-compacted `audit_log()` for oracles. | `TransientRead`, `WriteNotCommitted`, `CommittedThenError` (counted only when a commit really happened), `CompactionJump` |
| `SimWalDevice` (`sim_wal.rs`) | Pre-allocated zero-filled segments, sequential frames `len|crc32c|seq|payload`. Buffered `append` vs `fdatasync`, which covers exactly the bytes written before it started (group commit). Power loss: durable bytes survive. Each segment's un-synced tail keeps a seeded prefix, possibly ending mid-frame. Recovery stops at the first zero header, CRC mismatch, impossible length or sequence gap, then **zeroes everything after it** so stale bytes can't be resurrected. | `FsyncStall { ticks }` (DRAM-less NVMe), `TornWrite` (bit flips in the surviving un-synced tail) |
| `SimNetwork<M>` (`sim_net.rs`) | N endpoints, seeded per-message delays (reordering emerges naturally). **Directional** partitions (`partition(a, b)` blocks only `a → b`). `isolate`, `heal`, `heal_all`. A message is dropped if its link is blocked at send *or* delivery. | `PacketDrop`, `PacketReorder`, `NetworkPartition { from, to, ticks }` |
| `SimClock` (`clock.rs`) | Shared monotonic + wall clock. `advance_ticks`, `jump_wall(±ns)`, `set_drift_ppm`. | NTP steps are driven by scenario tick hooks |

---

## 5. Scenario suites (`crates/rk-dst/tests/`)

| Suite | What it proves | Key `sometimes` coverage |
| :--- | :--- | :--- |
| `dst_mvcc_cas.rs` | 2–4 actors run client-go-style `GET → mutate → PUT(resourceVersion)` loops on two hot objects. Ambiguous writes are resolved by re-reading an idempotency id. Proves **zero lost updates**, zero double applications, per-actor monotonic read RVs, dense strictly increasing commit RVs, exact `version` counting, and that a watch from `INITIAL_REVISION` reconstructs the live state with a consistent `prev_kv` chain. | 409 retried. `TransientRead` / `WriteNotCommitted` retried. Ambiguous write resolved as committed **and** as not committed. Actor reordering. |
| `dst_watch_conformance.rs` | Writers relabel and delete pods while a compactor (plus `CompactionJump`) advances the floor. An unfiltered informer and an `app=web` informer start with WatchList, pause, drop and resume from the last delivered RV, and relist on `410`. Proves strictly increasing event RVs, **no gaps or duplicates across resumes** (checked against the full commit log), `prev` consistency, exact selector-transition semantics and final cache convergence. | Resume from last RV. 410 on stale resume. 410 mid-stream. Selector-enter `ADDED` and selector-exit `DELETED` synthesised. Initial-events-end bookmark. |
| `dst_lease_fencing.rs` | 3 candidates and an API endpoint over `SimNetwork`, with isolation and asymmetric partitions (server→leader blocked: renewals commit but the leader never learns). NTP jumps hit every node's wall clock. `CommittedThenError` hits Lease writes. Expiry is judged on the **local monotonic clock** from the time of observation. The leader write gate closes at `send_time + leaseDuration − margin`. `leaseTransitions` is the **fencing token**. Proves no overlapping tenures (`LeaseModel`), fenced writes only inside the issuer's tenure, accepted tokens never go backwards, and one holder per token. | Leadership changed hands. Step-down via monotonic gate. **Stale leader write rejected by fencing token.** Ambiguous lease write resolved by re-read. 409 on Lease CAS. RPC timeout. **NTP jump that would have caused split brain under wall-clock expiry.** |
| `dst_wal_crash.rs` | 2–4 power cycles per seed with group-committing writers and seeded power cuts (in-flight fsyncs abandoned). Proves **every acknowledged write survives every later power loss byte-for-byte**, the recovered log is a contiguous prefix of what was appended (no torn, corrupted or resurrected frame accepted), recovery is idempotent, and writing resumes after the last valid frame. | Power cut mid-write and mid-fsync. Un-fsynced tail rolled back. Partial tail persisted. Torn frame truncated. Unacknowledged write survived. Unacknowledged writes lost. |
| `prop_meta_soa.rs` (`proptest`) | `HotMetaRow` is exactly 64 bytes, 64-aligned and back-to-back. The label Bloom filter has **zero false negatives** for arbitrary label sets and selectors. `HotMetaTable` insert/update/delete/select is equivalent to a naive `BTreeMap` model, and the Bloom path equals exhaustive evaluation. Interner round-trips and the epoch sweep frees exactly the untouched symbols. Selector `Display`/`parse` round-trip. | Not applicable (`proptest` shrinking). Found and fixed a real bug: upstream treats `key in ()` as `{""}`. |
| `compat_golden_oracle.rs` | Golden transcripts replay cleanly against both the reference model and the RustKube handler. Broken handlers produce precise diffs. RV normalisation ignores absolute values but not order. A seeded **differential sweep** records random request sequences against `K8sModelOracle` and replays them against `StoreBackedApi<SimKvStore>`. | CAS 409, `AlreadyExists` 409, 404, 410 `Expired`, WatchList bookmark, selector-watch `DELETED` |

Unit tests inside `rk-store-api`, `rk-meta-soa` and `rk-dst` cover the primitives: SplitMix64 reference vector, CRC32C check value, scheduler determinism and livelock detection, runner failure/coverage paths, MVCC/pagination, and network asymmetry.

---

## 6. Mutation checks (does the harness have teeth?)

Each mutant below was applied temporarily and the relevant suite was run (default 32 seeds):

| Mutant | Caught by | First failing seed |
| :--- | :--- | :--- |
| Treat `UncertainWrite` as an acknowledgement | `dst_mvcc_cas`: `zero lost updates` | 0 |
| API server ignores the fencing token | `dst_lease_fencing`: `accepted fencing tokens never go backwards` | 4 |
| Candidates judge Lease expiry by wall clock (`renewTime`) | `dst_lease_fencing`: `no split brain` | 6 |
| WAL recovery skips the CRC32C check | `dst_wal_crash`: `no torn, corrupted or resurrected frame is accepted` | 1 |
| Watch filter doesn't synthesise selector-exit `DELETED` | `dst_watch_conformance`: `informer cache converges to the store` | 0 |

Re-run this table whenever a scenario's fault mix changes.

---

## 7. Kubernetes compatibility differential oracle

`oracle.rs` provides the pieces that the API-server tracks (02/03/06) reuse.

### 7.1 Components

* **`K8sModelOracle`**: a small, obviously correct in-memory state machine of the REST and watch semantics. It covers dense monotonic RVs, `409 AlreadyExists` and `409 Conflict` (update and delete preconditions), `404`, `410 Expired` below the compaction floor, ordered watch delivery, selector-transition synthesis, WatchList, and list items without `apiVersion`/`kind`.
  * Selector-exit `DELETED` carries the **previous** object stamped with the **event** RV, exactly like the upstream cacher's `processEvent`.
* **`StoreBackedApi<S: KvStore>`**: the Phase-0 RustKube handler over any `KvStore`. It stores opaque JSON bytes, stamps `resourceVersion` out-of-band from `mod_rev`, and uses a CAS loop for unconditional updates and deletes.
* **`SelectorWatchFilter`**: maps raw store events (with `prev`) to Kubernetes events under a label selector.
* **`LeaseModel`**: a tenure checker for Lease mutual exclusion and fencing-token monotonicity.

### 7.2 Golden transcript format

```json
{
  "name": "configmap-crud-cas",
  "source": "kube-apiserver v1.37.2 (etcd 3.6)",
  "steps": [
    { "request":  { "verb": "update", "resource": "configmaps", "namespace": "default", "name": "app-config",
                    "body": { "metadata": { "name": "app-config", "resourceVersion": "$rv:0" }, "data": { "mode": "red" } } },
      "response": { "code": 409, "body": { "kind": "Status", "reason": "Conflict", "code": 409, "details": { "name": "app-config", "kind": "configmaps" } } } }
  ]
}
```

* **Verbs:** `create`, `get`, `update`, `delete` (optional `resource_version` precondition), `list` (`label_selector`), `watch` (`resource_version`, `label_selector`, `send_initial_events`, non-blocking drain of available events) and `compact` (`etcdctl compact`).
* **Placeholders:** `"$rv:N"` resolves to step `N`'s `body.metadata.resourceVersion`, and `"$rv:N:event:M"` to an event's RV. Both resolve against the **actual** responses of the handler under test, so a transcript recorded with upstream etcd RVs drives RustKube's `10^12`-based RVs correctly.
* **Normalisation (`normalize_run`):**
  * Object RVs become `RV#<rank>`, ranked among all object RVs in the run. Ordering and equality are strict, absolute values and gaps are ignored.
  * List and bookmark RVs become `RV:list` / `RV:bookmark`, because they are cluster-wide and noisy upstream. Linearizability is checked structurally instead.
  * `uid`, `creationTimestamp`, `managedFields`, `selfLink` and `generation` are dropped, as are Status `message` and `details.uid`.
  * Status codes, `reason`, `details.{name,kind}`, payloads, event types and event order are compared strictly.
* **Structural invariants (`check_invariants`):** write RVs strictly increase, list RVs are not older than anything already observed, watch event RVs strictly increase after the initial-events-end bookmark, the bookmark covers all initial objects, error responses carry a matching `Status`, and (`ReplayOptions::fixed_width_rv`) every RV is 13 digits.
* **Diagnostics:** `ReplayReport::render()` prints `step N /json/path: expected X got Y` per difference.

The checked-in fixtures (`tests/golden/configmap_crud.json`, `tests/golden/watch_semantics.json`) are **verbatim live recordings** captured from pinned upstream `kube-apiserver v1.37.3` + `etcd 3.7.3` (recorded on `gboat`). Recording them live caught a real upstream wire quirk: failed `DELETE` preconditions (`409 Conflict`) return the singular `Kind` (`"ConfigMap"`) in `Status.details.kind`, whereas `PUT` CAS conflicts and other errors return the plural resource (`"configmaps"`).

How they were recorded: a single-node `etcd 3.7.3` plus `kube-apiserver v1.37.3` with token auth and `--authorization-mode=AlwaysAllow`, driven over HTTPS with `Accept: application/json`. `watch_semantics.json` was recorded with `--watch-cache=false`, so that `etcdctl compact` takes effect immediately instead of being masked by the watch-cache ring. The recorder script was not checked in. Making it re-runnable is the `tool-golden-recorder` node in the build graph (`docs/build-graph/`).

### 7.3 Upstream linearizability & robustness baselines

Two upstream Porcupine-based suites were baselined on `gboat` (`large`, 8 vCPU / 15 GiB RAM) to guide Phase 1–3 verification:

* **`kubernetes/kubernetes` storage correctness (`test/integration/apiserver/storage/correctness_test.go`, commit `95543ece`):** Uses `k8s.io/apiserver/pkg/storage/testing/correctness` + Porcupine to verify black-box linearizability, replay consistency, and watch invariants across 10 subtests (`etcd3`, `cacher`, `ConsistentGetFromCache`, prefix transformers, watch-breaking/delaying/bookmark-dropping fault wrappers, and small history; all 10/10 passed in 120.6 s on `etcd 3.7.3`), plus 24+ historical bug reproductions via `reproduce.sh`.
  * *RustKube integration:* Run unmodified against RustKube's planned thin etcd v3 gRPC shim (Track 01) to validate storage/MVCC semantics, and later mirror/port its `correctness.Model` + watch validator against `rk-apiserver` / `rk-mvcc-cacher`. Context: [kubernetes/kubernetes#141652](https://github.com/kubernetes/kubernetes/issues/141652).
  * *Reproduce the baseline* (in a `kubernetes/kubernetes` checkout):
    ```bash
    hack/install-etcd.sh && export PATH="$PWD/third_party/etcd:$PATH"
    go test -count=1 ./staging/src/k8s.io/apiserver/pkg/storage/testing/correctness/...
    go test -v -count=1 -timeout=10m -run '^TestCorrectness$' ./test/integration/apiserver/storage
    ./test/integration/apiserver/storage/reproduce.sh <issue>   # e.g. 35415; succeeds when the bug is detected
    ```
* **`etcd-io/etcd` robustness suite (`tests/robustness`, commit `d53e2e0`):** Drives `traffic/kubernetes.go` (modeling the exact `kube-apiserver` ↔ `etcd` contract: `PrevKV`, List/Watch, pagination, conditional txns, compaction) against 3-node clusters under real failpoints (`make gofail-enable && make build`), checking Porcupine linearizability + watch + serializable invariants (`KubernetesHighTraffic/ClusterOfSize3` + `KubernetesLowTraffic/ClusterOfSize3` passed in 15.5 s).
  * *RustKube integration:* Run black-box fault scenarios (`Kill`, network partitions/blackholes, crashes) against a 3-node `rk-raft-store` via the etcd v3 gRPC shim in Phase 2.
  * *Reproduce the baseline* (in an `etcd-io/etcd` checkout). Without the gofail build, the target scenarios are **skipped silently** rather than failing, so check that they actually ran:
    ```bash
    make gofail-enable && make build
    cd tests && go test -v -count=1 -timeout=5m ./robustness \
      -run '^TestRobustnessExploratory/(KubernetesLowTraffic|KubernetesHighTraffic)/ClusterOfSize3' \
      --bin-dir="$PWD/../bin"
    ```

Run these in an ephemeral `gboat` sandbox rather than on the mini PCs.

### 7.4 How it plugs into Phases 1–3

| Phase | Use |
| :--- | :--- |
| **Phase 0 (now)** | Contract lock-in. `SimKvStore` + `StoreBackedApi` define the semantics that `rk-wal` / `rk-mvcc` / `rk-raft-store` must reproduce. The `dst_*` suites become the acceptance tests for the real `KvStore` (swap the simulator for the real store behind the same trait). `SimWalDevice` is the reference model for `rk-wal`'s frame format and recovery rules. |
| **Phase 1 (single-node slice)** | A recorder adapter implementing `ApiHandler` over HTTP against a pinned `kube-apiserver` (kind/K3s) captures transcripts with `GoldenTranscript::record`. CI replays them against the real `rk-apiserver` handlers (an `ApiHandler` over the in-process `RkClient::Loopback`). The differential sweep runs `K8sModelOracle` vs the real handlers. Golden diffs join the Tier-1 PR fast gate (ADR-012). |
| **Phase 2 (CRDs, HA)** | Extend `ApiRequest` with `patch` (JSON/Merge/SMP/SSA) and CRD resources, then record transcripts per CRD from the 28-CRD K3s snapshot. Run `dst_lease_fencing`-style scenarios against the real 3-voter `rk-raft-store` with `SimNetwork` as the transport and `SimClock` as the `Clock`, gating "survive 1 node kill / 2 s disk stall". Re-run `dst_wal_crash` against `rk-wal` with a `SimWalDevice`-backed block device. |
| **Phase 3 (conformance)** | Promote failing Sonobuoy cases into minimal golden transcripts (one regression fixture per upstream test). Keep the differential sweep at `DST_ITERS=500` in nightly CI alongside unmodified Sonobuoy, and record `DST_COVERAGE` tables as CI artifacts so coverage regressions are visible. |

---

## 8. Writing a new scenario

```rust
use rk_dst::{Sweep, SimKvStore, FaultPlan, Fault, dst_always, dst_sometimes};

#[test]
fn dst_my_scenario() {
    Sweep::new("dst_my_scenario")                       // == test fn name, so replay filters work
        .expect_sometimes(&["the interesting race happened"])
        .run(|ctx| {
            let store = SimKvStore::new(ctx.fork_rng(1), ctx.trace.clone(),
                                        FaultPlan::none().rate(Fault::CommittedThenError, 1, 8));
            let mut sched = ctx.scheduler();            // seeded, traced, single-threaded
            sched.spawn("actor-a", async { /* drive the real code under test */ });
            sched.run().map_err(|l| format!("livelock: {l:?}"))?;
            dst_always!(/* oracle over final state */ true, "my safety property");
            Ok(())
        });
}
```

Rules:

1. Drive real production entry points. Don't copy a production algorithm into the scenario.
2. Treat `UncertainWrite` and timeouts as **not** acknowledged. Resolve them idempotently.
3. Pair every injected fault with a `sometimes!` showing it mattered.
4. Check final state against an independent oracle (audit log, model, or reference structure).
5. Keep a scenario under ~100 ms per 32 seeds so default `cargo test` stays fast.

---

## 9. Limits (what this does *not* prove)

* **Single process, single thread.** Real data races, memory ordering and `Send`/`Sync` misuse need `loom` / Miri / TSan, not DST.
* **The simulators are models.** `SimWalDevice` encodes our *assumptions* about `fdatasync`, LUKS and `btrfs` `FS_NOCOW_FL`, and does not replace the Phase 0 hardware power-loss probe on `reference-node-2`.
* **`SimNetwork` has no bandwidth or MTU model** (Tailscale's 1280 MTU is out of scope).
* **The lease scenario models fencing as a server-side check atomic with Lease CAS.** Upstream Kubernetes has no fencing. RustKube must implement it as a Lease-RV precondition on leader writes, which is a design obligation for Track 06.
* **TTL/lease expiry in `SimKvStore` is not modelled** (TTL fields are accepted and ignored).
* **Seed replays are tied to a source revision.**
