# Track 04: Security, AuthN/AuthZ, RBAC, Secrets Encryption & Admission

*Synthesized from [neon-4.md](tracks/04-auth-rbac-and-admission/neon-4.md), [fable-5.2.md](tracks/04-auth-rbac-and-admission/fable-5.2.md), and [astra-6.2.md](tracks/04-auth-rbac-and-admission/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/api-server`, `crates/common`)

| Rusternetes Defect | Location | Severity | RustKube Fix |
| :--- | :--- | :--- | :--- |
| RBAC performs `2 + N` storage RPCs on **every API request** | `common/src/authz.rs` | Critical perf | Watch-compiled `ArcSwap<RbacSnapshot>` (zero storage reads, < 2 µs) |
| `NodeAuthorizer` permits any node to read **every Secret** in the cluster | `common/src/authz.rs` | Critical sec | Materialized per-node `ArcSwap<NodeGraph>` + `NodeRestriction` + CSR bootstrap |
| Admission webhooks set `danger_accept_invalid_certs(true)` and build a new `reqwest::Client` per call | `admission_webhook.rs` | Critical sec + perf | Pooled HTTP/2 `rustls` mTLS client where cert verification **cannot** be disabled |
| API Priority & Fairness stubbed to always return `"exempt"` | `flow_control.rs` | Conformance | Real shuffle-sharded Fair Queuing (`rk-apf`) with 2-atomic fast path |
| AuthZ scattered per-handler; JWT validation bypasses audience checks; encryption degrades silently to plaintext | `middleware.rs`, `auth.rs` | Critical sec | Single mandatory Tower pipeline; strict audience/bound-UID JWT checks; fail-closed AEAD/KMS v2 |

---

## 2. First-Principles Architecture

### 2.1 Centralized Request Security Pipeline
Every request—whether arriving over HTTPS (`Remote`) or in-process (`Loopback`)—traverses one fixed ordered pipeline:
```
TLS/Peer Identity → AuthN → Impersonation (RBAC-gated) → Audit (RequestReceived)
  → APF (Seat Dispatch) → AuthZ (Node → RBAC → Webhook)
  → Mutating Admission (Built-ins → MAP CEL → Webhooks → Re-invoke once)
  → Schema Validation → Validating Admission (PodSecurity → NodeRestriction → VAP CEL → Webhooks)
  → Storage Write (KMS v2 AEAD) → Audit (ResponseComplete)
```

### 2.2 Authentication & Zero-Trust Identity (`rk-authn`)
* **Hot-Reloaded `rustls` x509 Client Certs:** `CN` → user, `O` → groups; zero-downtime CA bundle rotation via `ArcSwap`.
* **Bound ServiceAccount JWTs (`TokenRequest` / `TokenReview`):** Multi-key `kid`/JWKS verification, strict `aud`/`exp`/`nbf` checks, and watch-cache lookup verifying the bound `ServiceAccount` / `Pod` / `Secret` UID still exists (instant revocation on pod deletion).
* **Bootstrap Tokens & OIDC:** Constant-time (`subtle::ConstantTimeEq`) verification for `kube-system` bootstrap tokens; OIDC discovery + JWKS cache with `AuthenticationConfiguration` CEL claim mapping.
* **Impersonation:** Strictly gated by RBAC `impersonate` verb on `users`/`groups`/`uids`/`userextras` before replacing `UserInfo`.

### 2.3 Lock-Free Pre-Indexed RBAC & Materialized `NodeGraph` (`rk-authz`)
* **Compiled `ArcSwap<RbacSnapshot>`:** A background informer watches `Role`, `RoleBinding`, `ClusterRole`, and `ClusterRoleBinding`, resolves `aggregationRule` selectors, and compiles an immutable lookup table indexed by:
  * `SubjectKey` (`User`, `Group`, `ServiceAccount`) → `NamespaceScope` → `(ApiGroup, Resource, Subresource)` → `VerbMask` (`u16` bitflags) + optional `resourceNames` set + non-resource URL prefix/glob trie.
  * Authorization runs in **~20–50 hash probes, zero heap allocations, zero storage reads**.
  * Exact `SubjectAccessReview`, `SelfSubjectAccessReview`, `LocalSubjectAccessReview`, and `SelfSubjectRulesReview` APIs run directly against the same snapshot.
* **Zero-Trust Kubelet Identity (`NodeAuthorizer` + `NodeRestriction`):**
  * Nodes bootstrap via `certificates.k8s.io/v1` CSRs (`system:nodes` group, `system:node:<name>`); private keys never leave the node.
  * A dedicated informer maintains a materialized `ArcSwap<NodeGraph>` mapping each node to only the Pods scheduled on it and the Secrets, ConfigMaps, PVCs, PVs, and ServiceAccounts transitively referenced by those Pods.
  * `NodeAuthorizer` is a single O(1) graph probe; `NodeRestriction` admission prevents a node from mutating other nodes' status/labels or self-assigning restricted `node-restriction.kubernetes.io/*` labels.

### 2.4 Admission Pipeline: Compiled CEL, Fail-Closed Webhooks & Pod Security (`rk-admission`)
* **Compiled Policy Snapshot (`ArcSwap<AdmissionSnapshot>`):** Shares `rk-cel` (Track 03) to pre-compile all `ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`, `PolicyBinding`, and webhook `matchConditions` once at config write time into immutable `Arc<CompiledProgram>` instances with deterministic cost budgets.
* **Pooled mTLS Webhooks:** Persistent HTTP/2 `hyper`/`rustls` connection pool keyed by `(service_or_url, ca_bundle_hash)` with a watch-backed `.svc` endpoint resolver that preserves TLS SNI/SAN verification. Certificate verification is structurally impossible to disable.
* **Latency-Only Circuit Breaker:** Trips strictly on *transport* errors (connect timeout/reset) and synthesizes the exact transport error that feeds into the webhook's configured `failurePolicy` (`Fail` vs `Ignore`)—**never altering fail-closed semantics**. Configurable disable flag for strict testing.
* **Built-In Pod Security Admission (PSA):** Evaluates `pod-security.kubernetes.io/{enforce,audit,warn}` namespace labels natively in Rust (`privileged`, `baseline`, `restricted`) with zero external webhooks.

### 2.5 Fail-Closed Secrets Encryption at Rest (`rk-crypto`)
* Implements upstream wire framing (`k8s:enc:kms:v2:<name>:`, `k8s:enc:aesgcm:v1:<name>:`, `k8s:enc:secretbox:v1:<name>:`) so encrypted etcd/WAL values remain interoperable and testable bidirectionally.
* **KMS v2 Envelope Encryption:** Per-write DEK derivation via HKDF/AES-256-GCM with **etcd storage key bound as AAD** (preventing ciphertext transplantation between namespaces/keys).
* **Key Hygiene:** All key bytes wrapped in `zeroize::Zeroizing` in `mlock()`ed memory; startup is **fail-closed** (misconfigured or unreachable KMS refuses to boot or write rather than silently storing plaintext).

### 2.6 API Priority & Fairness (`rk-apf`)
* Compiles `FlowSchema` + `PriorityLevelConfiguration` into `ArcSwap<ApfSnapshot>`.
* **Fast path:** Two atomic operations (`inflight < concurrency_limit && queue_len == 0`) add < 100 ns overhead under normal cluster load.
* **Contention path:** Shuffle-sharded Fair Queuing for Server Requests (FQSR) with per-shard `parking_lot::Mutex` queues, seat accounting (including expensive `LIST`/WatchList seat multipliers), seat lending/borrowing, and standard `X-Kubernetes-PF-FlowSchema-UID` / `X-Kubernetes-PF-PriorityLevel-UID` headers.

---

## 3. Kubernetes Compatibility Invariants
1. **Default-Deny AuthZ:** Any unauthenticated/unauthorized request fails closed (`401`/`403`); superuser `system:masters` bypasses RBAC as upstream.
2. **RBAC Semantics:** Exact wildcard (`*`), subresource (`pods/log` ≠ `pods`), `resourceNames`, non-resource URLs (`/healthz`, `/metrics`), and `ClusterRole` aggregation rules.
3. **Admission Re-Invocation:** If a `MutatingAdmissionWebhook` with `reinvocationPolicy: IfNeeded` modifies an object, mutating plugins re-run cleanly (bounded to 1 re-invocation) before validation.
4. **KMS v2 Interop:** Bidirectional encrypt/decrypt test parity with upstream `kube-apiserver` KMS v2 protobuf envelope.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Operation | K3s / Rusternetes Baseline | RustKube Track 04 Target |
| :--- | :--- | :--- |
| RBAC AuthZ decision | 2+N storage RPCs (Rusternetes) / ~50–150 µs (Go) | **< 2 µs** (0 allocs, 0 storage reads) |
| NodeAuthorizer check | O(all secrets) broken (Rusternetes) | **< 1 µs** (single `ArcSwap<NodeGraph>` probe) |
| VAP/MAP CEL evaluation | ~100–500 µs (Go) | **< 50 µs** (pre-compiled `rk-cel`) |
| APF uncontended fast path | Go mutex + channel | **< 100 ns** (2 atomics) |
| Secrets AEAD encrypt/decrypt (4 KiB) | ~20 µs | **< 5 µs** (`aws-lc-rs` AES-NI) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-authn`, `rk-authz`, `rk-admission`, `rk-crypto`, `rk-apf` (all sharing `rk-cel` from Track 03 and `rk-cacher` informers from Track 02).
* **3-Model Synthesis Notes:** Unanimous convergence across all 3 models on `ArcSwap` compiled snapshots, materialized `NodeGraph`, pooled mTLS webhooks, and KMS v2 AAD-bound encryption. Adopted Fable 5.2's `mlock()`ed key memory and semantics-preserving circuit breaker (with opt-out flag), Neon 4's constant-time bootstrap tokens & Tower pipeline layout, and Astra 6.2's bidirectional KMS v2 compatibility & APF watch-init seat accounting.
