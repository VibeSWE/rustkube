# Track 04 RFC: Security, AuthN/AuthZ, RBAC, Secrets Encryption & Admission Pipeline

**Author:** Architect (Gemini 4 Neon) | **Target:** RustKube Control Plane | **Status:** Draft RFC

## Executive Summary

Track 04 defines RustKube's zero-trust security boundary across the API server request path: API Priority & Fairness (APF), multi-provider Authentication (AuthN), lock-free compiled Authorization (RBAC + NodeAuthorizer), the mutating/validating Admission pipeline (built-ins, CEL policies, pooled mTLS webhooks, Pod Security Admission), and envelope encryption at rest (KMS v2 + AEAD). Every hot-path decision executes in-memory over watch-synchronized `ArcSwap` snapshots with zero storage round-trips, fail-closed defaults, and strict Kubernetes conformance.

---

## 1. Lessons from Rusternetes

Auditing `rusternetes (https://github.com/calfonso/rusternetes)` exposes structural anti-patterns that cause both severe latency regressions and critical security/conformance defects:

1. **O(N) Storage I/O & RBAC Semantic Bugs (`crates/common/src/authz.rs`, `handlers/*.rs`):**
   - `RBACAuthorizer::check_rbac` (L157–249) lists all `RoleBinding`s and `ClusterRoleBinding`s from storage on *every* API request, then issues N+1 `storage.get::<Role/ClusterRole>` RPCs. Authorization is manually duplicated across 50+ handler files instead of centralized middleware.
   - `rule_allows` (L257–300) omits `attrs.subresource` (conflating `pods` with `pods/exec` and `pods/status`), uses `path.starts_with(url)` for `nonResourceURLs` (allowing `/api` to match `/apis`), and skips `resource_names` checks when `attrs.name.is_none()` (privilege escalation on `list`/`watch`/`create`).
   - `Authorizer` lacks `Decision::NoOpinion` (preventing authorizer chaining), omits `NodeAuthorizer` and aggregated `ClusterRole`s, hardcodes `system:admin` instead of `system:masters`, and `get_user_rules` (L333, L386) omits `ServiceAccount` matching.
2. **Broken AuthN Enforcement (`crates/common/src/auth.rs`, `crates/api-server/src/middleware.rs`, `handlers/authentication.rs`):**
   - `TokenManager::validate_token` (L190–220) retries failed audience validation with `validate_aud = false`, opening a confused-deputy hole for projected SA tokens. It supports only one static key pair (no `kid` rotation/JWKS), falls back to HS256, and fabricates a random UUID `JTI` per request (L385).
   - `BootstrapTokenManager::validate_token` (L495) compares secrets with `==` despite a "constant-time" comment and stores tokens only in memory rather than watching `kube-system` Secrets. `auth_middleware` (L61–108) ignores x509 client certs, OIDC, impersonation, and bound-object (Pod/SA/Secret UID) revocation.
3. **Unpooled, Unverified Webhooks & Uncached CEL (`crates/api-server/src/admission_webhook.rs`, `crates/common/src/cel.rs`):**
   - Every write request lists all webhook configs, VAPs, and bindings from storage, executes inner-loop `Namespace`/`Service` fetches (L610, L763, L428), and constructs a fresh `CELEvaluator::new()` per request (L736, L1142, L1789), recompiling every expression from scratch. `bindings.iter().find()` (L1811) silently drops additional bindings for the same VAP.
   - `call_webhook_inner` (L204–224) builds a brand-new `reqwest::Client` per call (no HTTP/2 or TLS reuse) and sets `danger_accept_invalid_certs(true)` whenever `ca_bundle` is present (L215) because rewriting `.svc` hosts to raw ClusterIPs broke TLS SAN verification—a full MITM vulnerability. There is no circuit breaker, no `response.uid == request.uid` check, and no deterministic alphabetical mutating webhook order.
   - `CELEvaluator` uses `&mut self` with an unbounded `HashMap`, no cost budget (DoS via nested comprehensions), and `CELContext::for_admission` hardcodes `"operation": "CREATE"`.
4. **Fail-Open Secrets Encryption (`crates/common/src/encryption.rs`):**
   - `ProviderType` mislabels `aescbc` as `AesGcm` (L22–23), writes no `k8s:enc:<provider>:v1:<key>:` prefix (breaking rotation and multi-provider reads), lacks `zeroize` and AAD key binding, and silently falls back `KMS` and `Secretbox` to plaintext `IdentityProvider` (L256–263).
5. **Stubbed APF & Split Built-in Admission (`flow_control.rs`, `api-server/src/admission.rs`, `common/src/admission.rs`):**
   - `FlowControlEngine::match_flow_schema` (L84–93) always returns `"exempt"`; limited levels use a single `try_acquire_owned` semaphore with no shuffle-sharding or fair queuing.
   - `PodSecurityStandardsController` (`common/src/admission.rs:281`) hardcodes `Baseline` instead of reading namespace `pod-security.kubernetes.io/*` labels; `check_resource_quota` lists every Pod in the namespace on each create.

---

## 2. First-Principles Architecture

### 2.1 Centralized Request Security Pipeline

All API requests traverse one immutable Tower middleware stack inside `rk-apiserver` before reaching resource handlers (no per-handler authz boilerplate):

```text
mTLS Accept (rustls peer x509)
  -> RequestInfo Extractor (GVR, subresource, verb, namespace, name, nonResourceURL)
  -> APF Layer (classify -> shuffle-sharded FQSR seat permit)
  -> AuthN Chain (x509 | SA JWT | Bootstrap | OIDC | Webhook | Anonymous)
  -> Impersonation Layer (verify `impersonate` verb -> swap UserInfo)
  -> Audit Hook [RequestReceived]
  -> AuthZ Chain (Superuser -> NodeAuthorizer -> RBAC -> Webhook)
  -> [Writes Only] Admission Pipeline:
       1. Mutating Built-ins (NamespaceLifecycle, LimitRanger, ServiceAccount, DefaultStorageClass, NodeRestriction)
       2. MutatingAdmissionPolicy (CEL) & MutatingWebhooks (sorted, max 1 IfNeeded reinvocation)
       3. Schema Validation & Structural Defaulting
       4. Validating Built-ins (PodSecurityAdmission, ResourceQuota, RbacEscalation)
       5. ValidatingAdmissionPolicy (CEL) & ValidatingWebhooks (parallel JoinSet)
  -> Storage Layer + StorageTransformer (KMS v2 / AEAD Envelope Encryption)
  -> Audit Hook [ResponseStarted / ResponseComplete]
```

### 2.2 Authentication & Zero-Trust Identity (`rk-authn`)

```rust
#[derive(Debug, Clone)]
pub struct UserInfo {
    pub username: Arc<str>,
    pub uid: Arc<str>,
    pub groups: SmallVec<[Arc<str>; 4]>,
    pub extra: BTreeMap<Arc<str>, SmallVec<[Arc<str>; 2]>>,
}

pub enum AuthDecision {
    Authenticated { user: UserInfo, audiences: SmallVec<[Arc<str>; 2]> },
    Abstain, // Not handled by this provider; continue chain
}

#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, req: &AuthRequest<'_>) -> Result<AuthDecision, AuthError>;
}
```

- **x509 Client Certificates:** Extracted directly from the `rustls` TLS stream (`peer_certificates()`), verified against an `ArcSwap<RootCertStore>` (hot-reloaded on CA rotation). `CN` maps to `username`, all `O` attributes map to `groups`, and `system:authenticated` is appended.
- **Bound ServiceAccount JWTs (`TokenRequest` / `TokenReview`):** Multi-key `ArcSwap<SigningKeyRing>` supporting RS256, ES256, and EdDSA with `kid` headers and published OIDC discovery (`/.well-known/openid-configuration`, `/openid/v1/jwks`). Strict `iss`, `exp`, `nbf`, and `aud` enforcement (no relaxed fallback). A watch-cache-backed `BoundObjectVerifier` verifies that the referenced `ServiceAccount` UID and any `kubernetes.io/pod` / `node` / `secret` `boundObjectRef` UID still exist (instant revocation on Pod/SA deletion) and propagates real `jti` as `authentication.kubernetes.io/credential-id`.
- **Bootstrap Tokens:** Watch-indexed `ArcSwap<HashMap<TokenId, BootstrapSecret>>` backed by `kube-system` Secrets (`type: bootstrap.kubernetes.io/token`), validated with `subtle::ConstantTimeEq` over secret bytes, checking `expiration`, `usage-bootstrap-authentication`, and `auth-extra-groups` (enforcing `system:bootstrappers:` prefix).
- **OIDC & Structured Auth (`AuthenticationConfiguration`):** Per-issuer `ArcSwap<JwksCache>` with singleflight background refresh on unknown `kid`, supporting RSA/EC/OKP keys and CEL claim/validation rules.
- **Impersonation:** Intercepts `Impersonate-User`, `Impersonate-Group`, `Impersonate-Uid`, and `Impersonate-Extra-*`, authorizing each attribute via the AuthZ chain (`verb: "impersonate"`) before replacing `AuthContext`.

### 2.3 Lock-Free Pre-Indexed RBAC & Chained AuthZ (`rk-authz`)

```rust
pub enum Decision { Allow(Cow<'static, str>), Deny(Cow<'static, str>), NoOpinion }

pub trait Authorizer: Send + Sync {
    fn authorize(&self, attrs: &RequestAttributes) -> Decision; // sync fast path!
}

bitflags! {
    pub struct VerbMask: u16 {
        const GET = 1 << 0; const LIST = 1 << 1; const WATCH = 1 << 2;
        const CREATE = 1 << 3; const UPDATE = 1 << 4; const PATCH = 1 << 5;
        const DELETE = 1 << 6; const DELETECOLLECTION = 1 << 7;
        const PROXY = 1 << 8; const IMPERSONATE = 1 << 9;
        const BIND = 1 << 10; const ESCALATE = 1 << 11; const ALL = 0xFFFF;
    }
}

pub struct RbacSnapshot {
    generation: u64,
    subjects: HashMap<SubjectKey, Arc<CompiledSubjectGrants>>,
    non_resource: HashMap<SubjectKey, Arc<NonResourceMatcher>>,
}

pub struct CompiledSubjectGrants {
    cluster: CompiledRuleSet,                           // ClusterRoleBindings
    namespaced: HashMap<Arc<str>, CompiledRuleSet>,     // RoleBindings (Role or ClusterRole)
}

pub struct CompiledRuleSet {
    // Keyed by (api_group, resource_or_subresource); wildcard entries in separate SmallVec
    exact: HashMap<(Arc<str>, Arc<str>), SmallVec<[CompiledRule; 2]>>,
    wildcards: SmallVec<[CompiledRule; 4]>,
}
```

- **Zero-Lock Evaluation:** `RbacCompiler` watches `Role`, `ClusterRole`, `RoleBinding`, and `ClusterRoleBinding`, resolves `ClusterRole.aggregationRule` label selectors into materialized rules, coalesces bursts over a 15ms debounce window, and atomically swaps `ArcSwap<RbacSnapshot>`.
- **Exact K8s Rule Semantics:** Subresources are indexed explicitly (`("","pods/exec")`, `("","pods/*")`, `("","*")`); `CompiledRule` stores `verbs: VerbMask`, `extra_verbs: SmallVec<[Arc<str>; 1]>`, and `resource_names: Option<Box<[Arc<str>]>>`. If `resource_names.is_some()`, a request with `attrs.name.is_none()` **never matches**. `NonResourceMatcher` honors exact paths and trailing `/*` globs only.
- **Zero-Trust Kubelet Bootstrapping & `NodeAuthorizer`:**
  1. New kubelet authenticates with a short-lived bootstrap token (`system:bootstrappers`), submits a `CertificateSigningRequest` (`signerName: kubernetes.io/kube-apiserver-client-kubelet`, `CN=system:node:<name>`, `O=system:nodes`), and receives a short-lived mTLS cert with automated rotation.
  2. `NodeAuthorizer` maintains an `ArcSwap<NodeGraph>` updated from the watch cache mapping `Node -> ScheduledPods -> {Secrets, ConfigMaps, PVCs -> PVs -> CSI/Secrets, ServiceAccounts, Lease, CSINode}`. Requests from `system:nodes` are evaluated strictly against reachable graph edges in `O(1)`; unreachable secrets/pods return `NoOpinion` (never falling through to wildcard grants).
  3. `NodeRestriction` admission plugin restricts `system:node:<X>` to mutating only its own `Node` (blocking arbitrary labels outside allowed prefixes and forbidden taints), its own Pods' status/evictions, and `TokenRequest`s bound to Pods scheduled on `<X>`.
- **Authorizer Chain:** `SuperuserAuthorizer` (`system:masters`) -> `NodeAuthorizer` -> `RbacAuthorizer` -> optional `WebhookAuthorizer` (async trait wrapper with bounded TTL cache). First `Allow` or `Deny` short-circuits; all `NoOpinion` yields `403 Forbidden`. `SelfSubjectRulesReview` reads `RbacSnapshot` directly.

### 2.4 Admission Pipeline, Compiled CEL Cache & Fail-Closed Webhook Pool (`rk-admission`, `rk-cel`)

- **Compiled CEL Policy Cache (`ArcSwap<CompiledPolicyIndex>`):**
  - Watches `ValidatingAdmissionPolicy`, `ValidatingAdmissionPolicyBinding`, `MutatingAdmissionPolicy`, `MutatingAdmissionPolicyBinding`, and `*WebhookConfiguration`.
  - Compiles every `validation.expression`, `messageExpression`, `variable.expression`, `auditAnnotation.valueExpression`, `mutation`, and webhook `matchCondition` **once** on config change into immutable `Arc<CompiledProgram>`, grouped per policy with **all** associated bindings (`Vec<CompiledBinding>`).
  - Evaluates against a lazy zero-copy `AdmissionCelEnv` exposing `object`, `oldObject`, `request` (full K8s fields including `userInfo`, `operation`, `dryRun`, `options`, `subResource`), `params`, `namespaceObject`, `variables`, and `authorizer` (calling `Authorizer` directly), plus K8s CEL extension libraries (`lists`, `regex`, `url`, `quantity`, `ip`, `cidr`, `semver`, `format`).
  - **Deterministic Cost Budget:** Every AST node/comprehension step debits a `CostTracker` (1,000,000 units per policy evaluation; 100,000 per `matchCondition`). Exceeding budget aborts immediately and applies `failurePolicy`.
- **Fail-Closed mTLS Webhook Pool & Circuit Breaker:**
  - `WebhookClientPool` (`DashMap<PoolKey, Arc<PooledEndpoint>>` keyed by `(ca_bundle_sha256, host_port, apiserver_client_cert_gen)`) reuses persistent HTTP/2 `hyper`/`rustls` connections.
  - **Correct TLS + Service Resolution:** Uses a custom `ServiceResolver` (backed by watch cache `Service` ClusterIPs / `EndpointSlice`s) plugged into the connector while keeping `<svc>.<ns>.svc` as the TLS SNI and X.509 SAN verification target—100% eliminating `danger_accept_invalid_certs`.
  - **Circuit Breaker:** Each webhook owns an atomic 3-state breaker (`Closed`, `Open { until }`, `HalfOpen`) triggered only by transport/TLS/5xx/timeout errors (never by valid `allowed: false` denials). When `Open`, `FailurePolicy::Fail` returns `500 InternalError` in `<10 µs` (fail-closed, preventing cascading latency/FD exhaustion), while `FailurePolicy::Ignore` fast-allows with an audit annotation and metric.
  - **Conformance Guards:** Mutating webhooks sort deterministically by `(config_name, webhook_index)` with max 1 `IfNeeded` reinvocation pass; validating webhooks execute concurrently via `JoinSet`; responses must match `response.uid == request.uid`; `dryRun=true` rejects webhooks with `sideEffects ∈ {Some, Unknown}`; webhook/policy config GVRs are exempt from self-invocation.
- **Built-in Admission & Pod Security Admission (PSA):**
  - `PodSecurityAdmission` reads namespace labels `pod-security.kubernetes.io/{enforce,audit,warn}` and `-version` from the watch cache, evaluating Privileged/Baseline/Restricted checks on Pods (enforce/audit/warn) and pod-template workloads (audit/warn).
  - `ResourceQuota` uses watch-cache namespace usage counters with atomic CAS updates on `ResourceQuota.status.used` (eliminating per-create full-namespace Pod scans).

### 2.5 Secrets Encryption at Rest & KMS v2 (`rk-crypto`)

```rust
pub struct SecretKeyBytes(Zeroizing<[u8; 32]>); // ZeroizeOnDrop + redacted Debug

#[async_trait]
pub trait StorageTransformer: Send + Sync {
    async fn transform_to_storage(&self, storage_key: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError>;
    async fn transform_from_storage(&self, storage_key: &str, data: &[u8]) -> Result<(Vec<u8>, bool /*stale*/), CryptoError>;
}
```

- **Strict K8s Wire Framing:** Every ciphertext is prefixed with `k8s:enc:<provider>:<version>:<name>:`. On write, the first configured provider encrypts; on read, the prefix selects the exact provider/key (returning `stale = true` if not the primary write provider so background migration can re-encrypt).
- **KMS v2 Envelope Encryption (`k8s:enc:kms:v2:<name>:`):** Connects over Unix domain socket (`tonic` gRPC `v2.KeyManagementService`). Generates a fresh 256-bit DEK (`SecretKeyBytes`), encrypts the resource payload locally via AES-256-GCM with **AAD = `storage_key.as_bytes()`** (preventing cross-key ciphertext swapping in etcd), wraps the DEK via KMS `Encrypt()` (or reuses a seed-derived DEK cached in a bounded `moka` cache keyed by `key_id` + `healthz` generation, rotated per K8s KMS v2 spec using HKDF-SHA256 + 12-byte random nonce), and serializes the standard `EncryptedObject` protobuf.
- **Local Providers & Fail-Closed Guarantee:** Implements real `aesgcm`, `aescbc` (AES-256-CBC + PKCS#7), `secretbox` (XSalsa20-Poly1305), and explicit `identity`. Missing keys, unhealthy KMS plugins, or unknown providers **fail closed** (startup error or write rejection)—never silently degrading to plaintext. All key material and decrypted DEKs use `zeroize::Zeroizing` with `mlock` advisory locking where permitted.

### 2.6 Low-Overhead API Priority & Fairness (`rk-apf`)

- Watch-driven `ArcSwap<ApfSnapshot>` compiles `FlowSchema`s (sorted by `(matchingPrecedence, name)`) and `PriorityLevelConfiguration`s.
- **Shuffle-Sharded Fair Queuing (FQSR):** Classification computes `(priority_level_idx, xxh3_64(schema_uid, distinguisher))` lock-free. Each limited level holds `N` queues (`parking_lot::Mutex` per queue, no global lock). Shuffle-sharding selects `handSize` queues and enqueues into the shortest; a virtual-time dispatcher assigns concurrency seats (`nominalConcurrencyLimits` + bounded borrowing/lending). Rejects overflow/timeout with `429 TooManyRequests` + `Retry-After` and stamps `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID` headers.

---

## 3. Kubernetes Compatibility Invariants

1. **AuthN Precedence & Binding:** `Authorization: Bearer` tokens must enforce configured `aud` strictly; bound SA tokens become invalid immediately when the bound Pod/SA/Secret is deleted or UID changes; anonymous requests are allowed only when enabled and mapped to `system:anonymous` / `system:unauthenticated`.
2. **RBAC Exactness:** Subresources require explicit permission (`pods` never implies `pods/exec` or `pods/status`); non-empty `resourceNames` denies collection verbs (`list`, `watch`, `create`, `deletecollection`); `ClusterRole.aggregationRule` stays continuously reconciled; privilege-escalation checks block creating/binding Roles granting unheld permissions unless caller has `escalate`/`bind`.
3. **Node Isolation:** `system:nodes` users can read only Secrets/ConfigMaps/PVs reachable from Pods scheduled on their node (`NodeAuthorizer`) and cannot modify other nodes or restricted labels (`NodeRestriction`).
4. **Admission Semantics:** Mutating phase completes before schema validation and validating phase; mutating webhooks execute in deterministic alphabetical order with at most one `IfNeeded` reinvocation; validating webhooks run in parallel; `response.uid == request.uid` is mandatory; `dryRun=true` rejects `sideEffects: Some|Unknown`; webhook/policy config resources bypass webhooks.
5. **Pod Security Admission:** Namespace `pod-security.kubernetes.io/{enforce,audit,warn}` + `-version` labels enforce exact K8s versioned Privileged/Baseline/Restricted profiles with exemption support (usernames, runtimeClasses, namespaces).
6. **Encryption Wire Compatibility:** `k8s:enc:<provider>:<version>:<name>:` framing and KMS v2 protobuf envelope match upstream Kubernetes, enabling live key rotation and mixed-version control-plane upgrades.
7. **APF & Audit:** `FlowSchema` matching obeys `(matchingPrecedence, name)` order; exempt flows bypass queuing; `429` responses include `Retry-After`; audit events emit at configured `Metadata`/`Request`/`RequestResponse` levels with Secrets redaction.

---

## 4. Performance Budget & Expected Gains

| Hot-Path Stage | Rusternetes Baseline | RustKube Target (p50 / p99) | Architectural Enabler |
|---|---|---|---|
| **SA JWT AuthN + Bound Check** | ~0.5–5 ms (storage GET on TokenReq, no bound check) | **< 120 µs / < 350 µs** | Pre-parsed `ArcSwap<SigningKeyRing>` + watch-cache UID lookup |
| **RBAC Authorization** | 5–50 ms (`2 + N` etcd RPCs/req) | **< 0.8 µs / < 2.5 µs** | Lock-free `ArcSwap<RbacSnapshot>`, `VerbMask`, zero allocs |
| **NodeAuthorizer** | N/A (unimplemented) | **< 0.5 µs / < 1.5 µs** | Lock-free `ArcSwap<NodeGraph>` adjacency hash probe |
| **CEL VAP / `matchConditions`** | 2–20 ms (etcd `list()` + compile/req) | **< 15 µs / < 45 µs** | Pre-compiled `Arc<CompiledProgram>` + lazy env + cost tracker |
| **Webhook Dispatch (warm)** | 5–25 ms (new `reqwest::Client` + TLS) | **< 0.3 ms / < 0.8 ms** (+RTT) | Pooled HTTP/2 `rustls` mTLS + custom `.svc` SNI resolver |
| **Dead Webhook (Fail/Ignore)** | 10,000 ms stall per request | **< 10 µs** | Atomic 3-state fail-closed circuit breaker |
| **Secrets AEAD (4 KiB)** | ~20 µs (no AAD/prefix/KMS) | **< 12 µs / < 25 µs** | AES-NI/ARMv8 AES-256-GCM + KMS v2 cached DEK |
| **APF Classify + Seat** | Stubbed (no queuing) | **< 1.5 µs / < 4 µs** | Lock-free `ApfSnapshot` + per-shard `parking_lot::Mutex` |

**Net Control-Plane Impact:** Eliminating `2 + N` RBAC reads, per-write webhook/VAP `list()` calls, per-request CEL compilation, and per-call TLS handshakes cuts median authenticated write overhead by **>20x** and caps p99 security overhead under **< 1.5 ms** (excluding external webhook RTT).

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### 5.1 Workspace Crates & Interfaces

| Crate | Responsibility | Interfaces |
|---|---|---|
| `rk-authn` | x509, SA JWT/JWKS, Bootstrap, OIDC, Webhook AuthN, Impersonation | Reads watch cache (`rk-cache`) for SA/Pod/Secret verification |
| `rk-authz` | `Authorizer` chain, `RbacCompiler`/`RbacSnapshot`, `NodeAuthorizer`, SAR/SSRR | Subscribes to watch streams (Track 01/02) |
| `rk-cel` | Compiled CEL cache, K8s extension libs, cost tracker, VAP/MAP evaluator | Pure library; takes `Authorizer` hook for `authorizer.*` |
| `rk-admission` | Admission chain, built-ins, PSA, `WebhookClientPool`, circuit breaker | Consumes `rk-cel`, `rk-authz`, watch cache (`Service`/`Namespace`) |
| `rk-crypto` | `StorageTransformer`, KMS v2 gRPC client, AEAD/CBC/Secretbox, zeroize | Plugged directly into Track 01 storage encode/decode boundary |
| `rk-apf` | `FlowSchema` compiler, shuffle-sharded FQSR, Tower middleware | Wraps Track 02 HTTP router |
| `rk-audit` | Structured K8s audit policy evaluator & async non-blocking sinks | Tower layer + admission/authz annotations |

### 5.2 Key Dependencies

- **Concurrency & Caching:** `arc-swap` (lock-free snapshots), `dashmap` (webhook pool), `parking_lot` (per-shard APF queues), `moka` (bounded TTL caches for KMS DEKs & auth webhooks), `smallvec`, `bitflags`, `xxhash-rust`.
- **Crypto & TLS:** `rustls` (backed by `aws-lc-rs` for FIPS-ready speed), `x509-parser`, `jsonwebtoken` (or `aws-lc-rs` JWS), `aes-gcm`, `aes`+`cbc`, `crypto_secretbox`, `hkdf`, `sha2`, `subtle`, `zeroize`, `tonic` (KMS v2 UDS gRPC).
- **HTTP & Policy:** `hyper` + `hyper-util` + `tower`, `cel-interpreter` (extended in `rk-cel`).

### 5.3 Key Risks & Trade-offs

1. **Snapshot Staleness vs. Instant Revocation:** Watch-driven `ArcSwap` snapshots introduce ~5–20ms propagation lag on RBAC or SA deletion. *Mitigation:* Bound debounce at 15ms; on `BoundObjectVerifier` cache miss for recently created pods, perform a single watch-cache/storage barrier check; expose snapshot lag metrics.
2. **Rust CEL Parity with `cel-go`:** `cel-interpreter` does not natively ship Kubernetes CEL libraries (`quantity`, `ip`, `cidr`, `semver`, `authorizer`, cost accounting) or `MutatingAdmissionPolicy` patch helpers. *Mitigation:* Isolate all CEL semantics in `rk-cel` with a differential test harness comparing outputs against upstream Kubernetes CEL test vectors.
3. **Circuit Breaker False Trips on Conformance Tests:** Aggressive circuit-breaking could reject a `FailurePolicy=Fail` webhook that recovers within 1–2s. *Mitigation:* Trip only after 5 consecutive transport/5xx errors within 10s, use a short 2s `HalfOpen` single-request probe, and allow disabling via feature flag for strict conformance suites.
4. **RBAC Snapshot Memory on Huge Clusters:** Clusters with >10,000 RoleBindings and large ClusterRoles can bloat compiled indexes. *Mitigation:* Intern strings (`Arc<str>`), deduplicate `CompiledRuleSet` per Role/ClusterRole (bindings store `Arc<CompiledRuleSet>` pointers rather than cloning rules), keeping memory linear in unique rules rather than `bindings × rules`.
