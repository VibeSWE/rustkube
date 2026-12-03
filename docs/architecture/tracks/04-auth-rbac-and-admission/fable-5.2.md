# Track 04 — Security: AuthN/AuthZ, RBAC, Admission, APF, Secrets Encryption

**Author:** Claude Fable 5.2 (architect 3 of 3) · **Status:** RFC draft · **Date:** 2026-12-03
**Scope:** everything between "TLS handshake done" and "object handed to storage", plus the storage-side value transformer and the kubelet trust bootstrap. Crate names are provisional; performance figures are design budgets, not measurements.

## 1. Lessons from Rusternetes

Paths are relative to `rusternetes/crates/`.

| # | Observation | Lesson for RustKube |
|---|---|---|
| L1 | `common/src/authz.rs` `RBACAuthorizer::check_rbac` does two storage `list`s (all RoleBindings in the namespace, all ClusterRoleBindings) plus one `get` per matching binding on **every request**. | Authorization must never touch storage. Compile once, evaluate against an immutable snapshot. |
| L2 | `rule_allows` never reads `attrs.subresource` (a `pods` rule grants `pods/exec`), matches `nonResourceURLs` with `path.starts_with(url)`, and skips `resourceNames` when the request has no name. | These are privilege escalations, not perf bugs. Rule semantics are encoded once in a compiler with a differential test suite against upstream `rbac/validation`. |
| L3 | `NodeAuthorizer` is a unit struct: any `system:node:*` identity may get/list/watch every Secret and ConfigMap in every namespace and update any Pod; the comment says "in a full implementation, this would check". | The node authorizer is a graph problem; without a graph it is not a NodeAuthorizer. |
| L4 | `common/src/auth.rs` `TokenManager::validate_token` retries with `validate_aud = false`, falls back to HS256 when no RSA key is found, and hard-codes issuers. `api-server/src/middleware.rs` `auth_middleware` consults only the SA and bootstrap token managers; `skip_auth_middleware` injects `system:masters`. | No "relaxed retry" paths. Audience, issuer, algorithm and bound-object liveness are mandatory. There is no skip-auth mode; tests use a real authenticator with a test CA. |
| L5 | `api-server/src/admission_webhook.rs` `call_webhook_inner` builds a fresh `reqwest::Client` per call (new TCP+TLS handshake each time) and sets `danger_accept_invalid_certs(true)` whenever a `caBundle` is present. | Pool connections per trust domain and never disable verification: a webhook receives every Secret it matches. |
| L6 | Webhook and policy configurations are `storage.list("/registry/…webhookconfigurations/")` per request (lines ~580, ~1005, ~1774), and `CELEvaluator::new()` is constructed per request, so `common/src/cel.rs`'s `program_cache` (which needs `&mut self`) never hits. | Admission configuration is a compiled, shared, immutable snapshot; CEL programs are compiled at config-change time, not request time. |
| L7 | `api-server/src/flow_control.rs`: `match_flow_schema` always returns `"exempt"`, `nominalConcurrencyShares` is used as an absolute semaphore size, and `try_acquire_owned` rejects instead of queuing. The engine is not referenced from `main.rs`/`state.rs`/`router.rs` beyond `mod`. | APF is shares → seats, shuffle-sharded fair queues, and work estimation. A semaphore map is a different feature. |
| L8 | `common/src/encryption.rs`: an `aescbc` config is served by AES-GCM, `KMS` and `Secretbox` log a warning and **return `IdentityProvider`**, only the first provider/key is used (no rotation), no AAD, no on-disk prefix, keys are never zeroized. Not referenced from the api-server wiring or the storage crate. | Encryption fails closed: an unimplemented or unavailable provider is a startup or request error, never plaintext. |
| L9 | `api-server/src/admission.rs` implements quota/LimitRange/SA injection as free functions called ad hoc from handlers; `common/src/admission.rs` has a separate `AdmissionChain` with stubs. | One ordered pipeline, one trait, one place where ordering is defined. |

What Rusternetes gets right and we keep: K8s source references in comments, parallel dispatch of validating webhooks, an outer deadline around the whole webhook call, the `?timeout=Ns` query parameter, and Go-shaped error strings ("context deadline exceeded") that conformance tests grep for.

## 2. First-Principles Architecture

### 2.1 Request pipeline

Filter order is upstream's and is load-bearing (APF classifies on the *impersonated* user; authz runs after APF so that denied floods are still rate-limited):

```
TLS accept ─► AuthN ─► Audit(begin) ─► Impersonation ─► APF ─► AuthZ ─► decode ─►
  Mutating admission ─► schema/validation ─► Validating admission ─► Transformer ─► storage
```

One principle governs every stage: **configuration is compiled off the hot path into an immutable snapshot published through `ArcSwap`; the request path does a wait-free `load()` and reads plain data.** Config objects arrive via the Track 02 watch cache, so consistency is the same eventual consistency upstream has with informers.

```rust
pub struct Snapshots {
    pub rbac:      ArcSwap<RbacSnapshot>,
    pub nodes:     NodeGraph,                 // per-node ArcSwap shards
    pub admission: ArcSwap<AdmissionSnapshot>,// plugins + webhooks + CEL policies
    pub flow:      ArcSwap<FlowSnapshot>,     // FlowSchemas + PriorityLevels
    pub crypto:    ArcSwap<TransformerSet>,   // EncryptionConfiguration
}
```

### 2.2 Authentication

```rust
pub trait Authenticator: Send + Sync {
    /// Ok(None) = "not mine, try the next"; Err = credential present but invalid → 401.
    fn authenticate<'a>(&'a self, req: &'a AuthnInput<'a>) -> BoxFuture<'a, Result<Option<Arc<Identity>>, AuthnError>>;
}
pub struct Identity { pub name: Arc<str>, pub uid: Arc<str>, pub groups: SmallVec<[Sym; 6]>,
                      pub extra: ExtraMap, pub kind: IdentityKind /* User|ServiceAccount{ns,name}|Node(name) */ }
```

Union order: x509 → bearer chain (SA JWT, bootstrap token, structured-authn JWT issuers/OIDC, webhook TokenReview) → request-header (front proxy) → anonymous.

- **x509** is resolved once per *connection*: the rustls verifier output (CN → user, O → groups) is stored as an `Arc<Identity>` on the connection, so per-request cost is a pointer clone. Client CA bundles hot-reload via `ArcSwap<RootCertStore>`.
- **Bearer tokens** go through a cache keyed by `HMAC-SHA256(process_random_key, token)` (raw tokens never sit in a map). Positive TTL 10 s, as upstream, bounded by `exp`; short negative TTL. A hit skips signature verification but **not** the bound-object liveness check.
- **ServiceAccount tokens**: RS256/ES256 only, multiple verification keys, one signing key (or external signer). Claims follow upstream's `kubernetes.io` private claim (namespace, serviceaccount, pod, node, secret, `warnafter`) plus `jti`. Validation = signature, `iss`, `aud` ∩ api audiences, `exp/nbf`, and UID equality of every bound object against the cache. `TokenRequest`, `TokenReview`, `/.well-known/openid-configuration` and `/openid/v1/jwks` are served from the same key set.
- **OIDC / AuthenticationConfiguration**: JWKS fetched in the background and swapped; claim mappings and validation rules are compiled CEL programs (§2.5).
- **Impersonation** is a filter, not an authenticator: each `Impersonate-*` header becomes an `impersonate` authz check against the *original* identity.

### 2.3 Authorization

```rust
pub enum Decision { Allow, Deny(Reason), NoOpinion(Reason) }
pub trait Authorizer: Send + Sync {
    fn authorize(&self, id: &Identity, a: &Attributes<'_>) -> Decision;   // sync: no I/O
    fn rules_for(&self, id: &Identity, ns: &str) -> RuleList;            // SelfSubjectRulesReview
}
```

Chain = `system:masters` short-circuit → Node → RBAC → (optional async Webhook with `matchConditions`), first non-`NoOpinion` wins, default deny. `SubjectAccessReview` and its Self/Local variants call the same chain, so there is exactly one implementation of the truth.

**RBAC snapshot.** RBAC is purely additive, so evaluation is a membership question that can be indexed in both dimensions (who, what):

```rust
pub struct RbacSnapshot {
    generation: u64,
    by_subject: HashMap<SubjectKey, SmallVec<[Grant; 4]>>, // User | Group | ServiceAccount(ns,name)
}
struct Grant { scope: Scope /* Cluster | Namespace(Sym) */, rules: Arc<RuleSet>, origin: BindingRef }
struct RuleSet {                                           // one per Role/ClusterRole UID+RV, shared
    resources: HashMap<(GroupSym, ResourceSym), SmallVec<[Rule; 2]>>, // incl. `*` buckets, "res/sub"
    non_resource: (HashMap<Arc<str>, VerbSet>, Vec<(Box<str>, VerbSet)>), // exact, trailing-`*` prefix
    source: Arc<[PolicyRule]>,                             // kept for escalation `covers()` checks
}
struct Rule { verbs: VerbSet /* u16 bitset + custom-verb spill */, names: Option<Box<[Sym]>> }
```

Evaluation: look up `1 + |groups|` subject keys, filter grants by scope, probe each `RuleSet` with at most six keys (`{group,*}×{res/sub, */sub, *}`), test a bitset. No allocation, no lock, no `.await`. Typical cost is tens of hash probes regardless of cluster binding count, versus upstream's linear walk over every ClusterRoleBinding. Strings are interned (`Sym = u32`) at request-parse time so comparisons are integer equality.

Rebuild: a single compiler task consumes Role/ClusterRole/Binding events, debounces (≤10 ms), recompiles only changed `RuleSet`s, rebuilds `by_subject`, and `store()`s. Bindings to missing roles compile to an empty grant that carries the "role not found" reason upstream appends to 403 messages. Aggregated ClusterRoles stay a controller concern (Track 06). Escalation prevention (`escalate`/`bind` verbs) runs in the RBAC REST strategy using `RuleSet::source`.

**NodeAuthorizer.** Upstream answers "is there a path from this object to this node" by graph traversal under an RWMutex. We materialise the answer instead:

```rust
pub struct NodeGraph { shards: papaya::HashMap<NodeSym, ArcSwap<NodeScope>>, rev: ReverseIndex }
struct NodeScope { reach: HashMap<ObjRef /* kind, ns, name */, u32 /* refcount */> }
```

Pod, PV, PVC, VolumeAttachment, ResourceClaim/Slice events update only the affected node's scope (copy-on-write, refcounted because two pods may mount one Secret); `rev` maps PVC→nodes so late PV binding fans out correctly. Authorization is one hash probe. Rules follow upstream exactly: `get` only (no list/watch without a `metadata.name` field selector) on reachable Secrets/ConfigMaps/PVCs/PVs; own Node, Lease, CSINode; `serviceaccounts/token` only for SAs of pods bound to the node; everything else `NoOpinion` so RBAC's `system:node` grants apply. The **NodeRestriction** admission plugin is the write-side twin (own Node only, own pods only, mirror-pod rules, `node-restriction.kubernetes.io/` label prefix, token bound to a pod UID on this node).

### 2.4 Zero-trust node bootstrap

```
kubelet: generate key locally ──► bootstrap token (system:bootstrap:<id>, group system:bootstrappers)
   └─► create CSR signer=kubernetes.io/kube-apiserver-client-kubelet, CN=system:node:<n>, O=system:nodes
approver (SAR: …/nodeclient) ─► signer ─► short-lived cert ─► kubelet reconnects with mTLS
rotation: CSR authenticated by the current cert (SAR: …/selfnodeclient); key never leaves the node
```

The bootstrap identity can do nothing but create and read its own CSR. Bootstrap token Secrets (`bootstrap.kubernetes.io/token`) are matched with constant-time comparison and honour expiry/usages. `kubelet-serving` CSRs are not auto-approved by default (upstream behaviour); an opt-in approver validates SANs against the Node's reported addresses. From first API call a node is confined by NodeAuthorizer + NodeRestriction; there is no trusted-network assumption.

### 2.5 Admission

```rust
pub trait AdmissionPlugin: Send + Sync {
    fn name(&self) -> &'static str;
    fn handles(&self, op: Operation, gvr: &Gvr, sub: Option<&str>) -> bool;   // static pre-filter
    fn mutate<'a>(&'a self, _c: &'a mut AdmitCtx<'a>) -> BoxFuture<'a, Admit> { ready_ok() }
    fn validate<'a>(&'a self, _c: &'a AdmitCtx<'a>) -> BoxFuture<'a, Admit>   { ready_ok() }
}
```

Plugin order is a compile-time array matching upstream's `AllOrderedPlugins` (NamespaceLifecycle, LimitRanger, ServiceAccount, NodeRestriction, TaintNodesByCondition, PodSecurity, Priority, DefaultTolerationSeconds, DefaultStorageClass, StorageObjectInUseProtection, RuntimeClass, Certificate*, DefaultIngressClass, MutatingAdmissionPolicy, MutatingAdmissionWebhook, ValidatingAdmissionPolicy, ValidatingAdmissionWebhook, ResourceQuota last). The mutate phase runs the whole list, then schema validation, then the validate phase.

`AdmissionSnapshot` holds a lazily filled `AdmissionPlan` per `(GVR, subresource, operation)`: the pre-filtered plugin list plus the webhooks and policy bindings whose `rules`/`matchPolicy` match statically. Per request only the dynamic predicates run (namespaceSelector, objectSelector, matchConditions). Most requests resolve to a plan with zero webhooks and never serialise an AdmissionReview.

**CEL policy cache.** `rk-cel` compiles each expression once per policy generation into a type-checked program with a static cost estimate:

```rust
pub struct CompiledPolicy { match_conditions: Box<[Program]>, variables: Box<[(Sym, Program)]>,
    validations: Box<[Validation]>, audit_annotations: Box<[(Arc<str>, Program)]>,
    failure_policy: FailurePolicy, param_kind: Option<Gvk>, uid_rv: (Uid, u64) }
```

Programs are immutable and `Sync`; evaluation takes `&self` and an `Activation` that exposes `object`/`oldObject`/`request`/`params`/`namespaceObject`/`authorizer` as *lazy views* over the decoded object (no eager JSON→CEL deep copy), with `variables.*` memoised per request. Runtime cost is metered with upstream's per-expression and per-request budgets; exceeding them is an evaluation error routed through `failurePolicy`. Type-check results feed `status.typeChecking`. The same engine serves VAP, MAP (ApplyConfiguration and JSONPatch), webhook `matchConditions`, CRD `x-kubernetes-validations` (Track 03), and structured authn/authz configuration.

**Webhooks.** A single `rk-webhook` client backs admission, TokenReview and SAR webhooks.

- *Pool:* hyper/rustls, HTTP/2 preferred, keyed by `(resolved endpoint, SNI, sha256(caBundle), client credential id)`. A `rustls::ClientConfig` is built once per key. Service references resolve through the cached Service/EndpointSlice, with SNI `<svc>.<ns>.svc`. Per-host client credentials (mTLS cert or token) come from the admission kubeconfig. Certificate verification cannot be turned off.
- *Dispatch:* mutating webhooks run serially in config order with `reinvocationPolicy`; validating webhooks run concurrently and the first failure cancels the rest. Deadline = `min(timeoutSeconds, remaining request deadline)`. The object is serialised once per target version and spliced into each AdmissionReview envelope (per-call `uid`).
- *Response checks:* `uid` echo, `apiVersion/kind`, `patchType == JSONPatch`, bounded body; any violation is a call failure.
- *Circuit breaker:* per pool key, tripped only by transport-level failures (connect, TLS, timeout), never by denials. Open state synthesises exactly the error a failed call would produce, which then flows through `failurePolicy` — `Fail` rejects, `Ignore` skips. The breaker therefore changes latency, not outcomes: a dead `Fail` webhook costs microseconds instead of holding a seat for 10–30 s. Open window is short (default 1 s, jittered) with single-flight half-open probes, and resets when the configuration or endpoints change. `--webhook-circuit-breaker=false` restores pure upstream timing.
- Webhook-configuration and policy objects themselves are never sent to webhooks (upstream's deadlock guard); `dryRun` is refused for webhooks with side effects.

**Pod Security Admission** is a static table `&[Check { id, level, since, f: fn(&PodView) -> CheckResult }]` evaluated as pure functions over a borrowed pod view; enforce/audit/warn with version pinning, exemptions, workload-template evaluation (warn/audit only) and namespace-label-change dry runs.

### 2.6 API Priority & Fairness

`FlowSnapshot` holds FlowSchemas sorted by `(matchingPrecedence, name)` behind the same subject index as RBAC, so classification is a few probes rather than a scan; the result is memoised per `(identity, verb, resource, namespaced?)` and snapshot generation.

```rust
struct PriorityLevel { seats_in_use: AtomicU32, limit: AtomicU32 /* nominal ± borrowed */,
                       waiting: AtomicU32, qs: parking_lot::Mutex<QueueSet> }
struct QueueSet { queues: Box<[FairQueue]>, virtual_time: f64, dealer: ShuffleShard }
```

- *Fast path:* if `waiting == 0`, CAS `seats_in_use += width` under `limit`. Two atomics, no lock, no allocation. This is the common case in a healthy server.
- *Slow path:* take the mutex, shuffle-shard `hash(flowSchema, distinguisher)` into `handSize` candidate queues, enqueue on the shortest, park on an intrusive waiter. Dispatch follows upstream's virtual-finish-time fair queuing. Queue-full, queue-timeout or `Reject` → 429 with `Retry-After`.
- Seat limits derive from `nominalConcurrencyShares` over the server total, with `lendablePercent`/`borrowingLimitPercent` rebalanced periodically. The work estimator assigns seats (LIST by estimated object count, mutations with watch fan-out follow-up). Long-running requests release after initialisation. `exempt` and `catch-all` are mandatory and self-healing; responses carry `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID`.

### 2.7 Secrets encryption at rest

```rust
pub trait Transformer: Send + Sync {
    fn prefix(&self) -> &[u8];                                        // "k8s:enc:aesgcm:v1:key1:"
    fn encrypt(&self, plain: &[u8], aad: &[u8], out: &mut BytesMut) -> Result<(), CryptoError>;
    fn decrypt(&self, stored: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}
pub struct TransformerSet { by_resource: HashMap<GroupResource, Box<[Arc<dyn Transformer>]>> }
```

Semantics are upstream's: the first provider encrypts, the stored prefix selects the decryptor, a non-first match marks the read **stale** so the next write (or storage migration) rewrites it. `aad` is the storage key, which prevents swapping ciphertexts between objects. Providers: `identity`, `aesgcm`, `aescbc` (interop only), `secretbox`, `kms` v2. The upstream prefixes are kept even though Track 01 owns the storage format — it costs a few bytes and keeps EncryptionConfiguration, rotation runbooks and etcd migration meaningful.

**KMS v2** is envelope encryption: a gRPC plugin on a Unix socket wraps a locally generated *DEK seed*; each write derives a one-time AES-256-GCM key via HKDF(seed, random info), so there is no nonce-reuse ceiling and no KMS round-trip per write. `Status` is polled; a changed `key_id` triggers a new seed and marks older data stale. Unwrapped seeds live in a bounded cache keyed by `sha256(encryptedDEKSource)`.

Key hygiene: all key material is `Zeroizing`/`secrecy` types with no `Debug`/`Serialize`, held in `mlock`ed, `MADV_DONTDUMP` memory; derived keys are zeroized per operation; AEAD via aws-lc-rs (FIPS build available). **Fail closed:** unknown provider, unreachable KMS with a cold cache, or tag mismatch is an error surfaced as 500 and a failing `kms-providers` health check — there is no path that degrades to identity. Config hot reload builds and self-tests the new `TransformerSet` before swapping.

## 3. Kubernetes Compatibility Invariants

1. Filter order: authn → audit → impersonation → APF → authz → admission; mutating before validating; ResourceQuota last.
2. Identities: x509 CN/O mapping; `system:serviceaccount:<ns>:<name>` with groups `system:serviceaccounts[:<ns>]`; `system:authenticated`/`system:unauthenticated`; `system:anonymous`; `system:node:<n>` in `system:nodes`; `system:masters` bypasses authz.
3. SA tokens are bound: deleting the SA, Pod, Node or Secret invalidates the token; audience is always enforced; TokenReview reports `audiences` and errors as upstream does.
4. RBAC: additive only; subresources matched as `resource/sub`; `resourceNames` never match name-less requests (create, deletecollection; list/watch only via `metadata.name` selector); `nonResourceURLs` exact or trailing-`*`; escalation and bind checks enforced; default bootstrap roles/bindings reconciled at startup.
5. Status bodies and messages match upstream format (`… is forbidden: User "u" cannot get resource "pods" in API group "" in the namespace "ns"`), including 401 vs 403 and webhook denial `Status` passthrough.
6. Webhooks: `failurePolicy` default `Fail`, timeout 1–30 s default 10 s, `matchPolicy` default `Equivalent`, `sideEffects`/`dryRun`, `admissionReviewVersions` negotiation, reinvocation, `matchConditions`, warnings and audit annotations propagated.
7. VAP/MAP: `validationActions` Deny/Warn/Audit, params and `parameterNotFoundAction`, `messageExpression`, type-check status, cost limits, K8s CEL libraries and option gating by compatibility version.
8. APF: mandatory objects, borrowing, shuffle sharding, seat estimation, response headers, 429 + `Retry-After`, `apf_*` metric names.
9. Encryption: EncryptionConfiguration v1 schema, stored prefixes, provider ordering and stale-rewrite semantics, KMS v2 gRPC API, wildcard resources, automatic reload.
10. PSA: namespace labels, versioned checks, exemptions, warning and audit-annotation text.
11. Node: CSR signers, `nodeclient`/`selfnodeclient` approval, NodeRestriction rules, CertificateSubjectRestriction (no `system:masters` client certs via CSR).

Enforcement: the unmodified upstream conformance and `sig-auth`/`sig-api-machinery` e2e suites, plus differential fuzzing of RBAC, NodeAuthorizer and PSA decisions against the Go implementations (run as an oracle binary in CI).

## 4. Performance Budget & Expected Gains

Budgets are p50 on one modern core, warm caches, to be validated by `criterion` benches gated in CI. The "reference" column describes the mechanism in Rusternetes, not a measured number.

| Stage | Budget | Rusternetes mechanism | Why we win |
|---|---|---|---|
| x509 authn | < 50 ns/request | n/a (not in middleware) | resolved once per connection |
| Bearer authn, cache hit | < 500 ns | JWT verify per request (up to twice) | HMAC-keyed cache + liveness probe |
| Bearer authn, miss (ES256/RS256) | < 150 µs | same order | — (crypto bound) |
| APF classify + admit, uncontended | < 300 ns | always "exempt" | memoised match + 2 atomics |
| RBAC authorize | < 1 µs, 0 allocs | 2 lists + N gets from storage | indexed snapshot |
| Node authorize | < 200 ns | constant allow | precomputed reach set |
| Admission, no webhooks/policies | < 5 µs | storage lists per request | static plan |
| CEL validation (typical VAP) | < 10 µs each | compile per request | precompiled, lazy views |
| Webhook overhead (excl. remote) | < 100 µs | new TLS handshake per call | pooled HTTP/2 |
| Dead `Fail` webhook | < 10 µs after trip | full timeout per request | breaker |
| AES-GCM transform, 4 KiB | < 3 µs | not wired | hardware AES, no KMS hop |
| Snapshot rebuild (10k bindings) | < 20 ms, off-path | n/a | incremental `RuleSet` reuse |

Total security overhead for an authorized, webhook-free write: **< 10 µs and zero storage reads**, flat in the number of bindings, policies and nodes. Memory: RBAC snapshot ≈ O(rules + subject-binding pairs); NodeGraph ≈ O(pod-volume references).

## 5. Crate Boundaries, Dependencies, Risks

| Crate | Owns | Depends on |
|---|---|---|
| `rk-authn` | authenticator union, SA token issue/verify, OIDC/JWKS, token cache, impersonation | `rk-cel`, `rk-webhook` |
| `rk-authz` | `Authorizer`, RBAC compiler + snapshot, NodeGraph, SAR evaluation | `rk-webhook` |
| `rk-admission` | plugin trait, ordered pipeline, built-ins (incl. PSA, NodeRestriction, quota), VAP/MAP | `rk-cel`, `rk-webhook`, `rk-authz` |
| `rk-cel` | parser, checker, cost model, K8s libraries, lazy object views | Track 03 schema types |
| `rk-webhook` | pooled mTLS client, service resolution, breaker | hyper, rustls |
| `rk-apf` | classifier, queue sets, work estimator, borrowing | — |
| `rk-encryption` | `Transformer`, AEAD providers, KMS v2 client, config reload | tonic, aws-lc-rs |
| `rk-pki` | CSR approve/sign helpers, bootstrap tokens (controllers live in Track 06) | rustls-webpki |

No crate here depends on the HTTP framework or the storage engine; they see `Identity`, `Attributes`, object views and an informer-style event stream. This keeps every evaluator unit-testable and fuzzable without a server.

Key dependencies: `arc-swap`, `papaya` (or `dashmap`), `hashbrown`, `smallvec`, `lasso` (interning), `parking_lot`, `rustls` + `aws-lc-rs`, `rustls-webpki`/`x509-parser`, `hyper`/`hyper-util`, `tonic` (KMS only), `zeroize`, `secrecy`, `subtle`, `json-patch`, `moka` (token and DEK caches).

**Risks and trade-offs**

- **CEL fidelity is the largest risk.** Existing Rust CEL crates lack K8s's type checker against OpenAPI schemas, cost estimation, and extension libraries (quantity, ip/cidr, url, authz, format, semver). Plan: own `rk-cel` (reuse a parser at most), validated by running upstream's CEL test corpus and a Go-oracle differential fuzzer. Cost numbers must match closely enough that policies accepted upstream are accepted here.
- **Snapshot staleness.** Debounced compilation adds ≤10 ms to RBAC propagation — the same class as upstream's informer lag, but tests that create a binding and act immediately rely on retries. Debounce is adaptive (zero when idle).
- **Copy-on-write cost under churn.** Per-node shards bound NodeGraph writes; RBAC rebuilds are O(subjects) per batch. A 100k-binding cluster with constant RBAC churn needs the incremental path to be correct, not just fast — covered by snapshot-vs-naive property tests.
- **Circuit breaker is a deviation in timing.** Outcomes are identical by construction, but a webhook recovering inside the open window is rejected up to ~1 s longer. Hence the short window, transport-only trip conditions, and the off switch.
- **Token cache vs revocation.** Liveness is re-checked on hits; only signature work is cached. Webhook-authenticated tokens are revocable only at TTL granularity (as upstream).
- **Plaintext in the watch cache.** Encryption at rest protects storage, not process memory (same as upstream). Zeroize-on-drop buffers for Secret payloads in Track 02's cache are a proposed follow-up, not part of this track's guarantees.
- **`aescbc` is unauthenticated** and exists only to read migrated data; startup warns, and writing with it requires an explicit flag.
- **APF fast path fairness.** The lock-free path is taken only when nothing is waiting, so it cannot overtake queued requests; the invariant is checked with `loom` models.
- **Scope creep in built-in plugins.** Quota and LimitRanger carry a long tail of upstream behaviour; they ship behind the same trait but are scheduled after authn/authz/RBAC/webhooks and gated by the conformance subset they unblock.
