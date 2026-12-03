# RFC 04 · Identity, authorization and admission

Status: proposed. Use the upstream release tag corresponding to each advertised Kubernetes minor as the behavioral oracle.
Record that tag, its feature gates, admission plugin order and bootstrap policy in the release test manifest.
Track 04 owns security decisions from authenticated transport through the storage transformation boundary.

## Lessons from Rusternetes

Paths below are relative to `rusternetes (https://github.com/calfonso/rusternetes)`. These observations apply to the named functions.

- `crates/api-server/src/middleware.rs` installs an authenticated user in request extensions.
  Its `auth_middleware` tries ServiceAccount and bootstrap bearer credentials and returns 401 for an invalid token.
  Carry that distinction into an authenticator chain that also consumes verified TLS peer information.
- `crates/common/src/auth.rs` separates audience validation, bootstrap token management and OIDC discovery.
  Its `new_auto` and separate `new_rsa` constructors motivate explicit, validated issuer/key configuration.
- `crates/common/src/authz.rs::check_rbac` resolves bindings and roles via async storage methods.
  Preserve the separate resource and non-resource attributes. Move joins to the watch consumer.
- `crates/api-server/src/admission.rs::apply_limit_range_with` accepts already loaded limits.
  Use this split for pure policy evaluation. Its `calculate_namespace_usage` illustrates the cost of scanning quota inputs.
- `crates/api-server/src/admission_webhook.rs` fans out validating calls and resolves per-hook timeouts.
  Its `call_webhook_inner` constructs a client per invocation. Pool at the TLS identity boundary.
- `crates/api-server/src/flow_control.rs::match_flow_schema` always selects exempt.
  Its semaphore constructor treats nominal shares as absolute permits. Both choices omit the isolation APF promises.

## Request path and trust boundaries

1. Terminate TLS, parse upstream RequestInfo and attach an audit ID and cancellable deadline.
   Preserve verb, GVR, subresource, namespace, name, path and supported field/label selector attributes.
2. Authenticate, authorize each requested impersonation attribute, then install the effective identity.
   Audit both identities. Ignore forwarded user headers unless a separately trusted request-header proxy authenticated.
3. Classify effective identity and RequestInfo in APF. Hold dispatched seats according to estimated work.
4. Apply configured ordered authorizers. Decide on the actual request before decoding an admission object.
5. Route through the upstream verb strategy, including conversion, defaulting, mutation, validation and validating admission.
   Carry user, options, old object, requested equivalent resource and dry-run flag through every applicable stage.
6. Serialize the storage-version object, transform at the storage key and commit with revision preconditions.
   Reads reverse the transformation before decoding. Dry-run returns the admitted result without persistence.

Core interfaces use borrowed attributes on the CPU path and owned contexts across asynchronous boundaries.

```rust
trait Authorizer {
    fn decide(&self, a: &Attributes<'_>) -> Decision;
}
enum Decision { Allow(Reason), Deny(Reason), NoOpinion(Evaluation) }
trait Mutator {
    async fn admit(&self, ctx: &AdmissionContext, obj: &mut VersionedObject) -> Result<Effects, Status>;
}
trait StorageTransform {
    async fn seal(&self, key: &StorageKey, bytes: &[u8]) -> Result<Ciphertext, StorageError>;
    async fn open(&self, key: &StorageKey, bytes: &[u8]) -> Result<Decoded, StorageError>;
}
```

## Authentication and kubelet bootstrap

- Verify the client chain against the configured client CA, validity and client-auth usage.
  Decode the subject ASN.1 CN and repeated organization fields into username and groups.
  Include the upstream user UID extension when enabled. Populate authenticated/unauthenticated groups consistently.
- Route OIDC by configured issuer. Verify the signature with an allowed algorithm and issuer-scoped JWKS.
  Check issuer, audience, time claims and configured claim mapping, prefixes and validation rules.
  Bound discovery deadlines and coalesce refreshes on unknown key IDs. Never trust a token-supplied discovery URL.
- Serve issuer discovery and JWKS for asymmetric ServiceAccount keys. Rotate signing and verification keys independently.
  TokenRequest authenticates and authorizes create on serviceaccounts/token, resolves the SA and bound object,
  checks namespace/name/UID and supported kind, and returns actual expiration and the signed token.
  Authenticate using accepted issuers, time bounds, audience intersection, SA UID and bound-object lifecycle rules.
  Respect upstream deletion grace and token extension rules for the selected release.
- TokenReview runs the same authenticators using the requested audiences and returns the authenticated intersection.
  An invalid reviewed token is a review result. Unauthorized creation of a review is an API error.
  Enable anonymous access only under configured conditions. Never downgrade rejected credentials to anonymous.
- Bootstrap with a pinned cluster CA and an expiring, authentication-enabled kube-system bootstrap token Secret.
  Grant bootstrap groups only configured discovery/CSR permissions. The kubelet generates its private key locally.
  Record the authenticated requester on the CSR server-side. Require an authorized approval and the kubelet-client signer.
  Validate signer, CSR signature, subject, usages and approval/denial conditions before issuance.
  Bind enrollment to an operator-approved node identity or an inventory-backed approver when node identity must be proven.
  For renewal verify the authenticated node identity against the CSR. Treat serving-certificate approvals separately.
- Node authorization requires both system:nodes membership and an exact system:node:<name> username.
  Maintain directed, UID-aware edges for assigned pods, referenced Secrets/ConfigMaps, PVC/PV and attachable volumes.
  Use upstream per-resource verb and selector rules. Derive access from graph reachability where required.
  Relist on watch gaps. Suppress graph-derived grants while rebuilding and publish edge removals atomically.
  NodeRestriction separately validates old/new objects, node ownership, pod/status changes and protected labels.

## Indexed authorization

- One builder watches Role, ClusterRole, RoleBinding and ClusterRoleBinding from a coherent storage snapshot.
  Replay revision-ordered transactions after the snapshot. Publish complete revisions via ArcSwap<RbacSnapshot>.
  If the storage adapter lacks cross-kind fences it must supply an atomic rebuild plus replay before serving grants.
- Intern subjects and rule components. Index bindings by (scope, subject kind, subject identity).
  Each value references immutable rule sets. Keep a reverse roleRef index to invalidate dependents.
  RoleBinding resolves a Role locally or a ClusterRole within the binding namespace; cluster bindings resolve ClusterRoles.
  Default an omitted ServiceAccount subject namespace only where the binding API permits it.
- Load one snapshot per evaluation. Probe user, groups and SA identity in applicable cluster/namespace buckets.
  Intersect verb, API group and resource/subresource on the same rule, then check its resourceNames predicate.
  Implement wildcard verbs, groups, resources and */subresource plus upstream suffix-star non-resource URL matching.
  Name-limited list/watch grants require the applicable exact metadata.name field selector.
  Keep all-namespace requests distinct from namespaced requests. A missing role contributes no grants.
- RBAC returns Allow or NoOpinion with resolution diagnostics. The ordered chain stops on Allow or Deny.
  No grant yields 403 under normal evaluation. Preserve evaluation errors in review status.
  Enforce bind/escalate and roleRef immutability on the RBAC write path. Reconcile aggregated ClusterRoles
  and upstream default roles/bindings using their controllers. Evaluate persisted aggregate rules.
- SAR, LocalSAR and SelfSAR share attribute construction with live requests and enforce scope and caller restrictions.
  SelfSubjectRulesReview reports incomplete results where enumeration is unavailable.
  Keep request-held snapshots short lived. A queued request takes its authorization snapshot at dispatch.
  Measure apply lag per replica; quarantine an unsynchronized replica and fence newly started requests on known watch gaps.

## Admission and CEL

- Compile the ordered plugin chain per release. Run matching mutators serially, track changes and implement upstream
  IfNeeded reinvocation. Supply the correct converted object to each plugin and validate the final candidate.
  Dispatch independent validating webhooks concurrently with bounded concurrency and a shared parent deadline.
- Compile policies off the request path against structural schemas and the release-specific CEL environment.
  Key programs by policy UID/generation, expression position, schema digest, parameter GVK and environment version.
  Publish bindings, match plans and compile errors with the matching program generation. An invalid replacement
  must surface its configured failure behavior immediately once observed; never silently execute a superseded program.
- Evaluate match constraints, exclusions, equivalent resources, selectors and matchConditions with upstream error precedence.
  Resolve parameter scope, selectors, caller authorization and parameterNotFoundAction per binding.
  Expose typed object, oldObject, request, params, namespaceObject, variables and authorizer where supported.
  Enforce upstream static and runtime costs, optional values, Kubernetes CEL libraries and structural list/map equality.
- ValidatingAdmissionPolicy maps validation failures to binding actions Deny, Warn or Audit.
  Preserve messageExpression, reason, audit annotations and failurePolicy for evaluation errors.
  MutatingAdmissionPolicy evaluates ordered ApplyConfiguration and JSONPatch expressions with upstream merge semantics,
  schema constraints and reinvocation. Pin discovery, patch types and defaulting to the advertised minor.
  [Upstream mutation contract](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/)
- Pod Security Admission resolves enforce/warn/audit namespace labels and versions independently.
  Apply privileged, baseline or restricted checks with upstream exemptions, OS-specific rules and subresource behavior.
  Check workload templates for warnings/audit and pods for enforcement. Test namespace label changes against existing pods.
- Keep ResourceQuota accounting coordinated across writers with revision-checked reservations and upstream retry behavior.
  LimitRange defaults and ServiceAccount projected token injection run in their configured mutation positions.

## Webhook transport and failure semantics

- Negotiate AdmissionReview version, validate response UID and required fields, apply RFC 6902 patches, propagate
  status, warnings and audit annotations. Preserve requestKind/requestResource on equivalent-version dispatch.
  Enforce sideEffects declarations for dry-run. Validate timeoutSeconds in [1,30], default 10.
- Resolve Service references using service DNS identity even if dialing a resolved endpoint.
  Pool rustls connections by destination, SNI, CA digest and outbound credential generation, including optional mTLS.
  Rotate pools on config changes. Bound bodies, concurrent connections and outstanding calls per destination.
- Scope breaker state to webhook identity and transport generation. Count transport failures, exclude policy denials.
  Open circuits yield a call error immediately, allow one half-open recovery probe, and bound the open interval.
  Default Fail rejects call errors; explicit Ignore continues with audit evidence. An explicit denial always rejects.
  Open circuits can suppress recovered calls briefly. Gate active short-circuiting on differential recovery tests;
  retain ordinary deadline-bounded dispatch for deployments requiring exact per-invocation upstream behavior.

## API Priority and Fairness

- Compile flowcontrol.apiserver.k8s.io/v1 schemas in precedence then name order. Match subjects and resource/non-resource
  rules, skip dangling references, and reconcile mandatory bootstrap objects. Implement exempt and catch-all behavior.
- Use upstream flow distinguisher and shuffle sharding to select a hand of bounded FIFO queues per limited level.
  Dispatch by virtual finish time in seat units. Use per-level short critical sections, slab entries and cancellation handles.
  Keep locks outside awaited work. Reject or queue according to limitResponse and expose upstream 429/Retry-After behavior.
- Derive nominal seats from server concurrency and relative shares. Implement lending, borrowing and periodic adjustment.
  Charge large lists for estimated width, watches for initialization and writes for estimated watch fan-out.
  Release seats on cancellation and panic via RAII. Drain old queue sets on reconfiguration without losing waiters.
  Match long-running exemptions and APF response headers. [Upstream APF](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)

## Secrets encryption and recovery

- Select providers by ordered EncryptionConfiguration resource rules. Write with the first provider and
  load historical keys/providers for reads. Permit identity only where explicitly configured.
  Authentication failures and unrecognized encrypted prefixes fail the read. Never return raw bytes as a Secret.
- Use the release's KMS v2 gRPC protobuf over its configured Unix socket with Status, Encrypt and Decrypt.
  Check plugin health and key ID. Scope state by provider and key generation. Keep KEKs in the plugin.
  Encode the exact upstream k8s:enc:kms:v2:<provider>: prefix and EncryptedObject protobuf, including annotations,
  encrypted DEK source and source type. Bind AEAD to the exact storage path as associated data.
- Implement upstream AES-GCM transforms for supported source types, including HKDF seed derivation.
  Match upstream nonce/info layout, randomness and usage limits. Generate fresh writer state after restart.
  Reuse wrapped writer state within upstream freshness limits. Coalesce concurrent unwraps and bound the read cache.
  Keep keys in zeroizing owners and minimize plaintext copies. Check crypto backend key schedule lifetime separately.
- Rotation changes new writes first. Mark stale reads for rewriting and migrate existing records with CAS.
  Keep old decrypt capability through migration and backup retention. Test mixed-version reads both ways,
  plugin downtime, wrong-path ciphertext, bit flips and interrupted rewrites. [KMS contract](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)

## Implementation boundaries and acceptance budgets

| Proposed crate | Owner and dependencies |
| --- | --- |
| rk-identity | TLS peer identity, JWT/CSR verification and issuer discovery; rustls, x509-parser, audited JOSE implementation |
| rk-authz | Request attributes, RBAC snapshots, node graph and review evaluator; arc-swap and shared watch adapter |
| rk-admission | Plugin order, PSA fixtures, webhook pools and CEL schema adapter; hyper, rustls, structural schema/SSA engine |
| rk-flowcontrol | Classification, queues, seat estimation and metrics; Tokio timers and slab |
| rk-storage-crypto | Storage transform and KMS protocol; tonic/prost, audited AES-GCM/HKDF backend, zeroize |

Benchmark targets below are proposed acceptance criteria. No measurements have been made.

- On four pinned cores, exercise 100k bindings, eight groups per user and concurrent revocations.
  Target warm RBAC p99 under 50 µs and zero storage operations per decision. Report candidate count and snapshot peak RSS.
- At 10k requests/s measure APF dispatch bookkeeping separately from wait time. Target p99 under 100 µs unloaded.
  Under saturation report per-flow wait distributions, seats, rejection counts and cancellation leaks.
- For ten scalar CEL predicates on a 4 KiB Pod target p99 under 250 µs and zero hot-path compilations.
  With warm TLS pools target zero fresh handshakes on sequential calls within connection lifetime.
- With a healthy unchanged KMS key target zero per-object plugin RPCs on warm writes. Report cold unwrap latency,
  rotation and rebuild peaks separately. Compare identical traces with the pinned kube-apiserver and reference evaluator.
- Release gates include upstream auth/admission/APF suites, differential CEL and PSA fixtures, CSR rotation,
  webhook TLS and protocol failures, impersonated access reviews, and bidirectional encrypted-storage fixtures.
  CEL library parity and KMS wire equivalence are release blockers for the corresponding advertised features.
