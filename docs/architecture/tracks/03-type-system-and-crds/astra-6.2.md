# Track 03 · Kubernetes types, conversion and CRDs

**Decision.** Share object identity, metadata access and version dispatch across the server.
Generate codecs and conversions for built-ins. Compile a CRD into a versioned set of
executable schemas at registration. Both paths produce immutable, shareable objects.
Pin the Kubernetes minor, patch and feature gates in the release manifest before generating
artifacts or accepting differential test results. The deployment's exact release is an input.

## Lessons from Rusternetes

Paths below are relative to `rusternetes/crates/`.

- `common/src/resources/crd.rs` stores typed metadata, optional JSON spec/status and
  flattened extra fields. Preserve its support for arbitrary top-level CR fields.
  Its owned JSON subtrees make cloning a large resource proportional to its payload.
- `common/src/types.rs` assigns a UID through a Serde field default. Keep decoding
  side-effect free so replay, conversion and client input never mint an identity.
- `common/src/schema_validation.rs` recursively visits JSON and caches regexes in a
  process-wide map. Bind regex lifetimes to the compiled schema that uses them.
- `common/src/cel.rs` caches admission-policy programs by expression text. A CRD
  rule also needs its schema-derived receiver type, libraries and compatibility environment.
- `api-server/src/conversion.rs` builds ConversionReview objects via JSON values.
  Transport and HTTP failures return the input objects as success. Propagate failure
  before encoding a requested version or committing a write.
- `api-server/src/dynamic_routes.rs` filters served versions while building routers.
  Register/unregister log lifecycle events. Publish actual routability and discovery
  through one descriptor update so both see the same accepted names.
- `api-server/src/openapi.rs` enumerates paths and builds basic component schemas.
  Derive those outputs from the same version descriptors used for request decoding.
- `common/src/protobuf.rs` documents a nested TypeMeta bug that passed local round trips.
  Cross-decode golden messages with upstream serializers in both directions.

## Object ownership and dispatch

A registry snapshot maps a group/version/resource (GVR) plus subresource to an endpoint.
A separate group/version/kind (GVK) index resolves serializers. Store plural, singular,
list kind, scope and verbs explicitly. Kind-to-plural inflection cannot implement discovery.

```rust
enum Body {
    Builtin(Arc<dyn HubObject>),
    Custom(Arc<IndexedJson>),
}
struct Object {
    version: VersionId,
    body: Body,
}
trait HubObject: Send + Sync {
    fn metadata(&self) -> &ObjectMeta;
    fn hub_kind(&self) -> HubKind;
}
trait ObjectCodec {
    fn decode(&self, input: Bytes, mode: FieldValidation) -> Result<Decoded>;
    fn encode(&self, obj: &Object, out: &mut dyn Write) -> Result<()>;
}
```

Each generated resource descriptor selects concrete typed operations once per request.
Generated conversion functions move owned fields into the family's internal hub.
Typed controllers use family-specific accessors. Generic cache, discovery and watch
code need only version, metadata views and a codec. Keep hubs private to the binary.

An indexed JSON document owns immutable bytes and token offsets for accessed fields.
A validating scan checks syntax and records duplicate keys before any map collapses them.
A metadata-only scan skips nested values without materializing their strings or maps.
Borrow unescaped names, namespace, UID and resourceVersion as slices. Decode escaped
strings into request-local scratch. Borrowed views expire with the buffer or scratch.
Represent integers exactly through decoding, validation, CEL and re-encoding.
Bound nesting and offsets using the pinned server's accepted payload limits.

For mutation, represent edits as replacements keyed by node offset and owned insertions.
Serialize unchanged spans directly and re-index the frozen result once at publication.
Compact retained slices if a small cached item would otherwise pin a list-sized buffer.
Keep the entire metadata document for PartialObjectMetadata, including managedFields.
Use cached views only after validation, admission, conversion and authorization obligations
for the operation have been satisfied. Conversion can change labels and annotations.

## Version and conversion contract

Generate per-version wire types from pinned upstream API declarations and protobuf
descriptors. Also extract JSON tags, pointer presence, patch annotations and OpenAPI.
Implement Quantity, IntOrString, time, RawExtension and other custom codecs explicitly.
Review generated field mappings and port semantic conversions and defaults per family.
For example, preserve version-specific selector semantics when converting a Job-like
selector-bearing object. Regression fixtures should use actual upstream conversion cases.
Use k8s-openapi as an independent client fixture. Its client-facing types alone cannot
supply internal defaults, storage strategy or historical conversions.

Built-ins decode a spoke, apply its registered defaults, convert to hub and run the
resource strategy. Encode through the selected storage or response spoke. Persist the
external storage GVK so upgrades can decode historical records across binary releases.
Serve Kubernetes protobuf only where supported, using the Kubernetes envelope and exact
upstream field numbers. Negotiate JSON for CRs when acceptable, otherwise return 406.

For CRs the logical hub is the configured storage version. Keep each object's actual
GVK until a conversion boundary. Convert directly from recorded to requested version on
reads where possible. An extra webhook hop can lose information or have visible effects.
Exactly one version is marked storage. Only served versions acquire public endpoints.
Changing storage version affects subsequent writes. Preserve historical decoders and
enforce status.storedVersions removal rules. Migrate by resourceVersion-guarded rewrites
and verify completion before retiring the old version. Reads alone do not migrate data.

None strategy updates apiVersion while retaining content subject to the normal schema
pipeline. Webhook strategy negotiates the first supported conversionReviewVersions entry,
uses configured CA and service identity or URL, enforces deadlines, and batches list items
by destination. Populate desiredAPIVersion and correlate the response UID.
Verify review envelope, success status, count, order, destination GVK and object identity.
Apply upstream metadata protections, allowing label and annotation changes. Fail the
operation on invalid output or unreachable webhook. Preserve list order and watch event
resourceVersions. Surface stream conversion errors through the watch protocol.
See [Kubernetes CRD versioning](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definition-versioning/).

## Structural schemas, CEL and request processing

1. On CRD create/update, validate names, structural restrictions, extensions, defaults,
   subresource paths and version configuration. Compile before publishing the new revision.
2. Lower each schema to an arena of nodes with child-name lookup, item/additional-property
   links, scalar constraints, logical branches, prevalidated defaults and compiled patterns.
   Keep original schema and descriptions for lossless OpenAPI v3 publication.
3. Carry list-map keys, list/set/atomic and map topology into CEL, validation and the
   server-side apply field manager. Check list-map uniqueness using typed composite keys.
4. Decode with request-version rules. Collect unknown and duplicate paths while pruning.
   Ignore discards diagnostics, Warn emits warning headers, Strict rejects strict decoding
   errors. Preserved unknown fields remain legal. Resume pruning inside explicitly typed
   properties of preserved subtrees. Apply ObjectMeta rules inside embedded resources.
5. Follow upstream defaulting boundaries for request version, storage reads and mutating
   admission patches. Drop non-nullable nulls before defaulting where upstream does so.
   Retain nullable nulls and distinguish absence from zero. Read defaults are transient.
6. Run structural and CEL validation at the corresponding strategy/admission phases,
   with old and new objects converted to the same validation version. Compare field
   causes, warnings and HTTP codes against the reference API for each operation.
7. Build CEL declarations from each node. Type-check rules and messageExpression during
   CRD admission, including oldSelf availability, optionalOldSelf and correlation under
   map lists. Exclude inaccessible preserved fields. Enforce upstream static cost estimates
   and per-evaluation budgets, including Kubernetes extension libraries and list equality.
8. Attach programs to the immutable revision. For reuse, hash schema type, expression,
   rule options, library version and feature gates. Bound cross-revision reuse by bytes.
   Preserve upstream compatibility environments for unchanged rules during upgrades.
9. Apply the release's validation ratcheting rules to unchanged, correlatable invalid
   values and its exceptions. Differentially test schema tightening against old objects.

## Serving invariants

- Publish accepted names, served endpoints, preferred version ordering, short names,
  categories, subresources, discovery and OpenAPI v3 group/version hashes from one
  snapshot. Reconcile NamesAccepted, Established and deletion/finalization against
  persisted CRD state. Pin a snapshot per request and fence stale writers on CRD turnover.
- Provide core /api and grouped /apis discovery plus negotiated aggregated discovery
  and OpenAPI v2 compatibility. Invalidate documents when a version disappears.
- With status enabled, create drops supplied status and main-resource updates preserve
  old status. Status updates preserve spec and strategy-protected metadata. Use the
  same resourceVersion precondition as the parent. Status-only changes preserve generation.
- Scale serves autoscaling/v1 Scale. Compile per-version specReplicasPath,
  statusReplicasPath and optional labelSelectorPath. Missing spec replicas fails GET,
  missing status replicas yields zero, and absent selector yields an empty string.
  Map scale writes back to spec replicas with optimistic concurrency and field ownership.
- Check namespaced versus cluster routes, all-namespace list/watch, subresource verbs,
  patch media types and negotiated error Status against upstream with stock clients.
  See [Kubernetes CRD semantics](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/).

## Performance budget and acceptance

The supplied 13.1 MB/s measures Go allocation churn. The fraction attributable to this
track needs measurement. Capture the actual 28 CRD manifests, object-size distribution,
event rates, watch fan-out and read/write mix, including KEDA, Tailscale and Gateway API.
Replay sanitized payloads against both servers on identical hardware with warm caches.

| Metric | Proposed acceptance target |
|---|---|
| Cached unescaped metadata lookup | Zero heap allocations per lookup |
| Same-version watch fan-out | Zero full payload clones per additional watcher |
| Warm CR validation | Zero regex/CEL compilations per request |
| Type-path allocation bytes per operation | At least 60% below baseline on matched replay |
| End-to-end p99 at matched throughput | Within 5% of upstream or faster |

Measure allocated bytes, CPU, p50/p99, resident memory and retained snapshot bytes separately.
Run cold CRD installation, concurrent CRD replacement, large LIST and slow webhook cases.
If half the baseline bytes belong to this path, a 60% reduction saves about 3.93 MB/s.
This is a planning scenario. Network buffering, webhook latency and storage remain in the replay.

## Crate boundaries and release gates

- `rk-api-core` owns identity, byte views, metadata and codec traits. Use bytes and serde.
- `rk-api-gen` is a release tool. Check generated crates in by API group, shard protobuf
  behind server codec features, and run regeneration/diff in CI. Measure clean builds and
  single-group incremental rebuilds with Cargo timings. Controllers depend on used groups.
- `rk-crd-schema` owns schema lowering, regex compatibility and CEL integration. Gate a
  Rust CEL backend on upstream checker, evaluator, cost and diagnostic fixture parity.
  A missing language feature blocks release for the affected compatibility profile.
- `rk-api-registry` owns immutable descriptors and arc-swap publication. The server owns
  HTTP, TLS, admission and storage transactions. Keep webhook I/O outside registry locks.
- Gate delivery on stock kubectl discovery/explain, upstream CRD integration suites,
  cross-version read/write/watch fixtures, and differential fuzzing of JSON duplicates,
  escaped metadata, nulls, historical versions and conversion failures. Retain failing
  inputs with upstream release and feature gates so each discrepancy is reproducible.
