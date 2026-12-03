# Track 03 — Type System, Versioning, Conversion & Dynamic CRDs

- **Author:** Claude Fable 5.2 (architect 3 of 3)
- **Status:** Proposal
- **Scope:** object model, scheme/registry, codecs, version conversion, CRD engine (schema, pruning, defaulting, CEL), discovery/OpenAPI data. Storage (Track 01) and HTTP/watch cache (Track 02) consume the contracts in §2.8.
- **Numbers:** everything in §4 is a *target*, not a measurement. The only measured figure is the baseline given to us (28 CRDs, 13.1 MB/s Go allocation churn).

## 1. Lessons from Rusternetes

Read as a learning example, not a base. Paths are relative to `rusternetes/crates/`.

| # | Observation | Where | Lesson |
|---|---|---|---|
| L1 | 26.5k lines of hand-written serde structs, one Rust type per kind, no notion of version (`pod.rs` alone is 2,864 lines). | `common/src/resources/*.rs` | Hand-written types drift from upstream and cannot express multi-version kinds. Generate from upstream artifacts. |
| L2 | `CustomResource` is `{metadata: ObjectMeta, spec: Option<Value>, status: Option<Value>, #[serde(flatten)] extra: HashMap}`. | `common/src/resources/crd.rs:531` | A half-typed CR forces `flatten` buffering, loses unknown `metadata` fields, and makes every operation a `to_value`/`from_value` round trip — 10 of them in `api-server/src/handlers/custom_resource.rs`. CRs need one native dynamic representation. |
| L3 | Validation, strict checking, defaulting and pruning are four separate recursive walks over `JSONSchemaProps`, building `format!` paths at every node even on success; uniqueness is `seen.push(item.clone())`. | `common/src/schema_validation.rs` (`validate_with_path`, `validate_strict`, `apply_defaults`, l.478); pruning in `handlers/custom_resource.rs:1188-1306` | Interpreting the user-facing schema struct per request is the slow path. Compile the schema once; fuse the walks; build paths only on error. |
| L4 | Regex cache is a global `RwLock<HashMap<String, Regex>>` keyed by pattern text, added after it "showed up in profiles". | `common/src/schema_validation.rs:23-39` | Compiled artifacts belong to the compiled schema (owned, lock-free, dropped with the CRD), not to a global string-keyed map. |
| L5 | `CELEvaluator { program_cache: HashMap<String, Program> }` needs `&mut self`, has no type check (`type_check` is just `compile`), and `json_to_cel_value` deep-copies the object per evaluation. `x-kubernetes-validations` is stored as `Vec<serde_json::Value>` and we found no CEL call in the CR handler. | `common/src/cel.rs:15-135,213`; `crd.rs:332` | CEL must be typed against the schema at CRD-write time, cached immutably, and evaluated over the object in place. |
| L6 | Conversion module is `#![allow(dead_code)]`; `convert_custom_resource` has no caller outside its own file. It builds a new `reqwest::Client` per call and sends one object per `ConversionReview`. | `api-server/src/conversion.rs:6,253-290` | Conversion must sit inside the codec so that no handler can forget it; webhook calls must be batched over a pooled client. |
| L7 | Protobuf is handled by a 3,488-line generic proto→JSON transcoder with hand-maintained field-number tables. | `api-server/src/protobuf.rs` | Protobuf must be a first-class codec on the same types, not a detour through `serde_json::Value`. |
| L8 | `DynamicRouteManager` builds an axum `Router` per CRD, but `register_crd` only logs; `generate_openapi_spec()` takes no arguments and hand-assembles schemas. | `api-server/src/dynamic_routes.rs:28,131`; `api-server/src/openapi.rs:14,955` | Dynamic resources are a registry lookup, not router mutation. OpenAPI and discovery must be derived from the registry, or they will not reflect CRDs. |
| L9 | `ObjectMeta` uses owned `String`s and `HashMap<String,String>` labels. | `common/src/types.rs:18,72` | Unordered maps give unstable output bytes; owned metadata makes every list/watch filter a full parse. |

## 2. First-Principles Architecture

### 2.1 Principles

1. **Bytes are the primary representation.** A stored object is immutable `Bytes` plus a small index. Most requests (get/list/watch at the storage version, in the storage encoding) never build a tree.
2. **Parse to the level you need:** `MetaView` (offsets) → `DynDoc` (schema-directed tree) → typed struct. Each level is entered explicitly.
3. **No reflection, no `DeepCopy`.** Dispatch is a static table of function pointers per kind. Shared objects are `Arc` and immutable; mutation produces a new value.
4. **One schema IR** for built-ins and CRDs, feeding validation, pruning, defaulting, CEL typing, server-side-apply typing, OpenAPI and table printing.
5. **The hub is the storage version.** There is no separate `__internal` type universe.

### 2.2 Identity and registry

```rust
pub struct Gvk { pub group: Sym, pub version: Sym, pub kind: Sym }      // Sym = interned u32
pub struct Gvr { pub group: Sym, pub version: Sym, pub resource: Sym }

pub struct KindEntry {                      // one per (group, kind); static for built-ins
    pub names: Names,                       // plural, singular, shortNames, categories, scope
    pub hub: Sym,                           // storage version
    pub versions: &'static [VersionEntry],  // or Arc<[..]> for CRDs
    pub subresources: Subresources,         // status, scale{spec,status,selector paths}
}
pub struct VersionEntry {
    pub served: bool, pub deprecated: Option<Warning>,
    pub schema: Arc<Schema>,                // §2.5, same IR for typed and dynamic kinds
    pub codec: &'static dyn VersionCodec,   // generated fns, or the one DynCodec for all CRDs
    pub to_hub: ConvertFn, pub from_hub: ConvertFn,
}
pub struct Registry { by_gvr: FxHashMap<Gvr, Arc<KindEntry>>, by_gvk: .., discovery: DiscoveryDocs }
```

`Registry` is published through `ArcSwap<Registry>`. Built-ins are a generated `static` table; CRD changes build a new registry off the request path and swap it. A request resolves `(group, version, resource)` with one hash lookup. Removing a CRD drops its schema, regexes and CEL programs with the `Arc` (L4, L8).

### 2.3 Three object levels

```rust
/// Level 0: what the store and watch cache hold.
pub struct StoredObject { pub bytes: Bytes, pub enc: Encoding, pub meta: MetaIndex, pub rev: u64 }

/// Byte ranges into `bytes`; built once, in one pass, when the object enters the cache.
pub struct MetaIndex {
    api_version: Span, kind: Span, name: Span, namespace: Span, uid: Span,
    generation: i64, deletion_ts: Option<Span>, metadata: Span,
    labels: SmallVec<[(Span, Span); 8]>,     // sorted by key, for selector matching
    owners: Span, finalizers: Span, rv_slot: u32,   // where resourceVersion is spliced on write
}

/// Level 1: dynamic tree. Arena-backed, strings borrow from the source `Bytes` when unescaped.
pub struct DynDoc { src: Bytes, nodes: Vec<Node>, heap: Vec<u8> }
#[repr(C)] pub struct Node { tag: Tag, key: KeyRef, a: u32, b: u32 }   // 16 bytes
// Tag: Null | Bool | Int(i64) | Float(f64) | Str | Array{first,len} | Object{first,len}
// KeyRef: schema symbol (known field) or span (unknown field); object children sorted by key

/// Level 2: generated structs for built-in kinds.
pub trait Resource: Sized + Send + Sync + 'static {
    const GROUP: &'static str; const VERSION: &'static str; const KIND: &'static str;
    const PLURAL: &'static str; const SCOPE: Scope;
    fn meta(&self) -> &ObjectMeta;  fn meta_mut(&mut self) -> &mut ObjectMeta;
}
pub enum Object { Typed(Box<dyn ErasedResource>), Dyn(DynObject) }  // admission/handler currency
```

- `MetaIndex` answers name/namespace/label-selector/owner/finalizer/field-selector questions with slice compares on the original buffer. For Kubernetes protobuf, `metadata` is field 1 of every kind, so the scan touches only the header; for JSON a skipping scanner walks the top level and the `metadata` object only.
- `resourceVersion` is not persisted in the body (as upstream). `rv_slot` lets the serializer emit `prefix ‖ rv ‖ suffix` as a vectored write without re-encoding.
- `DynDoc` preserves int64 vs float64, keeps unknown fields under `x-kubernetes-preserve-unknown-fields`, and encodes objects in sorted key order, matching Go's `map[string]interface{}` output.
- Typed structs keep `Option` only where upstream distinguishes absent from zero. Maps are `BTreeMap` or sorted `Vec` (L9).

### 2.4 Built-in types: our own generator, checked-in output

`xtask apigen` reads the pinned upstream release's `api/openapi-spec/v3/*.json` and `staging/src/k8s.io/api/**/generated.proto` and writes plain `.rs` files that are committed.

For each type it emits the struct, a JSON decoder and encoder, a protobuf decoder and encoder (field numbers from `generated.proto`), the `Schema` IR as a `static`, and the `KindEntry` rows.

- **Not `k8s-openapi`:** JSON only, one Kubernetes version per build, no protobuf, no defaulting or conversion hooks, and we would not control compile cost.
- **Not `prost`:** it yields a second, proto-shaped type universe that must be mapped to the JSON-shaped one — L7 again, in generated form.
- **Not proc-macros or `build.rs`:** checked-in source keeps codegen out of every build and makes upstream bumps reviewable diffs.
- **Codecs are concrete, not generic.** Decoders are written against one `JsonReader<'_>` and one `ProtoReader<'_>`, so there is no `serde::Deserializer<D>` monomorphization in downstream crates. `serde` impls are emitted behind an off-by-default feature for tooling.
- **Hand-written, by necessity:** defaulting (`pkg/apis/*/v1/defaults.go`), validation (`pkg/apis/*/validation`) and cross-version conversions are Go code upstream, not data. They are ported per group into `rk-api-*/src/{defaults,validation,convert}.rs`, each with a differential test corpus (§5).

### 2.5 Schema IR (shared by built-ins and CRDs)

```rust
pub struct Schema { nodes: Box<[SNode]>, syms: SymTable, cel: Box<[CelRule]>, root: NodeId }
pub struct SNode {
    ty: TypeSet,                 // object|array|string|integer|number|boolean, nullable, int-or-string
    flags: Flags,                // preserve_unknown, embedded_resource, list_type, map_type
    props: PropTable,            // sorted (Sym -> NodeId); perfect hash above 16 entries
    required: Box<[Sym]>, additional: Option<NodeId>, items: Option<NodeId>,
    checks: Box<[Check]>,        // Min/Max/Len/Pattern(Regex)/Enum(set)/Format/MultipleOf/…
    logic: Option<Box<Logic>>,   // allOf/anyOf/oneOf/not — value validation only
    default: Option<DynDoc>, list_keys: Box<[Sym]>, rules: Range<u32>,   // into Schema.cel
}
```

Compilation happens once per CRD version, at CRD write, and performs the structural-schema checks upstream requires. Identical subtrees are hash-consed, so repeated blocks such as `metav1.Condition` lists across Gateway API kinds share nodes and CEL programs.

### 2.6 CRD request pipeline

```
bytes ─▶ ① decode+prune+strict ─▶ ② default(vReq) ─▶ ③ convert → hub ─▶ ④ prune+default(hub)
      ─▶ mutating admission ─▶ ⑤ validate + CEL (+ratchet vs old) ─▶ ⑥ encode ─▶ store
read:  StoredObject ─▶ [vReq == hub && enc matches] passthrough
                    └▶ decode(hub) ─▶ default ─▶ convert → vReq ─▶ default(vReq) ─▶ encode
```

- **① is a single schema-directed pass.** The parser walks input and `SNode`s in lockstep. Known fields become nodes; unknown fields are skipped at lexer level (never allocated) and recorded as a path only if `fieldValidation` is `Warn` or `Strict`. Duplicate keys are detected in the same pass. `apiVersion`, `kind` and `metadata` at the root and under `x-kubernetes-embedded-resource` are decoded against the fixed `ObjectMeta` schema, not the user schema.
- **② Defaulting** follows upstream rules: nulls on non-nullable fields with a default are dropped first; defaults apply at the request version, again at the hub version, and on read from storage.
- **⑤ Validation** is a separate walk because it must see post-admission state. It runs value checks, list-set/list-map uniqueness by hashing (not O(n²) compare), then CEL. On update it walks old and new in lockstep, correlating list-map items by key, which provides both `oldSelf` and validation ratcheting. Error paths are reconstructed from the walk stack only on failure.
- **Subresources.** `/status` writes replace only `.status` and never bump `metadata.generation`; main-resource writes ignore `.status` when the subresource is enabled. `/scale` paths are compiled to symbol paths at CRD write and projected to and from `autoscaling/v1 Scale`.

### 2.7 Conversion

**Built-ins.** A kind with one served version has identity conversion and none is called. Multi-version kinds (`autoscaling` v1↔v2, `flowcontrol`, `admissionregistration`, `resource.k8s.io`, …) implement:

```rust
pub trait Convert<Hub>: Sized { fn to_hub(self) -> Result<Hub, ConvErr>; fn from_hub(h: &Hub) -> Result<Self, ConvErr>; }
```

Any spoke↔spoke conversion goes via the hub. Round-trip lossiness is handled exactly as upstream (for example the `autoscaling.alpha.kubernetes.io/*` annotations on HPA v1). Go pays versioned→internal→versioned on every request; here a request at the storage version pays nothing.

**CRDs.**
- `strategy: None` rewrites `apiVersion` only. On the read passthrough path this is a splice at the `api_version` span.
- `strategy: Webhook` goes through a `ConversionService` with a pooled HTTP/2 client per `clientConfig`. A list or watch batch becomes one `ConversionReview` with N objects.
- Responses are checked as upstream does: matching `uid`, equal object count, requested `apiVersion`, and no change to `metadata` other than labels and annotations.
- Converted bytes are memoized in the watch cache under `(uid, revision, targetVersion)`, so N watchers at a non-storage version cost one conversion per event.
- Conversion lives inside `VersionCodec::decode_to_hub` / `encode_from_hub`. Handlers only ever see hub objects (L6).

### 2.8 CEL

`rk-cel` reuses an existing CEL parser crate for syntax and owns everything after it:

1. **Type check** against declared types derived from `SNode` (including upstream's `__dot__`-style identifier escaping), so a bad rule is rejected at CRD write with upstream-style errors.
2. **Static cost estimate** from `maxItems`/`maxLength`/`maxProperties`, enforced at CRD write against the per-rule and per-CRD limits.
3. **Lowering** to a typed IR evaluated directly over `&DynDoc` nodes through a `CelValue` view — no object copy (L5). A runtime cost counter enforces the per-request budget.
4. **Libraries:** the Kubernetes set (strings, lists, regex, URL, quantity, IP/CIDR, format, semver, optionals), gated by compatibility version as upstream does.

**Cache.** Programs live in `Schema.cel` and are immutable. A process-wide `DashMap<(rule_hash, type_fingerprint), Arc<Program>>` holding weak references lets a CRD update that leaves a rule untouched, or two CRDs sharing a subtree, reuse the compiled program. `messageExpression` compiles the same way. The same engine serves ValidatingAdmissionPolicy (Track 04).

### 2.9 Discovery, OpenAPI, tables

- **Discovery.** `/api`, `/apis`, per-group documents and aggregated discovery (`apidiscovery.k8s.io/v2`) are rendered from the `Registry` at swap time into pre-serialized `Bytes` with an ETag. Serving is a buffer clone.
- **OpenAPI.** Built-in `/openapi/v2` and `/openapi/v3/...` documents are the pinned upstream documents, embedded compressed and filtered to served groups — not regenerated, so they cannot drift (L8). CRD group-versions are rendered from `Schema` lazily per GV, cached by content hash, and merged into v2 on a debounce.
- **Tables.** `additionalPrinterColumns` JSONPaths compile to symbol paths. `selectableFields` compile the same way and extend field-selector support through `MetaIndex`-style spans computed at cache insert.

### 2.10 Contracts for other tracks

- **Track 01:** values are upstream-identical — Kubernetes protobuf envelope for built-ins, JSON for CRs, both at the storage version — so an existing etcd keyspace can be imported and exported.
- **Track 02:** receives `StoredObject` and `fn encode(&StoredObject, target: (Sym version, Encoding), out: &mut impl BufMut)`, which decides passthrough vs transcode vs convert.
- **Track 04:** receives `Object` (hub version) plus `Schema` for server-side apply typing (`list_type`, `map_type`, `list_keys`).

## 3. Kubernetes Compatibility Invariants

Each is a conformance-test obligation; violating one is a bug regardless of performance.

1. **Wire fidelity.** JSON field names, omission rules, `int-or-string`, `Quantity`, RFC 3339 second-precision `Time`, `MicroTime`, base64 `[]byte`, and int64-vs-float64 number typing match upstream. Protobuf uses the `k8s\0` + `runtime.Unknown` envelope and upstream field numbers.
2. **Content negotiation.** Built-ins serve JSON, YAML (input) and protobuf. CRs do not serve protobuf: 406 unless the `Accept` list also offers JSON.
3. **Round trip.** For every built-in kind and served version pair, `v → hub → v` is semantically lossless; fuzzed against upstream fixtures.
4. **One storage version** per CRD; `status.storedVersions` is maintained; a version cannot be removed while listed there.
5. **Structural schema** rules are enforced at CRD write, with `NonStructuralSchema`, `NamesAccepted`, `Established` and `Terminating` conditions behaving as upstream.
6. **Pruning.** Unknown fields are dropped unless `x-kubernetes-preserve-unknown-fields`; `apiVersion`/`kind`/`metadata` are always preserved at the root and at embedded resources; `metadata` is validated against `ObjectMeta` and unknown `metadata` fields are dropped.
7. **Field validation.** `fieldValidation=Ignore|Warn|Strict` (default `Warn`): unknown and duplicate fields produce `Warning` headers or a 400 with upstream message text.
8. **Defaulting** order and null handling as in §2.6; defaults are themselves validated and pruned at CRD write.
9. **CEL.** Same type rules, same accept/reject decision for static cost limits, same runtime budget behaviour, `oldSelf`/`optionalOldSelf` transition semantics, `reason`, `fieldPath`, `messageExpression`, and ratcheting.
10. **Subresources.** `/status` and `/scale` semantics as in §2.6, including `generation` rules and the 404 when a scale path is absent.
11. **Conversion webhook.** `ConversionReview` v1 request/response shape, response validation as in §2.7, failure surfaced as upstream does (the list fails; items are not silently dropped).
12. **Discovery and OpenAPI.** Group/version ordering and preferred version, `shortNames`, `categories`, `storageVersionHash`, deprecated-version `Warning` headers, and ETag behaviour match upstream.
13. **Errors.** `Status` bodies carry upstream `reason`, `code`, `details.causes[].field` paths and messages closely enough for `kubectl` and client-go error matching.

## 4. Performance Budget & Expected Gains

Targets on one modern x86 core, to be verified by a benchmark suite checked in with the implementation.

| Path | Target | Why it should hold |
|---|---|---|
| GET/LIST/WATCH, storage version, matching encoding | 0 heap allocations per object; ≤ 150 ns per object excluding I/O | Passthrough of `Bytes` plus RV splice |
| Label/field selector over cached objects | ≤ 60 ns per object, 0 allocations | `MetaIndex` slice compares |
| `MetaIndex` build at cache insert | ≥ 1.5 GB/s JSON; protobuf header-only | Skipping scanner; no tree |
| CR create/update, 4 KiB object, 10 CEL rules | ≤ 40 µs CPU, ≤ 6 allocations | One arena per `DynDoc`; fused decode; in-place CEL |
| Built-in decode (Pod, 4 KiB) | JSON ≥ 400 MB/s, protobuf ≥ 1 GB/s | Concrete generated codecs |
| CRD compile (schema + CEL), median of the 28 baseline CRDs | ≤ 5 ms each, off the request path | Hash-consing; program reuse |
| Registry lookup | ≤ 25 ns | One hash probe on interned symbols |
| Clean build of all `rk-api-*` crates (16 cores) | ≤ 60 s; zero rebuild when only the apiserver changes | Checked-in, non-generic code; leaf crates |

**Expected effect on the baseline.** The 13.1 MB/s churn is attributed to JSON reflection and deep copies. Here there is no `DeepCopy` (immutable `Arc`), no reflection (static tables), and the dominant read path allocates nothing. Residual allocation is proportional to *writes and non-storage-version reads*, not to watch fan-out. Target: steady-state allocation in this layer ≤ 0.5 MB/s on the same workload — a hypothesis to test, since we have no profile attributing the baseline by call site.

## 5. Crate Boundaries, Dependencies, Risks

### Crates (dependency order; none depends on tokio or an HTTP stack except `rk-convert-webhook`)

| Crate | Contents |
|---|---|
| `rk-meta` | `Sym` interner, `Gvk`/`Gvr`, `ObjectMeta`, `Status`, `Quantity`, `Time`, `MetaIndex` scanners |
| `rk-codec` | `JsonReader/Writer`, `ProtoReader/Writer`, YAML→JSON front end, envelope handling |
| `rk-dyn` | `DynDoc`, builders, patch application (JSON patch, merge patch) |
| `rk-schema` | `Schema` IR, CRD→IR compiler with structural checks, fused decode, defaulting, validator |
| `rk-cel` | type checker, cost estimator, IR, evaluator, Kubernetes libraries |
| `rk-api-core`, `rk-api-apps`, `rk-api-rest` | generated types and codecs plus hand-ported defaults/validation/conversion, split so they build in parallel |
| `rk-registry` | `Registry`, `KindEntry`, discovery and OpenAPI rendering |
| `rk-crd` | CRD controller logic (conditions, names, `storedVersions`), `DynCodec`, subresource projection |
| `rk-convert-webhook` | `ConversionService`, pooled client, batching |
| `xtask apigen` | generator; not a build dependency of anything |

### Key dependencies

`bytes`, `arc-swap`, `smallvec`, `rustc-hash`, `dashmap`, `regex` (linear-time, standing in for Go RE2), `memchr`; a CEL *parser* crate only; `hyper` + `rustls` in the webhook crate. `serde`/`serde_json` are optional and off the hot path. No `prost`, `k8s-openapi`, `schemars` or proc-macro crates in the default build.

### Risks and trade-offs

| Risk | Severity | Mitigation |
|---|---|---|
| **Hand-porting built-in defaulting and validation** (tens of thousands of lines of Go). The largest cost in this track and the main source of subtle incompatibility. | High | Port by group in conformance-priority order. Build a differential harness: run a corpus through a real kube-apiserver and compare stored objects and `Status` errors. Adopt upstream declarative validation tags where they exist. |
| **CEL parity** — type checker, cost model and library semantics must agree with cel-go on accept/reject. | High | Differential tests against cel-go over rules harvested from the 28 baseline CRDs plus upstream test suites. Where static cost estimation is uncertain, err toward upstream's formula, not a tighter one. |
| Own generator and own codecs instead of ecosystem crates. | Medium | Generator input is upstream's machine-readable artifacts; golden-file round-trip tests per type in both encodings against upstream fixtures. |
| Storage-version-as-hub means porting validation against `v1` shapes while upstream writes it against internal types. | Medium | Internal and storage shapes are near-identical for most groups; differing groups get an explicit hub struct, a per-group decision. |
| Fused decode/prune pass is harder to reason about than separate walks. | Medium | Keep a slow reference implementation (separate walks over `DynDoc`) used as a property-test oracle. |
| `regex` vs Go RE2 syntax differences in `pattern`. | Low–Med | Translate or reject at CRD write with a clear error; corpus-test patterns from real CRDs. |
| `MetaIndex` span invalidation if bytes are rewritten. | Low | `StoredObject` is immutable; any rewrite builds a new one. |
| Upstream version bumps. | Low | `xtask apigen` plus a reviewable diff; hand-ported code flagged by a script that diffs the upstream Go files it mirrors. |

### Open questions

1. CBOR for CRs (upstream alpha): design leaves room via `Encoding`, not scheduled.
2. Whether `rk-cel` should later compile hot rules to closures or stay an IR interpreter — decide from profiles.
3. Order of built-in group porting — proposed: core, apps, batch, rbac, coordination, discovery, networking, then the rest.
