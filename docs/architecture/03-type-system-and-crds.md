# Track 03: Kubernetes Type System, Versioning, Conversion & Dynamic CRDs

*Synthesized from [neon-4.md](tracks/03-type-system-and-crds/neon-4.md), [fable-5.2.md](tracks/03-type-system-and-crds/fable-5.2.md), and [astra-6.2.md](tracks/03-type-system-and-crds/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/common`, `crates/api-server`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| ~19k LOC of hand-written K8s structs + OpenAPI builders in one `common` crate | `crates/common/src/resources/` | Schema drift vs upstream K8s; editing any type recompiles all 10 crates | Offline `xtask apigen` codegen from pinned upstream K8s OpenAPI v3 + `.proto` into per-group crates |
| `convert_custom_resource` unused; no CEL call in CR handler | `conversion.rs`, `handlers/` | Multi-version CRDs and `x-kubernetes-validations` silently non-conformant | Hub-as-storage conversion + webhook pool + compiled `rk-cel` on every CRD write |
| Per-request CRD lookup from storage + `serde_json::Value` (`BTreeMap`) DOM | `dynamic_routes.rs` | Massive heap/allocation churn on CRD-heavy clusters (28+ CRDs: KEDA, Tailscale, Gateway API) | Wait-free `ArcSwap<TypeRegistry>` + arena-backed `DynDoc` (`CompactString` + `SmallVec`) |

---

## 2. First-Principles Architecture

### 2.1 Offline Checked-In Codegen (`xtask apigen`) into Per-Group Crates
All three architects rejected runtime reflection, `build.rs` codegen, and heavy proc-macros on compile-time grounds:
* **`xtask apigen`** reads pinned upstream Kubernetes OpenAPI v3 specs and `generated.proto` files and commits clean, zero-macro Rust structs into **per-API-group crates**:
  * `rk-api-meta` (`ObjectMeta`, `TypeMeta`, `ListMeta`, `Quantity`, `Time`, `IntOrString`, `LabelSelector`)
  * `rk-api-core`, `rk-api-apps`, `rk-api-batch`, `rk-api-networking`, `rk-api-rbac`, `rk-api-storage`, `rk-api-coordination`, `rk-api-autoscaling`, `rk-api-policy`, `rk-api-admission`, `rk-api-apiextensions`, `rk-api-resource` (DRA).
* **Why not `k8s-openapi`?** `k8s-openapi` lacks K8s Protobuf (`k8s\0`) codecs, omits strategic-merge-patch tags (`patchStrategy`/`patchMergeKey`), lacks server-side strict-decoding hooks, and pulls one monolithic crate that hurts incremental rebuilds.
* **Codec Strategy (Phase-0 Verification):** Generated structs emit concrete JSON (`serde` with K8s-tolerant quirks like `null`→default, duplicate-key detection for `fieldValidation=Strict`, and unknown-field capture) plus native K8s Protobuf codecs (evaluated in Phase 0: generated direct encoder/decoder vs `prost::Message` with explicit `k8s\0` wrapper).
* **Compile-Time Discipline:** Type crates have zero I/O or async dependencies (`tokio`-free). API server handlers operate over `KubeObject` / static function-pointer vtables (`&'static TypeOps`) so adding a resource doesn't trigger generic monomorphization explosions.

### 2.2 Three-Level Object Representation (Zero Reflection, Zero DeepCopy)
```rust
/// Extracted without allocating a full DOM
pub struct MetaIndex {
    pub gvk: GvkId,
    pub namespace: Option<CompactString>,
    pub name: CompactString,
    pub uid: [u8; 16],
    pub labels: SmallVec<[(InternedStr, InternedStr); 8]>,
    pub owner_uids: SmallVec<[[u8; 16]; 2]>,
    pub rv_splice: Option<Range<usize>>,
}

pub enum KubeObject {
    /// Decoded built-in resource (CoW via Arc::make_mut, never DeepCopied)
    Typed(Arc<dyn RuntimeObject>),
    /// Arena-backed dynamic document for CRDs (flat node vec, CompactString keys)
    Dynamic(Arc<DynDoc>),
    /// Opaque pass-through bytes + MetaIndex for zero-decode relays
    Raw(Arc<RawEnvelope>),
}
```
* **`DynDoc` vs `serde_json::Value`:** `DynDoc` stores custom resource fields in a single contiguous arena (`Vec<DynNode>`) with `CompactString` keys and sorted field slices—cutting allocator calls per CRD object by ~80% compared to nested `BTreeMap<String, Value>`.
* **Zero DeepCopy:** Because `Arc<K>` / `Arc<DynDoc>` are immutable once published, watch caches, informers, scheduler snapshots, and admission readers share pointers safely without Go's `obj.DeepCopy()`.

### 2.3 Hub-as-Storage Multi-Version Conversion
* Unlike upstream Go Kubernetes's double hop (`external v1beta1 ↔ __internal ↔ storage v1`), RustKube designates the **storage version as the hub**:
  * Requests at the storage version incur **0 ns conversion**.
  * Non-storage built-in versions convert directly `spoken ↔ hub` via compiled Rust conversion functions (hand-ported and differentially tested against upstream `kube-apiserver` for the small set of multi-version built-in groups like `autoscaling`, `networking`, `storage`).
* **CRD Multi-Version Conversion:**
  * Each stored CR records its actual persisted version in storage metadata so historical objects remain readable during storage-version migrations.
  * Webhook conversions (`strategy: Webhook`) use a pooled mTLS `ConversionWebhookPool` (`v1`/`v1beta1` `ConversionReview`), batching `LIST` responses into a single webhook call, memoizing by `(uid, mod_rev, target_version)`, verifying UID/GVK/metadata invariants, and **failing closed** on invalid/unavailable webhooks.

### 2.4 Unified Compiled Schema IR & Lock-Free `ArcSwap<TypeRegistry>`
When a `CustomResourceDefinition` is created or updated, RustKube **compiles and validates it before publishing** an atomic `ArcSwap<TypeRegistry>` swap containing routes, discovery docs, OpenAPI v3 JSON, and:
1. **Flat `SchemaNode` Arena IR:** Shared by both built-ins and CRDs. Drives:
   * **Pass 1 (Fused Decode + Prune + Strict Check):** Decodes incoming JSON into `DynDoc`, strips unknown fields unless `x-kubernetes-preserve-unknown-fields: true`, and collects strict-mode unknown/duplicate-field errors in a single walk.
   * **Pass 2 (Defaulting):** Applies structural schema defaults (or built-in Rust defaulting functions) before mutating admission webhooks.
   * **Pass 3 (Post-Admission Validation + CEL):** Runs structural constraints (`required`, `minLength`, `pattern` pre-compiled regexes, `x-kubernetes-int-or-string`, `x-kubernetes-list-type=map|set`) plus `x-kubernetes-validations` CEL rules with `oldSelf` transition context and **ratcheting** (unchanged invalid fields on existing CRs don't block unrelated updates).
2. **Pre-Compiled Subresource & Printer Paths:** `subresources.status`, `subresources.scale` (`specReplicasPath`, `statusReplicasPath`, `labelSelectorPath`), and `additionalPrinterColumns` JSONPaths are compiled once at CRD admit time.

### 2.5 Shared Schema-Typed, Cost-Budgeted CEL Engine (`rk-cel`)
* Existing Rust CEL crates lack Kubernetes's schema-driven static type checker, static/runtime cost estimator, and K8s stdlib (`quantity`, `isURL`, `isIP`, `isCIDR`, `format`, `lists`, `sets`, `regex`).
* **`rk-cel`** reuses only a lightweight CEL parser crate, builds a schema-aware type checker + static cost analyzer (rejecting unbounded rules at CRD admission per KEP-2876), compiles to an immutable `Send + Sync` bytecode/AST deduplicated by `(rule_hash, type_fingerprint)`, and evaluates **directly over `DynDoc` views** with zero JSON conversion.
* Verified via differential testing against `cel-go` / real `kube-apiserver` across the full K8s CEL conformance corpus.

---

## 3. Kubernetes Compatibility Invariants
1. **Discovery & OpenAPI v3:** Exact `/api`, `/apis`, `/apis/<g>/<v>`, Aggregated Discovery (`application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList`), `/openapi/v2`, and `/openapi/v3/<group>/<version>` with `ETag` caching.
2. **Strict Structural Schemas:** Enforce K8s structural schema rules on v1 CRDs; preserve unknown fields only where explicitly declared (`x-kubernetes-preserve-unknown-fields`, `x-kubernetes-embedded-resource`).
3. **CRD Subresource Semantics:** `/status` ignores `spec` mutations and preserves `metadata.generation`; `/scale` translates seamlessly to `autoscaling/v1.Scale` for HPA/KEDA.
4. **CEL Ratcheting & Transition Rules:** `oldSelf` bound accurately on `UPDATE`, skipped when `oldSelf` is absent on `CREATE`, and ratcheting applied per-path on unchanged subtrees.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline (28 CRDs) | RustKube Track 03 Target |
| :--- | :--- | :--- |
| Type-processing allocation churn | Share of 13.1 MB/s | **≥ 60–85% reduction** (< 1.5 MB/s peak) |
| CRD write validation (schema + 5 CEL rules) | ~1–3 ms | **< 150 µs p99** (zero disk lookup, pre-compiled IR/CEL) |
| Incremental compile time (editing a handler) | Full workspace rebuild in Rusternetes | **< 4 s** (per-group zero-IO type crates) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `xtask-apigen`, `rk-api-meta`, `rk-api-{core,apps,batch,networking,rbac,storage,coordination,autoscaling,policy,admission,apiextensions,resource}`, `rk-dyndoc`, `rk-schema` (compiled OpenAPI v3 structural IR), `rk-cel`, `rk-crd` (registry, webhook conversion pool, discovery/OpenAPI cache).
* **3-Model Synthesis Notes:** Adopted Fable 5.2's bespoke checked-in `xtask apigen`, 3-level object model, and shared `SchemaNode` IR; adopted Neon 4's `CompactString`/`SmallVec` arena DOM and `MetaScanner`; adopted Astra 6.2's explicit per-object persisted version tag for safe storage-version migration and 28-CRD replay verification against a pinned upstream release.
