# rk-apigen-spike

Phase-0 spike `spike-apigen-wire` (Track 03). It is throwaway evidence code and is never linked into a shipped binary. The decision memo is [`docs/architecture/spikes/spike-apigen-wire.md`](../../docs/architecture/spikes/spike-apigen-wire.md).

The crate contains three things:

- Generated `core/v1` `Pod`/`PodList` and `meta/v1` types: 142 messages and 645 fields.
- Relocation-free, offset-indexed `FieldDesc` tables for those types.
- One table-driven codec engine that reads and writes both:
  - Kubernetes JSON, following the semantics of `sigs.k8s.io/json` and Go `encoding/json`;
  - `k8s\0` protobuf (gogo `generated.pb.go`), with the `runtime.Unknown` envelope.

The engine is verified byte-for-byte against upstream `k8s.io/api` v0.37.3. It is `std`-only, has zero runtime dependencies and no `unsafe`.

## Layout

| Path | What |
|------|------|
| `src/schema.rs` | `FieldDesc` (8 B), `MessageDesc` (14 B), `Kind`, flags, and the borrowed `Schema` view. |
| `src/model.rs` | `Message` / `Object` traits; `FieldRef` / `FieldMut` accessors; the well-known types `Time`, `Quantity`, `IntOrString` and `FieldsV1`. |
| `src/generated.rs` | **Generated.** The types, the per-type accessor `match`es, and the `NAMES` / `FIELDS` / `MESSAGES` / `PROTO_ORDER` / `TAG_LUT` tables. |
| `src/json/` | SWAR scanner, decoder (null rules, duplicates, `fieldValidation`, preserve-unknown), Go-compatible encoder, and unstructured canonicalisation. |
| `src/proto.rs`, `src/envelope.rs` | gogo-compatible protobuf decode, single-pass encode, and the `k8s\0` + `runtime.Unknown` envelope. |
| `src/quantity.rs` | `resource.Quantity` port: `ParseQuantity` + canonical `String()`, including upstream's cached-input quirks. |
| `tests/upstream_fixtures.rs` | Differential test against the oracle outputs in `testdata/`. |
| `tests/preserve_unknown.rs` | Preserve-unknown documents vs `UnstructuredJSONScheme` bytes and `UnmarshalStrict` findings. |
| `tests/regressions.rs` | Direct checks for the review findings, each mirrored by an oracle fixture. |
| `testdata/cases/` | Hand-written edge cases and crafted protobuf, plus upstream outputs. |
| `testdata/preserve/` | Preserve-unknown (CRD-like) documents, plus upstream outputs and strict findings. |
| `testdata/fuzz/` | Randomised (`randfill`) Pods and PodLists, plus upstream outputs. |
| `oracle/` | Go program using the real `k8s.io/api` serializers. It generates the Rust code, the fixtures and the prost comparison model. |
| `examples/size_*.rs` | Binary-size probes: baseline, FieldDesc, and prost + serde. |
| `examples/bench_codec.rs` | Conformance, throughput and allocation comparison of FieldDesc vs prost + serde. |
| `examples/common/` | prost + serde comparison model (`prost_model.rs` is generated) and its hand-written support code. |

## Running

Run these in a toolchain sandbox (the spike used an ephemeral gboat sandbox; nothing was built on the workstation):

```sh
cargo test  -p rk-apigen-spike                               # unit + upstream fixture tests
cargo clippy -p rk-apigen-spike --all-targets -- -D warnings
RK_LIVE_DIR=/path/to/captures cargo test -p rk-apigen-spike live_captures -- --nocapture
cargo run --release -p rk-apigen-spike --example bench_codec -- \
    crates/rk-apigen-spike/testdata/cases crates/rk-apigen-spike/testdata/fuzz
```

`bench_codec` prints only aggregate numbers by default. `RK_SHOW_DIFFS=1` adds the failing case names and the first differing bytes. **Never** set it for live captures.

## Regenerating

Run all of these from `crates/rk-apigen-spike` with Go ≥ 1.26 (the oracle's `go.mod`):

```sh
(cd oracle && go build -o /tmp/oracle .)
/tmp/oracle gen-rust  src/generated.rs                    # types + FieldDesc tables
/tmp/oracle gen-prost examples/common/prost_model.rs      # comparison model only
/tmp/oracle fixtures  testdata                            # regenerates fuzz/ + crafted, re-derives every expected output
/tmp/oracle unstructured testdata/preserve                # preserve-unknown outputs, strict findings, rejections
/tmp/oracle expect    /path/to/captures                   # expected outputs for live captures
```

To add a case, drop `name.in.json` or `name.in.pb` into `testdata/cases/` and run `oracle fixtures testdata`. The oracle writes the upstream outputs next to it:

- `.out.json`, `.out.pb`
- `.pb2json.json`, `.json2pb.pb`, `.pb2pb.pb`, `.json2json.json`
- `.strict.txt` and `.error.txt`

Each output file is written only when it differs from the one it would default to. `oracle/fixtures.go` documents the layout. JSON outputs are the exact wire bytes, so they end with the `\n` that upstream's `json.Encoder` writes.

`testdata/preserve/` holds `x-kubernetes-preserve-unknown-fields` documents. `oracle unstructured` writes `.out.json` (the `UnstructuredJSONScheme` round trip), `.strict.txt` (`sigs.k8s.io/json` `UnmarshalStrict` findings), `.error.txt` (upstream rejects the document) and, when upstream's own second pass differs from `.out.json`, `.json2json.json` (a float `-0` is re-read as the integer `0`).

## Live captures

Live captures are raw `GET` bodies from a real kube-apiserver. They contain real cluster data (env vars, image digests, node names), so they are **never committed**.

To make them:

1. Fetch them through `kubectl proxy`, with `Accept: application/json` and `Accept: application/vnd.kubernetes.protobuf`, and a non-curl `User-Agent`. With a curl User-Agent the apiserver pretty-prints JSON.
2. Name them `X-json.in.json` / `X-pb.in.pb`.
3. Run `oracle expect <dir>`, then run `RK_LIVE_DIR=<dir> cargo test …`.

Do **not** use `kubectl get -o json` output as an oracle. It is a sorted, indented, unstructured re-rendering, not the wire bytes.
