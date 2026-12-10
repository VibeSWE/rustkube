Fuzzing (cargo-fuzz / libFuzzer)
===============================

fuzz/ is a standalone cargo workspace (its own [workspace]) so the fuzzers are
never built by `cargo test --workspace`. Targets cover the untrusted-input
edges: the Kubernetes JSON/protobuf codecs, the CEL compiler and the REST
request-target parser.

Layout
  fuzz_targets/     one [[bin]] per target (see fuzz/Cargo.toml)
  seeds/<target>/   reviewed starting corpus, committed
  corpus/<target>/  working corpus, gitignored (libFuzzer grows it)

Run locally (nightly toolchain, cargo-fuzz installed)
  export PATH="$HOME/.cargo/bin:$PATH"
  cargo +nightly fuzz build
  for t in wire_pod_protobuf wire_pod_json cel_compile request_target; do
      mkdir -p "fuzz/corpus/$t"
      cp -n "fuzz/seeds/$t/"* "fuzz/corpus/$t/" 2>/dev/null || true
      cargo +nightly fuzz run "$t" -- -max_total_time=60
  done

A crash is written to fuzz/artifacts/<target>/; reproduce it with
  cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<crash-file>
and add a minimized input to fuzz/seeds/<target>/ once fixed.

CI: .github/workflows/fuzz.yml (30 s per target on PRs that touch these crates,
300 s on the weekly schedule). New corpus entries are uploaded as artifacts,
not committed.
