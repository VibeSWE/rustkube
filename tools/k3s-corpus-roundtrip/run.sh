#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-k3s-corpus-roundtrip`:
# Offline round-trip verification of a captured K3s corpus (JSON + Protobuf)
# across all built-in Kubernetes apiserver GVRs in `gvr-index.json`.
#
# Environment knobs:
#   RK_K3S_CORPUS=<dir>                Path to captured K3s corpus directory (required unless --corpus is passed)
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `k3s_corpus_roundtrip` (default: debug)
#   RK_CORPUS_HARNESS_BIN=<path>       Use a pre-built harness binary instead of running cargo
#   RK_CARGO_JOBS=<N>                  Optional `-j <N>` passed to `cargo build`
#
# Usage:
#   RK_K3S_CORPUS=/path/to/corpus tools/k3s-corpus-roundtrip/run.sh
#   tools/k3s-corpus-roundtrip/run.sh --corpus /path/to/corpus
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_CORPUS_HARNESS_BIN:-}" ]]; then
    echo "==> [test-k3s-corpus-roundtrip] building rk-wire example k3s_corpus_roundtrip (profile=${profile})"
    cargo_args=(build --locked -p rk-wire --example k3s_corpus_roundtrip --message-format=json-render-diagnostics)
    if [[ -n "${RK_CARGO_JOBS:-}" ]]; then
        cargo_args+=(-j "$RK_CARGO_JOBS")
    fi
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
    elif [[ "$profile" != "debug" ]]; then
        echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
        exit 1
    fi
    build_json=$(cd "$repo_root" && cargo "${cargo_args[@]}")
    harness_bin=$(
        python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("target", {}).get("name") == "k3s_corpus_roundtrip"
        and "example" in msg.get("target", {}).get("kind", [])
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    raise SystemExit("ERROR: cargo did not report k3s_corpus_roundtrip executable path")
print(exe)
' <<< "$build_json"
    )
else
    harness_bin="${RK_CORPUS_HARNESS_BIN}"
fi

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

exec "$harness_bin" "$@"
