#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-client-libs-polyglot`:
# runs the same smoke suite through the official kubernetes-client libraries
# (python, javascript, java, csharp; pins in versions.json) via run_polyglot.py.
#
# Usage:
#   tools/client-libs-polyglot/run.sh [run_polyglot.py args...]
#     --bin-dir DIR [--fake-runtime]   boot the shipped rustkube-server-single from DIR
#     --kubeconfig PATH                test an existing RustKube cluster
#     --kubeconfig PATH --allow-control  run the identical suites against the K3s control
#     --langs python,js,java,csharp    subset (a subset never counts for the gate)
#     --report-out PATH                structured JSON report
#
# With neither --bin-dir nor --kubeconfig, defaults to --bin-dir <repo>/target/release.
# Environment knobs:
#   RK_POLYGLOT_BUILD=1   build the release server first
#                         (cargo build --locked --release -p rustkube-server-single)
#
# Exit codes: 0 PASS, 1 FAIL, 2 REFUSED/usage, 3 INCOMPLETE (a language or
# step skipped/pending), 4 PASS that does not count for the gate (--require-gate).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found in PATH" >&2
    exit 2
fi

has_target=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir|--bin-dir=*|--kubeconfig|--kubeconfig=*|-h|--help) has_target=1 ;;
    esac
done

extra=()
if [[ "$has_target" -eq 0 ]]; then
    extra=(--bin-dir "${repo_root}/target/release")
fi

if [[ "${RK_POLYGLOT_BUILD:-0}" == "1" ]]; then
    echo "==> [test-client-libs-polyglot] building release rustkube-server-single" >&2
    (cd "$repo_root" && cargo build --locked --release -p rustkube-server-single)
fi

exec python3 "${script_dir}/run_polyglot.py" "${extra[@]}" "$@"
