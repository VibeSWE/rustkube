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
# With neither --bin-dir nor --kubeconfig, defaults to --bin-dir <target>/gate (or
# <target>/release with RK_BUILD_PROFILE=release; <target> = CARGO_TARGET_DIR or <repo>/target).
# Environment knobs:
#   RK_POLYGLOT_BUILD=1   build the server first (tools/lib/build-rk.sh) and use its bin dir
#   RK_BUILD_PROFILE=gate|release  Self-build profile (tools/lib/build-rk.sh; default gate ->
#                             target/gate/; release only for qualifying/measured runs)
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
if [[ "${RK_POLYGLOT_BUILD:-0}" == "1" ]]; then
    echo "==> [test-client-libs-polyglot] building rustkube (tools/lib/build-rk.sh, default profile gate)" >&2
    built_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    if [[ "$has_target" -eq 0 ]]; then
        extra=(--bin-dir "$built_dir")
    fi
elif [[ "$has_target" -eq 0 ]]; then
    target_dir="${CARGO_TARGET_DIR:-${repo_root}/target}"
    [[ "$target_dir" == /* ]] || target_dir="${repo_root}/${target_dir}"
    case "${RK_BUILD_PROFILE:-gate}" in
        release) extra=(--bin-dir "${target_dir}/release") ;;
        *) extra=(--bin-dir "${target_dir}/gate") ;;
    esac
fi

exec python3 "${script_dir}/run_polyglot.py" "${extra[@]}" "$@"
