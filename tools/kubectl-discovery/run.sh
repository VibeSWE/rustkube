#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-kubectl-discovery`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) and
# runs real unmodified pinned `kubectl` binaries (v1.36 / v1.37 / v1.38 from
# `tools/kubectl-skew-harness/versions.json`) against it.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# Usage:
#   tools/kubectl-discovery/run.sh [extra test_discovery.py args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-discovery] building rk-apiserver example client_go_harness (profile=${profile})"
    if [[ "$profile" == "release" ]]; then
        (cd "$repo_root" && cargo build --locked -p rk-apiserver --example client_go_harness --release)
        harness_bin="${repo_root}/target/release/examples/client_go_harness"
    else
        (cd "$repo_root" && cargo build --locked -p rk-apiserver --example client_go_harness)
        harness_bin="${repo_root}/target/debug/examples/client_go_harness"
    fi
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

extra_args=()
if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
    extra_args+=(--kubectl "$KUBECTL_SLOTS")
fi

exec python3 "${script_dir}/test_discovery.py" --harness-bin "$harness_bin" "${extra_args[@]}" "$@"
