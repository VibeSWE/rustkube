#!/usr/bin/env bash
# Gate `rk-controllers-workloads` (shipped-server definition of done): the
# DaemonSet, StatefulSet, Job, Disruption (PodDisruptionBudget) and
# NodeLifecycle controllers run in the RELEASE `rustkube-server-single`
# binary and reconcile what the real pinned kubectl v1.37 writes (see
# test_controllers_workloads.py for every check and what the gate plays
# itself: the fake runtime's container exits, extra nodes' kubelets, and the
# PV binder).
#
# Environment knobs:
#   RK_SERVER_BIN=<path>        Use a pre-built binary (skips cargo)
#   RK_BUILD_PROFILE=gate|release  Self-build profile (tools/lib/build-rk.sh; default gate ->
#                             target/gate/; release only for qualifying/measured runs)
#   SKEW_HARNESS_CACHE=<dir>    Pinned kubectl cache directory
#
# Usage:
#   tools/controllers-workloads/run.sh [--report <file.json>] [--work-dir <dir>] [--kubectl <path>]
#   tools/controllers-workloads/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

for arg in "$@"; do
    if [[ "$arg" == "--self-test" ]]; then
        exec python3 "$script_dir/test_controllers_workloads.py" --self-test
    fi
done

server_bin="${RK_SERVER_BIN:-}"
if [[ -z "$server_bin" ]]; then
    echo "==> [controllers-workloads] building rustkube (tools/lib/build-rk.sh, default profile gate)"
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    server_bin="$bin_dir/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: server binary not found or not executable: ${server_bin}" >&2
    exit 1
fi

exec python3 "$script_dir/test_controllers_workloads.py" --server-bin "$server_bin" "$@"
