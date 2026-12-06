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
#   RK_SERVER_BIN=<path>        Use a pre-built release binary (skips cargo)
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
    echo "==> [controllers-workloads] building rustkube-server-single (release)"
    (cd "$repo_root" && cargo build --locked --release -p rustkube-server-single --bin rustkube-server-single)
    target_dir=$(cd "$repo_root" && cargo metadata --locked --format-version 1 --no-deps \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
    server_bin="$target_dir/release/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: release binary not found or not executable: ${server_bin}" >&2
    exit 1
fi

exec python3 "$script_dir/test_controllers_workloads.py" --server-bin "$server_bin" "$@"
