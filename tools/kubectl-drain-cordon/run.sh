#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-kubectl-drain-cordon`
# ("kubectl cordon, uncordon, drain"; docs/build-graph/graph.yaml).
#
# Builds the SHIPPED `rustkube` executable (tools/lib/build-rk.sh, gate profile
# by default; `rustkube-server-single` is its argv[0] alias, `rustkube agent` the
# worker), starts a real two-node cluster from them
# (control plane + node `rk-drain-cp`, plus a worker `rk-drain-worker` that
# joins through CSR TLS bootstrap) and drives it with the real, unmodified,
# SHA256-pinned `kubectl` of EVERY skew slot in
# tools/kubectl-skew-harness/versions.json (n-1 1.36, n 1.37, n+1 1.38; a fresh
# cluster per slot, each validated against its own pinned client version):
# cordon / uncordon, `pods/eviction` 429 under a blocking PodDisruptionBudget,
# and `drain --ignore-daemonsets --delete-emptydir-data` (DaemonSet Pod skipped,
# a positive-grace Pod observed Terminating while drain waits for its removal,
# evicted Pods rescheduled onto the other node). See the docstring of
# test_kubectl_drain_cordon.py for every exit criterion. Gate sign-off needs
# `"counts_for_gate": true` in the --report-out JSON (all slots run and PASS);
# `--slot 1.37` / `--slots ...` subsets are for development only.
#
# Unprivileged: both nodes use the in-memory container runtime.
#
# Environment knobs:
#   RK_DRAIN_CORDON_BIN_DIR=<dir>  Use pre-built binaries from <dir> (skips cargo)
#   RK_BUILD_PROFILE=gate|release  Self-build profile (default gate -> target/gate/;
#                                  release only for qualifying/measured runs)
#   SKEW_HARNESS_CACHE=<dir>       Pinned kubectl cache directory (all three slots)
#
# The gate only uses always-on checks, so it is also run with
# `PYTHONOPTIMIZE=1 tools/kubectl-drain-cordon/run.sh`.
#
# Usage:
#   tools/kubectl-drain-cordon/run.sh [extra test_kubectl_drain_cordon.py args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

bin_dir="${RK_DRAIN_CORDON_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [test-kubectl-drain-cordon] building rustkube (tools/lib/build-rk.sh, default profile gate)"
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
fi

for b in rustkube-server-single rustkube; do
    if [[ ! -x "$bin_dir/$b" ]]; then
        echo "ERROR: binary not found or not executable: $bin_dir/$b" >&2
        exit 1
    fi
done

exec python3 "$script_dir/test_kubectl_drain_cordon.py" --bin-dir "$bin_dir" "$@"
