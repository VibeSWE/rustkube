#!/usr/bin/env bash
# Build-graph gate `first-pod-on-k3s-node`: a `rustkube agent` joins an
# upstream-style control plane with an operator-minted node kubeconfig
# (`--kubeconfig`, approved kube-apiserver-client-kubelet CSR -- the K3s flow),
# registers a TAINTED + labelled Node, renews its Lease, runs a tolerating
# hostNetwork Pod (stock kubectl) to Ready, repels an intolerant Pod, survives an
# agent restart and is drained + deregistered cleanly. See
# test_first_pod_on_k3s_node.py for every check.
#
# Usage (offline self-test only; safe anywhere):
#   tools/first-pod-on-k3s-node/run.sh --self-test
#
# Usage (hermetic 2-process join on 127.0.0.1: shipped `rustkube server
# --single-node --enable-agent-join` + `rustkube agent --kubeconfig`):
#   tools/first-pod-on-k3s-node/run.sh [--bin-dir <dir>] [--report <json>]
#
# Usage (an ISOLATED TEST-VM K3s -- never the homelab; the API server host must
# be acknowledged explicitly; the current context is pinned into a private
# snapshot and validated before the first API request):
#   tools/first-pod-on-k3s-node/run.sh --target kubeconfig \
#       --kubeconfig <test-vm-admin.kubeconfig> --test-cluster-ack <api-host> \
#       [--node-ip <ip>] [--runtime gate-owned] [--check-streaming]
#
# Runtimes: the default `--runtime fake` is a SMOKE run that never counts for
# the milestone (report `counts_for_gate: false`). Only `--runtime gate-owned`
# (root + cgroup v2: launches rustkube-anchor -> rustkube-rt from the bin dir
# with a private CNI config, SIGKILLs rustkube-rt and proves the container
# process survived) against an isolated K3s (`--target kubeconfig`, `+k3s`
# gitVersion) can report `milestone_verdict: pass`. `--target local --runtime
# gate-owned` is a `local-gate-owned-smoke` run: `runtime_survival_verdict`
# shows the result, `milestone_verdict` is `not-qualifying-local-target`.
#
# Without --bin-dir, rustkube is built first with tools/lib/build-rk.sh
# (RK_BUILD_PROFILE, default gate -> target/gate/; release only for qualifying or
# measured runs; RK_RELEASE_BIN_DIR=<dir> skips the build as well).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
harness="${script_dir}/test_first_pod_on_k3s_node.py"

have_bin_dir=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir | --bin-dir=* | --self-test | -h | --help) have_bin_dir=1 ;;
    esac
done

if (( have_bin_dir )); then
    exec python3 "$harness" "$@"
fi

bin_dir="${RK_RELEASE_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [first-pod-on-k3s-node] building rustkube (tools/lib/build-rk.sh, default profile gate)" >&2
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
fi
exec python3 "$harness" --bin-dir "$bin_dir" "$@"
