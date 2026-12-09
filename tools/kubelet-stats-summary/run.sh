#!/usr/bin/env bash
# Build-graph node `rk-kubelet-stats-summary` (docs/build-graph/graph.yaml):
# the kubelet `:10250` `/stats/summary` endpoint (upstream `stats/v1alpha1`
# Summary, what the OpenTelemetry `kubeletstats` receiver reads), proven on the
# shipped `rustkube-server-single` binary with its real runtime (kubelet on the
# non-loopback node IP): discovery, kernel cross-checks of the reported numbers,
# and both authorization contracts -- DIRECT
# `https://<node-ip>:<kubelet port>/stats/summary` needs `nodes/stats` (401 /
# 403 / 200 with ServiceAccount tokens; SubjectAccessReview + `kubectl auth
# can-i get nodes/<node> --subresource=stats` agree), while the API server
# route `kubectl get --raw /api/v1/nodes/<node>/proxy/stats/summary` needs
# `nodes/proxy` (the API server then calls the kubelet as itself).
#
#   tools/kubelet-stats-summary/run.sh                 unit tests, then the release stage
#   RK_STATS_STAGES=unit tools/kubelet-stats-summary/run.sh   offline unit tests only
#
# Environment knobs:
#   RK_STATS_STAGES=unit,release   Stages (comma and/or space separated; default both;
#                                  an empty or unknown name is an error, exit 2)
#   RK_RELEASE_BIN_DIR=<dir>       Pre-built binaries (rustkube-server-single,
#                                  rustkube-anchor, rustkube-rt, rustkube-launch) instead of
#                                  building `rustkube` with tools/lib/build-rk.sh (`gate`
#                                  profile -> target/gate/ + historical-name symlinks;
#                                  Colab: RK_COLAB_PROFILE=gate)
#   RK_BUILD_PROFILE=gate|release  Self-build profile (default gate; release only for
#                                  qualifying/measured runs)
#   KUBECTL_SLOTS=1.36,1.37,1.38   Subset of pinned kubectl minors (default: all pinned)
#   BUSYBOX=<path>, CNI_BIN_DIR=<dir>  As for tools/kubectl-top/run.sh
#
# The release stage needs root and cgroup v2; elsewhere it exits 77 (NOT green).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

known="unit release"
raw="${RK_STATS_STAGES-unit,release}"
norm=$(printf '%s' "$raw" | tr '\t\n' '  ' | sed -E 's/ *, */,/g; s/^ +//; s/ +$//; s/ +/,/g')
if [[ -z "$norm" || "$norm" == ,* || "$norm" == *, || "$norm" == *,,* ]]; then
    echo "ERROR: RK_STATS_STAGES=${raw@Q} is empty or has an empty stage (known: ${known})" >&2
    exit 2
fi
IFS=',' read -r -a stages <<< "$norm"
for s in "${stages[@]}"; do
    if [[ " ${known} " != *" ${s} "* ]]; then
        echo "ERROR: unknown stage ${s@Q} in RK_STATS_STAGES=${raw@Q} (known: ${known})" >&2
        exit 2
    fi
done
want() { [[ ",${norm}," == *",$1,"* ]]; }

if want unit; then
    for opt in "" -O -OO; do
        echo "==> [rk-kubelet-stats-summary] unit tests (python3 ${opt:-default})"
        (cd "$script_dir" && python3 $opt -B -m unittest -q test_unit)
    done
fi

if want release; then
    bin_dir="${RK_RELEASE_BIN_DIR:-}"
    if [[ -z "$bin_dir" ]]; then
        echo "==> [rk-kubelet-stats-summary] building rustkube (server + runtime names) with tools/lib/build-rk.sh"
        bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    fi
    args=(--bin-dir "$bin_dir")
    if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
        args+=(--kubectl "$KUBECTL_SLOTS")
    fi
    exec python3 -B "$script_dir/test_kubelet_stats_summary.py" "${args[@]}"
fi
