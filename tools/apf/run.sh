#!/usr/bin/env bash
# Release gate for graph node `rk-apf` (API Priority and Fairness on the shipped server).
#
# Builds (unless RK_SERVER_BIN is set) the shipped `rustkube` executable
# (tools/lib/build-rk.sh, gate profile by default) and runs `test_apf.py`
# against it with the real pinned kubectl v1.37.3 (slot 1.37 of
# tools/kubectl-skew-harness/versions.json), proving:
#   1. bootstrap FlowSchemas / PriorityLevelConfigurations are served
#      (flowcontrol.apiserver.k8s.io/v1) and admin edits are honoured upstream-style;
#   2. X-Kubernetes-PF-FlowSchema-UID / -PriorityLevel-UID equal the live stored UIDs;
#   3. leader-election traffic is never starved while catch-all and a custom
#      low-concurrency level are flooded (the custom level sheds with 429).
#
# Environment knobs:
#   RK_SERVER_BIN=<path>      use a pre-built rustkube-server-single
#   RK_BUILD_PROFILE=gate|release  Self-build profile (tools/lib/build-rk.sh; default gate ->
#                             target/gate/; release only for qualifying/measured runs)
#   APF_GATE_RUNS=<n>         consecutive full runs (default 1); every run must pass
#   SKEW_HARNESS_CACHE=<dir>  pinned kubectl cache (forwarded as --cache-dir)
#
# Usage:
#   tools/apf/run.sh [extra test_apf.py args...]
#   tools/apf/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

for a in "$@"; do
    if [[ "$a" == "--self-test" ]]; then
        exec python3 "$script_dir/test_apf.py" --self-test
    fi
done

server_bin="${RK_SERVER_BIN:-}"
if [[ -z "$server_bin" ]]; then
    echo "==> [rk-apf gate] building rustkube (tools/lib/build-rk.sh, default profile gate)" >&2
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    server_bin="$bin_dir/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: server binary not executable: $server_bin" >&2
    exit 1
fi

extra=()
if [[ -n "${SKEW_HARNESS_CACHE:-}" ]]; then
    extra+=(--cache-dir "$SKEW_HARNESS_CACHE")
fi

runs="${APF_GATE_RUNS:-1}"
if ! [[ "$runs" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: APF_GATE_RUNS must be a positive integer, got '$runs'" >&2
    exit 1
fi
for ((i = 1; i <= runs; i++)); do
    echo "==> [rk-apf gate] run $i/$runs ($server_bin)" >&2
    python3 "$script_dir/test_apf.py" --server-bin "$server_bin" "${extra[@]}" "$@"
done
echo "==> [rk-apf gate] PASS ($runs/$runs runs)" >&2
