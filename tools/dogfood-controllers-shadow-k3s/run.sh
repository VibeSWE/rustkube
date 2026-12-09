#!/usr/bin/env bash
# Phase-1 gate `dogfood-controllers-shadow-k3s`: `rustkube controller-manager
# --shadow-read-only` (RustKube Deployment / ReplicaSet / EndpointSlice controllers in
# dry-run against a live cluster through a fail-closed read-only client) must report
# zero semantic diff against a converged cluster while sending zero mutating requests.
# See test_dogfood_controllers_shadow.py for the exit criteria.
#
# Usage (offline self-test, no binaries, no network):
#   tools/dogfood-controllers-shadow-k3s/run.sh --self-test
#
# Usage (hermetic live check against the SHIPPED loopback single-node server):
#   tools/dogfood-controllers-shadow-k3s/run.sh [--bin-dir <dir>] [--settle 5s] [--measure 8s]
#
# Usage (test-VM K3s; the operator applied rbac-readonly.yaml there and passes the
# read-only ServiceAccount kubeconfig; nothing is ever applied by the harness):
#   tools/dogfood-controllers-shadow-k3s/run.sh --target-kubeconfig <ro.kubeconfig> [--rustkube <bin>] [--duration 168h]
# (the run timeout scales with --settle + --duration; the report must prove the full window)
#
# Without --bin-dir / --rustkube, rustkube is built first with tools/lib/build-rk.sh
# (RK_BUILD_PROFILE, default gate -> target/gate/; release only for qualifying or
# measured runs). RK_RELEASE_BIN_DIR=<dir> skips the build as well.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
harness="${script_dir}/test_dogfood_controllers_shadow.py"

direct=0
target=0
have_rustkube=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir | --bin-dir=* | --self-test | -h | --help) direct=1 ;;
        --target-kubeconfig | --target-kubeconfig=*) target=1 ;;
        --rustkube | --rustkube=*) have_rustkube=1 ;;
    esac
done

if (( direct )) || (( target && have_rustkube )); then
    exec python3 "$harness" "$@"
fi

bin_dir="${RK_RELEASE_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [dogfood-controllers-shadow-k3s] building rustkube (tools/lib/build-rk.sh, default profile gate)" >&2
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
fi

if (( target )); then
    exec python3 "$harness" --rustkube "$bin_dir/rustkube" "$@"
fi
exec python3 "$harness" --bin-dir "$bin_dir" "$@"
