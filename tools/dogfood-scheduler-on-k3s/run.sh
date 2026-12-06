#!/usr/bin/env bash
# Build-graph test gate `dogfood-scheduler-on-k3s`: the shipped `rustkube scheduler`
# as a secondary scheduler (`schedulerName: rustkube`) plus a read-only shadow of
# `default-scheduler` (100% feasible shadow decisions, zero writes for default pods,
# RSS + wakeups recorded). See test_dogfood_scheduler.py for the exit criteria.
#
# Usage:
#   tools/dogfood-scheduler-on-k3s/run.sh --self-test
#       Offline checks only (no binaries, no cluster). Also run under
#       `python3 -O` / `python3 -B -OO`: RK_PYTHON_FLAGS="-B -OO" run.sh --self-test
#
#   tools/dogfood-scheduler-on-k3s/run.sh [--bin-dir <dir>]
#       Sandbox: the release `rustkube-server-single --fake-runtime --enable-agent-join`
#       with fixture Nodes in a private tempdir. Without --bin-dir (or
#       RK_RELEASE_BIN_DIR) the release binaries are built first.
#
#   tools/dogfood-scheduler-on-k3s/run.sh --bin-dir <dir> --kubeconfig <kc> --confirm-context <ctx> [--audit-log <file>]
#       An EXISTING test cluster (e.g. a test-VM K3s), pinned to <ctx>. Creates
#       only a fresh run-labelled namespace (rk-sched-dogfood-<id>) plus run-named
#       RBAC, and deletes only those (by UID + run label) unless --keep-rbac.
#       Without --audit-log the zero-writes criterion is UNVERIFIED (the run does
#       not count for the gate). Only with an explicit go-ahead for that cluster.
#
# Exit status: 0 pass, 1 fail, 2 usage, 130/143 interrupted (children and the
# private workdir are torn down first).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
read -r -a py_flags <<< "${RK_PYTHON_FLAGS:-}"

have_bin_dir=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir | --bin-dir=* | --self-test | -h | --help) have_bin_dir=1 ;;
    esac
done

if (( have_bin_dir )); then
    exec python3 "${py_flags[@]}" "${script_dir}/test_dogfood_scheduler.py" "$@"
fi

bin_dir="${RK_RELEASE_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [dogfood-scheduler-on-k3s] building release rustkube + rustkube-server-single" >&2
    (
        cd "$repo_root"
        cargo build --release --locked -p rustkube -p rustkube-server-single --bins
    )
    bin_dir="${CARGO_TARGET_DIR:-$repo_root/target}/release"
fi
exec python3 "${py_flags[@]}" "${script_dir}/test_dogfood_scheduler.py" --bin-dir "$bin_dir" "$@"
