#!/usr/bin/env bash
# Phase-2 test-gate `test-ha-chaos` (docs/build-graph/graph.yaml): three real
# release `rustkube-server-single server --ha-voter` processes on localhost under
# leader SIGKILL, 2 s SIGSTOP / WAL stalls and a leader-isolating partition.
#
# Usage:
#   tools/ha-chaos/run.sh [--bin-dir <dir>] [--report-out <json>] [--scenarios a,b]
#
# Without --bin-dir (or RK_HA_CHAOS_BIN_DIR) the release binary is built first:
#   cargo build --release --locked -p rustkube-server-single --bin rustkube-server-single
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

have_bin_dir=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
    esac
done

if [[ $have_bin_dir -eq 0 && -z "${RK_HA_CHAOS_BIN_DIR:-}" ]]; then
    (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single --bin rustkube-server-single)
    target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
    export RK_HA_CHAOS_BIN_DIR="$target_dir/release"
fi

exec python3 "$script_dir/test_ha_chaos.py" "$@"
