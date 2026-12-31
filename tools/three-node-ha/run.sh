#!/usr/bin/env bash
# Release gate `three-node-ha`: three release `rustkube-server-single server
# --ha-cluster --disable-agent` voters plus a `rustkube agent --fake-runtime`
# worker joined through a follower, under continuous HTTPS API + pinned
# `kubectl v1.37.4` read/write load:
#   * rolling SIGTERM restart (or upgrade: --upgrade-bin-dir) of every voter,
#     followers first and the leader last, with zero failed client operations,
#     a graceful leader hand-off < 5 s and `/readyz`-gated rejoin;
#   * leader SIGKILL failover < 5 s with client recovery < 5 s;
#   * no split brain, every acknowledged write intact on every voter,
#     discovery + kubectl + agent Node Ready on every voter, single Lease holders.
# See the docstring of test_three_node_ha.py for every exit criterion.
#
# Usage:
#   tools/three-node-ha/run.sh [--bin-dir <dir>] [--upgrade-bin-dir <dir>]
#                              [--report-out <json>] [--no-download] [--self-test]
#   tools/three-node-ha/run.sh --leader-kills <N> [--bin-dir <dir>] [--report-out <json>]
#     (failover-latency gate: N >= 20 leader SIGKILLs, p99 failover < 5 s)
# Both modes accept --voter-disks /mnt/1 /mnt/2 /mnt/3. Mount three durable
# filesystems before starting. Each voter reuses its own private directory
# across restarts within the run. For QEMU give each drive its own IOThread
# and honor flushes. Separate guest disks can still share a physical device.
#
# Without --bin-dir (or RK_THREE_NODE_HA_BIN_DIR) builds the release
# `rustkube-server-single` and `rustkube` binaries unless --self-test is given.
# Checks never use `assert`, so `PYTHONOPTIMIZE=1 tools/three-node-ha/run.sh`
# is equivalent.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

have_bin_dir=0
is_self_test=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
        --self-test) is_self_test=1 ;;
    esac
done

if [[ $is_self_test -eq 0 && $have_bin_dir -eq 0 && -z "${RK_THREE_NODE_HA_BIN_DIR:-}" ]]; then
    echo "==> [three-node-ha] cargo build --release --locked -p rustkube-server-single -p rustkube --bins" >&2
    (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single -p rustkube --bins)
    export RK_THREE_NODE_HA_BIN_DIR="${CARGO_TARGET_DIR:-$repo_root/target}/release"
fi

exec python3 "$script_dir/test_three_node_ha.py" "$@"
