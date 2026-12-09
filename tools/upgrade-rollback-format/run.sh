#!/usr/bin/env bash
# Phase-3 test gate `test-upgrade-rollback-format` (docs/build-graph/graph.yaml):
# RustKube N -> N+1 upgrade and rollback on one data-dir with on-disk format
# compatibility, through the shipped release `rustkube-server-single`.
#
#   tools/upgrade-rollback-format/run.sh --bin-dir-n <dir> [--bin-dir-n1 <dir>]
#
# <dir> holds `rustkube` and its `rustkube-server-single` symlink; this prints it:
#     tools/lib/build-rk.sh --default-profile gate   (RK_BUILD_PROFILE=release only
#     for qualifying/measured runs)
# `--bin-dir-n1` defaults to `--bin-dir-n` (self-upgrade compatibility). Runs
# unprivileged (`--fake-runtime --no-proxy`); prints PASS and exits 0 on success.
set -euo pipefail

# The 3-voter mixed-version quorum proof (old + new voters, a > 1 MiB write forcing a
# WAL v3 segment, leader loss, downgrade, client verification) runs separately; pass its
# report to the single-node run with `--mixed-quorum-report` for gate credit:
#   tools/upgrade-rollback-format/run.sh --mixed-quorum --bin-dir-n <N> --bin-dir-n1 <N+1> --report-out mq.json
script_dir=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" = "--mixed-quorum" ]; then
    shift
    exec python3 -B "$script_dir/test_mixed_quorum.py" "$@"
fi
exec python3 -B "$script_dir/test_upgrade_rollback.py" "$@"
