#!/usr/bin/env bash
# Phase-3 test gate `test-upgrade-rollback-format` (docs/build-graph/graph.yaml):
# RustKube N -> N+1 upgrade and rollback on one data-dir with on-disk format
# compatibility, through the shipped release `rustkube-server-single`.
#
#   tools/upgrade-rollback-format/run.sh --bin-dir-n <dir> [--bin-dir-n1 <dir>]
#
# <dir> holds a release `rustkube-server-single`:
#     cargo build --release --locked -p rustkube-server-single --bins
# `--bin-dir-n1` defaults to `--bin-dir-n` (self-upgrade compatibility). Runs
# unprivileged (`--fake-runtime --no-proxy`); prints PASS and exits 0 on success.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 -B "$script_dir/test_upgrade_rollback.py" "$@"
