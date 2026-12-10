#!/usr/bin/env bash
# Phase-3 test-gate `test-crash-powerloss` ("Power-loss and crash-kill
# qualification", docs/build-graph/graph.yaml) against the shipped release
# `rustkube-server-single` binary. Complements tools/single-node-crash-recovery
# (VM power-cut + pod re-adoption) with crash-point injection into the WAL.
#
# Usage (on the test node, work dir on a durable non-tmpfs filesystem):
#   tools/crash-powerloss/run.sh --bin-dir <dir-with-rustkube-server-single> \
#       --work-dir <durable-dir> [--kill-cycles 1000] \
#       [--scenarios kill,watch,torn-tail,midfile] [--report-out report.json]
#
# The server always runs with --wal-fdatasync; --allow-volatile-wal and
# --ephemeral are refused (exit 2). Exit: 0 pass, 1 fail, 2 refused.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_crash_powerloss.py" "$@"
