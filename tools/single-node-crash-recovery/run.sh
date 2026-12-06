#!/usr/bin/env bash
# Phase-1 M test-gate `test-single-node-crash-recovery` wrapper.
#
# Usage:
#   tools/single-node-crash-recovery/run.sh \
#       --ssh-host <host> --lima-instance <vm> --bin-dir <dir> \
#       [--kill-cycles 100] [--powercut-cycles 10]
#   tools/single-node-crash-recovery/run.sh --local-smoke --bin-dir <dir> --kill-cycles 3
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/harness.py" "$@"
