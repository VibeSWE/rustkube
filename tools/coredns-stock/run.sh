#!/usr/bin/env bash
# Phase-1 S test-gate `test-coredns-stock`:
# "Stock CoreDNS runs and resolves Services" (docs/build-graph/graph.yaml).
#
# Usage (remote Linux node via SSH):
#   tools/coredns-stock/run.sh \
#       --ssh-host <host> [--ssh-config <path>] --bin-dir <dir> \
#       [--soak-seconds 30] [--churn-cycles 5]
#
# Usage (24h informer soak hook):
#   tools/coredns-stock/run.sh \
#       --ssh-host <host> --bin-dir <dir> --soak-seconds 86400
#
# Usage (directly on target Linux node as root):
#   tools/coredns-stock/run.sh --node-local --bin-dir <dir> --work-dir <dir>
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_coredns_stock.py" "$@"
