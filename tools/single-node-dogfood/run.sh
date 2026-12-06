#!/usr/bin/env bash
# Phase-1 exit node `single-node-dogfood`: "Test node runs RustKube single-node
# with real workloads". Thin wrapper; the runbook is `run.sh --help`.
#
# Usage (from a workstation; every host/path is a flag, never hardcoded):
#   tools/single-node-dogfood/run.sh deploy   --ssh-host <host> --bin-dir <release-dir> \
#       [--pin-file <SHA256SUMS>] [--node-ip <ip>] [--write-cni-config] [--enable-ip-forward]
#   tools/single-node-dogfood/run.sh verify   --ssh-host <host>
#   tools/single-node-dogfood/run.sh status   --ssh-host <host> [--max-idle-rss-mib 90]
#   tools/single-node-dogfood/run.sh teardown --ssh-host <host> [--purge-data]
# Directly on the node as root: replace `--ssh-host <host>` with `--node-local`.
# Offline unit suite: tools/single-node-dogfood/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/dogfood.py" "$@"
