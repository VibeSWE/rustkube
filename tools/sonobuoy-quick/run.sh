#!/usr/bin/env bash
# Phase-2 test-gate `test-sonobuoy-quick` (docs/build-graph/graph.yaml):
# "sonobuoy quick mode passes". Unmodified, SHA-256-pinned Sonobuoy
# (tools/sonobuoy-quick/versions.json) runs `sonobuoy run --mode quick
# --kubernetes-version v1.37.3 --wait` against a real RustKube cluster.
#
#   existing 1- or 2-node RustKube cluster:
#     tools/sonobuoy-quick/run.sh --kubeconfig <path> [--expect-nodes 2] --report-out <file>
#   release single-node server + stock CoreDNS booted here (root, Linux):
#     tools/sonobuoy-quick/run.sh --node-local --bin-dir <dir> --report-out <file>
#   the same on a remote node over SSH (passwordless sudo there):
#     tools/sonobuoy-quick/run.sh --ssh-host <host> [--ssh-config <file>] --bin-dir <dir>
#
# <dir> holds the release binaries rustkube, rustkube-server-single,
# rustkube-anchor, rustkube-rt and rustkube-launch. `--help` lists every flag;
# offline unit tests:
#   python3 -m unittest discover -s tools/sonobuoy-quick -p 'test_unit.py' -v
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 -B "$script_dir/test_sonobuoy_quick.py" "$@"
