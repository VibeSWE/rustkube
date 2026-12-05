#!/usr/bin/env bash
# Phase-1 milestone gate `helm-chart-installs`:
# "Helm installs, upgrades, rolls back and uninstalls a multi-pod chart"
# (docs/build-graph/graph.yaml). Unmodified pinned Helm 3.x and 4.x drive the
# chart in `chart/` against the release single-node server.
#
# The gate (real containers, CNI, stock CoreDNS; needs root on a Linux node):
#   remote node over SSH:
#     tools/helm-chart-installs/run.sh --ssh-host <host> [--ssh-config <path>] --bin-dir <dir>
#   directly on the node, as root:
#     tools/helm-chart-installs/run.sh --node-local --bin-dir <dir> [--work-dir <dir>]
#
# Unprivileged pre-flight (`rustkube server --fake-runtime`: everything except
# real pod networking; reports PREFLIGHT-PASS, never PASS):
#     tools/helm-chart-installs/run.sh --fake-runtime --bin-dir target/release
#
# <dir> holds the release binaries rustkube, rustkube-server-single,
# rustkube-anchor, rustkube-rt and rustkube-launch:
#     cargo build --release --locked -p rustkube -p rustkube-server-single \
#         -p rustkube-anchor -p rustkube-rt --bins
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_helm_chart_installs.py" "$@"
