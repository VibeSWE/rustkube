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
#     tools/helm-chart-installs/run.sh --fake-runtime --bin-dir target/gate
#
# <dir> holds rustkube plus its role-name symlinks rustkube-server-single,
# rustkube-anchor, rustkube-rt and rustkube-launch; this builds it and prints it
# (gate profile -> target/gate/; RK_BUILD_PROFILE=release only for qualifying or
# measured runs):
#     tools/lib/build-rk.sh --default-profile gate
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_helm_chart_installs.py" "$@"
