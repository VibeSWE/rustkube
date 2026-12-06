#!/usr/bin/env bash
# Phase-2 test-gate `test-metrics-server-apiservice` (docs/build-graph/graph.yaml):
# "Stock metrics-server through APIService aggregation". Unmodified, digest-
# pinned kubernetes-sigs/metrics-server (tools/metrics-server-apiservice/
# versions.json) is deployed with an ownership-stamped APIService
# v1beta1.metrics.k8s.io; the gate proves Available=True, `kubectl top
# nodes` / `top pods -A` through the aggregated path (raw PodMetrics must carry
# the live metrics-server pod), front-proxy authn/authz with identity-scoped
# RBAC cross-checked against SubjectAccessReview, live availability tracking
# (scale to 0 -> Available=False + 503 on /nodes AND /pods, back to 1 -> 200)
# and an ownership-scoped, UID+resourceVersion-pinned teardown that restores
# exactly the taken-over fields of a native built-in metrics APIService.
# counts_for_gate requires the native yield/resume to be proven, the pinned
# image, and no SIGINT/SIGTERM cancellation (see gate_ineligible_reasons).
#
#   existing RustKube cluster:
#     tools/metrics-server-apiservice/run.sh --kubeconfig <path> [--report-out <file>]
#   baseline against another control plane (never counts for the gate):
#     tools/metrics-server-apiservice/run.sh --kubeconfig <path> --allow-control
#   shipped release single-node server booted here (root, Linux):
#     tools/metrics-server-apiservice/run.sh --node-local --bin-dir <dir> [--disable-builtin-metrics]
#
# `--help` lists every flag. Offline unit tests (also under -O / -OO):
#   python3 -m unittest discover -s tools/metrics-server-apiservice -p 'test_unit.py' -v
# Mutation check (every mutant must be killed):
#   python3 tools/metrics-server-apiservice/mutation_check.py
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 -B "$script_dir/test_metrics_server_apiservice.py" "$@"
