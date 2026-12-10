#!/usr/bin/env bash
# Release gate for build-graph node `rk-apiserver-aggregation` (shipped-server
# Definition of Done): builds the RELEASE `rustkube-server-single` binary and
# drives it with real upstream `kubectl v1.37.3` (pinned + sha256-verified via
# tools/kubectl-skew-harness): `apiregistration.k8s.io/v1` discovery, the
# `kube-system/extension-apiserver-authentication` ConfigMap, and a local HTTPS
# extension API server registered through Service + Endpoints + APIService
# (caBundle verification, Available=True/False, merged discovery, proxied
# `kubectl get --raw` with the front-proxy client certificate and
# X-Remote-User / X-Remote-Group, spoofed X-Remote-* stripped, extension OpenAPI
# merged and removed, insecureSkipTLSVerify never dialed). The extension is a
# MOCK: the JSON report says `"mock_only": true, "counts_for_gate": false`;
# upstream sample-apiserver and KEDA external-metrics stay separate live checks.
# See test_apiserver_aggregation.py.
#
# Needs: cargo (unless RK_AGG_SERVER_BIN is set), python3, openssl, and a
# non-loopback local IPv4 address (the aggregator never dials loopback).
# Unprivileged: the server runs with --fake-runtime --no-proxy.
#
# Environment knobs:
#   RK_AGG_SERVER_BIN=<path>   prebuilt release rustkube-server-single (skips cargo)
#   KUBECTL=<path>             kubectl to use (default: pinned v1.37.3)
#   SKEW_HARNESS_CACHE=<dir>   pinned binary cache directory
#
# Usage:
#   tools/apiserver-aggregation/run.sh [--keep]
#   tools/apiserver-aggregation/run.sh --self-test     (also with PYTHONOPTIMIZE=1 / 2)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
test_py="${script_dir}/test_apiserver_aggregation.py"

if [[ "${1:-}" == "--self-test" ]]; then
    exec python3 "$test_py" --self-test
fi

if [[ -n "${RK_AGG_SERVER_BIN:-}" ]]; then
    server_bin="${RK_AGG_SERVER_BIN}"
else
    echo "==> [apiserver-aggregation] building release rustkube-server-single" >&2
    (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single --bin rustkube-server-single)
    target_dir="${CARGO_TARGET_DIR:-${repo_root}/target}"
    server_bin="${target_dir}/release/rustkube-server-single"
fi

if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: rustkube-server-single binary not found or not executable: ${server_bin}" >&2
    exit 1
fi

kubectl_args=()
if [[ -n "${KUBECTL:-}" ]]; then
    kubectl_args+=(--kubectl "$KUBECTL")
fi

exec python3 "$test_py" --server-bin "$server_bin" "${kubectl_args[@]}" "$@"
