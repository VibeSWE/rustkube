#!/usr/bin/env bash
# Release gate for build-graph node `rk-apiserver-node-proxy`: the shipped
# release `rustkube-server-single --fake-runtime` serving pods/{log,exec,
# attach,portforward,proxy}, nodes/proxy and services/proxy to the real
# pinned kubectl v1.37.3 (WebSocket and SPDY/3.1), kubelet TLS verified
# against the cluster CA, RBAC on the exact subresource verb before any
# upgrade. See test_apiserver_node_proxy.py for the full check list.
#
# Environment knobs:
#   RK_SERVER_BIN=<path>      Use a pre-built release rustkube-server-single
#                             (default: `cargo build --locked --release`)
#   SKEW_HARNESS_CACHE=<dir>  Pinned kubectl cache (tools/kubectl-skew-harness)
#
# The suite never relies on Python `assert`; it is also run with
# `PYTHONOPTIMIZE=1` / `2`. Offline unit tests: `test_apiserver_node_proxy.py --self-test`.
# The default temp work dir is removed on exit; pass `--work-dir` to keep it.
#
# Usage:
#   tools/apiserver-node-proxy/run.sh [--node-ip <ip>] [--work-dir <dir>]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

server_bin="${RK_SERVER_BIN:-}"
if [[ -z "$server_bin" ]]; then
    echo "==> [apiserver-node-proxy] cargo build --locked --release -p rustkube-server-single" >&2
    (cd "$repo_root" && cargo build --locked --release -p rustkube-server-single)
    server_bin="$repo_root/target/release/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: server binary not found or not executable: $server_bin" >&2
    exit 1
fi

exec python3 "$script_dir/test_apiserver_node_proxy.py" --server-bin "$server_bin" "$@"
