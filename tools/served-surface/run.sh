#!/usr/bin/env bash
# Gate `served-surface` (definition of done, rule 1: "shipped is done"):
# every API resource owned by a `done` build-graph node is served by the
# RELEASE `rustkube-server-single` binary exactly as a stock kube-apiserver
# v1.37.3 serves it, nothing owned by an unfinished node is served, and the
# newly served groups work with the real pinned kubectl v1.37 (see
# test_served_surface.py for the checks and the JSON report).
#
# The comparison data is `surface.json`: the upstream side was recorded once
# from a stock control plane (`record_upstream.py`); no upstream binary is
# needed here.
#
# Environment knobs:
#   RK_SERVER_BIN=<path>        Use a pre-built binary (skips cargo)
#   RK_BUILD_PROFILE=gate|release  Self-build profile (tools/lib/build-rk.sh; default gate ->
#                             target/gate/; release only for qualifying/measured runs)
#   SKEW_HARNESS_CACHE=<dir>    Pinned kubectl cache directory
#
# Usage:
#   tools/served-surface/run.sh [--report <file.json>] [--served-out <file.json>] [--work-dir <dir>] [--kubectl <path>]
#
# `--served-out` writes the served discovery snapshot; `cargo xtask
# regen-surface --served <file.json>` then drops every served key from
# `missing` (prune-only).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

server_bin="${RK_SERVER_BIN:-}"
if [[ -z "$server_bin" ]]; then
    echo "==> [served-surface] building rustkube (tools/lib/build-rk.sh, default profile gate)"
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    server_bin="$bin_dir/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: server binary not found or not executable: ${server_bin}" >&2
    exit 1
fi

exec env -u PYTHONOPTIMIZE python3 "$script_dir/test_served_surface.py" --server-bin "$server_bin" "$@"
