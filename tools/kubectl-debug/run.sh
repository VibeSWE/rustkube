#!/usr/bin/env bash
# Phase-3 S test-gate `test-kubectl-debug`: "kubectl debug (ephemeral
# container, copy-to, node)" (docs/build-graph/graph.yaml). Real pinned
# kubectl (v1.36 / v1.37.3 / v1.38 slots of
# tools/kubectl-skew-harness/versions.json) against the shipped release
# `rustkube-server-single server --single-node`.
#
# Unprivileged API-level run (`--fake-runtime`, the default; reports API-PASS):
#   tools/kubectl-debug/run.sh [--bin-dir target/release] [--kubectl 1.37]
#
# Full gate on a real Linux node, as root (real containers, PID-namespace
# visibility, `kubectl debug -it --target` PTY attach with a nonce echo; the
# only mode that reports PASS, and only with all three kubectl slots — a
# subset such as `--kubectl 1.37` reports PARTIAL-PASS, counts_for_gate=false):
#   tools/kubectl-debug/run.sh --node-local --bin-dir <dir>
#
# <dir> holds rustkube plus its role-name symlinks (node-local also uses the
# runtime ones); this builds it and prints it (gate profile -> target/gate/;
# RK_BUILD_PROFILE=release only for qualifying or measured runs):
#   tools/lib/build-rk.sh --default-profile gate
#
# Every verdict is an explicit check (no Python `assert`), so it also runs
# under `-O` / `-OO`. A teardown problem (server exit status, cgroup,
# surviving mount, run dir left behind) fails the run; SIGTERM / SIGINT run
# the same verified teardown. Unit tests:
#   python3 -m unittest tools/kubectl-debug/test_unit.py
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_kubectl_debug.py" "$@"
