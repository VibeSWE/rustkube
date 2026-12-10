#!/usr/bin/env bash
# Phase-2 gate `test-kube-state-metrics`:
# "Stock kube-state-metrics - list/watch every resource" (docs/build-graph/graph.yaml).
#
# Runs the unmodified upstream kube-state-metrics release pinned in
# versions.json (image index digest -> platform manifest -> layer -> binary
# SHA-256, all verified; cached under $RK_KSM_CACHE_DIR or
# ${XDG_CACHE_HOME:-~/.cache}/rustkube/kube-state-metrics) with ALL default
# collectors against RustKube, and fails on a single reflector list/watch
# error or a missing / stale metric family.
#
# Usage (boot and own the shipped release server, rootless, loopback only):
#   tools/kube-state-metrics/run.sh --bin-dir target/release --fake-runtime \
#       [--storage durable|ephemeral] [--report-out ksm-report.json]
#
# Usage (an already running RustKube; refused unless /version is RustKube's):
#   tools/kube-state-metrics/run.sh --kubeconfig <path> [--report-out <path>]
#
# Other knobs: --ksm-bin <verified binary>, --offline, --cache-dir <dir>,
# --work-base <dir> (default $TMPDIR; holds the small private rk-ksm-* work
# dir), --keep-workdir, --startup-timeout/--sync-timeout/--converge-timeout.
#
# Release consumers MUST require exit code 0 together with a pass/prep-pass
# --report-out: a non-zero exit always wins (e.g. exit 2 with
# `retraction_failed` on stderr means a stale report may still be visible).
#
# Unit tests (no network, no server):
#   python3 -m unittest discover -s tools/kube-state-metrics -p 'test_unit.py' -v
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_kube_state_metrics.py" "$@"
