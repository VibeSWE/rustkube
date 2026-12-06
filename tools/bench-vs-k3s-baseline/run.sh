#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate `test-bench-vs-k3s-baseline`
# ("Benchmark comparison against the recorded K3s baseline").
#
# Re-runs (or ingests) the Phase-0 harness (`tools/baseline-harness/measure.py`,
# schema_version 1) on RustKube and compares it against the recorded K3s baseline
# report, evaluating the graph.yaml exit criteria (3-node PSS <= 96 MiB, API p95
# write <= 50 ms, per-pod overhead < 1 MiB) plus per-metric regression thresholds.
#
# Usage:
#   # (b) compare an already-captured RustKube report (or per-node reports to merge)
#   tools/bench-vs-k3s-baseline/run.sh \
#       --baseline-report <k3s-3node.json> \
#       --rustkube-report <rustkube-3node.json> \
#       --server-version-json <kubectl-version.json> \
#       --report-out <comparison.json>
#
#   # (a) live: verify the shipped release binary + serving identity, capture, compare
#   tools/bench-vs-k3s-baseline/run.sh \
#       --baseline-report <k3s-3node.json> \
#       --bin-dir <dir containing rustkube-server-single> \
#       --kubeconfig <kubeconfig> \
#       --measure-arg=--metrics-url=<url> --measure-arg=--pod-count=<n> \
#       --duration 24h --interval 60s \
#       --report-out <comparison.json>
#
#   # offline self-test (unit + contract + mutation checks, normal / -O / -OO)
#   tools/bench-vs-k3s-baseline/run.sh --self-test
#
# Exit codes: 0 PASS, 1 FAIL, 2 usage error.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
python_bin="${PYTHON:-python3}"

if ! command -v "$python_bin" >/dev/null 2>&1; then
    echo "ERROR: ${python_bin} not found" >&2
    exit 2
fi

if [[ "${1:-}" == "--self-test" ]]; then
    shift
    for opt in "" "-O" "-OO"; do
        echo "==> [test-bench-vs-k3s-baseline] unit tests (python3 ${opt:-<no -O>})"
        # shellcheck disable=SC2086 # empty $opt must expand to nothing
        "$python_bin" $opt -m unittest discover -s "$script_dir" -p 'test_unit.py' "$@"
    done
    exit 0
fi

exec "$python_bin" "$script_dir/compare_baseline.py" "$@"
