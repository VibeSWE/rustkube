#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate `test-bench-vs-k3s-baseline`
# ("Benchmark comparison against the recorded K3s baseline").
#
# Re-runs (or ingests) the Phase-0 harness (`tools/baseline-harness/measure.py`,
# schema_version 1) on RustKube and compares it against the recorded K3s baseline
# report, evaluating the graph.yaml exit criteria (3-node PSS <= 384 MiB, API p95
# write <= 50 ms, per-pod overhead < 1 MiB) plus per-metric regression thresholds.
#
# Usage:
#   # (b) compare the 3 per-node RustKube captures (each validated, then merged;
#   #     pre-merged merged_cluster reports are rejected because merging hides gaps)
#   tools/bench-vs-k3s-baseline/run.sh \
#       --baseline-report <k3s-3node.json> \
#       --rustkube-node-report <node-a.json> \
#       --rustkube-node-report <node-b.json> \
#       --rustkube-node-report <node-c.json> \
#       --server-version-json <kubectl-version.json> \
#       --report-out <comparison.json>
#
#   # Baseline inputs: --baseline-report <merged.json> and/or the K3s per-node captures
#   # (--baseline-node-report <k3s-node-X.json>, repeatable). The archived Phase-0 merge
#   # predates per-node pod-count provenance + latency coverage, so it only qualifies
#   # when its per-node captures are supplied too (re-merged and field-for-field
#   # corroborated). The write-latency SLO also needs an observed, positive write rate
#   # on both sides within --throughput-tolerance-pct (default 10) of each other.
#   # Archived captures without a recorded pod_count_node_name qualify only with a local
#   # shim_process_count pod count (a kubelet gauge could have been a peer's).
#
#   # (a) live: verify the shipped release binary + serving identity, capture THIS
#   #     node (single-node capture), merge with the 2 peer nodes' captures, compare.
#   #     --measure-arg accepts only allowlisted --flag=VALUE tuning tokens; gate inputs
#   #     (--pod-count, --node-name) are harness-owned: the pod count is always measured
#   #     on the captured host itself.
#   tools/bench-vs-k3s-baseline/run.sh \
#       --baseline-report <k3s-3node.json> \
#       --bin-dir <dir containing rustkube-server-single> \
#       --kubeconfig <kubeconfig> \
#       --rustkube-node-report <peer-b.json> --rustkube-node-report <peer-c.json> \
#       --measure-arg=--metrics-url=<url> --measure-arg=--no-kubectl \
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
        echo "==> [test-bench-vs-k3s-baseline] F-087 venue driver tests (python3 ${opt:-<no -O>})"
        # shellcheck disable=SC2086
        "$python_bin" $opt -m unittest discover -s "$script_dir/venue" -p 'test_venue.py' "$@"
    done
    exit 0
fi

exec "$python_bin" "$script_dir/compare_baseline.py" "$@"
