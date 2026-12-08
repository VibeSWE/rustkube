#!/usr/bin/env bash
# Cutover-rehearsal rollback check (ops-cutover-rehearsal, policy 20): RPO 0 and
# RTO <= 15 min for a RustKube -> K3s rollback, proven from a client.
#
#   tools/rollback-rehearsal/run.sh seed   --kubeconfig <rustkube> --manifest <run.json> \
#       --storage-class <local-path class> --storage-class <SeaweedFS class>
#   tools/rollback-rehearsal/run.sh fence  --manifest <run.json>   # when the writer fence starts
#   ... operator runbook: fence, snapshot, export, K3s cluster-reset restore ...
#   tools/rollback-rehearsal/run.sh verify --kubeconfig <k3s> --manifest <run.json> [--report-out <f>]
#
# Disposable rehearsal clusters only. Offline unit tests:
#   tools/rollback-rehearsal/run.sh --self-test
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
if [[ ${1:-} == --self-test ]]; then
  exec python3 -B "$script_dir/test_unit.py" -v
fi
exec python3 -B "$script_dir/rollback_rehearsal.py" "$@"
