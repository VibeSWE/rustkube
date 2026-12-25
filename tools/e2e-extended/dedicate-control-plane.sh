#!/usr/bin/env bash
# dedicate-control-plane.sh - gives the control-plane node the usual NoSchedule taint, so the specs that
# stop a node's kubelet only ever pick a worker. RustKube runs the control plane and that node's kubelet
# in one process, so stopping it there would also stop the API the spec needs.
# .github/workflows/e2e-extended.yml runs it on both sides of the disruptive tier.
#
# Usage: dedicate-control-plane.sh
# KUBECTL is the kubectl command prefix (default: kubectl). Exit 0 tainted, 2 usage, 4 failure.
set -euo pipefail
[ $# = 0 ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
read -r -a KUBECTL_CMD <<< "${KUBECTL:-kubectl}"
k() { "${KUBECTL_CMD[@]}" "$@" < /dev/null; }
# kind: <cluster>-control-plane; tools/two-node-cluster: rk2n-<run>-cp.
NODE=$(k get nodes -o name | grep -E -- '-(control-plane|cp)$') || { echo "dedicate-control-plane: no control-plane node"; exit 4; }
k taint --overwrite nodes "${NODE#node/}" node-role.kubernetes.io/control-plane=:NoSchedule || exit 4
