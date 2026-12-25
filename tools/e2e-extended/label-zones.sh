#!/usr/bin/env bash
# label-zones.sh - labels a six-node (or larger) cluster as one region with three zones, at least two
# nodes in each, as a cloud provider would. The zone-gated upstream specs ([sig-network] Traffic
# Distribution, Topology Hints; [sig-scheduling] Multi-AZ Clusters) skip on a cluster without zones.
# .github/workflows/e2e-extended.yml runs it on both sides of the zones tier.
#
# Usage: label-zones.sh
# KUBECTL is the kubectl command prefix (default: kubectl). Exit 0 labelled, 2 usage, 4 failure.
set -euo pipefail
[ $# = 0 ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
read -r -a KUBECTL_CMD <<< "${KUBECTL:-kubectl}"
k() { "${KUBECTL_CMD[@]}" "$@" < /dev/null; }
mapfile -t NODES < <(k get nodes -o name | sort)
[ ${#NODES[@]} -ge 6 ] || { echo "label-zones: ${#NODES[@]} nodes, need at least 6"; exit 4; }
ZONES=(zone-a zone-b zone-c)
for i in "${!NODES[@]}"; do
  k label --overwrite "${NODES[$i]}" topology.kubernetes.io/region=region-1 \
    "topology.kubernetes.io/zone=${ZONES[$((i % 3))]}" || exit 4
done
k get nodes -L topology.kubernetes.io/zone
