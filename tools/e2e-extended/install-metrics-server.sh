#!/usr/bin/env bash
# install-metrics-server.sh - installs metrics-server (sha256-pinned release manifest) on the upstream cluster.
# The [Feature:HPA] specs scale on metrics.k8s.io, which RustKube serves itself and kind does not serve at
# all: without this every one of them times out upstream, and the diff says nothing about RustKube.
#
# Usage: install-metrics-server.sh
# KUBECTL is the kubectl command prefix (default: kubectl). Exit 0 metrics served, 2 usage, 4 setup failure.
set -euo pipefail
[ $# = 0 ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
read -r -a KUBECTL_CMD <<< "${KUBECTL:-kubectl}"
URL=https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml
SHA256=2c8b89d78dadd8e0b73c8d00a684d5e5e067f622616ef0f6af9b0278638cf504
F=$(mktemp)
trap 'rm -f "$F"' EXIT
die() { echo "install-metrics-server: $*"; exit 4; }
k() { "${KUBECTL_CMD[@]}" "$@"; }
curl -fsSL --retry 8 --retry-all-errors --connect-timeout 20 -o "$F" "$URL" || die "download failed"
echo "$SHA256  $F" | sha256sum -c --quiet - || die "sha256 mismatch"
# kind's kubelets serve self-signed certificates.
sed -i 's/^\( *\)- --metric-resolution=15s$/&\n\1- --kubelet-insecure-tls/' "$F"
grep -q -e '- --kubelet-insecure-tls$' "$F" || die "the manifest has no --metric-resolution argument"
k apply -f - < "$F" || die "apply failed"
k rollout status -n kube-system deployment/metrics-server --timeout=300s < /dev/null || {
  k describe pods -n kube-system -l k8s-app=metrics-server < /dev/null || true
  k logs -n kube-system deployment/metrics-server --tail=50 < /dev/null || true
  die "metrics-server never became ready"
}
nodes=$(k get nodes -o name < /dev/null | wc -l)
for _ in $(seq 1 60); do
  got=$(k get --raw /apis/metrics.k8s.io/v1beta1/nodes < /dev/null 2>/dev/null | grep -o '"usage"' | wc -l) || true
  [ "$got" -ge "$nodes" ] && { echo "metrics-server ready: metrics for $got nodes"; exit 0; }
  sleep 2
done
die "metrics.k8s.io served metrics for $got of $nodes nodes"
