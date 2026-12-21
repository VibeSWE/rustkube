#!/usr/bin/env bash
# run-rustkube.sh - the RustKube side of .github/workflows/e2e-node.yml: one plan.py shard of the
# upstream node e2e suite (e2e_node.test v1.37.3, [NodeConformance]) against a single-node
# `rustkube server` started exactly as README's quick start does (`sudo rustkube server`, distro CNI
# plugins), with the suite in "already running node" mode (--start-services=false).
#
# Usage: sudo run-rustkube.sh --rustkube <bin> --focus-file <shard.focus> --out <dir> [--procs N] [--systemd]
# Needs root on a fresh host (GitHub-hosted ubuntu runner): no other Kubernetes, no /var/lib/rustkube,
# containernetworking-plugins installed, swap off (the upstream side needs it off; both sides match).
# The suite talks to the API server with --host + --bearer-token only (node e2e mode ignores
# kubeconfigs): a ServiceAccount token bound to cluster-admin. It reads the kubelet's configuration
# through /api/v1/nodes/<node>/proxy/configz before any spec runs.
# Writes <out>/junit_01.xml, ginkgo.log, server.log, cluster.txt. Exit 0 once ginkgo ran (results in
# the JUnit), 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/e2e-node/common.sh
. "$HERE/common.sh"
RK=""; FOCUS_FILE=""; OUT=""; PROCS=4; USE_SYSTEMD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rustkube) RK=$2; shift 2 ;;
    --focus-file) FOCUS_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --procs) PROCS=$2; shift 2 ;;
    --systemd) USE_SYSTEMD=1; shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -x "$RK" ] && [ -s "$FOCUS_FILE" ] && [ -n "$OUT" ] || { echo "need --rustkube <bin> --focus-file <file> --out <dir>"; exit 2; }
[[ "$PROCS" =~ ^[1-9][0-9]?$ ]] || { echo "bad --procs"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
[ ! -e /var/lib/rustkube ] || { echo "/var/lib/rustkube exists: run on a fresh host"; exit 4; }
read_focus "$FOCUS_FILE"
W=${RUNNER_TEMP:-/tmp}/rk-node-e2e
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
fetch_suite "$W"

say "starting rustkube server"
MANIFEST_DIR="$W/manifests"
rm -rf "$MANIFEST_DIR"
mkdir -p "$MANIFEST_DIR"
# The suite's helpers reach the kubelet as nodes/<node>:10250/proxy/... (framework.KubeletPort, upstream's
# fixed port), probe loopback http://127.0.0.1:10248/healthz (device plugin specs), and scrape loopback
# http://localhost:10255/metrics/cadvisor (ContainerMetrics); pass all three explicitly.
# Use upstream's /var/log/pods (with sibling /var/log/containers legacy symlinks) so ContainerLogPath
# [NodeConformance] specs find both CRI logs and legacy container log symlinks at their standard paths.
# Enable --pod-manifest-path so MirrorPod and MirrorPodWithGracePeriod [NodeConformance] specs read
# staticPodPath from /configz and exercise local static pods.
# Expose RustKube's kubelet pod-resources socket at upstream's default path
# (/var/lib/kubelet/pod-resources/kubelet.sock) so e2e_node PodResourcesAPI specs
# dial the live UDS gRPC server directly.
mkdir -p /var/lib/kubelet /var/lib/rustkube/kubelet/pod-resources
if [ ! -e /var/lib/kubelet/pod-resources ]; then
  ln -s /var/lib/rustkube/kubelet/pod-resources /var/lib/kubelet/pod-resources
fi

SERVER_ARGS=(server --kubelet-port 10250 --healthz-port 10248 --read-only-port 10255 --log-root /var/log/pods --pod-manifest-path "$MANIFEST_DIR")
SRV=""
if [ "$USE_SYSTEMD" = 1 ]; then
  # Persistent runtime unit (not transient systemd-run, which unloads on `systemctl stop`
  # and breaks `systemctl start` during e2e_node's `MirrorPod when kubelet restarts` test).
  # Unit name matches upstream findKubeletServiceName regex `(kubelet-\w+)`.
  UNIT_FILE=/run/systemd/system/kubelet-rustkube.service
  systemctl stop kubelet-rustkube 2>/dev/null || true
  systemctl reset-failed kubelet-rustkube 2>/dev/null || true
  {
    echo "[Unit]"
    echo "Description=RustKube node e2e server"
    echo "[Service]"
    echo "Type=simple"
    echo "Delegate=yes"
    echo "KillMode=process"
    echo "StandardOutput=append:$OUT/server.stdout"
    echo "StandardError=append:$OUT/server.log"
    printf 'ExecStart="%s"' "$RK"
    for arg in "${SERVER_ARGS[@]}"; do
      printf ' "%s"' "$arg"
    done
    printf '\n'
  } > "$UNIT_FILE"
  systemctl daemon-reload
  systemctl start kubelet-rustkube
  cleanup() {
    systemctl stop kubelet-rustkube 2>/dev/null || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload 2>/dev/null || true
  }
else
  "$RK" "${SERVER_ARGS[@]}" > "$OUT/server.stdout" 2> "$OUT/server.log" &
  SRV=$!
  cleanup() {
    kill -TERM "$SRV" 2>/dev/null || true
    wait "$SRV" 2>/dev/null || true
  }
fi
trap cleanup EXIT
KC=""
for _ in $(seq 1 600); do
  KC=$(sed -n 's/^next: export KUBECONFIG=\([^ ]*\) && kubectl get nodes$/\1/p' "$OUT/server.stdout" 2>/dev/null | head -1)
  [ -z "$KC" ] || break
  if [ "$USE_SYSTEMD" = 1 ]; then
    systemctl is-active --quiet kubelet-rustkube || { tail -50 "$OUT/server.log"; echo "kubelet-rustkube exited before ready"; exit 4; }
  else
    kill -0 "$SRV" 2>/dev/null || { tail -50 "$OUT/server.log"; echo "server exited before ready"; exit 4; }
  fi
  sleep 0.5
done
[ -n "$KC" ] || { tail -50 "$OUT/server.log"; echo "server never printed its next: line"; exit 4; }
k() { "$KUBECTL" --kubeconfig "$KC" "$@"; }
k wait --for=condition=Ready nodes --all --timeout=300s >/dev/null \
  || { k get nodes -o yaml > "$OUT/cluster.txt" 2>&1; echo "node never Ready"; exit 4; }
NODE=$(k get nodes -o jsonpath='{.items[0].metadata.name}')
HOST=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')

# The suite's API identity: a cluster-admin ServiceAccount token (bound SA JWT).
k -n kube-system create serviceaccount node-e2e >/dev/null
k create clusterrolebinding node-e2e --clusterrole=cluster-admin --serviceaccount=kube-system:node-e2e >/dev/null
TOKEN=$(k -n kube-system create token node-e2e --duration=6h)
# What the suite's SynchronizedBeforeSuite needs before any spec: /configz through the node proxy.
curl -fsSk -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/nodes/$NODE/proxy/configz" > "$OUT/configz.json" \
  || say "warning: /api/v1/nodes/$NODE/proxy/configz failed (every spec will fail at suite setup)"
CLUSTER_DOMAIN=""
if [ -s "$OUT/configz.json" ]; then
  CLUSTER_DOMAIN=$(python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print((d.get("kubeletconfig") or {}).get("clusterDomain") or "")' "$OUT/configz.json" 2>/dev/null || true)
fi
EXTRA_SUITE_FLAGS=()
if [ -n "$CLUSTER_DOMAIN" ]; then
  EXTRA_SUITE_FLAGS+=(--dns-domain="$CLUSTER_DOMAIN")
fi
{ "$RK" --version 2>&1 || true; echo; k version; echo; k get nodes -o wide; echo; k get pods -A -o wide; } > "$OUT/cluster.txt" 2>&1
say "node $NODE Ready at $HOST; running ginkgo (procs=$PROCS, timeout ${NODE_E2E_TIMEOUT_MIN}m)"

rc=0
run_suite "$OUT" "$PROCS" --start-services=false --host="$HOST" --bearer-token="$TOKEN" --node-name="$NODE" ${EXTRA_SUITE_FLAGS[@]+"${EXTRA_SUITE_FLAGS[@]}"} || rc=$?
k get events -A --sort-by=.lastTimestamp 2>/dev/null | tail -n 300 > "$OUT/events-tail.txt" || true
k get pods -A -o wide > "$OUT/pods-after.txt" 2>&1 || true
[ -s "$OUT/junit_01.xml" ] || { echo "no junit_01.xml (ginkgo exit $rc)"; exit 4; }
exit 0
