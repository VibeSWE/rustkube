#!/usr/bin/env bash
# run-upstream.sh - the upstream baseline of .github/workflows/e2e-node.yml: one plan.py shard of the
# node e2e suite (e2e_node.test v1.38.0, [NodeConformance]) on the same runner type, with the suite
# starting its own services the way upstream's local node e2e does (--start-services: in-process
# etcd + kube-apiserver + namespace controller, the upstream v1.38.0 kubelet under systemd-run) on a
# pinned containerd 2.x + runc + CNI bridge. Same ginkgo/e2e_node.test flags as run-rustkube.sh
# (common.sh run_suite).
#
# Usage: sudo run-upstream.sh --focus-file <shard.focus> --out <dir> [--procs N] [--feature-gates <K=V,...>]
# Needs root on a fresh host (GitHub-hosted ubuntu runner), which it uses up (common.sh claim_host),
# with Docker/containerd stopped and swap off. Pinned, sha256-verified downloads only. Writes <out>/junit_01.xml, ginkgo.log, kubelet.log
# (the suite's), containerd.log, versions.txt, host.txt. Exit 0 once ginkgo ran, 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/e2e-node/common.sh
. "$HERE/common.sh"
KUBELET_SHA256=5d0162dbabbb0bb933e77032e488ed1f96b7276f9d52d5e1d0d6034d31ab5c44
CONTAINERD_VER=2.3.8
CONTAINERD_SHA256=71ff9e76ddf3091f3e8a19dac67a13ebdaa2c3c6d1202b582d30321208fe6597
RUNC_VER=v1.4.4
RUNC_SHA256=378e4c545dee19f310bf470fae5b4d1362d740f3f10a5eb6f788ca392c4592de
CNI_PLUGINS_VER=v1.9.0
CNI_PLUGINS_SHA256=58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28
# Pod range of the bridge (no [NodeConformance] spec compares pod IPs with the Node's podCIDR).
POD_SUBNET=10.244.0.0/24
FOCUS_FILE=""; OUT=""; PROCS=4; SUITE_FLAGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --focus-file) FOCUS_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --procs) PROCS=$2; shift 2 ;;
    --feature-gates) SUITE_FLAGS+=(--feature-gates="$2"); shift 2 ;;
    --sriovdp-configmap-file) SUITE_FLAGS+=(--sriovdp-configmap-file="$(realpath "$2")"); shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -s "$FOCUS_FILE" ] && [ -n "$OUT" ] || { echo "need --focus-file <file> --out <dir>"; exit 2; }
[[ "$PROCS" =~ ^[1-9][0-9]?$ ]] || { echo "bad --procs"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
read_focus "$FOCUS_FILE"
claim_host upstream "$OUT"
ensure_nfs_client
W=${RUNNER_TEMP:-/tmp}/rk-node-e2e-up
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
fetch_suite "$W"
fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubelet" "$KUBELET_SHA256" "$W/dl/kubelet"
fetch "https://github.com/containerd/containerd/releases/download/v$CONTAINERD_VER/containerd-$CONTAINERD_VER-linux-amd64.tar.gz" \
  "$CONTAINERD_SHA256" "$W/dl/containerd.tgz"
fetch "https://github.com/opencontainers/runc/releases/download/$RUNC_VER/runc.amd64" "$RUNC_SHA256" "$W/dl/runc"
fetch "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VER/cni-plugins-linux-amd64-$CNI_PLUGINS_VER.tgz" \
  "$CNI_PLUGINS_SHA256" "$W/dl/cni.tgz"
# The suite finds the kubelet next to e2e_node.test.
install -m 0755 "$W/dl/kubelet" "$T/kubelet"

say "installing containerd $CONTAINERD_VER, runc $RUNC_VER, CNI plugins $CNI_PLUGINS_VER"
mkdir -p /opt/containerd /opt/cni/bin /etc/cni/net.d /etc/containerd
tar -xzf "$W/dl/containerd.tgz" -C /opt/containerd
install -m 0755 "$W/dl/runc" /usr/local/sbin/runc
tar -xzf "$W/dl/cni.tgz" -C /opt/cni/bin
cat > /etc/cni/net.d/10-node-e2e.conflist <<EOF
{
  "cniVersion": "1.0.0",
  "name": "node-e2e",
  "plugins": [
    {"type": "bridge", "bridge": "cni0", "isGateway": true, "ipMasq": true, "hairpinMode": true,
     "ipam": {"type": "host-local", "ranges": [[{"subnet": "$POD_SUBNET"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
    {"type": "portmap", "capabilities": {"portMappings": true}},
    {"type": "loopback"}
  ]
}
EOF
/opt/containerd/bin/containerd config default > /etc/containerd/config.toml
systemctl stop rk-node-e2e-containerd 2>/dev/null || true
# The runtime-outage case stops this unit and starts it again. systemd forgets a stopped transient unit
# unless a process is left in its cgroup: KillMode=process leaves the shims of the case's pod, which
# cannot end while containerd is down.
systemd-run --unit=rk-node-e2e-containerd -p Delegate=yes -p KillMode=process \
  -p "Environment=PATH=/opt/containerd/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -p "StandardError=file:$OUT/containerd.log" /opt/containerd/bin/containerd --config /etc/containerd/config.toml
for _ in $(seq 1 120); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.5; done
[ -S /run/containerd/containerd.sock ] || { tail -40 "$OUT/containerd.log"; echo "containerd did not start"; exit 4; }
if needs_sriovdp_image; then
  /opt/containerd/bin/ctr -n k8s.io images pull "$SRIOVDP_IMAGE" >/dev/null || { echo "cannot pull $SRIOVDP_IMAGE"; exit 4; }
fi
{ "$T/kubelet" --version; /opt/containerd/bin/containerd --version; /usr/local/sbin/runc --version; uname -a; } > "$OUT/versions.txt" 2>&1
say "$(head -2 "$OUT/versions.txt" | tr '\n' ' '); running ginkgo (procs=$PROCS, timeout ${NODE_E2E_TIMEOUT_MIN}m)"

rc=0
# Without --runtime-cgroups the kubelet reports no `runtime` system container (Summary API spec).
run_suite "$OUT" "$PROCS" --start-services=true \
  --kubelet-flags="--runtime-cgroups=/system.slice/rk-node-e2e-containerd.service" \
  --container-runtime-endpoint=unix:///run/containerd/containerd.sock ${SUITE_FLAGS[@]+"${SUITE_FLAGS[@]}"} || rc=$?
systemctl stop rk-node-e2e-containerd 2>/dev/null || true
[ -s "$OUT/junit_01.xml" ] || { echo "no junit_01.xml (ginkgo exit $rc)"; exit 4; }
exit 0
