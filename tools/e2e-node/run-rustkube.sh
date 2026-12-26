#!/usr/bin/env bash
# run-rustkube.sh - the RustKube side of .github/workflows/e2e-node.yml: one plan.py shard of the
# upstream node e2e suite (e2e_node.test v1.38.0, [NodeConformance]) against a single-node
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
if [ "$USE_SYSTEMD" = 1 ]; then
  [ ! -e /var/lib/rustkube-agent ] || { echo "/var/lib/rustkube-agent exists: run on a fresh host"; exit 4; }
fi
read_focus "$FOCUS_FILE"
ensure_nfs_client
W=${RUNNER_TEMP:-/tmp}/rk-node-e2e
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
fetch_suite "$W"

say "starting rustkube server"
MANIFEST_DIR="$W/manifests"
rm -rf "$MANIFEST_DIR"
mkdir -p "$MANIFEST_DIR"
# The suite's helpers reach the kubelet as nodes/<node>:10250/proxy/... (framework.KubeletPort, upstream's
# fixed port), probe loopback http://127.0.0.1:10248/healthz (device plugin & kubelet-restart specs),
# and scrape loopback http://localhost:10255/metrics{,/cadvisor,/resource} (ContainerMetrics &
# PodResourcesAPI); pass all three explicitly.
# Use upstream's /var/log/pods (with sibling /var/log/containers legacy symlinks) so ContainerLogPath
# [NodeConformance] specs find both CRI logs and legacy container log symlinks at their standard paths.
# Enable --pod-manifest-path so MirrorPod and MirrorPodWithGracePeriod [NodeConformance] specs read
# staticPodPath from /configz and exercise local static pods.
# Expose RustKube's kubelet pod-resources socket (/var/lib/kubelet/pod-resources/kubelet.sock) and
# pod volume root (/var/lib/kubelet/pods) at upstream's default paths so e2e_node PodResourcesAPI
# and serial MirrorPod volume-unmount specs inspect them at the standard host paths.
POD_RESOURCES_SRC=/var/lib/rustkube/kubelet/pod-resources
PODS_SRC=/var/lib/rustkube/kubelet/pods
if [ "$USE_SYSTEMD" = 1 ]; then
  POD_RESOURCES_SRC=/var/lib/rustkube-agent/kubelet/pod-resources
  PODS_SRC=/var/lib/rustkube-agent/kubelet/pods
fi
mkdir -p /var/lib/kubelet "$POD_RESOURCES_SRC" "$PODS_SRC"
chmod 0755 /var/lib/kubelet "$PODS_SRC"
rm -f /var/lib/kubelet/pod-resources /var/lib/kubelet/pods 2>/dev/null || true
if [ ! -e /var/lib/kubelet/pod-resources ]; then
  ln -s "$POD_RESOURCES_SRC" /var/lib/kubelet/pod-resources
fi
if [ ! -e /var/lib/kubelet/pods ]; then
  ln -s "$PODS_SRC" /var/lib/kubelet/pods
fi

# The suite's own API server runs without it (upstream test/e2e_node/services/apiserver.go), so no
# spec expects a kube-api-access-* volume in its pods; the Summary API spec fails on one.
API_ARGS=(--disable-admission-plugins=ServiceAccount)

SRV=""
# Upstream's default CRI endpoint: the suite dials it to watch container removal.
CRI_SOCKET=/run/containerd/containerd.sock
RT_UNIT_FILE=/run/systemd/system/rustkube-agent-rt.service
UNIT_FILE=/run/systemd/system/kubelet-rustkube.service
if [ "$USE_SYSTEMD" = 1 ]; then
  # Phase 2 (--systemd): separate the control plane (`rustkube server --disable-agent`),
  # the persistent container runtime (`rustkube-agent-rt.service`), and the kubelet
  # (`kubelet-rustkube.service` running `rustkube agent`).
  # Upstream `MirrorPod when kubelet restarts` runs `systemctl kill kubelet-rustkube`
  # (which signals the whole unit cgroup) while keeping an API watch open; splitting the
  # three components keeps both the API server watch and running containers alive across
  # kubelet restarts. `rustkube-agent-rt.service` does not match `*kubelet*`, while
  # `kubelet-rustkube.service` matches upstream findKubeletServiceName regex `(kubelet-\w+)`.
  TOKEN_FILE="$W/bootstrap-token"
  rm -f "$TOKEN_FILE"
  python3 -c 'import secrets; a="abcdefghijklmnopqrstuvwxyz0123456789"; print("".join(secrets.choice(a) for _ in range(6)) + "." + "".join(secrets.choice(a) for _ in range(16)))' > "$TOKEN_FILE"
  chmod 0600 "$TOKEN_FILE"

  cleanup() {
    systemctl stop kubelet-rustkube 2>/dev/null || true
    systemctl stop rustkube-agent-rt 2>/dev/null || true
    rm -f "$UNIT_FILE" "$RT_UNIT_FILE"
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed kubelet-rustkube rustkube-agent-rt 2>/dev/null || true
    if [ -n "$SRV" ]; then
      kill -TERM "$SRV" 2>/dev/null || true
      wait "$SRV" 2>/dev/null || true
    fi
  }
  trap cleanup EXIT

  "$RK" server --disable-agent --bootstrap-token-file "$TOKEN_FILE" "${API_ARGS[@]}" > "$OUT/server.stdout" 2> "$OUT/server.log" &
  SRV=$!
else
  SERVER_ARGS=(server --kubelet-port 10250 --healthz-port 10248 --read-only-port 10255 --log-root /var/log/pods --pod-manifest-path "$MANIFEST_DIR" "${API_ARGS[@]}")
  "$RK" "${SERVER_ARGS[@]}" > "$OUT/server.stdout" 2> "$OUT/server.log" &
  SRV=$!
  cleanup() {
    kill -TERM "$SRV" 2>/dev/null || true
    wait "$SRV" 2>/dev/null || true
  }
  trap cleanup EXIT
fi

KC=""
for _ in $(seq 1 600); do
  KC=$(sed -n 's/^next: export KUBECONFIG=\([^ ]*\) && kubectl get nodes$/\1/p' "$OUT/server.stdout" 2>/dev/null | head -1)
  [ -z "$KC" ] || break
  kill -0 "$SRV" 2>/dev/null || { tail -50 "$OUT/server.log"; echo "server exited before ready"; exit 4; }
  sleep 0.5
done
[ -n "$KC" ] || { tail -50 "$OUT/server.log"; echo "server never printed its next: line"; exit 4; }
k() { "$KUBECTL" --kubeconfig "$KC" "$@"; }
HOST=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')

if [ "$USE_SYSTEMD" = 1 ]; then
  NODE_NAME=$(hostname | tr '[:upper:]' '[:lower:]')
  NODE_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true)
  if [ -z "$NODE_IP" ]; then
    NODE_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
  fi
  [ -n "$NODE_IP" ] || NODE_IP="127.0.0.1"

  systemctl stop kubelet-rustkube rustkube-agent-rt 2>/dev/null || true
  systemctl reset-failed kubelet-rustkube rustkube-agent-rt 2>/dev/null || true
  ! systemctl is-active --quiet containerd || { echo "containerd owns $CRI_SOCKET: stop it first"; exit 4; }

  {
    echo "[Unit]"
    echo "Description=RustKube node e2e runtime (rustkube-rt)"
    echo "Before=kubelet-rustkube.service"
    echo "[Service]"
    echo "Type=simple"
    echo "Delegate=yes"
    echo "KillMode=control-group"
    echo "StandardOutput=append:$OUT/rt.stdout"
    echo "StandardError=append:$OUT/rt.log"
    echo "ExecStartPre=/bin/mkdir -p -m 0700 /run/rustkube"
    echo "ExecStartPre=/bin/mkdir -p /sys/fs/cgroup/rustkube /var/log/pods /var/lib/rustkube-agent/kubelet/pods"
    printf 'ExecStart="%s" "__anchor" "--socket" "rustkube-agent-rt" "--" "%s" "__rt" "--anchor" "rustkube-agent-rt" "--run-dir" "/run/rustkube" "--launch" "%s" "--log-root" "/var/log/pods" "--volume-root" "/var/lib/rustkube-agent/kubelet/pods" "--cgroup-parent" "/sys/fs/cgroup/rustkube"\n' "$RK" "$RK" "$RK"
  } > "$RT_UNIT_FILE"

  AGENT_ARGS=(
    agent
    --server "$HOST"
    --ca-cert /var/lib/rustkube/pki/ca.crt
    --bootstrap-token-file "$TOKEN_FILE"
    --node-name "$NODE_NAME"
    --node-ip "$NODE_IP"
    --data-dir /var/lib/rustkube-agent
    --runtime-socket /run/rustkube/rt.sock
    --cgroup-parent /sys/fs/cgroup/rustkube
    --kubelet-port 10250
    --healthz-port 10248
    --read-only-port 10255
    --log-root /var/log/pods
    --pod-manifest-path "$MANIFEST_DIR"
    --expose-cri-socket "$CRI_SOCKET"
  )
  {
    echo "[Unit]"
    echo "Description=RustKube node e2e kubelet (rustkube agent)"
    echo "Wants=rustkube-agent-rt.service"
    echo "After=rustkube-agent-rt.service"
    echo "[Service]"
    echo "Type=simple"
    echo "Delegate=yes"
    echo "KillMode=process"
    echo "ExecStartPre=/bin/mkdir -p ${CRI_SOCKET%/*}"
    echo "StandardOutput=append:$OUT/agent.stdout"
    echo "StandardError=append:$OUT/agent.log"
    printf 'ExecStart="%s"' "$RK"
    for arg in "${AGENT_ARGS[@]}"; do
      printf ' "%s"' "$arg"
    done
    printf '\n'
  } > "$UNIT_FILE"

  systemctl daemon-reload
  systemctl start rustkube-agent-rt
  for _ in $(seq 1 120); do
    [ -S /run/rustkube/rt.sock ] && break
    systemctl is-active --quiet rustkube-agent-rt || { tail -50 "$OUT/rt.log"; echo "rustkube-agent-rt exited before socket ready"; exit 4; }
    sleep 0.25
  done
  [ -S /run/rustkube/rt.sock ] || { tail -50 "$OUT/rt.log"; echo "rustkube-agent-rt never created /run/rustkube/rt.sock"; exit 4; }

  systemctl start kubelet-rustkube
  for _ in $(seq 1 240); do
    k get node "$NODE_NAME" >/dev/null 2>&1 && break
    systemctl is-active --quiet kubelet-rustkube || { tail -50 "$OUT/agent.log"; echo "kubelet-rustkube exited before node registration"; exit 4; }
    sleep 0.5
  done
  k get node "$NODE_NAME" >/dev/null 2>&1 || { tail -50 "$OUT/agent.log"; echo "agent never registered node $NODE_NAME"; exit 4; }
  for _ in $(seq 1 80); do [ -S "$CRI_SOCKET" ] && break; sleep 0.25; done
  [ -S "$CRI_SOCKET" ] || { tail -50 "$OUT/agent.log"; echo "agent never created $CRI_SOCKET"; exit 4; }
fi

k wait --for=condition=Ready nodes --all --timeout=300s >/dev/null \
  || { k get nodes -o yaml > "$OUT/cluster.txt" 2>&1; echo "node never Ready"; exit 4; }
NODE=$(k get nodes -o jsonpath='{.items[0].metadata.name}')

if [ "$USE_SYSTEMD" = 1 ]; then
  # Approve the agent's kubernetes.io/kubelet-serving CSR (persisted across kubelet restarts).
  for _ in $(seq 1 120); do
    csr=$(k get csr -o jsonpath='{range .items[?(@.spec.signerName=="kubernetes.io/kubelet-serving")]}{.metadata.name} {.spec.username}{"\n"}{end}' 2>/dev/null \
      | awk -v u="system:node:$NODE" '$2 == u {print $1}' | tail -n 1 || true)
    if [ -n "$csr" ]; then
      k certificate approve "$csr" >/dev/null && break
    fi
    sleep 0.5
  done
fi

# The suite's API identity: a cluster-admin ServiceAccount token (bound SA JWT).
k -n kube-system create serviceaccount node-e2e >/dev/null
k create clusterrolebinding node-e2e --clusterrole=cluster-admin --serviceaccount=kube-system:node-e2e >/dev/null
TOKEN=$(k -n kube-system create token node-e2e --duration=6h)
# What the suite's SynchronizedBeforeSuite needs before any spec: /configz through the node proxy.
configz_ok=0
for _ in $(seq 1 120); do
  if curl -fsSk -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/nodes/$NODE/proxy/configz" > "$OUT/configz.json" 2>/dev/null && [ -s "$OUT/configz.json" ]; then
    configz_ok=1
    break
  fi
  sleep 0.5
done
[ "$configz_ok" = 1 ] || say "warning: /api/v1/nodes/$NODE/proxy/configz failed (every spec will fail at suite setup)"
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
