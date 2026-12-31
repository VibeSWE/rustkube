#!/usr/bin/env bash
# run-rustkube.sh - the RustKube side of .github/workflows/e2e-node.yml: one plan.py shard of the
# upstream node e2e suite (e2e_node.test v1.38.0, [NodeConformance]) against a single-node
# `rustkube server` started exactly as README's quick start does (`sudo rustkube server`, distro CNI
# plugins), with the suite in "already running node" mode (--start-services=false).
#
# Usage: sudo run-rustkube.sh --rustkube <bin> --focus-file <shard.focus> --out <dir> [--procs N] [--tier T] [--systemd]
#        [--sriovdp-configmap-file <yaml>]
# --tier names the plan.py tier: an isolated tier gets the units and options its case needs (below).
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
CONFIG_RESTART=0; TIER=""; CRI_SERVICE=""; CGROUP=/sys/fs/cgroup/rustkube; GATES=""; KUBELET_ROOT_LINK=0
EXTRA_SUITE_FLAGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rustkube) RK=$2; shift 2 ;;
    --focus-file) FOCUS_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --procs) PROCS=$2; shift 2 ;;
    --systemd) USE_SYSTEMD=1; shift ;;
    --tier) TIER=$2; shift 2 ;;
    --sriovdp-configmap-file) EXTRA_SUITE_FLAGS+=(--sriovdp-configmap-file="$(realpath "$2")"); shift 2 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
# What each tier adds to the default `rustkube server` node. A CRI service is a separate unit: the
# suite uses it while the kubelet is stopped. Only cri-write lets it change anything.
case "$TIER" in
  config|oom|tls) USE_SYSTEMD=1; CONFIG_RESTART=1 ;;
  # The CPU manager specs read a container's cpuset from the upstream cgroupfs-driver path.
  cpu|sriov) USE_SYSTEMD=1; CONFIG_RESTART=1; KUBELET_ROOT_LINK=1; CGROUP=/sys/fs/cgroup/kubepods ;;
  cri-write) USE_SYSTEMD=1; CONFIG_RESTART=1; CRI_SERVICE=rw ;;
  cri-metrics) USE_SYSTEMD=1; CONFIG_RESTART=1; CRI_SERVICE=ro; GATES=PodAndContainerStatsFromCRI=true ;;
  registry) USE_SYSTEMD=1; KUBELET_ROOT_LINK=1 ;;
  phase2|restart|runtime-outage) USE_SYSTEMD=1 ;;
esac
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
if [ "$KUBELET_ROOT_LINK" = 1 ]; then
  # Specs that write into the kubelet root itself (config.json, image_manager, cpu_manager_state).
  mkdir -p "$POD_RESOURCES_SRC" "$PODS_SRC"
  chmod 0755 "$PODS_SRC"
  if [ -d /var/lib/kubelet ] && [ ! -L /var/lib/kubelet ]; then
    rm -f /var/lib/kubelet/pod-resources /var/lib/kubelet/pods
    rmdir /var/lib/kubelet || { echo "/var/lib/kubelet is not empty: run on a fresh host"; exit 4; }
  fi
  ln -sfn /var/lib/rustkube-agent/kubelet /var/lib/kubelet
else
  mkdir -p /var/lib/kubelet "$POD_RESOURCES_SRC" "$PODS_SRC"
  chmod 0755 /var/lib/kubelet "$PODS_SRC"
  rm -f /var/lib/kubelet/pod-resources /var/lib/kubelet/pods 2>/dev/null || true
  if [ ! -e /var/lib/kubelet/pod-resources ]; then
    ln -s "$POD_RESOURCES_SRC" /var/lib/kubelet/pod-resources
  fi
  if [ ! -e /var/lib/kubelet/pods ]; then
    ln -s "$PODS_SRC" /var/lib/kubelet/pods
  fi
fi

# The suite's own API server runs without it (upstream test/e2e_node/services/apiserver.go), so no
# spec expects a kube-api-access-* volume in its pods; the Summary API spec fails on one.
API_ARGS=(--disable-admission-plugins=ServiceAccount)
# Nor does it run any pod of its own, which the isolated specs count on ("no pods running on this
# node"); CoreDNS could not start here anyway without a mounted token.
case "$TIER" in ""|default|slow|features|zones|disruptive|iscsi|all|serial|phase2) ;; *) API_ARGS+=(--no-coredns) ;; esac

SRV=""
# Upstream's default CRI endpoint: the suite dials it to watch container removal.
CRI_SOCKET=/run/containerd/containerd.sock
RT_UNIT_FILE=/run/systemd/system/rustkube-agent-rt.service
UNIT_FILE=/run/systemd/system/kubelet-rustkube.service
CRI_UNIT_FILE=/run/systemd/system/rustkube-cri.service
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
    systemctl stop rustkube-cri 2>/dev/null || true
    systemctl stop rustkube-agent-rt 2>/dev/null || true
    rm -f "$UNIT_FILE" "$CRI_UNIT_FILE" "$RT_UNIT_FILE"
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed kubelet-rustkube rustkube-cri rustkube-agent-rt 2>/dev/null || true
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
    echo "ExecStartPre=/bin/mkdir -p $CGROUP /var/log/pods /var/lib/rustkube-agent/kubelet/pods"
    printf 'ExecStart="%s" "__anchor" "--socket" "rustkube-agent-rt" "--" "%s" "__rt" "--anchor" "rustkube-agent-rt" "--run-dir" "/run/rustkube" "--launch" "%s" "--log-root" "/var/log/pods" "--volume-root" "/var/lib/rustkube-agent/kubelet/pods" "--cgroup-parent" "%s"\n' "$RK" "$RK" "$RK" "$CGROUP"
  } > "$RT_UNIT_FILE"

  if [ -n "$CRI_SERVICE" ]; then
    CRI_ARGS=(agent cri-service --cri-socket "$CRI_SOCKET" --data-dir /var/lib/rustkube-agent
      --runtime-socket /run/rustkube/rt.sock --cgroup-parent "$CGROUP")
    if [ "$CRI_SERVICE" = rw ]; then CRI_ARGS+=(--cri-socket-rw); fi
    {
      echo "[Unit]"
      echo "Description=RustKube node e2e CRI socket (rustkube agent cri-service)"
      echo "PartOf=rustkube-agent-rt.service"
      echo "After=rustkube-agent-rt.service"
      echo "[Service]"
      echo "Type=simple"
      echo "ExecStartPre=/bin/mkdir -p ${CRI_SOCKET%/*}"
      echo "StandardOutput=append:$OUT/cri.log"
      echo "StandardError=append:$OUT/cri.log"
      printf 'ExecStart="%s"' "$RK"
      printf ' "%s"' "${CRI_ARGS[@]}"
      printf '\n'
    } > "$CRI_UNIT_FILE"
  fi

  AGENT_ARGS=(
    agent
    --server "$HOST"
    --ca-cert /var/lib/rustkube/pki/ca.crt
    --bootstrap-token-file "$TOKEN_FILE"
    --node-name "$NODE_NAME"
    --node-ip "$NODE_IP"
    --data-dir /var/lib/rustkube-agent
    --runtime-socket /run/rustkube/rt.sock
    --cgroup-parent "$CGROUP"
    --kubelet-port 10250
    --healthz-port 10248
    --read-only-port 10255
    --log-root /var/log/pods
    --pod-manifest-path "$MANIFEST_DIR"
  )
  if [ -z "$CRI_SERVICE" ]; then AGENT_ARGS+=(--expose-cri-socket "$CRI_SOCKET"); fi
  if [ -n "$GATES" ]; then
    AGENT_ARGS+=(--cri-stats-endpoint "$CRI_SOCKET")
    EXTRA_SUITE_FLAGS+=(--feature-gates="$GATES")
  fi
  if [ "$CONFIG_RESTART" = 1 ]; then
    # The suite rewrites this file, next to its own binary, before it restarts the kubelet.
    printf '%s\n' 'apiVersion: kubelet.config.k8s.io/v1beta1' 'kind: KubeletConfiguration' > "$T/kubelet-config"
    AGENT_ARGS+=(--kubelet-config "$T/kubelet-config")
  fi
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
  # The suite finds the runtime's unit through its PID (upstream: containerd.pid, no newline).
  printf '%s' "$(systemctl show -p MainPID --value rustkube-agent-rt)" > "$W/runtime.pid"
  EXTRA_SUITE_FLAGS+=(--container-runtime-pid-file="$W/runtime.pid")
  if [ -n "$CRI_SERVICE" ]; then
    systemctl start rustkube-cri
    for _ in $(seq 1 80); do [ -S "$CRI_SOCKET" ] && break; sleep 0.25; done
    [ -S "$CRI_SOCKET" ] || { tail -50 "$OUT/cri.log"; echo "rustkube-cri never created $CRI_SOCKET"; exit 4; }
  fi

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
if needs_sriovdp_image; then
  # Only a pod pulls an image without a writable CRI socket. It is gone before the suite starts.
  k run sriovdp-image --image="$SRIOVDP_IMAGE" --restart=Never --command -- /bin/true >/dev/null
  k wait pod/sriovdp-image --for=jsonpath='{.status.phase}'=Succeeded --timeout=300s >/dev/null \
    || { k describe pod sriovdp-image; echo "cannot pull $SRIOVDP_IMAGE"; exit 4; }
  k delete pod sriovdp-image --wait --timeout=120s >/dev/null
fi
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
