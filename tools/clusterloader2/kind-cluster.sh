#!/usr/bin/env bash
# kind-cluster.sh - upstream side of the clusterloader2 harness: an upstream Kubernetes v1.37.3
# control plane (one kind node: kube-apiserver, one etcd member, kube-scheduler,
# kube-controller-manager; NoSchedule-tainted like the RustKube --disable-agent server) plus N
# kubemark hollow nodes (upstream kubelet code with an in-memory CRI) running as host processes,
# the upstream counterpart of RustKube's `rustkube agent --fake-runtime` nodes.
#
#   kind-cluster.sh up   --tools <dir> --work <dir> --nodes N [--ready-timeout S]
#   kind-cluster.sh down --tools <dir> --work <dir>
#
# --tools is build-tools.sh's output (kind, kubectl, kubemark). `up` writes <work>/kubeconfig,
# <work>/scrape.json (apiserver, scheduler, controller-manager and etcd /metrics for cl2report.py)
# and <work>/cluster.json. The scheduler, controller-manager and etcd metrics listeners are bound to
# the node address (kubeadm binds them to loopback) so Prometheus on the runner can scrape them; the
# scheduler also allows /metrics via kube-apiserver pod proxy (ClusterLoader2 SchedulingMetrics).
# kindnet is removed once kind finishes bootstrapping CNI on the control plane (hollow nodes advertise
# host IPs unreachable from the kind bridge, which makes kindnet panic on route sync), kube-proxy is
# pinned to the control plane, and CoreDNS is scaled to zero as neither simulated runtime runs DNS. Needs docker and sudo (hollow
# nodes run as root, each with its own temp root dir and kubelet port).
# Exit 0 ok, 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/clusterloader2/pins.env
. "$HERE/pins.env"
CMD=${1:-}; shift || true
TOOLS=""; WORK=""; NODES=0; READY_TIMEOUT=900
while [ $# -gt 0 ]; do
  case "$1" in
    --tools) TOOLS=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --nodes) NODES=$2; shift 2 ;;
    --ready-timeout) READY_TIMEOUT=$2; shift 2 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
case "$CMD" in up|down) ;; -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; *) echo "usage: kind-cluster.sh up|down ..."; exit 2 ;; esac
[ -n "$TOOLS" ] && [ -n "$WORK" ] || { echo "need --tools and --work"; exit 2; }
mkdir -p "$WORK/logs"
TOOLS=$(cd "$TOOLS" && pwd); WORK=$(cd "$WORK" && pwd)
KC=$WORK/kubeconfig
export PATH=$TOOLS:$PATH
say() { echo "[$(date +%FT%T)] $*"; }
k() { kubectl --kubeconfig "$KC" "$@"; }

if [ "$CMD" = down ]; then
  [ -s "$WORK/kind-name" ] || exit 0
  NAME=$(cat "$WORK/kind-name")
  [[ "$NAME" =~ ^cl2-up-[a-f0-9]{12}$ ]] || { echo "invalid recorded cluster name"; exit 4; }
  kind export logs "$WORK/logs/kind" --name "$NAME" >/dev/null 2>&1 || true
  if [ -s "$WORK/hollow.pids" ]; then
    # The saved start time protects repeated cleanup from stale pid files.
    wait_for=()
    while read -r pid born; do
      [[ "$pid" =~ ^[1-9][0-9]*$ && "$born" =~ ^[0-9]+$ ]] || continue
      [ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" = "$born" ] || continue
      sudo kill -TERM "$pid" 2>/dev/null || continue
      wait_for+=("--pid=$pid")
    done < "$WORK/hollow.pids"
    if (( ${#wait_for[@]} )); then
      timeout 20 tail "${wait_for[@]}" -f /dev/null || { echo "hollow nodes did not exit"; exit 4; }
    fi
  fi
  kind delete cluster --name "$NAME"
  rm -f "$WORK/kind-name" "$WORK/hollow.pids"
  exit 0
fi

[[ "$NODES" =~ ^[1-9][0-9]{0,3}$ ]] || { echo "--nodes must be 1..9999"; exit 2; }
[ ! -e "$WORK/kind-name" ] || { echo "run down on this work directory first"; exit 4; }
NAME="cl2-up-$(python3 -I -c 'import secrets; print(secrets.token_hex(6))')"
IMG=rk-cl2/kind-node:$K8S_VERSION
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  say "building kind node image $IMG"
  kind build node-image --type release "$K8S_VERSION" --image "$IMG" > "$WORK/logs/node-image.log" 2>&1 \
    || { tail -40 "$WORK/logs/node-image.log"; echo "kind node image build failed"; exit 4; }
fi
cat > "$WORK/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
kubeadmConfigPatches:
- |
  kind: ClusterConfiguration
  controllerManager:
    extraArgs:
      - name: bind-address
        value: "0.0.0.0"
  scheduler:
    extraArgs:
      - name: bind-address
        value: "0.0.0.0"
      - name: authorization-always-allow-paths
        value: "/healthz,/readyz,/livez,/metrics"
  etcd:
    local:
      extraArgs:
        - name: listen-metrics-urls
          value: "http://0.0.0.0:2381"
EOF
echo "$NAME" > "$WORK/kind-name"
say "creating the kind control plane"
t0=$(date +%s)
kind create cluster --name "$NAME" --image "$IMG" --config "$WORK/kind.yaml" --kubeconfig "$KC" --wait 5m \
  > "$WORK/logs/kind-create.log" 2>&1 || { tail -40 "$WORK/logs/kind-create.log"; echo "kind create failed"; exit 4; }
server_ready_s=$(( $(date +%s) - t0 ))
# A one-node kind cluster can schedule ordinary pods on the control plane.
# Reserve the real node for system components before adding hollow workers.
k taint node "$NAME-control-plane" node-role.kubernetes.io/control-plane:NoSchedule --overwrite
k -n kube-system scale deployment/coredns --replicas=0
# kindnet already wrote /etc/cni/net.d/10-kindnet.conflist during cluster bootstrap; removing its
# DaemonSet stops it from panicking on unreachable kubemark hollow-node host IPs (SystemPodMetrics).
k -n kube-system delete daemonset kindnet --ignore-not-found >/dev/null \
  || echo "::warning::could not delete daemonset kindnet"
k -n kube-system patch daemonset kube-proxy --type merge \
  -p '{"spec":{"template":{"spec":{"nodeSelector":{"node-role.kubernetes.io/control-plane":""}}}}}' >/dev/null \
  || echo "::warning::could not pin daemonset kube-proxy to the control plane"
CP_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME-control-plane")
[ -n "$CP_IP" ] || { echo "no control-plane container address"; exit 4; }
CERTS=$(python3 -I "$HERE/cl2report.py" certs --kubectl "$TOOLS/kubectl" --kubeconfig "$KC" --out "$WORK/scrape-certs")
python3 -I - "$CERTS" "$CP_IP" "$WORK/scrape.json" <<'PY'
import json, sys, urllib.parse
c, ip, out = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
api = urllib.parse.urlparse(c["server"]).netloc
tls = {k: c[k] for k in ("ca_file", "cert_file", "key_file")}
mtls_insecure = {"cert_file": c["cert_file"], "key_file": c["key_file"], "insecure_skip_verify": True}
jobs = [
    {"job": "apiserver", "scheme": "https", "targets": [api], **tls},
    {"job": "kube-scheduler", "scheme": "https", "targets": [f"{ip}:10259"], **mtls_insecure},
    {"job": "kube-controller-manager", "scheme": "https", "targets": [f"{ip}:10257"], **mtls_insecure},
    {"job": "etcd", "scheme": "http", "targets": [f"{ip}:2381"]},
]
json.dump({"target": "upstream", "jobs": jobs}, open(out, "w"), indent=1)
PY

# Hollow nodes: one kubemark --morph=kubelet process each, with the admin credential (kubemark's own
# setups give hollow nodes a shared kubeconfig too). The in-memory CRI and image service mean no
# container is ever started; each has its own temp root dir and kubelet port.
install -m 0600 "$KC" "$WORK/hollow.kubeconfig"
: > "$WORK/hollow.pids"
say "starting $NODES hollow nodes"
t1=$(date +%s)
hollow=()
for i in $(seq 0 $((NODES - 1))); do
  name=$(printf 'cl2-hollow-%04d' "$i")
  hollow+=("node/$name")
  # shellcheck disable=SC2024 # the runner owns the log directory
  sudo setsid "$TOOLS/kubemark" --morph=kubelet --name="$name" --kubeconfig="$WORK/hollow.kubeconfig" \
    --kubelet-port=$((20000 + i)) --kubelet-read-only-port=0 --use-host-image-service=false \
    --max-pods=110 --v=1 > "$WORK/logs/hollow-$name.log" 2>&1 < /dev/null &
  pid=$!
  born=$(awk '{print $22}' "/proc/$pid/stat") || { echo "$name exited early"; exit 4; }
  echo "$pid $born" >> "$WORK/hollow.pids"
  if [ $(( (i + 1) % 10 )) -eq 0 ]; then sleep 1; fi
done
# `sudo setsid ... &` records sudo's pid; the kill in `down` reaches kubemark through sudo's signal relay.
k wait --for=create --for=condition=Ready --timeout="${READY_TIMEOUT}s" "${hollow[@]}" > "$WORK/logs/wait.log" 2>&1 || true
ready=$(k get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' \
          | grep -c '^cl2-hollow-.* True$' || true)
nodes_ready_s=$(( $(date +%s) - t1 ))
printf '{"server_ready_s": %s, "nodes_wanted": %s, "nodes_ready": %s, "nodes_ready_s": %s}\n' \
  "$server_ready_s" "$NODES" "$ready" "$nodes_ready_s" | tee "$WORK/cluster.json"
{ k version; echo; k get nodes -o wide | head -20; echo; k get pods -A -o wide; } > "$WORK/cluster.txt" 2>&1 || true
[ "$ready" -ge "$NODES" ] || { echo "only $ready/$NODES hollow nodes Ready"; exit 4; }
