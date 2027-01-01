#!/usr/bin/env bash
# run-upstream-kind.sh - the upstream baseline for .github/workflows/e2e-extended.yml: runs one
# plan.py shard on a two-node upstream Kubernetes v1.38.0 cluster (kind: control plane + worker, the
# control-plane taint removed so both nodes schedule pods, like the RustKube server + agent pair),
# with exactly the ginkgo/e2e.test invocation of tools/nightly-conformance/nightly-2n.sh
# (run-2n-e2e.sh), so a spec that passes here and fails on RustKube is a RustKube gap, not the venue.
#
# Usage: run-upstream-kind.sh --focus-file <shard.focus> --out <dir> [--procs N] [--timeout-min M]
#          [--nodes N] [--ssh] [--features] [--setup-cmd <cmd>] [--e2e-arg <arg>]...
# --nodes: the control plane + N-1 workers (default 2), all of them schedulable.
# --ssh: run an SSH server (and sudo) on every node and give e2e.test a key with --provider=local, for the specs that
# stop a node's kubelet and the ones that compare a node's journal.
# --features: implies --ssh for the sinceTime journal comparison. Enable kubelet log queries, the v1.38
# optional DRA v1beta2 API (removed in v1.39), cloud-provider-kind for LoadBalancer Services, and the
# --terminated-pod-gc-threshold=100 that the PodGarbageCollector spec expects.
# --setup-cmd runs once the cluster is Ready (bash -c, KUBECONFIG + kubectl on PATH), e.g. a driver
# install; --e2e-arg appends one e2e.test flag (repeatable), e.g. --storage.testdriver=<file>.
# Needs docker and sudo-less access to it (GitHub-hosted ubuntu runners). Pinned, sha256-verified
# downloads only (the same e2e/kubectl pins as tools/nightly-conformance/setup-node.sh).
# Writes <out>/junit_01.xml, <out>/ginkgo.log, <out>/cluster.txt. Exit 0 once ginkgo ran (the
# results are in the JUnit), 2 usage, 4 setup failure.
set -euo pipefail
K8S=v1.38.0
KIND_VER=v0.33.0
KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KT_SHA256=89e7fd9a555575ac5a2ba9a093474fbb094ba2692d41ecffbe179ab067487b29
CPK_VER=0.12.0
CPK_SHA256=5716aca8f01a85172c12f3b6329c70f151bec02c91b6f600c9f230845ee138e6
KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
FOCUS_FILE=""; OUT=""; PROCS=4; TM=225; NODES=2; SSH=0; FEATURES=0; SETUP_CMD=""; E2E_EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --focus-file) FOCUS_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --procs) PROCS=$2; shift 2 ;;
    --timeout-min) TM=$2; shift 2 ;;
    --nodes) NODES=$2; shift 2 ;;
    --ssh) SSH=1; shift ;;
    --features) FEATURES=1; SSH=1; shift ;;
    --setup-cmd) SETUP_CMD=$2; shift 2 ;;
    --e2e-arg) E2E_EXTRA+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -s "$FOCUS_FILE" ] && [ -n "$OUT" ] || { echo "need --focus-file <non-empty file> and --out <dir>"; exit 2; }
[[ "$PROCS" =~ ^[1-9][0-9]?$ ]] && [[ "$TM" =~ ^[1-9][0-9]{0,3}$ ]] || { echo "bad --procs/--timeout-min"; exit 2; }
[[ "$NODES" =~ ^[2-8]$ ]] || { echo "bad --nodes '$NODES' (2..8)"; exit 2; }
# Read the focus now (the run below cds into --out, so a relative path would read nothing), and never
# run with an empty focus: ginkgo would then run all 3,206 specs.
FOCUS=$(cat "$FOCUS_FILE")
[ -n "$FOCUS" ] || { echo "empty focus in $FOCUS_FILE"; exit 2; }
W=${RUNNER_TEMP:-/tmp}/rk-ext-up
mkdir -p "$W/dl" "$W/bin" "$W/kt" "$OUT"
OUT=$(cd "$OUT" && pwd)
NAME=rk-ext-up
KC=$W/kubeconfig
say() { echo "[$(date +%FT%T)] $*"; }
fetch() { # url sha256 dest
  [ -s "$3" ] && echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null && return 0
  curl -fsSL --retry 8 --retry-all-errors --connect-timeout 20 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --quiet - || { echo "sha256 mismatch for $1"; exit 4; }
  mv "$3.part" "$3"
}
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64" "$KIND_SHA256" "$W/bin/kind"
fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$W/bin/kubectl"
fetch "https://dl.k8s.io/$K8S/kubernetes-test-linux-amd64.tar.gz" "$KT_SHA256" "$W/dl/kubernetes-test-linux-amd64.tar.gz"
chmod 0755 "$W/bin/kind" "$W/bin/kubectl"
if [ "$FEATURES" = 1 ]; then
  fetch "https://github.com/kubernetes-sigs/cloud-provider-kind/releases/download/v$CPK_VER/cloud-provider-kind_${CPK_VER}_linux_amd64.tar.gz" \
    "$CPK_SHA256" "$W/dl/cloud-provider-kind.tgz"
  tar -xzf "$W/dl/cloud-provider-kind.tgz" -C "$W/bin" cloud-provider-kind
fi
[ -x "$W/kt/kubernetes/test/bin/e2e.test" ] || tar -xzf "$W/dl/kubernetes-test-linux-amd64.tar.gz" -C "$W/kt" \
  kubernetes/test/bin/e2e.test kubernetes/test/bin/ginkgo
T=$W/kt/kubernetes/test/bin
export PATH=$W/bin:$PATH

# No prebuilt kindest/node image exists for the exact patch release, so build it from the official
# release artifacts (kind downloads them from dl.k8s.io).
IMG=rk-e2e/kind-node:$K8S
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  say "building kind node image $IMG"
  kind build node-image --type release "$K8S" --image "$IMG" > "$OUT/node-image.log" 2>&1 \
    || { tail -40 "$OUT/node-image.log"; echo "kind node image build failed"; exit 4; }
fi
cat > "$W/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
EOF
for _ in $(seq 2 "$NODES"); do echo "- role: worker" >> "$W/kind.yaml"; done
if [ "${RK_2N_DUAL_STACK:-}" = 1 ]; then
  if [ "${RK_2N_IPV6_EGRESS:-}" = 1 ]; then
    ip -6 route show default | grep -q '^default' || { echo "ipv6-egress requires an IPv6 default route"; exit 4; }
  fi
  sudo modprobe sctp
  cat >> "$W/kind.yaml" <<'EOF'
networking:
  ipFamily: dual
  podSubnet: "10.247.0.0/16,fd77:2::/56"
  serviceSubnet: "10.248.0.0/16,fd77:3::/112"
EOF
fi
if [ "$FEATURES" = 1 ]; then
  cat >> "$W/kind.yaml" <<'EOF'
runtimeConfig:
  resource.k8s.io/v1beta2: "true"
kubeadmConfigPatches:
- |
  kind: KubeletConfiguration
  apiVersion: kubelet.config.k8s.io/v1beta1
  enableSystemLogHandler: true
  enableSystemLogQuery: true
- |
  kind: ClusterConfiguration
  controllerManager:
    extraArgs:
      - name: terminated-pod-gc-threshold
        value: "100"
EOF
fi
# A node container has only the device nodes the host had when it started, and the nodes share the host's loop
# devices, so `losetup -f` in a node needs them made now (setup-nspawn.sh RK_NSPAWN_LOOP on the RustKube side).
sudo modprobe loop 2>/dev/null || true
for i in $(seq 0 63); do [ -b "/dev/loop$i" ] || sudo mknod -m 0660 "/dev/loop$i" b 7 "$i"; done
kind delete cluster --name "$NAME" >/dev/null 2>&1 || true
say "creating $NODES-node kind cluster"
kind create cluster --name "$NAME" --image "$IMG" --config "$W/kind.yaml" --kubeconfig "$KC" --wait 5m \
  > "$OUT/kind-create.log" 2>&1 || { tail -40 "$OUT/kind-create.log"; echo "kind create failed"; exit 4; }
k() { kubectl --kubeconfig "$KC" "$@"; }
k taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null 2>&1 || true
k wait --for=condition=Ready nodes --all --timeout=180s >/dev/null
if [[ ${RK_EMULATE_LOCAL_SSD:-0} == 1 ]] && grep -qF gce-localssd-scsi-fs "${FOCUS_FILE%.focus}.txt"; then
  nodes=$(kind get nodes --name "$NAME")
  [[ $(wc -w <<< "$nodes") == "$NODES" ]] || exit 4
  for n in $nodes; do
    docker exec -i "$n" bash -s -- --disposable-node < "$(dirname "$0")/guest-local-volume.sh" || exit 4
  done
fi
CPK_PID=""
if [ "$FEATURES" = 1 ]; then
  kcm=$(k -n kube-system get pods -l component=kube-controller-manager -o jsonpath='{.items[*].spec.containers[*].command}')
  [[ "$kcm" == *--terminated-pod-gc-threshold=100* ]] || { echo "kube-controller-manager lacks the pod GC threshold"; exit 4; }
  say "cloud-provider-kind $CPK_VER"
  # The control plane runs test pods here, so it must be a load balancer target too, as the RustKube server node is.
  k label nodes --all node.kubernetes.io/exclude-from-external-load-balancers- >/dev/null
  # Pull its proxy image now: a failed pull is a setup failure, not a 15-minute timeout in every LoadBalancer spec.
  for img in $(cloud-provider-kind list-images); do
    for i in 1 2 3 4 5; do docker pull -q "$img" >/dev/null && break; [ "$i" -lt 5 ] || { echo "cannot pull $img"; exit 4; }; sleep $((i * 10)); done
  done
  cloud-provider-kind --gateway-channel disabled --enable-default-ingress=false > "$OUT/cloud-provider-kind.log" 2>&1 &
  CPK_PID=$!
  trap 'kill "$CPK_PID" 2>/dev/null || true' EXIT
  # Prove it before the specs: an address, then gone again with its Service.
  k create service loadbalancer rk-lb-check --tcp=80 >/dev/null
  k wait service/rk-lb-check --for=jsonpath='{.status.loadBalancer.ingress[0].ip}' --timeout=180s >/dev/null \
    || { tail -40 "$OUT/cloud-provider-kind.log"; echo "cloud-provider-kind gave no address"; exit 4; }
  k delete service rk-lb-check --timeout=120s >/dev/null || { echo "cloud-provider-kind did not release the Service"; exit 4; }
fi
if [ "$SSH" = 1 ]; then
  say "SSH server on every node"
  rm -f "$W/node-key" "$W/node-key.pub"; ssh-keygen -q -t ed25519 -N '' -f "$W/node-key"
  for n in $(kind get nodes --name "$NAME"); do
    docker exec -i "$n" sh -ec 'export DEBIAN_FRONTEND=noninteractive
      { apt-get update -q && apt-get install -y -q --no-install-recommends openssh-server sudo; } >/dev/null
      install -d -m 0700 /root/.ssh
      install -m 0600 /dev/null /root/.ssh/authorized_keys
      cat > /root/.ssh/authorized_keys
      systemctl start ssh' < "$W/node-key.pub" \
      || { echo "no SSH server on $n"; kind delete cluster --name "$NAME" >/dev/null 2>&1 || true; exit 4; }
  done
  export KUBE_SSH_USER=root KUBE_SSH_KEY_PATH=$W/node-key
  KUBE_SSH_BASTION=$(k get node "$NAME-control-plane" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'):22
  export KUBE_SSH_BASTION
  E2E_EXTRA+=(--provider=local)
fi
if [ -n "$SETUP_CMD" ]; then
  say "setup: $SETUP_CMD"
  KUBECONFIG=$KC bash -c "$SETUP_CMD" > "$OUT/setup.log" 2>&1 \
    || { tail -60 "$OUT/setup.log"; echo "setup command failed"; kind delete cluster --name "$NAME" >/dev/null 2>&1 || true; exit 4; }
fi
{ k version; echo; k get nodes -o wide; echo; k get pods -A -o wide; } > "$OUT/cluster.txt" 2>&1
say "$(grep -c ' Ready ' "$OUT/cluster.txt") Ready nodes; running ginkgo (procs=$PROCS, timeout ${TM}m)"

rc=0
( cd "$OUT" && HOME=${HOME:-/tmp} timeout -k 120 $((TM + 5))m "$T/ginkgo" --procs="$PROCS" --timeout="${TM}m" \
    --no-color --poll-progress-after=20m --focus="$FOCUS" "$T/e2e.test" -- \
    --kubeconfig="$KC" --provider=skeleton --kubectl-path="$W/bin/kubectl" \
    --report-dir="$OUT" --e2e-output-dir="$OUT" --allowed-not-ready-nodes=0 --num-nodes="$NODES" ${E2E_EXTRA[@]+"${E2E_EXTRA[@]}"} ) > "$OUT/ginkgo.log" 2>&1 || rc=$?
echo "EXIT=$rc" >> "$OUT/ginkgo.log"
say "ginkgo exit $rc: $(grep -oE 'Ran [0-9]+ of [0-9]+ Specs in [0-9.]+ seconds' "$OUT/ginkgo.log" | tail -1)"
k get events -A --sort-by=.lastTimestamp 2>/dev/null | tail -n 300 > "$OUT/events-tail.txt" || true
if [ -n "$CPK_PID" ]; then kill "$CPK_PID" 2>/dev/null || true; wait "$CPK_PID" 2>/dev/null || true; fi
kind delete cluster --name "$NAME" >/dev/null 2>&1 || true
[ -s "$OUT/junit_01.xml" ] || { echo "no junit_01.xml (ginkgo exit $rc)"; exit 4; }
exit 0
