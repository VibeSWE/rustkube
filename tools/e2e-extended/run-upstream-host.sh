#!/usr/bin/env bash
# run-upstream-host.sh - run-upstream-kind.sh for the specs that need a node in the host's own network
# namespace (iscsi-host.sh): one plan.py shard on a one-node upstream Kubernetes v1.38.0 made by kubeadm on
# this host, with the same containerd, runc and CNI plugins as tools/e2e-node/run-upstream.sh.
#
# Usage: sudo run-upstream-host.sh --focus-file <shard.focus> --out <dir> [--procs N]
# Needs root on a fresh host (GitHub-hosted ubuntu runner) with Docker/containerd stopped and swap off.
# Pinned, sha256-verified downloads only. Writes <out>/junit_01.xml, ginkgo.log, cluster.txt. Exit 0 once
# ginkgo ran, 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
KUBEADM_SHA256=a2d3d94a17bd3006efc729e37c48489fdadb25d2f52d4e942e4fa251fb487b12
# shellcheck source=tools/e2e-extended/host-common.sh
. "$HERE/host-common.sh"
host_args "$@"
W=${RUNNER_TEMP:-/tmp}/rk-ext-up-host
mkdir -p "$W/dl"
CV=$(pin CONTAINERD_VER); RV=$(pin RUNC_VER); PV=$(pin CNI_PLUGINS_VER)
R=https://dl.k8s.io/release/$K8S/bin/linux/amd64
fetch "$R/kubeadm" "$KUBEADM_SHA256" "$W/dl/kubeadm" &
fetch "$R/kubelet" "$(pin KUBELET_SHA256)" "$W/dl/kubelet" &
fetch "https://github.com/containerd/containerd/releases/download/v$CV/containerd-$CV-linux-amd64.tar.gz" "$(pin CONTAINERD_SHA256)" "$W/dl/containerd.tgz" &
fetch "https://github.com/opencontainers/runc/releases/download/$RV/runc.amd64" "$(pin RUNC_SHA256)" "$W/dl/runc" &
fetch "https://github.com/containernetworking/plugins/releases/download/$PV/cni-plugins-linux-amd64-$PV.tgz" "$(pin CNI_PLUGINS_SHA256)" "$W/dl/cni.tgz" &
fetch_suite &
for j in $(jobs -p); do wait "$j" || { echo "a download failed"; exit 4; }; done

say "installing kubeadm $K8S on containerd $CV"
install -m 0755 "$W/dl/kubeadm" "$W/dl/kubelet" "$KUBECTL" /usr/local/bin/
install -m 0755 "$W/dl/runc" /usr/local/sbin/runc
mkdir -p /opt/containerd /opt/cni/bin /etc/cni/net.d /etc/containerd /etc/kubernetes
tar -xzf "$W/dl/containerd.tgz" -C /opt/containerd
tar -xzf "$W/dl/cni.tgz" -C /opt/cni/bin
cat > /etc/cni/net.d/10-host.conflist <<'C'
{"cniVersion": "1.0.0", "name": "host", "plugins": [
  {"type": "bridge", "bridge": "cni0", "isGateway": true, "ipMasq": true, "hairpinMode": true,
   "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}}]}
C
/opt/containerd/bin/containerd config default | sed 's/SystemdCgroup = false/SystemdCgroup = true/' > /etc/containerd/config.toml
grep -q "SystemdCgroup = true" /etc/containerd/config.toml || { echo "containerd config has no SystemdCgroup"; exit 4; }
systemd-run --quiet --unit=rk-ext-containerd -p Delegate=yes -p KillMode=process \
  -p "Environment=PATH=/opt/containerd/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -p "StandardError=file:$OUT/containerd.log" /opt/containerd/bin/containerd --config /etc/containerd/config.toml
cat > /run/systemd/system/kubelet.service <<'C'
[Service]
EnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env
ExecStart=/usr/local/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml $KUBELET_KUBEADM_ARGS
Restart=always
RestartSec=2
C
systemctl daemon-reload
modprobe br_netfilter
sysctl -qw net.ipv4.ip_forward=1 net.bridge.bridge-nf-call-iptables=1
iptables -P FORWARD ACCEPT
export PATH=/opt/containerd/bin:$PATH KUBECONFIG=/etc/kubernetes/admin.conf
kubeadm init --kubernetes-version "$K8S" --pod-network-cidr 10.244.0.0/24 --cri-socket unix:///run/containerd/containerd.sock \
  > "$OUT/kubeadm.log" 2>&1 || { tail -40 "$OUT/kubeadm.log"; journalctl -u kubelet --no-pager | tail -40; exit 4; }
kubectl taint nodes --all node-role.kubernetes.io/control-plane-
kubectl wait --for=condition=Ready nodes --all --timeout=180s
kubectl -n kube-system rollout status deployment/coredns --timeout=180s
{ kubectl version; kubectl get nodes,pods -A -o wide; } > "$OUT/cluster.txt" 2>&1
run_suite "$KUBECONFIG"
