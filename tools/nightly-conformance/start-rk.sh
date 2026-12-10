#!/usr/bin/env bash
# start-rk.sh : run as root on the venue node (called by node-up.sh). Starts the RELEASE
# rustkube-server-single with the real runtime (anchor/rt/launch) + stock CNI (ptp+portmap),
# host netns, and waits for /readyz.
#
# Env (all optional):
#   RK_BIN          directory holding the release binaries (default: $C/bin)
#   RK_DATA         server data dir (default: /var/lib/rk-conf/data). It must be root-owned 0700 with no
#                   group/world-writable or non-root-owned parent, else PrivateDir::open_root rejects
#                   hostPath staging (false failures).
#   RK_NODE_IFACE   interface whose IPv4 becomes --node-ip (default: the default-route interface)
#   RK_POD_CIDR     --pod-cidr (default: 10.244.0.0/16, the conventional Kubernetes pod network)
#   RK_POD_SUBNET   host-local IPAM subnet for this node (default: 10.244.0.0/24)
#   RK_POD_GATEWAY  gateway inside RK_POD_SUBNET (default: 10.244.0.1)
#   RK_RESOLV_CONF  upstream resolv.conf for pods (default: /run/systemd/resolve/resolv.conf)
set -euo pipefail
C=/var/tmp/rk-conf-nightly
W=$C/work
DATA=${RK_DATA:-/var/lib/rk-conf/data}
BIN=${RK_BIN:-$C/bin}
POD_CIDR=${RK_POD_CIDR:-10.244.0.0/16}
POD_SUBNET=${RK_POD_SUBNET:-10.244.0.0/24}
POD_GW=${RK_POD_GATEWAY:-10.244.0.1}
RESOLV=${RK_RESOLV_CONF:-/run/systemd/resolve/resolv.conf}
K="$C/upstream/bin/kubectl"
mkdir -p "$W" "$W/cni/net.d" "$W/cni/ipam" /run/rustkube-rt
chmod 0700 /run/rustkube-rt
IFACE=${RK_NODE_IFACE:-$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')}
[ -n "$IFACE" ] || { echo "no default-route interface; set RK_NODE_IFACE"; exit 2; }
HOSTIP=$(ip -4 -o addr show "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
[ -n "$HOSTIP" ] || { echo "no IPv4 on $IFACE"; exit 2; }
echo "node-iface=$IFACE"
cat > "$W/cni/net.d/10-rk-conf.conflist" <<CONF
{
  "cniVersion": "1.0.0",
  "name": "rk-conf",
  "plugins": [
    {
      "type": "ptp",
      "ipMasq": true,
      "ipam": {
        "type": "host-local",
        "dataDir": "$W/cni/ipam",
        "ranges": [[{"subnet": "$POD_SUBNET", "gateway": "$POD_GW"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    },
    {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}
  ]
}
CONF
sysctl -qw net.ipv4.ip_forward=1
# No br_netfilter / bridge-nf-call-*: ptp routes pod traffic through the host (no bridge).
mkdir -p /sys/fs/cgroup/rustkube
if ps -eo comm= | grep -qx 'rustkube-server'; then
  echo "server already running; refusing to wipe its data"; exit 3
fi
rm -rf "${DATA:?}"
install -d -o root -g root -m 0700 "$(dirname "$DATA")" "$DATA"
cd "$W"
RUST_LOG="${RUST_LOG:-info}" setsid nohup "$BIN/rustkube-server-single" server --single-node --spawn-runtime --stop-runtime-on-exit \
  --no-coredns \
  --data-dir "$DATA" \
  --bind-addr 0.0.0.0:6443 \
  --advertise-host 127.0.0.1 \
  --metrics-bind-addr 127.0.0.1:10260 \
  --node-name rk-conf-node \
  --node-ip "$HOSTIP" \
  --pod-cidr "$POD_CIDR" \
  --runtime-socket /run/rustkube-rt/rt.sock \
  --runtime-bin-dir "$BIN" \
  --rt-cgroup-parent /sys/fs/cgroup/rustkube \
  --cni-conf-dir "$W/cni/net.d" \
  --cni-bin-dir "$C/cni" \
  --resolv-conf "$RESOLV" \
  > "$W/server.log" 2>&1 < /dev/null &
ok=0
for i in $(seq 1 600); do
  if [ -s "$DATA/admin.kubeconfig" ] && $K --kubeconfig "$DATA/admin.kubeconfig" --request-timeout=3s get --raw /readyz >/dev/null 2>&1; then
    echo "readyz ok after ${i}x0.2s"; ok=1; break
  fi
  sleep 0.2
done
grep -m1 'ready in' "$W/server.log" || true
[ "$ok" = 1 ] || { echo "READYZ_TIMEOUT"; tail -5 "$W/server.log"; exit 4; }
install -m 0600 "$DATA/admin.kubeconfig" "$C/admin.kubeconfig"
