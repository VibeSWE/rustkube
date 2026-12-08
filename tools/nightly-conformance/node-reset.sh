#!/usr/bin/env bash
# Root. Stop the RustKube server + runtime and wipe all state so the next slice gets a fresh cluster.
set -uo pipefail
C=/var/tmp/rk-conf-nightly; W=$C/work; DATA=${RK_DATA:-/var/lib/rk-conf/data}
P=$(ps -eo pid=,comm= | awk '$2=="rustkube-server"{print $1}')
if [ -n "$P" ]; then
  kill -TERM $P
  for i in $(seq 1 90); do kill -0 $P 2>/dev/null || break; sleep 1; done
  kill -KILL $P 2>/dev/null || true
fi
for c in rustkube-anchor rustkube-rt rustkube-launch; do
  for p in $(ps -eo pid=,comm= | awk -v c=$c '$2==c{print $1}'); do kill -KILL $p 2>/dev/null || true; done
done
sleep 1
for m in $(grep -e " $W" -e " $DATA" /proc/mounts | cut -d' ' -f2 | sort -r); do umount -l "$m" 2>/dev/null || true; done
rm -rf "$W/data" "${DATA:?}" "$W/cni/ipam/rk-conf" "$C/admin.kubeconfig"
nft delete table inet rustkube_proxy 2>/dev/null || true
for l in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep '^veth'); do ip link del "$l" 2>/dev/null || true; done
echo "RESET_OK leftover_rk_procs=$(ps -eo comm= | grep -c rustkube) leftover_mounts=$(grep -c -e " $W" -e " $DATA" /proc/mounts)"
