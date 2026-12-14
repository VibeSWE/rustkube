#!/usr/bin/env bash
# csi-proof reboot leg: adopted local-path `local` PVs (K3s layout, Retain + ownership handoff, the homelab shape) on a
# RELEASE rustkube single-node server inside ONE booted systemd-nspawn node (rkn1 of
# tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh), so a host reboot is real: `machinectl poweroff` + `start`.
# The server runs as a systemd unit of the node (KillMode=process, enabled at boot, no --stop-runtime-on-exit).
# The upstream hostpath CSI driver is NOT used here (only the built-in local CSI adoption path).
#   reboot.sh <bin-dir> <side> <out-dir> [default|persistent]
# r8 (coordinator 2026-12-14): the counted cases run on the DEFAULT /run runtime layout (no --runtime-socket), so they test
#   CSI without F-340. `persistent` (--runtime-socket under /var/lib, the r7 shape) writes every line as
#   <id>_f340_info INFO [F-340] (expected red until F-340 lands: after the reboot every container, coredns included, failed
#   "launcher setup failed: Invalid argument (os error 22)" on both r7 heads). reboot_coredns_control_info records whether
#   the volume-less coredns pod runs on the new boot (the control that separates a runtime failure from a CSI one).
# Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt):
#   fc05_reboot_one_walk     (r3 case 2) pod rb-own (fsGroup 4242) on adopted volume A: the first mount sets root gid 4242;
#                            a gid-0 0600 file planted afterwards is NOT walked by a server restart (0 walks), IS walked
#                            after a reboot (the pod's first setup on the new boot: 1 walk), and a second gid-0 file
#                            planted once the pod runs again stays gid 0 for 90 s (no further walk)
#   fc05_adopted_survives_restart_reboot  (r3 case 7) pod rb-data (fsGroup 4343) on adopted volume B with 1 MiB of planted
#                            random bytes: after a server restart AND after a reboot the pod runs and both the host-side
#                            and in-pod sha256 equal the planted sha256
# Exit 0 after the cases are written, 4 on a setup failure.
# shellcheck disable=SC2329  # cleanup (trap) and srv_ready/node_ready (until_true) are invoked indirectly
set -euo pipefail
B=$1; SIDE=$2; O=$3; LAYOUT=${4:-default}
case "$LAYOUT" in default) RTSOCK="" ;; persistent) RTSOCK=" --runtime-socket /var/lib/rkcsi/rt/rt.sock" ;; *) echo "layout: default|persistent" >&2; exit 2 ;; esac
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
N=rkn1; IP=10.77.0.11; NR=/var/lib/machines/$N
W=/var/tmp/rk-csireboot; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
KC=$W/admin.kubeconfig
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
LPR=/var/lib/rancher/k3s/storage   # node path
UA=$(python3 -I -c 'import uuid; print(uuid.uuid4())'); UB=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
LA=$LPR/pvc-${UA}_default_rb-own; LB=$LPR/pvc-${UB}_default_rb-data   # node paths; host view = $NR$LA
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/reboot.log"; }
case_line() { if [ "$LAYOUT" = persistent ]; then echo "CASE ${1}_f340_info INFO [F-340] persistent run dir (expected red until F-340 lands): would-be $2 ${*:3}"
  else echo "CASE $1 $2 ${*:3}"; fi | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"   # every reboot case not yet written counts as FAIL (r3: the venue failed, nothing counted)
  local c; for c in $(awk '$1 == "reboot" {print $2}' "$HERE/expected.txt" 2>/dev/null); do
    grep -q "^CASE ${c}[ _]" "$O/cases.txt" || case_line "$c" FAIL "setup: $*"; done; exit 4; }
on() { echo "[$N] $1" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$N" 'sudo -n bash -uo pipefail -s' <<<"$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
cleanup() { rc=$?; set +e   # never let a dead server change the exit code here
  on "journalctl -u rkcsi.service --no-pager -b -2 2>/dev/null | tail -c 300000; echo '=== boot -1'; journalctl -u rkcsi.service --no-pager -b -1 2>/dev/null | tail -c 300000; echo '=== this boot'; journalctl -u rkcsi.service --no-pager -b 0 | tail -c 400000" >"$O/server.log" 2>&1 || true
  [ -s "$KC" ] && { kc get nodes,pods,pvc,pv -A -o wide >"$O/objects.txt" 2>&1; kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1; }
  rm -f "$KC"; exit "$rc"; }
trap cleanup EXIT

log "[0] $SIDE: $(sha256sum "$B/rustkube" | cut -c1-64), nspawn venue, runtime layout $LAYOUT"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
for m in rkn2 rkn3; do machinectl poweroff "$m" >/dev/null 2>&1 || true; done   # one node is the subject
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
install -D -m 0755 "$B/rustkube" "$NR/usr/local/bin/rustkube"
for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$NR/usr/local/bin/$a"; done
install -d -m 0755 "$NR/opt/rkcsi/cni/bin" "$NR/etc/rkcsi/net.d"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$NR/opt/rkcsi/cni/bin"
cat >"$NR/etc/rkcsi/net.d/10-rkcsi.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkcsi", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "/var/lib/rkcsi/cni-ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
# Adopted local-path directories exist before the server first starts (a cutover host); owned by root.
rm -rf "${NR:?}$LPR"; mkdir -p "$NR$LA" "$NR$LB"
echo sentinel >"$NR$LA/sentinel"; echo sentinel >"$NR$LB/sentinel"
head -c 1048576 /dev/urandom >"$NR$LB/data.bin"; SHA=$(sha256sum "$NR$LB/data.bin" | cut -c1-64)
chown -R 0:0 "$NR/var/lib/rancher"; chmod 0755 "$NR$LA" "$NR$LB"; chmod 0644 "$NR$LA/sentinel" "$NR$LB/sentinel" "$NR$LB/data.bin"
cat >"$NR/etc/systemd/system/rkcsi.service" <<EOU
[Unit]
Description=RustKube single-node server (csi-proof reboot leg)
After=network-online.target
[Service]
ExecStartPre=/bin/mount --make-rshared /
ExecStartPre=/bin/mkdir -p /sys/fs/cgroup/rkcsi /var/lib/rkcsi
ExecStartPre=/usr/bin/install -d -m 0700 /var/lib/rkcsi/rt
ExecStart=/usr/local/bin/rustkube-server-single server --single-node --spawn-runtime --adopt-k3s-local-path --data-dir /var/lib/rkcsi/data --kubeconfig /var/lib/rkcsi/admin.kubeconfig --bind-addr 0.0.0.0:6443 --advertise-host $IP --metrics-bind-addr 127.0.0.1:10259 --node-name $N --node-ip $IP --pod-cidr 10.244.0.0/16$RTSOCK --runtime-bin-dir /usr/local/bin --rt-cgroup-parent /sys/fs/cgroup/rkcsi --cni-conf-dir /etc/rkcsi/net.d --cni-bin-dir /opt/rkcsi/cni/bin
KillMode=process
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOU
on "mkdir -p /var/log/journal; systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1; journalctl --flush >/dev/null 2>&1; true" >/dev/null 2>&1 || true   # keep the pre-reboot server log
on "systemctl daemon-reload && systemctl enable --now rkcsi.service" >"$O/unit.log" 2>&1 || { cat "$O/unit.log"; die "rkcsi.service"; }
srv_ready() { [ -s "$NR/var/lib/rkcsi/admin.kubeconfig" ] || return 1
  sed "s#server: https://[^ ]*#server: https://$IP:6443#" "$NR/var/lib/rkcsi/admin.kubeconfig" >"$KC"; chmod 0600 "$KC"
  kc get --raw=/readyz >/dev/null 2>&1; }
node_ready() { [ "$(kc get node "$N" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
until_true 300 srv_ready || die "server readyz"
until_true 300 node_ready || die "node Ready"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server ready in $N"

lp_pv() { # pv-name node-path
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $1
  annotations: {pv.kubernetes.io/provisioned-by: rancher.io/local-path, local.csi.rustkube.io/ownership-handoff: "true"}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: local-path
  local: {path: $2}
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [$N]}]}]}}
EOF
}
pvc() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: local-path, volumeMode: Filesystem, volumeName: $2, resources: {requests: {storage: 16Mi}}}
EOF
}
pod() { # name claim fsGroup cmd
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $N
  securityContext: {fsGroup: $3}
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "$4; exec sleep 36000"], volumeMounts: [{name: v, mountPath: /data}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
running() { [ "$(kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ] && \
  [ "$(kc get pod "$1" -o 'jsonpath={.status.containerStatuses[0].ready}' 2>/dev/null)" = true ]; }
phase() { kc get pod "$1" -o 'jsonpath={.status.phase} restarts={.status.containerStatuses[0].restartCount}' 2>/dev/null || echo absent; }
gid() { stat -c %g "$NR$1" 2>/dev/null || echo "?"; }
starts() { wc -l <"$NR$LA/starts" 2>/dev/null || echo 0; }
in_sha() { kc exec rb-data -- sha256sum /data/data.bin 2>/dev/null | cut -c1-64 || true; }
host_sha() { sha256sum "$NR$LB/data.bin" 2>/dev/null | cut -c1-64 || true; }

lp_pv "pvc-$UA" "$LA"; pvc rb-own "pvc-$UA"
lp_pv "pvc-$UB" "$LB"; pvc rb-data "pvc-$UB"
pod rb-own rb-own 4242 'echo start >> /data/starts'
pod rb-data rb-data 4343 'true'
until_true 240 running rb-own || true; until_true 240 running rb-data || true
log "[2] pods: rb-own $(phase rb-own), rb-data $(phase rb-data)"
g_first=$(gid "$LA"); s0=$(starts)
echo private >"$NR$LA/post1"; chown 0:0 "$NR$LA/post1"; chmod 0600 "$NR$LA/post1"
sha0_in=$(in_sha)

log "[3] server restart (systemctl restart rkcsi in the node)"
on "systemctl restart rkcsi.service" >/dev/null 2>&1 || log "restart command failed"
sleep 5; until_true 300 srv_ready || log "server not ready after restart"; until_true 300 node_ready || true
until_true 180 running rb-own || true; until_true 180 running rb-data || true
sleep 20
g_post1_restart=$(gid "$LA/post1"); st_restart="rb-own $(phase rb-own) rb-data $(phase rb-data)"; s1=$(starts)
sha1_in=$(in_sha); sha1_host=$(host_sha)

log "[4] reboot (machinectl poweroff + start)"
reboot_node() {
  machinectl poweroff "$N" >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do machinectl show "$N" >/dev/null 2>&1 || break; sleep 1; done
  machinectl show "$N" >/dev/null 2>&1 && return 1
  machinectl start "$N" || return 1
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
  on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control; mount --make-rshared / || true'; }
rebooted=no; reboot_node && rebooted=yes
boot=$(on 'cut -d. -f1 /proc/uptime; systemctl is-active rkcsi.service' 2>/dev/null | tr '\n' ' ' || true)
until_true 300 srv_ready || log "server not ready after reboot"; until_true 300 node_ready || true
for _ in $(seq 1 300); do [ "$(starts)" -gt "$s1" ] && running rb-own && break; sleep 1; done
until_true 240 running rb-data || true
sleep 10
cdl=$(kc get pods -n kube-system -l k8s-app=kube-dns -o 'jsonpath={range .items[*]}{.metadata.name} {.status.phase} ready={.status.containerStatuses[0].ready} restarts={.status.containerStatuses[0].restartCount} waiting={.status.containerStatuses[0].state.waiting.reason}{"; "}{end}' 2>/dev/null || true)
lfl=$(kc get events -A -o 'jsonpath={range .items[*]}{.message}{"\n"}{end}' 2>/dev/null | grep -c 'launcher setup failed' || true)
echo "CASE reboot_coredns_control_info INFO layout $LAYOUT, rebooted: $rebooted: coredns (no volume) after the reboot: ${cdl:-none}; 'launcher setup failed' events: $lfl" | tee -a "$O/cases.txt"
g_post1_reboot=$(gid "$LA/post1"); g_root_reboot=$(gid "$LA"); s2=$(starts); st_reboot="rb-own $(phase rb-own) rb-data $(phase rb-data)"
echo private >"$NR$LA/post2"; chown 0:0 "$NR$LA/post2"; chmod 0600 "$NR$LA/post2"; chgrp 0 "$NR$LA/post1"
sleep 90
g_post2=$(gid "$LA/post2"); g_post1_late=$(gid "$LA/post1")
sha2_in=$(in_sha); sha2_host=$(host_sha)

why="rebooted: $rebooted (node uptime/unit after start: $boot); first mount root gid $g_first (want 4242); post1 (gid 0 after the first mount) after server restart: gid $g_post1_restart (want 0, $st_restart, container starts $s0 -> $s1); after reboot: container starts $s1 -> $s2, root gid $g_root_reboot, post1 gid $g_post1_reboot (want 4242: one walk), $st_reboot; then post2 + post1 reset to gid 0, 90 s later: post2 $g_post2 post1 $g_post1_late (want 0 0: no second walk)"
if [ "$rebooted" = yes ] && [ "$g_first" = 4242 ] && [ "$g_post1_restart" = 0 ] && [ "$s1" = "$s0" ] && [ "$s2" -gt "$s1" ] \
   && [ "$g_post1_reboot" = 4242 ] && [ "$g_post2" = 0 ] && [ "$g_post1_late" = 0 ] && running rb-own; then
  case_line fc05_reboot_one_walk PASS "$why"
else case_line fc05_reboot_one_walk FAIL "$why"; fi
why="planted sha256 ${SHA:0:16}; in pod at start ${sha0_in:0:16}; after server restart in pod ${sha1_in:0:16} host ${sha1_host:0:16}; after reboot (rebooted: $rebooted) in pod ${sha2_in:0:16} host ${sha2_host:0:16}; $st_reboot"
if [ "$rebooted" = yes ] && [ "$sha0_in" = "$SHA" ] && [ "$sha1_in" = "$SHA" ] && [ "$sha1_host" = "$SHA" ] && [ "$sha2_in" = "$SHA" ] && [ "$sha2_host" = "$SHA" ] && running rb-data; then
  case_line fc05_adopted_survives_restart_reboot PASS "$why"
else case_line fc05_adopted_survives_restart_reboot FAIL "$why"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
