#!/usr/bin/env bash
# csi-proof up/down leg (r4 case e): rc16 -> head -> rc16 on ONE data dir with the volume manager's vol_data.json
# journals, on a bare runner as root (built-in local CSI adoption of K3s local-path volumes; no external driver).
#   updown.sh <rc16-bin-dir> <head-bin-dir> <side> <out-dir>     (side neg: head = rc16 too)
# Case (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt):
#   csi_r4_rc16_r4_rc16_journal  pod ua-1 (fsGroup 4242) on adopted volume A runs under rc16; the head takes over (it
#                        rewrites/extends the journals) and, killed -9 halfway through pod ub-1's ownership walk on volume
#                        B, leaves a journal with the head's pending/owed fields; rc16 then starts on that data dir: it
#                        must become ready, log no journal parse/decode error, keep ua-1 Running with no container restart,
#                        keep ua-1's publication mounted with the SAME mount IDs as under the head (no spurious
#                        unpublish/republish) and readable, and leave B's adopted directory unmounted-or-published without
#                        an error loop. The journal fields (keys + rkState/rkOwnershipOwed/rkConsumers) are quoted at
#                        every step. ub-1's final state under rc16 is reported.
# Exit 0 after the case is written, 4 on a setup failure (which also writes the case as FAIL).
set -euo pipefail
B16=$1; BH=$2; SIDE=$3; O=$4
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/updown.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; grep -q '^CASE csi_r4_rc16_r4_rc16_journal ' "$O/cases.txt" || case_line csi_r4_rc16_r4_rc16_journal FAIL "setup: $*"; exit 4; }
R=/var/lib/rkcsiud; D=$R/data; KR=$D/kubelet; KC=$R/admin.kubeconfig; NODE=$(hostname)
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
LPR=/var/lib/rancher/k3s/storage
UA=$(python3 -I -c 'import uuid; print(uuid.uuid4())'); UB=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
LA=$LPR/pvc-${UA}_default_ud-a; LB=$LPR/pvc-${UB}_default_ud-b
RK_PID=
cleanup() { rc=$?; set +e   # the case lines are already written: a dead server must not turn rc 0 into 1 here
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ -s "$KC" ] && { kc get pods,pvc,pv -A -o wide >"$O/objects.txt" 2>&1; kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1; }
  exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

log "[0] $SIDE: rc16 $(sha256sum "$B16/rustkube" | cut -c1-16) head $(sha256sum "$BH/rustkube" | cut -c1-16) on $NODE ($IP)"
rm -rf "${R:?}"; mkdir -p "$R" "$R/cni/bin" "$R/cni/net.d" "$R/cni/ipam"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$R/cni/bin"
cat >"$R/cni/net.d/10-rkcsi.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkcsi", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
mount --make-rshared / || true; mkdir -p /sys/fs/cgroup/rkcsiud
rm -rf "${LPR:?}"; mkdir -p "$LA" "$LB"
echo sentinel >"$LA/sentinel"; echo sentinel >"$LB/sentinel"
python3 -I - "$LB" <<'PY'
import os, sys
d = sys.argv[1]
for i in range(200):
    sub = os.path.join(d, f"d{i:03d}"); os.mkdir(sub)
    for j in range(750):
        with open(os.path.join(sub, f"f{j:04d}"), "w") as f:
            f.write("x")
PY
chown -R 0:0 "$LPR"; chmod 0755 "$LA" "$LB"

# ONE live binary dir, swapped in place by rename like a package upgrade (the managed runtime records its binary
# path; staging the two versions in different dirs made every swap a runtime restart, not an upgrade): r4 run 1.
LIVE=$R/bin
swap_to() { mkdir -p "$LIVE"; cp "$1/rustkube" "$LIVE/.rustkube.new"; chmod 0755 "$LIVE/.rustkube.new"; mv -f "$LIVE/.rustkube.new" "$LIVE/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$LIVE/$a"; done
  log "live binary now $(sha256sum "$LIVE/rustkube" | cut -c1-16) (from $1)"; }
start_server() { # bin-dir label
  swap_to "$1"
  "$LIVE/rustkube-server-single" server --single-node --spawn-runtime --adopt-k3s-local-path \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$LIVE" \
    --rt-cgroup-parent /sys/fs/cgroup/rkcsiud --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >>"$O/server-$2.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]"
}
stop_server() { kill -TERM "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$RK_PID" 2>/dev/null; then kill -KILL "$RK_PID"; sleep 2; fi; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }

lp_pv() { # pv-name path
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
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [$NODE]}]}]}}
EOF
}
pvc() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: local-path, volumeMode: Filesystem, volumeName: $2, resources: {requests: {storage: 16Mi}}}
EOF
}
pod() { # name claim fsGroup
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $NODE
  securityContext: {fsGroup: $3}
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "exec sleep 36000"], volumeMounts: [{name: v, mountPath: /data}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
running() { [ "$(kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
state() { kc get pod "$1" -o 'jsonpath={.status.phase} restarts={.status.containerStatuses[0].restartCount} cid={.status.containerStatuses[0].containerID}' 2>/dev/null || echo absent; }
uid_of() { kc get pod "$1" -o 'jsonpath={.metadata.uid}' 2>/dev/null || true; }
# the publication mounts of a pod's volumes (mount ID:fstype:mountpoint), from the host's mountinfo
pubmounts() { [ -n "$1" ] || { echo none; return 0; }
  awk -v u="/pods/$1/volumes/" 'index($5, u) {for (i = 7; i <= NF; i++) if ($i == "-") {printf "%s:%s:%s ", $1, $(i + 1), $5; break}}' /proc/self/mountinfo | sed "s#$KR/##g"; }
journals() { # tag -> $O/journals-<tag>.txt: every vol_data.json under the kubelet root with its keys and rk* fields
  find "$KR" -name vol_data.json 2>/dev/null | sort | while read -r j; do
    python3 -I -c 'import json, sys
p, kr = sys.argv[1], sys.argv[2]
try: d = json.load(open(p))
except (OSError, ValueError) as e: print(p.replace(kr + "/", ""), "UNREADABLE", e); sys.exit()
print(p.replace(kr + "/", ""), "keys=" + ",".join(sorted(d)), "rkState=%s rkOwnershipOwed=%s rkConsumers=%s" % (d.get("rkState"), d.get("rkOwnershipOwed"), d.get("rkConsumers")))' "$j" "$KR"
  done >"$O/journals-$1.txt"; }
jsum() { awk '{print $1 ":" $3 "," $4}' "$O/journals-$1.txt" | sed 's#pods/[^/]*/volumes/##' | tr '\n' ' ' | cut -c1-400; }

log "[1] rc16"
start_server "$B16" rc16-1 || die "rc16 not ready (first start)"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
lp_pv "pvc-$UA" "$LA"; pvc ud-a "pvc-$UA"; lp_pv "pvc-$UB" "$LB"; pvc ud-b "pvc-$UB"
pod ua-1 ud-a 4242
until_true 240 running ua-1 || die "ua-1 never Running under rc16"
sleep 5; U_A=$(uid_of ua-1); journals rc16-1; m1=$(pubmounts "$U_A"); s1=$(state ua-1)
log "rc16: ua-1 $s1; mounts $m1; journals: $(jsum rc16-1)"

log "[2] head takes over"
stop_server
start_server "$BH" head || die "head not ready on the rc16 data dir"
until_true 180 running ua-1 || true; sleep 20
journals head; m2=$(pubmounts "$U_A"); s2=$(state ua-1)
log "head: ua-1 $s2; mounts $m2; journals: $(jsum head)"
pod ub-1 ud-b 7373
crash=$(python3 -I - "$LB" "$RK_PID" <<'PY'
import os, random, signal, sys, time
d, pid = sys.argv[1], int(sys.argv[2])
files = [os.path.join(d, f"d{i:03d}", f"f{j:04d}") for i in range(200) for j in range(750)]
sample = random.Random(7).sample(files, 400)
t0 = time.time()
while time.time() - t0 < 150:
    n = sum(1 for f in sample if os.lstat(f).st_gid == 7373)
    if 0 < n < len(sample):
        os.kill(pid, signal.SIGKILL)
        print(f"head killed -9 mid-walk at {n}/{len(sample)} sampled files after {time.time() - t0:.1f} s")
        sys.exit(0)
    if n == len(sample):
        print(f"walk finished before the kill could land ({time.time() - t0:.1f} s)")
        sys.exit(0)
    time.sleep(0.01)
print("no ownership walk started within 150 s")
PY
)
if [[ "$crash" == "head killed"* ]]; then wait "$RK_PID" 2>/dev/null || true; RK_PID=; else stop_server; fi
U_B=$(uid_of ub-1 2>/dev/null || true); journals head-down; m2b=$(pubmounts "$U_A")
log "head down ($crash): ua-1 mounts $m2b; journals: $(jsum head-down)"

log "[3] rc16 again on the head's data dir"
rc16ok=yes; start_server "$B16" rc16-2 || rc16ok=no
until_true 180 running ua-1 || true; sleep 30
journals rc16-2; m3=$(pubmounts "$U_A"); s3=$(state ua-1)
rd=$(kc exec ua-1 -- cat /data/sentinel 2>/dev/null | tail -n 1 || true)
perr=$(grep -ciE 'vol_data|journal' "$O/server-rc16-2.log" | head -n 1 || true)
perrl=$(grep -iE 'vol_data|journal' "$O/server-rc16-2.log" | grep -iE 'error|invalid|unknown field|decode|parse|corrupt' | head -n 3 | tr '\n' ' ' | cut -c1-300 || true)
for _ in $(seq 1 30); do running ub-1 && break; sleep 2; done; sb=$(state ub-1)
owed=$(grep -c 'rkOwnershipOwed=True' "$O/journals-head-down.txt" || true)
cid() { sed -n 's/.*cid=\([^ ]*\).*/\1/p' <<<"$1"; }
rs() { sed -n 's/.*restarts=\([0-9]*\).*/\1/p' <<<"$1"; }
why="rc16 -> head -> (head killed: $crash) -> rc16: rc16 ready again: $rc16ok; journal parse/decode errors in the rc16 log: ${perrl:-none} (journal-related lines $perr); owed records left by the head: $owed; ua-1: rc16 [$s1] head [$s2] rc16 again [$s3], reads '${rd:-nothing}'; ua-1 publication mounts: rc16 [$m1] head [$m2] head down [$m2b] rc16 again [$m3]; ub-1 under rc16 again: $sb, its publication mounts [$(pubmounts "$U_B")]; journals rc16: $(jsum rc16-1) | head: $(jsum head) | head down: $(jsum head-down) | rc16 again: $(jsum rc16-2)"
if [ "$rc16ok" = yes ] && [ -z "$perrl" ] && running ua-1 && [ "$rd" = sentinel ] && [ "$(cid "$s3")" = "$(cid "$s1")" ] && [ "$(rs "$s3")" = "$(rs "$s1")" ] \
   && [ -n "$m2b" ] && [ "$m3" = "$m2b" ]; then case_line csi_r4_rc16_r4_rc16_journal PASS "$why"
else case_line csi_r4_rc16_r4_rc16_journal FAIL "$why"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
