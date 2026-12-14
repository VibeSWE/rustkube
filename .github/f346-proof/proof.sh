#!/usr/bin/env bash
# f346-proof: F-346 (P1, rc17 blocker; coordinator 2026-12-14). After a server restart with the runtime DETACHED
# (--spawn-runtime, no --stop-runtime-on-exit: containers live on), a RUNNING container must still see refreshed payload
# volumes. A RELEASE rustkube single-node server on one GitHub runner, as root (the csi-proof venue without the CSI driver).
#   proof.sh <bin-dir> <side> <out-dir>          side = neg (rc16) | pos
# Cases (`CASE <id> PASS|FAIL|INFO <why>` in <out>/cases.txt):
# Phase A, NO restart (control: is the gap restart-specific or a general in-container rotation gap?):
#   f346_control_token_rotates_no_restart  ctl-1 mounts a projected SA token (expirationSeconds 600, the API minimum): with
#                      no server restart its running container reads a new token (sha + mtime change) within 660 s of the
#                      first read (the kubelet refreshes at ~80% of the TTL)
# Phase B, ONE detached restart. Each pod's container must survive it (same containerID and restartCount): otherwise the
# case is a precondition FAIL, since a fresh container would see fresh mounts and prove nothing.
#   f346_token_rotates_after_detached_restart  tk-1 (token 600 s, no claim): a content change with mtime in [server start,
#                      ready + 30 s] is the restart rewrite (recorded only); the running container must then read a LATER
#                      new token (sha256 inside the container, mtime > ready + 30 s) by ready + 660 s
#   f346_secret_update_visible_after_detached_restart  sec-1 (Secret volume): the Secret is updated AFTER the restart; the
#                      running container reads the new value within 150 s of the update
#   f346_fc02_drift_restart_token  (moved from csi-proof fc02_drift_restart_token) dr-1 also holds a claim on a static
#                      hostPath PV whose nodeAffinity (rk.proof/drift In [yes]) stops matching before the restart (the node
#                      label flips to no), plus a projected token 600 s: after the restart its running container reads a
#                      new token within 660 s of the first read
#   f346_csi_r4_projections_refresh_while_claim_waits  (moved from csi-proof) dr-1's plain ConfigMap, projected ConfigMap +
#                      downwardAPI labels: the ConfigMap and the pod label change after the restart and all three files
#                      refresh in the running container (FailedMount events since the restart reported: claim waiting or not)
# Evidence (root-cause hunt, F-346 worker): per pod, the host mountinfo lines under the pod's kubelet dir and the
# container's own /proc/1/mountinfo payload mounts, before the restart, after it and at the end (mounts-*.txt); token
# sha/mtime samples (tokens.txt); server restarts (restarts.txt); rk.log.
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
# shellcheck disable=SC2329  # cleanup (trap) and until_true predicates are invoked indirectly
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
CASES="f346_control_token_rotates_no_restart f346_token_rotates_after_detached_restart f346_secret_update_visible_after_detached_restart f346_fc02_drift_restart_token f346_csi_r4_projections_refresh_while_claim_waits"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; local c; for c in $CASES; do grep -q "^CASE $c " "$O/cases.txt" || case_line "$c" FAIL "setup: $*"; done; exit 4; }
R=/var/lib/rkf346; D=$R/data; KR=$D/kubelet; KC=$R/admin.kubeconfig; NODE=$(hostname)
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
SECV1=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'); SECV2=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
RK_PID=
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
cleanup() { rc=$?; set +e   # never let a dead server change the exit code here
  kc get pods,pvc,pv -A -o wide >"$O/objects.txt" 2>&1; kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1
  for f in "$O"/*; do [ -f "$f" ] && sed -i -e "s/$SECV1/<secret-v1>/g" -e "s/$SECV2/<secret-v2>/g" "$f"; done
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null; exit "$rc"; }
trap cleanup EXIT

log "[0] $SIDE: $(sha256sum "$B/rustkube" | cut -c1-64) on $NODE ($IP)"
rm -rf "$R"; mkdir -p "$R" "$R/cni/bin" "$R/cni/net.d" "$R/cni/ipam" "$R/drift"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$R/cni/bin"
cat >"$R/cni/net.d/10-rkf346.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkf346", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
mount --make-rshared / || true; mkdir -p /sys/fs/cgroup/rkf346
launch_server() {
  "$B/rustkube-server-single" server --single-node --spawn-runtime \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
    --rt-cgroup-parent /sys/fs/cgroup/rkf346 --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >>"$O/rk.log" 2>&1 & RK_PID=$!
  echo "$(date +%s) start" >>"$O/restarts.txt"; }
node_ready() { [ "$(kc get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
start_server() {
  launch_server
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  until_true 300 node_ready; }
stop_server() { echo "$(date +%s) stop" >>"$O/restarts.txt"; kill -TERM "$RK_PID" 2>/dev/null || true
  for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$RK_PID" 2>/dev/null; then kill -KILL "$RK_PID"; sleep 2; fi; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
: >"$O/rk.log"
start_server || die "server not ready"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server ready"

running() { [ "$(kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
phase() { kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null || echo absent; }
cid() { kc get pod "$1" -o 'jsonpath={.status.containerStatuses[0].containerID}|{.status.containerStatuses[0].restartCount}' 2>/dev/null || true; }
uid_of() { kc get pod "$1" -o 'jsonpath={.metadata.uid}' 2>/dev/null || true; }
tok() { local s m; s=$(kc exec "$1" -- sha256sum /tok/token 2>/dev/null | cut -c1-16) || s=""; m=$(kc exec "$1" -- stat -L -c %Y /tok/token 2>/dev/null) || m=""
  echo "$(date +%s) $1 ${s:-none} ${m:-none}" >>"$O/tokens.txt"; echo "${s:-none} ${m:-none}"; }
incat() { kc exec "$1" -- cat "$2" 2>/dev/null | tr -d '\n' || true; }
mounts() { # <tag> <pod...>: host + in-container payload mounts
  local p u; for p in "${@:2}"; do u=$(uid_of "$p"); { echo "== $1 $p uid=$u"; echo "-- host mountinfo (pod dir)"; { [ -n "$u" ] && grep -F "/pods/$u/" /proc/self/mountinfo; } || true
    echo "-- container /proc/1/mountinfo payload"; kc exec "$p" -- cat /proc/1/mountinfo 2>&1 | grep -E ' /(tok|cfg|pj|sec)( |$)' || true; } >>"$O/mounts-$1.txt" 2>&1; done; }
tokpod() { # name [extra volume yaml]
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"], volumeMounts: [{name: tok, mountPath: /tok}]}]
  volumes: [{name: tok, projected: {sources: [{serviceAccountToken: {path: token, expirationSeconds: 600}}]}}]
EOF
}
# wait_rotation <pod> <t0> <sha0>: poll every 15 s up to 660 s after t0 -> "sha mtime seconds-after-t0"
wait_rotation() { local s m r; while [ $(( $(date +%s) - $2 )) -lt 660 ]; do read -r s m <<<"$(tok "$1")"; [ "$s" != none ] && [ "$s" != "$3" ] && break; sleep 15; done
  echo "$s $m $(( $(date +%s) - $2 ))"; }

log "[A] control: ctl-1 token 600 s, NO restart (up to 660 s)"
tokpod ctl-1
if until_true 180 running ctl-1; then
  c0=$(cid ctl-1); TA=$(date +%s); read -r sa0 ma0 <<<"$(tok ctl-1)"; mounts A-start ctl-1
  read -r sa1 ma1 secs <<<"$(wait_rotation ctl-1 "$TA" "$sa0")"; c1=$(cid ctl-1); mounts A-end ctl-1
  why="no server restart; token sha $sa0 -> $sa1, mtime $ma0 -> $ma1 (${secs}s after the first read); container $c0 -> $c1"
  if [ "$sa0" != none ] && [ "$sa1" != none ] && [ "$sa1" != "$sa0" ] && [ "${ma1:-0}" -gt "${ma0:-0}" ] 2>/dev/null && [ "$c1" = "$c0" ] \
     && [ "$(tail -1 "$O/restarts.txt" | awk '{print $2}')" = start ] && [ "$(grep -c . "$O/restarts.txt")" = 1 ]; then case_line f346_control_token_rotates_no_restart PASS "$why"
  else case_line f346_control_token_rotates_no_restart FAIL "$why"; fi
else case_line f346_control_token_rotates_no_restart FAIL "precondition: ctl-1 never Running ($(phase ctl-1))"; fi
kc delete pod ctl-1 --wait=false >/dev/null 2>&1 || true

log "[B] detached restart: tk-1, sec-1, dr-1"
tokpod tk-1
kc create secret generic rk-f346-sec --from-literal=v="$SECV1" >/dev/null || die "secret"
kc apply -f - >/dev/null <<EOF || die "sec-1"
apiVersion: v1
kind: Pod
metadata: {name: sec-1, namespace: default}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"], volumeMounts: [{name: sec, mountPath: /sec}]}]
  volumes: [{name: sec, secret: {secretName: rk-f346-sec}}]
EOF
kc label node "$NODE" rk.proof/drift=yes --overwrite >/dev/null
kc create configmap rk-f346-cm --from-literal=v=1 >/dev/null || die "configmap"
kc apply -f - >/dev/null <<EOF || die "drift PV/PVC/pod"
apiVersion: v1
kind: PersistentVolume
metadata: {name: rk-f346-drift}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: rk-none
  hostPath: {path: $R/drift, type: DirectoryOrCreate}
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: rk.proof/drift, operator: In, values: ["yes"]}]}]}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: rk-f346-drift, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: rk-none, volumeName: rk-f346-drift, resources: {requests: {storage: 1Gi}}}
---
apiVersion: v1
kind: Pod
metadata: {name: dr-1, namespace: default, labels: {rk.proof/pj: before}}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 2
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "while true; do date +%s > /data/hb; sleep 2; done"]
    volumeMounts: [{name: v, mountPath: /data}, {name: cfg, mountPath: /cfg}, {name: tok, mountPath: /tok}, {name: pj, mountPath: /pj}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-f346-drift}}, {name: cfg, configMap: {name: rk-f346-cm}},
            {name: tok, projected: {sources: [{serviceAccountToken: {path: token, expirationSeconds: 600}}]}},
            {name: pj, projected: {sources: [{configMap: {name: rk-f346-cm, items: [{key: v, path: v}]}}, {downwardAPI: {items: [{path: labels, fieldRef: {fieldPath: metadata.labels}}]}}]}}]
EOF
ok=1; for p in tk-1 sec-1 dr-1; do until_true 180 running "$p" || ok=0; done
[ $ok = 1 ] || die "phase B pods not Running: tk-1 $(phase tk-1) sec-1 $(phase sec-1) dr-1 $(phase dr-1)"
TT=$(date +%s); read -r st0 mt0 <<<"$(tok tk-1)"; read -r sd0 md0 <<<"$(tok dr-1)"; sv0=$(incat sec-1 /sec/v)
ct0=$(cid tk-1); cs0=$(cid sec-1); cd0=$(cid dr-1); mounts B-before tk-1 sec-1 dr-1
[ "$sv0" = "$SECV1" ] || log "sec-1 reads '${sv0:0:6}...' before the restart (want the v1 value)"
kc label node "$NODE" rk.proof/drift=no --overwrite >/dev/null   # dr-1's PV nodeAffinity no longer matches
log "[B1] server restart, runtime detached (SIGTERM; no --stop-runtime-on-exit)"
stop_server; sleep 3
T_SS=$(date +%s); start_server || log "server restart: not ready"
T_RS=$(date +%s); mounts B-after-restart tk-1 sec-1 dr-1
ct1=$(cid tk-1); cs1=$(cid sec-1); cd1=$(cid dr-1)
kc patch secret rk-f346-sec --type=merge -p "{\"stringData\": {\"v\": \"$SECV2\"}}" >/dev/null && T_SEC=$(date +%s) || T_SEC=""
kc patch configmap rk-f346-cm --type=merge -p '{"data": {"v": "3"}}' >/dev/null || true
kc label pod dr-1 rk.proof/pj=after --overwrite >/dev/null 2>&1 || true; T_PJ=$(date +%s)
log "[B2] watching tk-1/dr-1 tokens in the container (rotation after the restart rewrite, to +660 s after $T_RS), sec-1 (150 s after the update), dr-1 projections"
# r2 (coordinator, after repro 49315833751): a token CONTENT change (sha256 read inside the container) whose mtime falls in
# [server start, restart + 30 s] is the restart rewrite (recorded, not counted); the case needs a LATER content change (a
# rotation by the restarted server), seen in the running container by restart + 660 s.
WRW=$(( T_RS + 30 ))
st1=$st0 mt1=$mt0 sd1=$sd0 md1=$md0 t_tk="" t_dr="" t_sec="" t_cfg="" sv1="" cfg="" pjv="" pjl=""
stb=$st0 sdb=$sd0 rw_tk="none" rw_dr="none" n_tk=0 n_dr=0
while :; do now=$(date +%s)
  if [ -z "$t_tk" ]; then read -r st1 mt1 <<<"$(tok tk-1)"
    if [ "$st1" != none ] && [ "$st1" != "$stb" ]; then n_tk=$(( n_tk + 1 ))
      if [ "${mt1:-0}" -ge "$T_SS" ] && [ "${mt1:-0}" -le "$WRW" ] 2>/dev/null; then rw_tk="$stb->$st1@$mt1"; stb=$st1; else t_tk=$now; fi; fi; fi
  if [ -z "$t_dr" ]; then read -r sd1 md1 <<<"$(tok dr-1)"
    if [ "$sd1" != none ] && [ "$sd1" != "$sdb" ]; then n_dr=$(( n_dr + 1 ))
      if [ "${md1:-0}" -ge "$T_SS" ] && [ "${md1:-0}" -le "$WRW" ] 2>/dev/null; then rw_dr="$sdb->$sd1@$md1"; sdb=$sd1; else t_dr=$now; fi; fi; fi
  if [ -z "$t_sec" ] && [ -n "$T_SEC" ]; then sv1=$(incat sec-1 /sec/v); [ "$sv1" = "$SECV2" ] && t_sec=$now; fi
  if [ -z "$t_cfg" ]; then cfg=$(incat dr-1 /cfg/v); pjv=$(incat dr-1 /pj/v); pjl=$(kc exec dr-1 -- cat /pj/labels 2>/dev/null | grep -F 'rk.proof/pj=' | tr -d '\n' || true)
    [ "$cfg" = 3 ] && [ "$pjv" = 3 ] && [ "$pjl" = 'rk.proof/pj="after"' ] && t_cfg=$now; fi
  [ -n "$t_tk" ] && [ -n "$t_dr" ] && [ -n "$t_sec" ] && [ -n "$t_cfg" ] && break
  [ $(( now - T_RS )) -ge 660 ] && { [ -z "$T_SEC" ] || [ $(( now - T_SEC )) -ge 150 ]; } && break
  sleep 10
done
mounts B-end tk-1 sec-1 dr-1; ct2=$(cid tk-1); cs2=$(cid sec-1); cd2=$(cid dr-1)
fm=$(kc get events --field-selector involvedObject.name=dr-1 -o json 2>/dev/null | python3 -I -c 'import json, sys
from datetime import datetime, timezone
t = int(sys.argv[1]); n = 0
for e in json.load(sys.stdin)["items"]:
    ts = e.get("lastTimestamp") or e.get("eventTime") or ""
    if e.get("reason") == "FailedMount" and ts and datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() >= t: n += 1
print(n)' "$T_RS" 2>/dev/null || echo "?")
survived() { [ -n "$1" ] && [ "$1" = "$2" ] && [ "$2" = "$3" ]; }
pre="server start $T_SS, ready $T_RS ($(grep -c start "$O/restarts.txt") starts)"
# tk-1
why="$pre; tk-1 container $ct0 -> $ct1 -> $ct2; pre-restart token $st0 (mtime $mt0); restart rewrite $rw_tk; rotation after it: $([ -n "$t_tk" ] && echo "$stb -> $st1 mtime $mt1, seen in the container +$(( t_tk - T_RS ))s after ready" || echo "none (last $st1 mtime $mt1)") (limit 660 s); content changes $n_tk"
echo "VAL tk_restart_rewrite $rw_tk" >>"$O/values.txt"; echo "VAL tk_rotation_after_restart ${t_tk:+$(( t_tk - T_RS ))s}" >>"$O/values.txt"
if ! survived "$ct0" "$ct1" "$ct2"; then case_line f346_token_rotates_after_detached_restart FAIL "precondition: the container did not survive the restart (not a detached restart) :: $why"
elif [ -n "$t_tk" ] && [ "$t_tk" -gt "$T_RS" ] && [ "${mt1:-0}" -gt "$WRW" ] 2>/dev/null; then case_line f346_token_rotates_after_detached_restart PASS "$why"
else case_line f346_token_rotates_after_detached_restart FAIL "$why"; fi
# sec-1
why="$pre; sec-1 container $cs0 -> $cs1 -> $cs2; Secret updated at ${T_SEC:-never}; new value seen in the container $([ -n "$t_sec" ] && echo "+$(( t_sec - T_SEC ))s after the update" || echo never) (limit 150 s); before the restart it read the v1 value: $([ "$sv0" = "$SECV1" ] && echo yes || echo no)"
if ! survived "$cs0" "$cs1" "$cs2"; then case_line f346_secret_update_visible_after_detached_restart FAIL "precondition: the container did not survive the restart :: $why"
elif [ -n "$t_sec" ] && [ $(( t_sec - T_SEC )) -le 150 ] && [ "$sv0" = "$SECV1" ]; then case_line f346_secret_update_visible_after_detached_restart PASS "$why"
else case_line f346_secret_update_visible_after_detached_restart FAIL "$why"; fi
# dr-1
dpre="$pre; dr-1 container $cd0 -> $cd1 -> $cd2; PV nodeAffinity drifted (node label rk.proof/drift=no) before the restart; FailedMount events since the restart: $fm (claim waiting: $([ "$fm" != 0 ] && [ "$fm" != "?" ] && echo yes || echo no)); dr-1 $(phase dr-1)"
why="$dpre; pre-restart token $sd0 (mtime $md0); restart rewrite $rw_dr; rotation after it: $([ -n "$t_dr" ] && echo "$sdb -> $sd1 mtime $md1, seen in the container +$(( t_dr - T_RS ))s after ready" || echo "none (last $sd1 mtime $md1)") (limit 660 s); content changes $n_dr"
echo "VAL dr_restart_rewrite $rw_dr" >>"$O/values.txt"; echo "VAL dr_rotation_after_restart ${t_dr:+$(( t_dr - T_RS ))s}" >>"$O/values.txt"
if ! survived "$cd0" "$cd1" "$cd2"; then case_line f346_fc02_drift_restart_token FAIL "precondition: the container did not survive the restart :: $why"
elif [ -n "$t_dr" ] && [ "$t_dr" -gt "$T_RS" ] && [ "${md1:-0}" -gt "$WRW" ] 2>/dev/null; then case_line f346_fc02_drift_restart_token PASS "$why"
else case_line f346_fc02_drift_restart_token FAIL "$why"; fi
why="$dpre; ConfigMap v=3 + label rk.proof/pj=after at $T_PJ: /cfg/v=${cfg:-none} /pj/v=${pjv:-none} /pj/labels ${pjl:-none}, all seen $([ -n "$t_cfg" ] && echo "+$(( t_cfg - T_PJ ))s later" || echo never); token rotation after the restart rewrite: ${t_dr:+yes}"
if ! survived "$cd0" "$cd1" "$cd2"; then case_line f346_csi_r4_projections_refresh_while_claim_waits FAIL "precondition: the container did not survive the restart :: $why"
elif [ -n "$t_cfg" ] && [ -n "$t_dr" ] && [ "$t_dr" -gt "$T_RS" ]; then case_line f346_csi_r4_projections_refresh_while_claim_waits PASS "$why"
else case_line f346_csi_r4_projections_refresh_while_claim_waits FAIL "$why"; fi
log "done: $(grep -c ' PASS ' "$O/cases.txt") PASS, $(grep -c ' FAIL ' "$O/cases.txt") FAIL"
exit 0
