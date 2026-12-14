#!/usr/bin/env bash
# F-336 release proof (coordinator 2026-12-14): stopping the server must not wait out an in-flight graceful pod kill.
#   proof.sh <bin-dir> neg|pos|kind <out-dir>        (as root, on ONE GitHub-hosted runner; never a homelab)
# Venue (neg/pos): one `rustkube server --single-node --spawn-runtime` on the runner (the f349 venue), the managed runtime
# DETACHED (default: it outlives the server). kind: the upstream v1.37.3 kubelet in a single-node kind cluster, stopped
# with `systemctl stop kubelet` in the node container (containerd keeps the container).
# Pod f336 (terminationGracePeriodSeconds 3600): container `main` IGNORES SIGTERM (appends the epoch to /r/sigterm and
# carries on), heartbeats /r/hb every 0.2 s, appends its start epoch to /r/start; preStop appends to /r/prestop and sleeps
# 1 s (hostPath /var/tmp/rkf336 -> /r).
# Sequence: DELETE (grace 3600) -> wait for the first SIGTERM (graceful kill in flight) -> stop the server / kubelet
# (SIGTERM; capped at 60 s, then SIGKILL so the run goes on) -> 5 s -> start it again -> 60 s observation -> force delete
# (grace 0) -> pod gone and container dead.
# Cases ([blocker] tags; [parity] = general evidence):
#   f336_server_stop_prompt_with_3600s_kill_in_flight [F-336]  the server exits within 30 s of its SIGTERM (NEG waits)
#   f336_restart_rekill_no_second_prestop_force_delete_gone [F-336]  after the restart the pod is still terminating in the
#                       API, the new kubelet re-kills it (a further SIGTERM line), its preStop is NOT run again, the
#                       container is never recreated; a force delete then removes the pod and the container dies
#   f336_container_survives_server_stop [parity]  (neg/pos) heartbeat still fresh after the stop (detached runtime)
#   f336_stop_runtime_on_exit_prompt [parity]  (neg/pos) the same in-flight kill with --stop-runtime-on-exit (full stop):
#                       the server exits within 30 s
# VAL lines (<out>/values.txt): stop_prompt, alive_after_stop, terminating_after_restart, rekill_sigterm_seen,
# prestop_count, start_count, gone_after_force; the verdict compares POS with kind (report) and counts the cases.
# Exit 0 once cases are written, 4 on a setup failure.
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
declare -A TAG=([f336_server_stop_prompt_with_3600s_kill_in_flight]="[F-336]" [f336_restart_rekill_no_second_prestop_force_delete_gone]="[F-336]")
case_line() { local t=""; [ "$2" = INFO ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf336; KC=$R/admin.kubeconfig; NS=f336; RK_PID=; REG_PID=
HP=/var/tmp/rkf336
REG_PORT=15336; CG=/sys/fs/cgroup/rk-f336; RUN=/run/rk-f336; CNI_BIN=/usr/lib/cni; KN=rkf336-control-plane
BUSY_UP="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
cleanup() { rc=$?; set +e
  [ "$SIDE" = kind ] && docker exec "$KN" systemctl start kubelet >/dev/null 2>&1
  k -n "$NS" get pods -o wide >"$O/final-objects.txt" 2>&1
  k -n "$NS" get events --sort-by=.lastTimestamp >"$O/events.txt" 2>&1
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$REG_PID" ] && kill "$REG_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf336 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
nodesh() { if [ "$SIDE" = kind ]; then docker exec "$KN" sh -c "$1"; else sh -c "$1"; fi; }
rm -rf "$R" "$HP"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
NODE=
start_rk() { # [extra server flags...]: start (or restart) the server on the same data dir; waits for readyz
  "$B/rustkube" server --single-node --spawn-runtime --data-dir "$R/data" --bind-addr 127.0.0.1:16443 \
    --advertise-host 127.0.0.1 --kubeconfig "$KC" --node-name "$NODE" --pod-cidr 10.244.0.0/16 \
    --runtime-socket "$RUN/rt.sock" --rt-cgroup-parent "$CG/rustkube" --cni-conf-dir "$R/cni/net.d" \
    --cni-bin-dir "$CNI_BIN" --insecure-registry "127.0.0.1:$REG_PORT" --no-metrics "$@" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited: $(tail -c 400 "$O/rk.log")"
    [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && return 0; sleep 1; done
  die "server never ready: $(tail -c 400 "$O/rk.log")"; }
node_ready() { [ "$(k get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ]; }
wait_node_ready() { for _ in $(seq 1 "${1:-300}"); do node_ready && return 0; sleep 1; done; return 1; }

if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f336/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf336 --image "rk-f336/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  NODE=$KN; IMAGE=$BUSY_UP
else
  log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  [ -x /bin/busybox ] && file -L /bin/busybox | grep -q static || die "static busybox missing"
  [ -x "$CNI_BIN/bridge" ] && [ -x "$CNI_BIN/host-local" ] || die "CNI plugins missing in $CNI_BIN"
  OCI="$(cd "$(dirname "$0")/../.." && pwd)/tools/first-pod-single-node/oci_registry.py"
  [ -f "$OCI" ] || die "no $OCI"
  python3 -I "$OCI" build --busybox /bin/busybox --out "$R/image" >"$O/oci-build.log" 2>&1 || die "oci build: $(tail -c 300 "$O/oci-build.log")"
  python3 -I "$OCI" serve --dir "$R/image" --port "$REG_PORT" >"$O/oci-serve.log" 2>&1 & REG_PID=$!
  IMAGE=127.0.0.1:$REG_PORT/rustkube/first-pod:v1
  [ ! -e "$CG" ] || die "$CG exists (stale run?)"; mkdir "$CG"
  for c in memory pids cpu; do echo "+$c" >"$CG/cgroup.subtree_control" 2>/dev/null || true; done
  install -d -m 0700 "$RUN" "$R/cni/net.d" "$R/cni/ipam"
  cat >"$R/cni/net.d/10-rk-f336.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rk-f336", "plugins": [{"type": "bridge", "bridge": "rkf336", "isGateway": true,
  "ipMasq": false, "hairpinMode": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam",
  "ranges": [[{"subnet": "10.244.0.0/24", "gateway": "10.244.0.1"}]], "routes": [{"dst": "0.0.0.0/0"}]}}]}
EOC
  NODE=rkf336-node
  start_rk
fi
wait_node_ready 300 || die "node $NODE never Ready"
k create namespace "$NS" >/dev/null
for _ in $(seq 1 60); do k -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
rd() { nodesh "cat $HP/$1 2>/dev/null" 2>/dev/null || true; }
lines() { rd "$1" | grep -c . || true; }
hb_age() { local h; h=$(rd "$1" | tr -d '\n'); [ -n "$h" ] && echo $(( $(date +%s) - h )) || echo 999; }
now() { date +%s.%N; }
since() { python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$1" "$2"; }

mkpod() { # <name> <marker prefix>
  k apply -f - >"$O/apply-$1.out" 2>&1 <<EOF || die "apply $1: $(tail -c 300 "$O/apply-$1.out")"
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 3600
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "date +%s >>/r/$2start; trap 'date +%s >>/r/$2sigterm' TERM; echo rk$1-main >/dev/null; while true; do date +%s >/r/$2hb; sleep 0.2; done"]
    lifecycle:
      preStop:
        exec: {command: ["sh", "-c", "date +%s >>/r/$2prestop; sleep 1"]}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
  for _ in $(seq 1 180); do [ -n "$(k -n "$NS" get pod "$1" -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" ] && return 0; sleep 1; done
  die "$1 never running: $(k -n "$NS" describe pod "$1" 2>&1 | tail -n 12 | tr '\n' ' ' | cut -c1-500)"; }
delete_wait_sigterm() { # <name> <marker prefix>: DELETE (default grace = 3600) and wait for the graceful kill's SIGTERM
  k -n "$NS" delete pod "$1" --wait=false >"$O/delete-$1.out" 2>&1 || die "delete $1: $(cat "$O/delete-$1.out")"
  for _ in $(seq 1 60); do [ "$(lines "$2sigterm")" -ge 1 ] && return 0; sleep 0.5; done
  die "$1: no SIGTERM within 30 s of the DELETE (preStop lines $(lines "$2prestop"))"; }
alive_pid() { local st; st=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' '); [ -n "$st" ] && [ "${st:0:1}" != Z ]; }
STOP_T=; STOP_CLS=
stop_node_agent() { # stop the server (neg/pos) or the kubelet (kind) with SIGTERM; sets STOP_T (s) and STOP_CLS
  # (prompt < 30 s | slow | capped). Runs in the main shell (never in $(...)): the server is this shell's child.
  local t0; t0=$(now)
  if [ "$SIDE" = kind ]; then
    if timeout 90 docker exec "$KN" systemctl stop kubelet >/dev/null 2>&1; then STOP_T=$(since "$(now)" "$t0"); else STOP_T=90; STOP_CLS=capped; return 0; fi
  else
    kill -TERM "$RK_PID" 2>/dev/null || true
    for _ in $(seq 1 120); do alive_pid "$RK_PID" || break; sleep 0.5; done
    if alive_pid "$RK_PID"; then kill -KILL "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=; STOP_T=60; STOP_CLS=capped; return 0; fi
    STOP_T=$(since "$(now)" "$t0"); wait "$RK_PID" 2>/dev/null || true; RK_PID=
  fi
  STOP_CLS=$(python3 -I -c 'import sys; print("prompt" if float(sys.argv[1]) < 30 else "slow")' "$STOP_T"); }

nodesh "mkdir -p $HP && rm -f $HP/*" || die "marker dir"
log "[1] pod f336 (grace 3600, SIGTERM ignored, 1 s preStop): DELETE, then stop the $([ "$SIDE" = kind ] && echo kubelet || echo server) mid-kill"
mkpod f336 ""
sleep 3
delete_wait_sigterm f336 ""
sleep 2
stop_node_agent; took=$STOP_T; cls=$STOP_CLS
log "stop: $took s ($cls)"
sleep 2
age=$(hb_age hb); alive=no; [ "$age" -le 3 ] && alive=yes
val stop_prompt "$([ "$cls" = prompt ] && echo yes || echo no)"; val alive_after_stop "$alive"
why="DELETE (grace 3600) -> first SIGTERM -> $([ "$SIDE" = kind ] && echo 'systemctl stop kubelet' || echo 'SIGTERM to the server'): stopped after $took s ($cls; cap 60 s); preStop lines $(lines prestop), SIGTERM lines $(lines sigterm)"
if [ "$cls" = prompt ]; then case_line f336_server_stop_prompt_with_3600s_kill_in_flight PASS "$why"
else case_line f336_server_stop_prompt_with_3600s_kill_in_flight FAIL "$why (want < 30 s)"; fi
if [ "$SIDE" != kind ]; then
  if [ "$alive" = yes ]; then case_line f336_container_survives_server_stop PASS "heartbeat ${age}s old after the stop (detached runtime)"
  else case_line f336_container_survives_server_stop FAIL "heartbeat ${age}s old after the stop: the container died with the server"; fi
fi

log "[2] start it again, observe 60 s, then force delete"
sleep 5
sig0=$(lines sigterm)
if [ "$SIDE" = kind ]; then docker exec "$KN" systemctl start kubelet || die "start kubelet"; else start_rk; fi
T_UP=$(now)
wait_node_ready 180 || log "node not Ready 180 s after the restart"
term=no; rek=no
for _ in $(seq 1 120); do
  dt=$(k -n "$NS" get pod f336 -o 'jsonpath={.metadata.deletionTimestamp}' 2>/dev/null || true); [ -n "$dt" ] && term=yes
  [ "$(lines sigterm)" -gt "$sig0" ] && rek=yes
  sleep 0.5; done
pc=$(lines prestop); sc=$(lines start); sig1=$(lines sigterm); age2=$(hb_age hb)
val terminating_after_restart "$term"; val rekill_sigterm_seen "$rek"; val prestop_count "$pc"; val start_count "$sc"
T_F=$(now)
k -n "$NS" delete pod f336 --grace-period=0 --force --wait=false >"$O/force-delete.out" 2>&1 || true
gone=never
for _ in $(seq 1 120); do k -n "$NS" get pod f336 >/dev/null 2>&1 || { gone=$(since "$(now)" "$T_F"); break; }; sleep 0.5; done
dead=no; for _ in $(seq 1 60); do [ "$(hb_age hb)" -gt 3 ] && { dead=yes; break; }; sleep 0.5; done
val gone_after_force "$([ "$gone" != never ] && echo yes || echo no)"
why2="after the restart (60 s observed): pod terminating $term, SIGTERM lines $sig0 -> $sig1 (re-kill seen: $rek), preStop lines $pc (want 1), container starts $sc (want 1), heartbeat ${age2}s old; force delete (grace 0): pod gone after $gone s, container dead: $dead"
if [ "$term" = yes ] && [ "$rek" = yes ] && [ "$pc" = 1 ] && [ "$sc" = 1 ] && [ "$gone" != never ] && [ "$dead" = yes ]; then
  case_line f336_restart_rekill_no_second_prestop_force_delete_gone PASS "$why2"
else case_line f336_restart_rekill_no_second_prestop_force_delete_gone FAIL "$why2"; fi

if [ "$SIDE" != kind ]; then
  log "[3] --stop-runtime-on-exit (full stop): the same in-flight kill"
  [ -n "$RK_PID" ] && stop_node_agent && log "plain server stopped for the full-stop leg: $STOP_T s ($STOP_CLS)"
  start_rk --stop-runtime-on-exit
  wait_node_ready 180 || die "node not Ready for the full-stop leg"
  mkpod f336b b-
  sleep 3
  delete_wait_sigterm f336b b-
  sleep 2
  stop_node_agent; took=$STOP_T; cls=$STOP_CLS
  sleep 2; ageb=$(hb_age b-hb)
  whyb="--stop-runtime-on-exit, DELETE (grace 3600) -> first SIGTERM -> SIGTERM to the server: stopped after $took s ($cls; cap 60 s); container heartbeat ${ageb}s old after the stop"
  if [ "$cls" = prompt ]; then case_line f336_stop_runtime_on_exit_prompt PASS "$whyb"; else case_line f336_stop_runtime_on_exit_prompt FAIL "$whyb (want < 30 s)"; fi
fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
