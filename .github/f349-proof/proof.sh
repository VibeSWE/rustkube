#!/usr/bin/env bash
# F-349 release proof (coordinator 2026-12-14): the kubelet skips preStop when the FIRST kill's container inventory
# (kill_pod -> runtime.list_containers: ListPodSandbox / ListContainers / ContainerStatus, no in-line retry) fails.
#   proof.sh <bin-dir> neg|pos|kind <out-dir>        (as root, on ONE GitHub-hosted runner; never a homelab)
# Venue (neg/pos): one `rustkube server --single-node --spawn-runtime` on the runner (the f334 venue). Runtime outage:
# SIGSTOP rustkube-anchor (so it cannot respawn rt), SIGKILL rustkube-rt (the shared channel breaks; every redial is
# refused at once), DELETE the pod, wait 3 s, SIGCONT the anchor (it respawns rt). kind: `systemctl stop containerd` in the
# node container, DELETE, wait 3 s, `systemctl start containerd` (shims keep the container running).
# Pod f349 (grace 60): container `main` records SIGTERM (epoch) in /r/sigterm; preStop writes /r/prestop-start, sleeps
# 20 s, writes /r/prestop-done (hostPath /var/tmp/rkf349 -> /r).
# Cases ([blocker] tags; [parity] = general evidence):
#   f349_prestop_runs_after_inventory_error [F-349]  prestop-start and prestop-done written, SIGTERM at/after prestop-done,
#                       SIGTERM >= 15 s after the DELETE (NEG: SIGTERM after ~2 s, no preStop marker)
#   f349_container_survives_runtime_outage [parity]  (neg/pos) the container's host pid is alive after the runtime is back
#                       and before its SIGTERM. If it died with the runtime, the venue kills children: the F-349 case is
#                       then reported INFO (venue), not counted
# VAL lines (<out>/values.txt): prestop_ran yes|no, sigterm_after_prestop yes|no; the verdict counts POS == kind on both.
# Exit 0 once cases are written, 4 on a setup failure.
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
declare -A TAG=([f349_prestop_runs_after_inventory_error]="[F-349]" [f349_2_shorter_delete_grace_during_backoff]="[F349-2]")
case_line() { local t=""; [ "$2" = INFO ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf349; KC=$R/admin.kubeconfig; NS=f349; RK_PID=; REG_PID=; ANCHOR=
HP=/var/tmp/rkf349
REG_PORT=15349; CG=/sys/fs/cgroup/rk-f349; RUN=/run/rk-f349; CNI_BIN=/usr/lib/cni
BUSY_UP="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
cleanup() { rc=$?; set +e
  [ -n "$ANCHOR" ] && kill -CONT "$ANCHOR" 2>/dev/null
  [ "$SIDE" = kind ] && docker exec rkf349-control-plane systemctl start containerd >/dev/null 2>&1
  k -n "$NS" get pods -o wide >"$O/final-objects.txt" 2>&1
  k -n "$NS" get events --sort-by=.lastTimestamp >"$O/events.txt" 2>&1
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$REG_PID" ] && kill "$REG_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf349 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
nodesh() { if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane sh -c "$1"; else sh -c "$1"; fi; }
rm -rf "$R" "$HP"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl

if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f349/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf349 --image "rk-f349/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  NODE=rkf349-control-plane; IMAGE=$BUSY_UP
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
  cat >"$R/cni/net.d/10-rk-f349.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rk-f349", "plugins": [{"type": "bridge", "bridge": "rkf349", "isGateway": true,
  "ipMasq": false, "hairpinMode": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam",
  "ranges": [[{"subnet": "10.244.0.0/24", "gateway": "10.244.0.1"}]], "routes": [{"dst": "0.0.0.0/0"}]}}]}
EOC
  NODE=rkf349-node
  "$B/rustkube" server --single-node --spawn-runtime --data-dir "$R/data" --bind-addr 127.0.0.1:16443 \
    --advertise-host 127.0.0.1 --kubeconfig "$KC" --node-name "$NODE" --pod-cidr 10.244.0.0/16 \
    --runtime-socket "$RUN/rt.sock" --rt-cgroup-parent "$CG/rustkube" --cni-conf-dir "$R/cni/net.d" \
    --cni-bin-dir "$CNI_BIN" --insecure-registry "127.0.0.1:$REG_PORT" --no-metrics --stop-runtime-on-exit >"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited: $(tail -c 400 "$O/rk.log")"
    [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  k get --raw=/readyz >/dev/null 2>&1 || die "server never ready: $(tail -c 400 "$O/rk.log")"
fi
for _ in $(seq 1 300); do [ "$(k get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] && break; sleep 1; done
[ "$(k get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] || die "node $NODE never Ready"
k create namespace "$NS" >/dev/null
for _ in $(seq 1 60); do k -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
nodesh "mkdir -p $HP && rm -f $HP/*" || die "marker dir"

log "[1] pod f349 (grace 60, preStop 20 s with markers)"
k apply -f - >"$O/apply.out" 2>&1 <<EOF || die "apply: $(tail -c 300 "$O/apply.out")"
apiVersion: v1
kind: Pod
metadata: {name: f349, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 60
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'date +%s >/r/sigterm; exit 0' TERM; echo rkf349-main >/dev/null; while true; do sleep 1; done"]
    lifecycle:
      preStop:
        exec: {command: ["sh", "-c", "date +%s >/r/prestop-start; sleep 20; date +%s >/r/prestop-done"]}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
for _ in $(seq 1 180); do [ "$(k -n "$NS" get pod f349 -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" != "" ] && break; sleep 1; done
[ -n "$(k -n "$NS" get pod f349 -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" ] || die "f349 never running: $(k -n "$NS" describe pod f349 2>&1 | tail -n 12 | tr '\n' ' ' | cut -c1-500)"
sleep 3

# host pid of the container's main process: the trap shell (cmdline holds rkf349-main); RustKube venue only
cpid() { local p m=${1:-rkf349-main}; for p in /proc/[0-9]*; do tr '\0' ' ' <"$p/cmdline" 2>/dev/null | grep -q "echo $m " && { echo "${p#/proc/}"; return 0; }; done; return 1; }
# managed runtime processes: argv[0] basename
procs() { local p a; for p in /proc/[0-9]*; do a=$(tr '\0' '\n' <"$p/cmdline" 2>/dev/null | head -1); [ "${a##*/}" = "$1" ] && echo "${p#/proc/}"; done; true; }
# r2: the managed rt is NOT argv[0] rustkube-rt (shake-out 49323374872: none found). It is the anchor's child running the
# rustkube binary (not a transient rustkube-launch); before any respawn the server log names it ("runtime ready: ... rustkube-rt pid=N").
RKEXE=$(readlink -f "$B/rustkube" 2>/dev/null || true)
# A SIGKILLed rt under a SIGSTOPped anchor stays a zombie until the anchor resumes; kill -0 succeeds on it.
rt_gone() { local st; st=$(awk '/^State:/{print $2}' "/proc/$1/status" 2>/dev/null); [ -z "$st" ] || [ "$st" = Z ]; }
rt_pid() { local c lp
  for c in $(ps -o pid= --ppid "$1" 2>/dev/null); do [ "$(readlink -f "/proc/$c/exe" 2>/dev/null)" = "$RKEXE" ] || continue
    tr '\0' ' ' <"/proc/$c/cmdline" 2>/dev/null | grep -q launch && continue; echo "$c"; return 0; done
  lp=$(grep -oE 'rustkube-rt pid=[0-9]+' "$O/rk.log" 2>/dev/null | tail -1 | cut -d= -f2)
  [ -n "$lp" ] && [ "$(ps -o ppid= -p "$lp" 2>/dev/null | tr -d ' ')" = "$1" ] && { echo "$lp"; return 0; }; return 1; }
P0=; RT=
if [ "$SIDE" != kind ]; then
  P0=$(cpid || true); ANCHOR=$(procs rustkube-anchor | head -1); RT=$(rt_pid "$ANCHOR" || true)
  log "container pid ${P0:-?}, anchor ${ANCHOR:-?}, rt ${RT:-?} (anchor children: $(ps -o pid=,args= --ppid "${ANCHOR:-1}" 2>/dev/null | cut -c1-120 | tr '\n' ';'))"
  [ -n "$P0" ] && [ -n "$ANCHOR" ] && [ -n "$RT" ] || die "could not find the container / anchor / rt processes"
fi

log "[2] runtime outage, DELETE, runtime back after 3 s"
if [ "$SIDE" = kind ]; then
  docker exec rkf349-control-plane systemctl stop containerd || die "stop containerd"
  T_STOP=$(date +%s.%N)
else
  kill -STOP "$ANCHOR"; kill -KILL "$RT"; T_STOP=$(date +%s.%N)
  sleep 0.5; rt_gone "$RT" || die "rt $RT survived SIGKILL (state $(awk '/^State:/{print $2}' "/proc/$RT/status" 2>/dev/null))"
fi
k -n "$NS" delete pod f349 --wait=false >"$O/delete.out" 2>&1 || die "delete: $(cat "$O/delete.out")"
T_DEL=$(date +%s.%N)
sleep 3
alive_out=unknown
if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane systemctl start containerd || die "start containerd"
else
  kill -0 "$P0" 2>/dev/null && alive_out=yes || alive_out=no
  kill -CONT "$ANCHOR"; ANCHOR_DONE=$ANCHOR; ANCHOR=
fi
T_BACK=$(date +%s.%N)
log "runtime back; container pid $P0 alive during the outage: $alive_out"
alive_back=unknown
if [ "$SIDE" != kind ]; then
  for _ in $(seq 1 20); do rt_pid "$ANCHOR_DONE" >/dev/null && break; sleep 0.5; done
  sleep 2; kill -0 "$P0" 2>/dev/null && alive_back=yes || alive_back=no
  [ -f "$HP/sigterm" ] && [ "$alive_back" = no ] && alive_back="exited after SIGTERM"
fi

log "[3] wait up to 90 s for the pod to go"
gone=
for _ in $(seq 1 180); do k -n "$NS" get pod f349 >/dev/null 2>&1 || { gone=$(date +%s.%N); break; }; sleep 0.5; done
rd() { nodesh "cat $HP/$1 2>/dev/null" 2>/dev/null | tr -d '\n' || true; }
ps_=$(rd prestop-start); pd=$(rd prestop-done); st=$(rd sigterm)
rel() { [ -n "$1" ] && python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$1" "$T_DEL" || echo never; }
pr=no; [ -n "$ps_" ] && [ -n "$pd" ] && pr=yes
sa=no; [ -n "$st" ] && [ -n "$pd" ] && [ "$st" -ge "$pd" ] && sa=yes
val prestop_ran "$pr"; val sigterm_after_prestop "$sa"
why="after the DELETE (runtime down $(python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$T_BACK" "$T_STOP") s): preStop start $(rel "$ps_") s, preStop done $(rel "$pd") s, SIGTERM $(rel "$st") s, pod gone $(rel "$gone") s"
if [ "$SIDE" != kind ]; then
  why+="; container pid $P0 alive during the outage: $alive_out, after the runtime came back: $alive_back (rt $RT killed, anchor ${ANCHOR_DONE:-?} stopped/continued)"
  if [ "$alive_out" = yes ]; then case_line f349_container_survives_runtime_outage PASS "container pid $P0 alive through the runtime outage ($alive_back after it)"
  else case_line f349_container_survives_runtime_outage FAIL "container pid $P0 died with the runtime (venue kills children)"; fi
fi
st_rel=$(rel "$st")
if [ "$SIDE" != kind ] && [ "$alive_out" != yes ]; then
  case_line f349_prestop_runs_after_inventory_error INFO "venue: the container died with the runtime, F-349 not shown here :: $why"
elif [ "$pr" = yes ] && [ "$sa" = yes ] && [ "$st_rel" != never ] && python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= 15 else 1)' "$st_rel"; then
  case_line f349_prestop_runs_after_inventory_error PASS "$why"
else case_line f349_prestop_runs_after_inventory_error FAIL "$why (want preStop start+done, SIGTERM after preStop done and >= 15 s after the DELETE)"; fi

# ------------------------------------------------------------------------------------------------ [F349-2] (r2)
# f349_2_shorter_delete_grace_during_backoff (coordinator 2026-12-14): a drain-style eviction (policy/v1 Eviction, what
# kubectl drain sends) of a 60 s-grace pod whose app IGNORES SIGTERM, with the runtime down so the first kill's inventory
# fails; during the backoff a DELETE --grace-period=5; the runtime comes back 1 s later. Upstream (kind): the 1 s preStop
# runs, then SIGTERM, then the kill about 4 s after the hook (the newer, shorter grace), not about 59 s.
# Clocks: in-container markers (b-prestop-start/done, first b-sigterm, b-hb = last heartbeat second = death second).
log "[4] F349-2: eviction (grace 60), runtime down, DELETE --grace-period=5 during the backoff"
k apply -f - >"$O/apply2.out" 2>&1 <<EOF || die "apply f3492: $(tail -c 300 "$O/apply2.out")"
apiVersion: v1
kind: Pod
metadata: {name: f3492, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 60
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'date +%s >>/r/b-sigterm' TERM; echo rkf3492-main >/dev/null; while true; do date +%s >/r/b-hb; sleep 0.2; done"]
    lifecycle:
      preStop:
        exec: {command: ["sh", "-c", "date +%s >/r/b-prestop-start; sleep 1; date +%s >/r/b-prestop-done"]}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
for _ in $(seq 1 180); do [ "$(k -n "$NS" get pod f3492 -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" != "" ] && break; sleep 1; done
[ -n "$(k -n "$NS" get pod f3492 -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" ] || die "f3492 never running"
sleep 3
P2=; A2=; RT2=; alive2=unknown
if [ "$SIDE" != kind ]; then
  P2=$(cpid rkf3492-main || true); A2=$(procs rustkube-anchor | head -1); RT2=$(rt_pid "$A2" || true)
  log "f3492 container pid ${P2:-?}, anchor ${A2:-?}, rt ${RT2:-?}"
  [ -n "$P2" ] && [ -n "$A2" ] && [ -n "$RT2" ] || die "F349-2: could not find the container / anchor / rt processes"
  ANCHOR=$A2; kill -STOP "$A2"; kill -KILL "$RT2"; sleep 0.5; rt_gone "$RT2" || die "rt $RT2 survived SIGKILL (state $(awk '/^State:/{print $2}' "/proc/$RT2/status" 2>/dev/null))"
else docker exec rkf349-control-plane systemctl stop containerd || die "stop containerd (F349-2)"; fi
T2_STOP=$(date +%s.%N)
printf '{"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "f3492", "namespace": "%s"}}\n' "$NS" >"$O/evict.json"
k create --raw "/api/v1/namespaces/$NS/pods/f3492/eviction" -f "$O/evict.json" >"$O/evict.out" 2>&1 || die "eviction: $(tail -c 300 "$O/evict.out")"
T2_EV=$(date +%s.%N); sleep 2
k -n "$NS" delete pod f3492 --grace-period=5 --wait=false >"$O/delete2.out" 2>&1 || die "delete --grace-period=5: $(cat "$O/delete2.out")"
T2_DEL=$(date +%s.%N); sleep 1
if [ "$SIDE" != kind ]; then kill -0 "$P2" 2>/dev/null && alive2=yes || alive2=no; kill -CONT "$A2"; ANCHOR=
else docker exec rkf349-control-plane systemctl start containerd || die "start containerd (F349-2)"; fi
T2_BACK=$(date +%s.%N)
gone2=
for _ in $(seq 1 180); do k -n "$NS" get pod f3492 >/dev/null 2>&1 || { gone2=$(date +%s.%N); break; }; sleep 0.5; done
bps=$(rd b-prestop-start); bpd=$(rd b-prestop-done); bst=$(nodesh "head -1 $HP/b-sigterm 2>/dev/null" 2>/dev/null | tr -d '\n' || true); bhb=$(rd b-hb)
rel2() { [ -n "$1" ] && python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$1" "$T2_DEL" || echo never; }
pr2=no; [ -n "$bps" ] && [ -n "$bpd" ] && pr2=yes
sa2=no; [ -n "$bst" ] && [ -n "$bpd" ] && [ "$bst" -ge "$bpd" ] && sa2=yes
sg2=never; [ -n "$gone2" ] && [ -n "$bhb" ] && [ -n "$bpd" ] && sg2=$(( bhb - bpd ))
cls2=never; [ "$sg2" != never ] && { [ "$sg2" -le 7 ] && cls2=short || cls2=long; }
val b_prestop_ran "$pr2"; val b_sigterm_after_prestop "$sa2"; val b_stop_grace_after_hook_class "$cls2"; val b_stop_grace_after_hook_s "$sg2"
why2="relative to the DELETE --grace-period=5 (eviction $(python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$T2_EV" "$T2_DEL") s, runtime back $(rel2 "$T2_BACK") s): preStop start $(rel2 "$bps") s, done $(rel2 "$bpd") s, SIGTERM $(rel2 "$bst") s, last heartbeat $(rel2 "$bhb") s, pod gone $(rel2 "$gone2") s; stop grace after the hook ${sg2} s ($cls2)"
[ "$SIDE" != kind ] && why2+="; container pid $P2 alive during the outage: $alive2"
if [ "$SIDE" != kind ] && [ "$alive2" != yes ]; then case_line f349_2_shorter_delete_grace_during_backoff INFO "venue: the container died with the runtime :: $why2"
elif [ "$pr2" = yes ] && [ "$sa2" = yes ] && [ "$sg2" != never ] && [ "$sg2" -ge 2 ] && [ "$sg2" -le 7 ]; then case_line f349_2_shorter_delete_grace_during_backoff PASS "$why2"
else case_line f349_2_shorter_delete_grace_during_backoff FAIL "$why2 (want the preStop, SIGTERM after it, and the kill 2..7 s after the hook)"; fi
# [F349-1] (shutdown replacing the kill while the first inventory is still pending) needs a gated runtime that holds one
# inventory list pending across a node-shutdown announcement: not stageable from outside the release binary (coordinator: INFO)
case_line f349_1_shutdown_replacing_kill_pending_inventory INFO "[F349-1] NOT_COVERED: needs a runtime that holds a pending inventory list across a graceful-shutdown group; not stageable against release bytes (unit-level)"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
