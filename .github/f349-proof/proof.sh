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
declare -A TAG=([r3_1_replacement_kill_each_prestop_once_plain]="[F349-R2-1]" [r3_1_replacement_kill_each_prestop_once_inv_fail]="[F349-R2-1]"
  [r3_2_delete_5s_during_slow_inventory]="[F349-R2-2]" [r3_5_grace_1s_prestop_after_one_inventory_failure]="[F349-R2-5]"
  [f349_prestop_runs_after_inventory_error]="[F-349]" [r4_image_restart_stop_fail_then_delete_prestop_once]="[F349-R3-6]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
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
# ------------------------------------------------------------------------------------------------ r3 (coordinator 2026-12-14)
# Runtime helpers. down/up: the r1 outage (anchor SIGSTOPped + rt SIGKILLed | containerd stopped): every list fails at once.
# freeze/thaw: rt (| containerd) SIGSTOPped, so an inventory list HANGS and then succeeds (a slow, successful list).
RTF=
rt_down() { if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane systemctl stop containerd || die "stop containerd ($1)"
  else local a r; a=$(procs rustkube-anchor | head -1); r=$(rt_pid "$a" || true); [ -n "$a" ] && [ -n "$r" ] || die "$1: no anchor/rt"
    ANCHOR=$a; kill -STOP "$a"; kill -KILL "$r"; sleep 0.5; rt_gone "$r" || die "$1: rt $r survived SIGKILL"; fi; }
rt_up() { if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane systemctl start containerd || die "start containerd ($1)"
  else local a=$ANCHOR; kill -CONT "$a"; ANCHOR=; for _ in $(seq 1 20); do rt_pid "$a" >/dev/null && break; sleep 0.5; done; fi; }
rt_freeze() { if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane sh -c 'kill -STOP $(pidof containerd)' || die "freeze containerd ($1)"
  else RTF=$(rt_pid "$(procs rustkube-anchor | head -1)" || true); [ -n "$RTF" ] || die "$1: no rt to freeze"; kill -STOP "$RTF"; fi; }
rt_thaw() { if [ "$SIDE" = kind ]; then docker exec rkf349-control-plane sh -c 'kill -CONT $(pidof containerd)' || die "thaw containerd ($1)"
  else kill -CONT "$RTF"; RTF=; fi; }
# shellcheck disable=SC2154
trap 'rc0=$?; set +e; [ -n "$RTF" ] && kill -CONT "$RTF" 2>/dev/null; [ "$SIDE" = kind ] && docker exec rkf349-control-plane sh -c "kill -CONT \$(pidof containerd)" >/dev/null 2>&1; (exit $rc0); cleanup' EXIT
running() { for _ in $(seq 1 180); do [ "$(k -n "$NS" get pod "$1" -o 'jsonpath={.status.containerStatuses[*].state.running.startedAt}' 2>/dev/null | wc -w)" -ge "${2:-1}" ] && return 0; sleep 1; done
  die "$1 never running: $(k -n "$NS" describe pod "$1" 2>&1 | tail -n 12 | tr '\n' ' ' | cut -c1-400)"; }
wait_gone() { local g=; for _ in $(seq 1 "${2:-240}"); do k -n "$NS" get pod "$1" >/dev/null 2>&1 || { g=$(date +%s.%N); break; }; sleep 0.5; done; echo "$g"; }
cnt() { nodesh "cat $HP/$1 2>/dev/null | wc -l" 2>/dev/null | tr -d ' \n' || echo 0; }

# [F349-R2-1] r3_1_replacement_kill_each_prestop_once_{plain,inv_fail}: pod with apps a and b (grace 300; each app exits on
# SIGTERM); a's preStop appends a line then sleeps 15 s, b's appends a line then sleeps 1 s. DELETE (grace 300), then at +4 s,
# while a's hook runs, a replacement kill: DELETE --grace-period=20 (inv_fail: the runtime goes down just before it and
# comes back 2 s later, so the replacement's first inventory fails). Each container's preStop must have run exactly once
# (line counts; kind reported beside).
r31() { # <variant plain|inv_fail>
  local v=$1 pn=f349r31${1//_/} why
  nodesh "rm -f $HP/r31-$v-*" || true
  k apply -f - >"$O/apply-r31-$v.out" 2>&1 <<EOF || die "apply $pn: $(tail -c 300 "$O/apply-r31-$v.out")"
apiVersion: v1
kind: Pod
metadata: {name: $pn, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 300
  containers:
  - name: a
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
    lifecycle: {preStop: {exec: {command: ["sh", "-c", "echo x >>/r/r31-$v-a; sleep 15"]}}}
    volumeMounts: [{name: r, mountPath: /r}]
  - name: b
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
    lifecycle: {preStop: {exec: {command: ["sh", "-c", "echo x >>/r/r31-$v-b; sleep 1"]}}}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
  running "$pn" 2; sleep 3
  k -n "$NS" delete pod "$pn" --wait=false >/dev/null 2>&1 || die "delete $pn"
  sleep 4; local a4; a4=$(cnt "r31-$v-a")
  [ "$v" = inv_fail ] && rt_down "r31"
  k -n "$NS" delete pod "$pn" --grace-period=20 --wait=false >/dev/null 2>&1 || die "replacement delete $pn"
  [ "$v" = inv_fail ] && { sleep 2; rt_up "r31"; }
  local g; g=$(wait_gone "$pn" 240); local ca cb; ca=$(cnt "r31-$v-a"); cb=$(cnt "r31-$v-b")
  val "r31_${v}_prestop_counts" "a=$ca b=$cb"
  why="a's hook running at the replacement: $([ "${a4:-0}" -ge 1 ] && echo yes || echo no); preStop runs a=$ca b=$cb; pod gone: $([ -n "$g" ] && echo yes || echo no)"
  if [ "${a4:-0}" -lt 1 ]; then case_line "r3_1_replacement_kill_each_prestop_once_${v}_info" INFO "[F349-R2-1] NOT_COVERED: a's preStop had not started at the replacement :: $why"
  elif [ "$ca" = 1 ] && [ "$cb" = 1 ] && [ -n "$g" ]; then case_line "r3_1_replacement_kill_each_prestop_once_$v" PASS "$why"
  else case_line "r3_1_replacement_kill_each_prestop_once_$v" FAIL "$why (want exactly one preStop per container, pod gone)"; fi; }
log "[5] r3 R2-1: replacement kill during a's preStop (plain, then with the replacement's first inventory failing)"
r31 plain; r31 inv_fail

# [F349-R2-2] r3_2_delete_5s_during_slow_inventory: a drain-style eviction (grace 60) of a pod whose app IGNORES SIGTERM, 1 s
# preStop; the runtime is FROZEN before the eviction so the first kill's inventory hangs; 2 s later DELETE --grace-period=5;
# 2 s later the runtime thaws and the list succeeds. Expect the hook once and the kill at most ~4 s (5 s less the hook) after
# it, not ~59 s. Stop grace after the hook = last heartbeat - preStop done (class short <= 7 s, kind beside).
log "[6] r3 R2-2: DELETE --grace-period=5 while the first kill's inventory hangs (runtime frozen)"
nodesh "rm -f $HP/c-*" || true
k apply -f - >"$O/apply-r32.out" 2>&1 <<EOF || die "apply f349r32: $(tail -c 300 "$O/apply-r32.out")"
apiVersion: v1
kind: Pod
metadata: {name: f349r32, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 60
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'date +%s >>/r/c-sigterm' TERM; while true; do date +%s >/r/c-hb; sleep 0.2; done"]
    lifecycle: {preStop: {exec: {command: ["sh", "-c", "echo x >>/r/c-prestop-n; date +%s >/r/c-prestop-start; sleep 1; date +%s >/r/c-prestop-done"]}}}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
running f349r32; sleep 3
rt_freeze r32
k create --raw "/api/v1/namespaces/$NS/pods/f349r32/eviction" -f - >"$O/evict-r32.out" 2>&1 <<EOF || { rt_thaw r32; die "eviction r32: $(tail -c 300 "$O/evict-r32.out")"; }
{"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "f349r32", "namespace": "$NS"}}
EOF
sleep 2; k -n "$NS" delete pod f349r32 --grace-period=5 --wait=false >/dev/null 2>&1 || { rt_thaw r32; die "delete r32"; }
T3_DEL=$(date +%s.%N); sleep 2; rt_thaw r32
g32=$(wait_gone f349r32 240)
cpd=$(rd c-prestop-done); chb=$(rd c-hb); cpn=$(cnt c-prestop-n)
sg3=never; [ -n "$g32" ] && [ -n "$chb" ] && [ -n "$cpd" ] && sg3=$(( chb - cpd ))
cls3=never; [ "$sg3" != never ] && { [ "$sg3" -le 7 ] && cls3=short || cls3=long; }
val c_prestop_runs "$cpn"; val c_stop_grace_after_hook_class "$cls3"; val c_stop_grace_after_hook_s "$sg3"
why3="DELETE --grace-period=5 during the hanging list (runtime thawed 2 s later): preStop runs $cpn, stop grace after the hook ${sg3} s ($cls3), pod gone $([ -n "$g32" ] && python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$g32" "$T3_DEL" || echo never) s after the DELETE"
if [ "$cpn" = 1 ] && [ "$sg3" != never ] && [ "$sg3" -le 7 ]; then case_line r3_2_delete_5s_during_slow_inventory PASS "$why3"
else case_line r3_2_delete_5s_during_slow_inventory FAIL "$why3 (want one preStop and the kill <= 7 s after it)"; fi

# [F349-R2-5] r3_5_grace_1s_prestop_after_one_inventory_failure: DELETE --grace-period=1 of a pod with a quick preStop while the
# runtime is down (the first kill's inventory fails), runtime back 1.5 s later: the preStop must still run once before the stop.
log "[7] r3 R2-5: grace 1 s DELETE across one inventory failure"
nodesh "rm -f $HP/d-*" || true
k apply -f - >"$O/apply-r35.out" 2>&1 <<EOF || die "apply f349r35: $(tail -c 300 "$O/apply-r35.out")"
apiVersion: v1
kind: Pod
metadata: {name: f349r35, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 30
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'date +%s >>/r/d-sigterm; exit 0' TERM; while true; do sleep 0.2; done"]
    lifecycle: {preStop: {exec: {command: ["sh", "-c", "echo x >>/r/d-prestop-n"]}}}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
running f349r35; sleep 3
rt_down r35
k -n "$NS" delete pod f349r35 --grace-period=1 --wait=false >/dev/null 2>&1 || die "delete r35"
sleep 1.5; rt_up r35
g35=$(wait_gone f349r35 120); dpn=$(cnt d-prestop-n)
val d_prestop_runs "$dpn"
why5="grace 1 s DELETE, runtime down 1.5 s: preStop runs $dpn, SIGTERM lines $(cnt d-sigterm), pod gone: $([ -n "$g35" ] && echo yes || echo no)"
if [ "$dpn" = 1 ] && [ -n "$g35" ]; then case_line r3_5_grace_1s_prestop_after_one_inventory_failure PASS "$why5"
else case_line r3_5_grace_1s_prestop_after_one_inventory_failure FAIL "$why5 (want exactly one preStop, pod gone)"; fi
# ------------------------------------------------------------------------------------------------ r4 (coordinator 2026-12-14)
# r4_image_restart_stop_fail_then_delete_prestop_once: an image change (same bytes, image ref switched to the digest form)
# makes the kubelet kill the container: its preStop (appends a line, sleeps 3 s) runs, the runtime goes down 1.5 s into the
# hook so the stop fails, and the pod is DELETEd the moment the runtime is back (before any replacement starts). The old
# container's preStop must have run once in total. INFO NOT_COVERED if a replacement container started before the DELETE.
log "[8] r4: image-restart whose stop fails, then DELETE"
nodesh "rm -f $HP/e-*" || true
k apply -f - >"$O/apply-r4i.out" 2>&1 <<EOF || die "apply f349r4i: $(tail -c 300 "$O/apply-r4i.out")"
apiVersion: v1
kind: Pod
metadata: {name: f349r4i, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 60
  containers:
  - name: main
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 0.2; done"]
    lifecycle: {preStop: {exec: {command: ["sh", "-c", "echo x >>/r/e-prestop-n; sleep 3"]}}}
    volumeMounts: [{name: r, mountPath: /r}]
  volumes:
  - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
running f349r4i; sleep 3
if [ "$SIDE" = kind ]; then IMG2="docker.io/library/busybox@${BUSY_UP#*@}"
else IMG2="127.0.0.1:$REG_PORT/rustkube/first-pod@$(curl -fsSI "http://127.0.0.1:$REG_PORT/v2/rustkube/first-pod/manifests/v1" | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}')"; fi
cid0=$(k -n "$NS" get pod f349r4i -o 'jsonpath={.status.containerStatuses[0].containerID}' 2>/dev/null)
k -n "$NS" patch pod f349r4i --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/containers/0/image\",\"value\":\"$IMG2\"}]" >"$O/patch-r4i.out" 2>&1 || die "image patch: $(cat "$O/patch-r4i.out")"
sleep 1.5; rt_down r4i; sleep 4; rt_up r4i
k -n "$NS" delete pod f349r4i --wait=false >/dev/null 2>&1 || die "delete r4i"
rc4=$(k -n "$NS" get pod f349r4i -o 'jsonpath={.status.containerStatuses[0].restartCount}/{.status.containerStatuses[0].containerID}' 2>/dev/null || true)
g4=$(wait_gone f349r4i 240); epn=$(cnt e-prestop-n)
val e_prestop_runs "$epn"
why4="image $IMAGE -> $IMG2; preStop runs $epn; restartCount/containerID at the DELETE: $rc4 (first ${cid0: -12}); pod gone: $([ -n "$g4" ] && echo yes || echo no)"
if [ -n "$rc4" ] && [ "${rc4%%/*}" != 0 ] && [ "${rc4%%/*}" != "" ]; then case_line r4_image_restart_stop_fail_then_delete_prestop_once_info INFO "NOT_COVERED: a replacement container started before the DELETE :: $why4"
elif [ "$epn" = 1 ] && [ -n "$g4" ]; then case_line r4_image_restart_stop_fail_then_delete_prestop_once PASS "$why4"
else case_line r4_image_restart_stop_fail_then_delete_prestop_once FAIL "$why4 (want one preStop in total, pod gone)"; fi

# r4_job_sidecar_short_grace_delete: a Job (restartPolicy Never, grace 300) whose native sidecar (initContainer restartPolicy
# Always) IGNORES SIGTERM and heartbeats every 0.2 s; the main container exits 0 after 3 s. 5 s after the main container
# terminated (sidecar still alive), DELETE the pod --grace-period=3: the sidecar must stop within that grace (last heartbeat
# <= 5 s after the DELETE second; class within|late, kind beside).
log "[9] r4: successful Job with a live sidecar, DELETE --grace-period=3"
nodesh "rm -f $HP/f-*" || true
k apply -f - >"$O/apply-r4j.out" 2>&1 <<EOF || die "apply job f349r4j: $(tail -c 300 "$O/apply-r4j.out")"
apiVersion: batch/v1
kind: Job
metadata: {name: f349r4j, namespace: $NS}
spec:
  backoffLimit: 0
  template:
    metadata: {labels: {app: f349r4j}}
    spec:
      restartPolicy: Never
      terminationGracePeriodSeconds: 300
      initContainers:
      - name: side
        image: $IMAGE
        imagePullPolicy: IfNotPresent
        restartPolicy: Always
        command: ["sh", "-c", "trap '' TERM; while true; do date +%s >/r/f-hb; sleep 0.2; done"]
        volumeMounts: [{name: r, mountPath: /r}]
      containers:
      - name: main
        image: $IMAGE
        imagePullPolicy: IfNotPresent
        command: ["sh", "-c", "sleep 3; exit 0"]
      volumes:
      - {name: r, hostPath: {path: $HP, type: Directory}}
EOF
jp=; for _ in $(seq 1 120); do jp=$(k -n "$NS" get pod -l app=f349r4j -o 'jsonpath={.items[0].metadata.name}' 2>/dev/null); [ -n "$jp" ] && break; sleep 1; done
mt=; for _ in $(seq 1 180); do mt=$(k -n "$NS" get pod "$jp" -o 'jsonpath={.status.containerStatuses[?(@.name=="main")].state.terminated.exitCode}' 2>/dev/null); [ -n "$mt" ] && break; sleep 1; done
sleep 5; hb0=$(rd f-hb); now0=$(date +%s); ph=$(k -n "$NS" get pod "$jp" -o 'jsonpath={.status.phase}' 2>/dev/null)
live=no; [ -n "$hb0" ] && [ $(( now0 - hb0 )) -le 2 ] && live=yes
jd=$(k -n "$NS" get job f349r4j -o 'jsonpath={.status.succeeded}/{.status.conditions[*].type}' 2>/dev/null)
if [ -z "$mt" ] || [ "$live" != yes ]; then
  case_line r4_job_sidecar_short_grace_delete_info INFO "NOT_COVERED: main exit=${mt:-never}, sidecar live=$live (hb ${hb0:-none} vs now $now0), pod phase $ph, job $jd"
else
  td=$(date +%s); k -n "$NS" delete pod "$jp" --grace-period=3 --wait=false >/dev/null 2>&1 || die "delete r4j pod"
  g5=$(wait_gone "$jp" 240); sleep 1; hb1=$(rd f-hb); ss=$(( ${hb1:-0} - td ))
  cl=late; [ -n "$hb1" ] && [ "$ss" -le 5 ] && cl=within
  val g_sidecar_stop_class "$cl"
  why6="main exit $mt, sidecar live 5 s later (phase $ph, job $jd); DELETE --grace-period=3: sidecar last heartbeat ${ss} s after the DELETE ($cl), pod gone: $([ -n "$g5" ] && echo yes || echo no)"
  if [ "$cl" = within ] && [ -n "$g5" ]; then case_line r4_job_sidecar_short_grace_delete PASS "$why6"
  else case_line r4_job_sidecar_short_grace_delete FAIL "$why6 (want the sidecar stopped within the 3 s grace)"; fi
fi
k -n "$NS" delete job f349r4j --wait=false >/dev/null 2>&1 || true
# [F349-R2-4] needs a node-shutdown announcement (logind PrepareForShutdown) during a soft eviction's inventory retry
case_line r3_4_shutdown_caps_eviction_grace_info INFO "[F349-R2-4] NOT_COVERED: a graceful node-shutdown announcement (and soft memory pressure) cannot be raised against release bytes on a hosted runner (unit-level)"
case_line r4_r3_1_slow_killing_event_hook_grace_info INFO "NOT_COVERED [F349-R3-1]: a slow Killing Event write needs the Event create delayed server-side (no delaying admission hook staged for Events in this venue); covered by the worker's deterministic test"
case_line r4_r3_5_shutdown_grace_min_group_spec_info INFO "NOT_COVERED [F349-R3-5]: node-shutdown grace (systemd inhibitor shutdown) cannot be triggered on a GitHub runner without shutting the runner down"
case_line r4_r3_4_job_sidecar_shutdown_cap_info INFO "NOT_COVERED [F349-R3-4]: the shutdown cap needs a node shutdown (as R3-5); the DELETE leg of a finished Job with a live sidecar runs as r4_job_sidecar_short_grace_delete [parity]"
# [F349-1] (shutdown replacing the kill while the first inventory is still pending) needs a gated runtime that holds one
# inventory list pending across a node-shutdown announcement: not stageable from outside the release binary (coordinator: INFO)
case_line f349_1_shutdown_replacing_kill_pending_inventory INFO "[F349-1] NOT_COVERED: needs a runtime that holds a pending inventory list across a graceful-shutdown group; not stageable against release bytes (unit-level)"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
