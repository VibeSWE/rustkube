#!/usr/bin/env bash
# newpath-proof.sh <kit-dir> <out-dir>: [RC17-NEWPATH-RUNTIME-ADOPT] on release bytes, single node on the runner (root).
# The multicall `rustkube server` (as install-service runs it: `rustkube server`, no --runtime-bin-dir, so the managed
# runtime is the SelfExe mode: anchor/rt/launch = /proc/self/exe) runs two pods, one plain and one with a native sidecar
# (initContainer restartPolicy Always). The server is stopped WITHOUT --stop-runtime-on-exit (the runtime detaches) and
# started again with the same data dir and flags:
#   newpath_samepath_control              [RC17-NEWPATH-RUNTIME-ADOPT] same binary path
#   newpath_selfexe_newdir_adopted        [RC17-NEWPATH-RUNTIME-ADOPT] the SAME bytes copied to a NEW directory
#   newpath_samepath_replaced_inode_info  (reported) the same path, the file replaced by a copy (new inode), as an
#                                          in-place upgrade lands it
# PASS = every container keeps its id and restart count, and the server log after the start has an adoption line
# ("adopted the running runtime"); FAIL = any restart / new id, or a not-adopted / stopped-the-recorded-runtime line
# (quoted in the case). Exit 0 after the cases are written, 4 on a setup failure.
set -euo pipefail
K=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { local t=""; [ "$2" = INFO ] || t="[RC17-NEWPATH-RUNTIME-ADOPT] "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rknp; D=$R/data; KC=$R/admin.kubeconfig; NODE=$(hostname)
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
A=/opt/rk-np/a; B=/opt/rk-np/b
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
RK_PID=
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
cleanup() { rc=$?
  kc get pods -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  if [ -n "$RK_PID" ]; then kill -TERM "$RK_PID" 2>/dev/null; wait "$RK_PID" 2>/dev/null; fi; exit $rc; }
trap cleanup EXIT

log "[0] bytes $(sha256sum "$K/rustkube" | cut -c1-64) on $NODE ($IP)"
rm -rf "$R" /opt/rk-np; mkdir -p "$R" "$A" "$B"
install -m 0755 "$K/rustkube" "$A/rustkube"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
mkdir -p "$R/cni/bin" "$R/cni/net.d" "$R/cni/ipam"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$R/cni/bin"
cat >"$R/cni/net.d/10-rknp.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rknp", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
mount --make-rshared / || true
mkdir -p /sys/fs/cgroup/rknp
start_server() { # bin-dir: `<dir>/rustkube server …` (multicall, SelfExe runtime: no --runtime-bin-dir, no --stop-runtime-on-exit)
  echo "=== start $1/rustkube $(date -u +%FT%TZ)" >>"$O/rk.log"
  "$1/rustkube" server --single-node --spawn-runtime \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" \
    --rt-cgroup-parent /sys/fs/cgroup/rknp --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]"
}
stop_server() { kill -TERM "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$RK_PID" 2>/dev/null; then kill -KILL "$RK_PID"; sleep 2; fi; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
snap() { # -> JSON {pod/container: [containerID, restartCount]} for every container and init container in rknp
  kc get pods -n rknp -o json | python3 -I -c 'import json,sys
d={}
for p in json.load(sys.stdin)["items"]:
    st=p.get("status",{})
    for c in st.get("initContainerStatuses",[])+st.get("containerStatuses",[]):
        d[p["metadata"]["name"]+"/"+c["name"]]=[c.get("containerID",""),c.get("restartCount",0)]
print(json.dumps(d,sort_keys=True))'; }
diffsnap() { python3 -I -c 'import json,sys
a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2])
bad=[k+": "+("gone" if k not in b else "id %s -> %s, restarts %s -> %s"%(a[k][0][-12:],b[k][0][-12:],a[k][1],b[k][1])) for k in sorted(a) if k not in b or a[k]!=b[k]]
print(len(bad),"containers",len(a),"changed",bad)' "$1" "$2"; }
recov() { # rk.log line offset -> the runtime decision lines logged since then
  tail -n +"$(($1 + 1))" "$O/rk.log" | grep -E 'runtime (recovery|ready|detached)|not adopted|stopped the recorded runtime' | cut -c1-400 | tr '\n' '|' || true; }

: >"$O/rk.log"
start_server "$A" || die "server not ready: $(tail -n 5 "$O/rk.log" | tr '\n' ' ')"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server ready from $A"
kc create namespace rknp >/dev/null
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: np-plain, namespace: rknp}
spec:
  nodeName: $NODE
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "echo up; sleep 36000"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: np-side, namespace: rknp}
spec:
  nodeName: $NODE
  initContainers: [{name: side, image: "$BUSY", restartPolicy: Always, command: ["sh", "-c", "echo side; sleep 36000"]}]
  containers: [{name: main, image: "$BUSY", command: ["sh", "-c", "echo main; sleep 36000"]}]
EOF
running() { [ "$(kc get pod "$1" -n rknp -o 'jsonpath={.status.phase}')" = Running ]; }
until_true 240 running np-plain || die "np-plain not Running"; until_true 240 running np-side || die "np-side not Running"
sleep 10; S0=$(snap); log "pods: $S0"
[ "$(echo "$S0" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)))')" = 3 ] || die "want 3 containers, got $S0"

leg() { # case-id from-dir why -> stop, (caller staged the binary), start from <dir>, compare
  local id=$1 dir=$2 why=$3 off s1 r d n
  local pre; pre=$(snap); stop_server; "${STAGE[@]}"
  off=$(wc -l <"$O/rk.log")
  if ! start_server "$dir"; then case_line "$id" FAIL "$why: server not ready from $dir ($(recov "$off"))"; return; fi
  sleep 30; s1=$(snap); r=$(recov "$off"); d=$(diffsnap "$pre" "$s1"); n=${d%% *}
  local w="$why: $d; server log: $r"
  if [ "$id" = newpath_samepath_replaced_inode_info ]; then
    if [ "$n" = 0 ] && [[ "$r" == *"adopted the running runtime"* ]]; then case_line "$id" INFO "would-be PASS: $w"; else case_line "$id" INFO "would-be FAIL: $w"; fi
  elif [ "$n" = 0 ] && [[ "$r" == *"adopted the running runtime"* ]] && [[ "$r" != *"stopped the recorded runtime"* ]]; then case_line "$id" PASS "$w"
  else case_line "$id" FAIL "$w (want 0 restarts, same ids, an adoption line)"; fi
}
log "[2] same-path control"
STAGE=(true); leg newpath_samepath_control "$A" "stopped (runtime detached), started again from the same $A/rustkube"
log "[3] same bytes, new directory"
STAGE=(install -m 0755 "$A/rustkube" "$B/rustkube")
leg newpath_selfexe_newdir_adopted "$B" "stopped, the same bytes ($(sha256sum "$A/rustkube" | cut -c1-16)) copied to $B, started from $B/rustkube (same data dir and flags)"
cmp -s "$A/rustkube" "$B/rustkube" || log "WARNING: $B/rustkube differs from $A/rustkube"
log "[4] same path, replaced inode (in-place upgrade shape)"
STAGE=(sh -c "cp $B/rustkube $B/rustkube.new && mv -f $B/rustkube.new $B/rustkube")
leg newpath_samepath_replaced_inode_info "$B" "stopped, $B/rustkube replaced by a copy (new inode, same bytes), started from $B/rustkube"
log "[5] done"
