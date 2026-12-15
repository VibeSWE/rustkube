#!/usr/bin/env bash
# pr52-proof: PR #52 audit2 blockers on a RELEASE rustkube binary, single node, one GitHub runner, as root.
#   proof.sh <bin-dir> <side> <out-dir>        side = neg | pos
# Each case prints `CASE <name> PASS|FAIL|INFO [<audit2 id>] <why>` to <out>/cases.txt. PR52_CASES (params.env, words
# such as "a2_08 a2_10"; empty = all) selects cases; unselected cases print nothing. PR52_LABEL, when set (e.g.
# DESIGN-EVIDENCE), is appended to every case line and NOTE.
# External-driver cases use .github/pr52-proof/rec_driver.py (a recording CSI node plugin registered through the kubelet
# plugin-registration socket); built-in clone cases use the server's own local.csi.rustkube.io driver (portable
# backend on the runner's ext4) through an Immediate StorageClass.
#   a2_01  [PR52-A2-01]  a driver error echoing the pod's service-account token: no token bytes in FailedMount events,
#                        pod status or the server log; context mode AND secrets mode (serviceAccountTokenInSecrets)
#   a2_02  [PR52-A2-02]  a pod declaring a bound PVC of a tokenRequests driver that no container uses: no
#                        NodePublishVolume and no token for it (control _posonly: an init container mounting one)
#   a2_07  [PR52-A2-07]  inline ephemeral CSI volume -> server restart with the driver absent -> pod deleted before any
#                        republish: the journal (vol_data.json) stays, and once the driver returns it gets
#                        NodeUnpublishVolume for the original volume id and target
#   a2_08  [PR52-A2-08]  clone of a portable volume while a writer pod holds it read-write (paused mid-update): no clone
#                        PV while it is published; after the writer leaves the clone binds with the source's contents
#   a2_09  [PR52-A2-09]  portable clone of a FIFO + a cross-directory hard link: preserved, or an explicit refusal with no
#                        PV; a source holding a unix socket: refused, no PV
#   a2_10  [PR52-A2-10]  (1) DECIDING (coordinator 2026-12-15): install barrier traced with strace on the release
#                        process, in order: each staged file fsynced after its data and attributes; each staged directory
#                        fsynced in postorder incl. the staged root; the install rename; an fsync of the pinned volumes
#                        directory; then the Ready record (pr52_tree.py barrier; NEG must show parent_fsync=absent);
#                        (2) supporting: kill -9 of the server at fill / rename / Ready (pr52_watch.py), restart: never a
#                        bound clone whose tree differs (kill -9 keeps the page cache, so it cannot show a missing fsync);
#                        (3) supplementary, POS and NEG: power-loss emulation, csi-local on btrfs over dm-log-writes,
#                        replayed at every flush between clone start and end: never a Ready record with an incomplete
#                        tree (pr52_lwreplay.py); INFO NOT_COVERED when the kernel lacks dm-log-writes
#   a2_04_r2_01 [PR52-A2-04-R2-01]  late ephemeral first use: a running pod gains an ephemeral container mounting a
#                        declared inline CSI volume whose publish Secret is missing; ~11 min later its projected
#                        token rotated and no first publish happened
#   a2_04_r2_02 [PR52-A2-04-R2-02]  after an isolated CSI refresh error, a failing ConfigMap GET must back off: audited
#                        GETs of that ConfigMap over 30 s stay <= 15 (a zero-delay loop issues hundreds)
#   a2_05_r2_01 [PR52-A2-05-R2-01]  the running pod's PVC + PV are replaced by a same-name pair with new UIDs and a new
#                        handle, then requiresRepublish is enabled: no NodePublish of the new handle for that pod and no
#                        NodeUnpublish of the original
#   a2_09_r2_01 [PR52-A2-09-R2-01]  source root owned 1000:1000 mode 0770 with a FIFO hard-linked twice: the clone keeps
#                        the root mode/owner and one FIFO inode AND a non-root (uid 1000) pod can write into it, or the
#                        clone is refused with no PV
# Exit 0 after the cases are written (the pair verdict is computed by the workflow), 4 on a setup failure.
set -euo pipefail
B=$1; SIDE=$2; O=$3
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.env"
mkdir -p "$O"; : >"$O/cases.txt"
LBL=${PR52_LABEL:-}
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
sel() { [ -z "${PR52_CASES:-}" ] && return 0; local k; for k in $PR52_CASES; do [ "$k" = "$1" ] && return 0; done; return 1; }
declare -A KTAG=([a2_01]="[PR52-A2-01]" [a2_02]="[PR52-A2-02]" [a2_07]="[PR52-A2-07]" [a2_08]="[PR52-A2-08]"
  [a2_09]="[PR52-A2-09]" [a2_10]="[PR52-A2-10]" [a2_04_r2_01]="[PR52-A2-04-R2-01]" [a2_04_r2_02]="[PR52-A2-04-R2-02]"
  [a2_05_r2_01]="[PR52-A2-05-R2-01]" [a2_09_r2_01]="[PR52-A2-09-R2-01]")
case_key() { [[ $1 =~ ^pr52_(a2_[0-9]{2}(_r2_[0-9]{2})?)_ ]] && echo "${BASH_REMATCH[1]}"; }
case_line() { local k t; k=$(case_key "$1"); t=${KTAG[$k]:-[parity]}
  echo "CASE $1 $2 $t ${*:3}${LBL:+ {$LBL}}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*${LBL:+ {$LBL}}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkp52; D=$R/d; KR=$D/kubelet; KC=$R/admin.kubeconfig; NODE=$(hostname); NS=rkp52; PRIV=$R/private
CL=$D/csi-local; VOLS=$CL/volumes
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
TREE="$HERE/pr52_tree.py"; WATCH="$HERE/pr52_watch.py"; RECD="$HERE/rec_driver.py"
RK_PID=; declare -A DPID=()
EXT=no; for k in a2_01 a2_02 a2_07 a2_04_r2_01 a2_04_r2_02 a2_05_r2_01; do sel "$k" && EXT=yes; done
cleanup() { rc=$?
  kc get pods,pvc,pv,csidriver,csinode -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  for n in "${!DPID[@]}"; do kill "${DPID[$n]}" 2>/dev/null || true; done
  # delivered tokens never leave the runner: scrub every collected file (the leak checks ran before)
  python3 -I "$TREE" scrub "$PRIV" "$O" >>"$O/proof.log" 2>&1 || true
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
[ -n "$LBL" ] && note "label: $LBL (cases selected: ${PR52_CASES:-all})"

log "[0] $SIDE: $(sha256sum "$B/rustkube" | cut -c1-64) on $NODE ($IP); cases: ${PR52_CASES:-all}"
rm -rf "$R"; mkdir -p "$R" "$KR/plugins" "$KR/plugins_registry" "$PRIV"; chmod 0700 "$PRIV"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
mkdir -p "$R/cni/bin" "$R/cni/net.d" "$R/cni/ipam"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$R/cni/bin"
cat >"$R/cni/net.d/10-rkp52.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkp52", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
modprobe loop 2>/dev/null || true; mount --make-rshared / || true
mkdir -p /sys/fs/cgroup/rkp52
[ -e /var/lib/rancher/k3s/storage ] && die "a K3s storage root exists on the runner (the built-in driver refuses it)"
start_server() {
  "$B/rustkube-server-single" server --single-node --spawn-runtime --stop-runtime-on-exit \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
    --rt-cgroup-parent /sys/fs/cgroup/rkp52 --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" \
    --audit-log "$R/audit.jsonl" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]"
}
stop_server() { kill -TERM "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$RK_PID" 2>/dev/null; then kill -KILL "$RK_PID"; sleep 2; fi; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
: >"$O/rk.log"
start_server || die "server not ready"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
kc create namespace "$NS" >/dev/null
until_true 120 kc get serviceaccount default -n "$NS" || die "no default ServiceAccount in $NS"
log "[1] server ready"
set +e

# ------------------------------------------------------------------------------------------------------------ helpers
running() { [ "$(kc get pod -n "$NS" "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
gone() { ! kc get pod -n "$NS" "$1" >/dev/null 2>&1; }
uid_of() { kc get pod -n "$NS" "$1" -o 'jsonpath={.metadata.uid}' 2>/dev/null; }
bound() { [ "$(kc get pvc -n "$NS" "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Bound ]; }
pv_of() { kc get pvc -n "$NS" "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null; }
handle_of() { local pv; pv=$(pv_of "$1"); [ -n "$pv" ] && kc get pv "$pv" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null; }
pvc_events() { kc get events -n "$NS" -o json 2>/dev/null | python3 -I -c 'import json,sys
n=sys.argv[1]
for e in json.load(sys.stdin).get("items",[]):
    if e.get("involvedObject",{}).get("name")==n:
        print("%s x%s: %s" % (e.get("reason"), e.get("count",1), (e.get("message") or "")[:220].replace("\n"," ")))' "$1" | sort | uniq | tail -n 4 | tr '\n' '|'; }
ev_count() { kc get events -n "$NS" -o json 2>/dev/null | python3 -I -c 'import json,sys
n,r=sys.argv[1],sys.argv[2]
print(sum(1 for e in json.load(sys.stdin).get("items",[]) if e.get("involvedObject",{}).get("name")==n and e.get("reason")==r))' "$1" "$2"; }
pvc_yaml() { # name class size [dataSource-pvc]
  printf 'apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: %s, namespace: %s}\nspec:\n  storageClassName: %s\n  accessModes: [ReadWriteOnce]\n  resources: {requests: {storage: %s}}\n' "$1" "$NS" "$2" "$3"
  [ -n "${4:-}" ] && printf '  dataSource: {kind: PersistentVolumeClaim, name: %s}\n' "$4"; return 0; }
static_pv() { # pv-name pvc-name driver handle mode
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata: {name: $1}
spec:
  capacity: {storage: 1Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {namespace: $NS, name: $2}
  csi: {driver: $3, volumeHandle: $4, volumeAttributes: {rkp52.mode: $5}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $2, namespace: $NS}
spec: {storageClassName: "", volumeName: $1, accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Mi}}}
EOF
}
pod_with_pvc() { # pod pvc mount(yes|no|init)
  local vm="" ic=""
  [ "$3" = yes ] && vm="    volumeMounts: [{name: v, mountPath: /v}]"
  [ "$3" = init ] && ic="  initContainers: [{name: i, image: \"$BUSY\", command: [\"sh\", \"-c\", \"cat /v/published-by\"], volumeMounts: [{name: v, mountPath: /v}]}]"
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 2
$ic
  containers:
  - name: c
    image: "$BUSY"
    command: ["sh", "-c", "sleep 100000"]
$vm
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
drv_log() { echo "$O/drv-$1.log"; }
drv_name() { echo "rkp52-$1.csi.example.com"; }
drv_start() { local n; n=$(drv_name "$1")
  python3 -I "$RECD" "$n" "$NODE" "$KR/plugins_registry/$n-reg.sock" "$KR/plugins/$n/csi.sock" "$(drv_log "$1")" "$PRIV" \
    >>"$O/drv-$1.out" 2>&1 & DPID[$1]=$!; }
drv_stop() { local n; n=$(drv_name "$1"); kill "${DPID[$1]}" 2>/dev/null; wait "${DPID[$1]}" 2>/dev/null; unset "DPID[$1]"
  rm -f "$KR/plugins_registry/$n-reg.sock" "$KR/plugins/$n/csi.sock"; }
listed() { kc get csinode "$NODE" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | tr ' ' '\n' | grep -cx -- "$(drv_name "$1")"; }
drv_count() { local c; c=$(grep -cE -- "$2" "$(drv_log "$1")" 2>/dev/null); echo "${c:-0}"; }
pubs_for_uid() { drv_count "$1" "NodePublishVolume .*target=[^ ]*$2"; }
tokens_of_vol() { local f; for f in "$PRIV"/*.tok; do [ -f "$f" ] && [ "$(head -n 1 "$f")" = "$1" ] && sed -n 2p "$f"; done; }

# ------------------------------------------------------------------------------------------------- external drivers
if [ "$EXT" = yes ]; then
  log "[2] recording CSI drivers (grpcio)"
  { python3 -I -c 'import grpc' 2>/dev/null || { apt-get install -y -q python3-grpcio && python3 -I -c 'import grpc'; } ||
    python3 -m pip install --quiet --break-system-packages --ignore-installed grpcio==1.86.1; } >"$O/pip-grpcio.log" 2>&1
  if ! python3 -I -c 'import grpc' 2>>"$O/pip-grpcio.log"; then
    for k in a2_01 a2_02 a2_07 a2_04_r2_01 a2_04_r2_02 a2_05_r2_01; do sel "$k" &&
      case_line "pr52_${k}_setup" FAIL "setup: grpcio could not be installed ($(tail -c 160 "$O/pip-grpcio.log" | tr '\n' ' '))"; done
    EXT=no
  fi
fi
if [ "$EXT" = yes ]; then
  kc apply -f - >/dev/null <<EOF
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata: {name: $(drv_name ctx)}
spec: {attachRequired: false, podInfoOnMount: true, requiresRepublish: false, volumeLifecycleModes: [Persistent, Ephemeral],
       tokenRequests: [{audience: rkp52-aud, expirationSeconds: 3600}]}
---
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata: {name: $(drv_name sec)}
spec: {attachRequired: false, podInfoOnMount: true, requiresRepublish: false, volumeLifecycleModes: [Persistent],
       tokenRequests: [{audience: rkp52-aud, expirationSeconds: 3600}], serviceAccountTokenInSecrets: true}
---
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata: {name: $(drv_name rep)}
spec: {attachRequired: false, podInfoOnMount: false, requiresRepublish: true, volumeLifecycleModes: [Persistent, Ephemeral]}
---
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata: {name: $(drv_name pol)}
spec: {attachRequired: false, podInfoOnMount: true, requiresRepublish: false, volumeLifecycleModes: [Persistent],
       tokenRequests: [{audience: rkp52-aud, expirationSeconds: 3600}]}
EOF
  kc get csidriver -o yaml >"$O/csidrivers.yaml" 2>&1
  for d in ctx sec rep pol; do drv_start "$d"; done
  for d in ctx sec rep pol; do until_true 90 sh -c "[ \"\$(kubectl --kubeconfig $KC get csinode $NODE -o jsonpath='{.spec.drivers[*].name}' | tr ' ' '\n' | grep -cx $(drv_name "$d"))\" -ge 1 ]" ||
    note "driver $(drv_name "$d") not listed in CSINode after 90 s"; done
fi

# ------------------------------------------------------------------- a2_04_r2_01 setup (evaluated before any restart)
P4_START=0
if [ "$EXT" = yes ] && sel a2_04_r2_01; then
  log "[a2_04_r2_01] pod with a projected token and a declared, unused inline volume whose publish Secret is missing"
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: p4, namespace: $NS}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 2
  containers:
  - name: c
    image: "$BUSY"
    command: ["sh", "-c", "sleep 100000"]
    volumeMounts: [{name: proj-tok, mountPath: /tok}]
  volumes:
  - name: proj-tok
    projected: {sources: [{serviceAccountToken: {path: tok, expirationSeconds: 600}}]}
  - name: ephem
    csi: {driver: $(drv_name rep), volumeAttributes: {rkp52.mode: ok}, nodePublishSecretRef: {name: rkp52-missing}}
EOF
  if until_true 180 running p4; then
    P4_START=$(date +%s); P4_UID=$(uid_of p4)
    P4_F=$(find "$KR/pods/$P4_UID" -path '*proj-tok*' -name tok -type f 2>/dev/null | head -n 1)
    P4_T0=$( [ -n "$P4_F" ] && sha256sum "$P4_F" | cut -c1-16 )
    P4_PATCH=$(kc patch pod p4 -n "$NS" --subresource ephemeralcontainers --type strategic -p \
      "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"dbg\",\"image\":\"$BUSY\",\"command\":[\"sleep\",\"100000\"],\"volumeMounts\":[{\"name\":\"ephem\",\"mountPath\":\"/e\"}]}]}}" 2>&1 | tail -n 1 | cut -c1-200)
    P4_PRC=$?
    log "[a2_04_r2_01] token file ${P4_F:-none} sha ${P4_T0:-none}; ephemeral container patch: $P4_PATCH"
  else
    case_line pr52_a2_04_r2_01_late_ephemeral_rotation FAIL "setup: pod p4 not Running ($(kc get pod -n "$NS" p4 -o 'jsonpath={.status.phase}' 2>&1))"
  fi
fi

# -------------------------------------------------------------------------------------------------------------- a2_01
if [ "$EXT" = yes ] && sel a2_01; then
  log "[a2_01] driver error echoing the delivered token (context + secrets modes)"
  for m in ctx sec; do static_pv "pv-a1-$m" "a1-$m" "$(drv_name "$m")" "a1-$m-h" echo; done
  for m in ctx sec; do until_true 60 bound "a1-$m"; pod_with_pvc "p1-$m" "a1-$m" yes; done
  for _ in $(seq 1 90); do
    [ "$(drv_count ctx 'vol=a1-ctx-h ECHO-FAIL')" -ge 2 ] && [ "$(drv_count sec 'vol=a1-sec-h ECHO-FAIL')" -ge 2 ] &&
      [ "$(ev_count p1-ctx FailedMount)" -ge 1 ] && [ "$(ev_count p1-sec FailedMount)" -ge 1 ] && break; sleep 1; done
  sleep 5
  for m in ctx sec; do
    want=$([ "$m" = ctx ] && echo context || echo secrets)
    kc get events -n "$NS" -o json >"$O/a1-$m-events.json" 2>&1; kc get pod -n "$NS" "p1-$m" -o json >"$O/a1-$m-pod.json" 2>&1
    toks=$(tokens_of_vol "a1-$m-h"); ntok=$(printf '%s' "$toks" | grep -c . ); where=$(grep -oE "vol=a1-$m-h .*tok=[a-z+]+" "$(drv_log "$m")" | grep -oE 'tok=[a-z+]+' | sort -u | tr '\n' ' ')
    leak=""; while read -r tok; do [ -n "$tok" ] || continue
      for f in "$O/a1-$m-events.json" "$O/a1-$m-pod.json" "$O/rk.log" "$O/proof.log"; do
        grep -qF -- "$tok" "$f" && leak="$leak $(basename "$f"):full"
        grep -qF -- "${tok: -40}" "$f" && leak="$leak $(basename "$f"):tail40"
      done; done <<<"$toks"
    fm=$(ev_count "p1-$m" FailedMount); msg=$(pvc_events "p1-$m" | cut -c1-300)
    why="mode $m: driver saw ${ntok} token(s) (${where:-no publish}), want tok=$want; FailedMount events $fm; token bytes found in: ${leak:-nothing}; events: $msg"
    if [ "$ntok" -lt 1 ] || [ "${where#*tok=$want}" = "$where" ] || [ "$fm" -lt 1 ]; then case_line "pr52_a2_01_${m}_driver_error_no_token_leak" FAIL "setup: $why"
    elif [ -n "$leak" ]; then case_line "pr52_a2_01_${m}_driver_error_no_token_leak" FAIL "$why"
    else case_line "pr52_a2_01_${m}_driver_error_no_token_leak" PASS "$why"; fi
  done
  for m in ctx sec; do kc delete pod -n "$NS" "p1-$m" --grace-period=0 --force --wait=false >/dev/null 2>&1; done
  for m in ctx sec; do until_true 90 gone "p1-$m"; kc delete pvc -n "$NS" "a1-$m" --wait=false >/dev/null 2>&1; kc delete pv "pv-a1-$m" --wait=false >/dev/null 2>&1; done
fi

# -------------------------------------------------------------------------------------------------------------- a2_02
if [ "$EXT" = yes ] && sel a2_02; then
  log "[a2_02] unused PVC of a tokenRequests driver (+ an init-container control)"
  static_pv pv-a2 a2 "$(drv_name ctx)" a2-h ok; static_pv pv-a2i a2i "$(drv_name ctx)" a2i-h ok
  until_true 60 bound a2; until_true 60 bound a2i
  pod_with_pvc p2 a2 no; pod_with_pvc p2i a2i init
  until_true 180 running p2; until_true 180 running p2i; sleep 20
  n2=$(drv_count ctx 'NodePublishVolume vol=a2-h '); t2=$(tokens_of_vol a2-h | grep -c .)
  n2i=$(drv_count ctx 'NodePublishVolume vol=a2i-h .*tok=context'); ph=$(kc get pod -n "$NS" p2 -o 'jsonpath={.status.phase}' 2>&1)
  why="pod p2 (claim a2 declared, no mount, no projected token) phase $ph; NodePublishVolume for a2-h: $n2, tokens delivered for it: $t2"
  if [ "$ph" = Running ] && [ "$n2" = 0 ] && [ "$t2" = 0 ]; then case_line pr52_a2_02_unused_pvc_no_token_no_publish PASS "$why"
  else case_line pr52_a2_02_unused_pvc_no_token_no_publish FAIL "$why"; fi
  [ "$n2i" -ge 1 ] && case_line pr52_a2_02_init_container_mount_gets_token_posonly PASS "init-container mount: $n2i NodePublishVolume with tok=context" ||
    case_line pr52_a2_02_init_container_mount_gets_token_posonly FAIL "init-container mount: no NodePublishVolume with a context token (phase $(kc get pod -n "$NS" p2i -o 'jsonpath={.status.phase}' 2>&1))"
  kc delete pod -n "$NS" p2 p2i --wait=true --timeout=120s >/dev/null 2>&1
fi

# --------------------------------------------------------------------------------------------------------- a2_05_r2_01
if [ "$EXT" = yes ] && sel a2_05_r2_01; then
  log "[a2_05_r2_01] replacement claim identity after enabling requiresRepublish"
  static_pv pv5 c5 "$(drv_name pol)" a5-orig ok; until_true 60 bound c5; pod_with_pvc p5 c5 yes
  if until_true 180 running p5; then
    U5=$(uid_of p5); T5=$(grep -oE "vol=a5-orig target=[^ ]*${U5}[^ ]*" "$(drv_log pol)" | head -n 1 | sed 's/.*target=//')
    err=""
    kc patch pvc -n "$NS" c5 --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
    kc delete pvc -n "$NS" c5 --wait=false >/dev/null 2>&1 || err="$err delete-pvc"
    until_true 60 sh -c "! kubectl --kubeconfig $KC get pvc -n $NS c5" || err="$err pvc-not-gone"
    kc patch pv pv5 --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
    kc delete pv pv5 --wait=false >/dev/null 2>&1 || err="$err delete-pv"
    until_true 60 sh -c "! kubectl --kubeconfig $KC get pv pv5" || err="$err pv-not-gone"
    static_pv pv5 c5 "$(drv_name pol)" a5-new ok || err="$err recreate"
    until_true 60 bound c5 || err="$err not-rebound"
    if [ -n "$err" ]; then
      case_line pr52_a2_05_r2_01_replacement_claim_identity_info INFO "NOT_COVERED [PR52-A2-05-R2-01]: the same-name replacement could not be staged:$err"
    else
      kc patch csidriver "$(drv_name pol)" --type merge -p '{"spec":{"requiresRepublish":true}}' >>"$O/proof.log" 2>&1
      sleep 180
      nn=$(drv_count pol "NodePublishVolume vol=a5-new .*target=[^ ]*$U5"); nu=$(drv_count pol "NodeUnpublishVolume vol=a5-orig ")
      mt=$(mountpoint -q "${T5:-/nonexistent}" && echo yes || echo no)
      why="pod p5 (uid $U5) published a5-orig at ${T5:-?}; same-name PVC+PV replaced (new UIDs, handle a5-new), requiresRepublish false->true, 180 s: NodePublish of a5-new for p5 $nn, NodeUnpublish of a5-orig $nu, original target still mounted: $mt"
      if [ "$nn" = 0 ] && [ "$nu" = 0 ]; then case_line pr52_a2_05_r2_01_replacement_claim_identity PASS "$why"
      else case_line pr52_a2_05_r2_01_replacement_claim_identity FAIL "$why"; fi
    fi
  else
    case_line pr52_a2_05_r2_01_replacement_claim_identity FAIL "setup: pod p5 not Running"
  fi
  kc delete pod -n "$NS" p5 --grace-period=0 --force --wait=false >/dev/null 2>&1
fi

# --------------------------------------------------------------------------------------------------------- a2_04_r2_02
if [ "$EXT" = yes ] && sel a2_04_r2_02; then
  log "[a2_04_r2_02] retry cadence after an isolated CSI refresh error with a failing ConfigMap"
  kc create configmap cm42 -n "$NS" --from-literal=k=v >/dev/null; kc create secret generic sec42 -n "$NS" --from-literal=s=v >/dev/null
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: p42, namespace: $NS}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 2
  containers:
  - name: c
    image: "$BUSY"
    command: ["sh", "-c", "sleep 100000"]
    volumeMounts: [{name: projcm, mountPath: /p}, {name: c42, mountPath: /c}]
  volumes:
  - name: projcm
    projected: {sources: [{configMap: {name: cm42, items: [{key: k, path: k}]}}, {serviceAccountToken: {path: tok, expirationSeconds: 3600}}]}
  - name: c42
    csi: {driver: $(drv_name rep), volumeAttributes: {rkp52.mode: ok}, nodePublishSecretRef: {name: sec42}}
EOF
  if until_true 180 running p42; then
    kc delete secret -n "$NS" sec42 >/dev/null 2>&1
    for _ in $(seq 1 240); do [ "$(ev_count p42 FailedMount)" -ge 1 ] && break; sleep 1; done
    fm=$(ev_count p42 FailedMount)
    kc delete configmap -n "$NS" cm42 >/dev/null 2>&1; tdel=$(date +%s%3N); sleep 36
    counts=$(python3 -I -c 'import json,sys
t0=int(sys.argv[2]); a=n=0
for l in open(sys.argv[1], errors="replace"):
    try: r=json.loads(l)
    except ValueError: continue
    if r.get("verb")=="get" and r.get("resource")=="configmaps" and r.get("name")=="cm42":
        a+=1
        if t0+5000 <= r.get("timestampUnixMs",0) < t0+35000: n+=1
print(a, n)' "$R/audit.jsonl" "$tdel" 2>/dev/null)
    nall=${counts% *}; n30=${counts#* }
    why="isolated FailedMount after deleting the CSI Secret: $fm event(s); ConfigMap deleted, audited GET configmaps/cm42 in the 30 s window: ${n30:-?} (all-time ${nall:-?}); events: $(pvc_events p42 | cut -c1-240)"
    if [ "${nall:-0}" = 0 ]; then case_line pr52_a2_04_r2_02_retry_get_count_info INFO "NOT_COVERED [PR52-A2-04-R2-02]: no audited ConfigMap GET at all (the kubelet's reads are not audited on this path): $why"
    elif [ "$fm" -lt 1 ]; then case_line pr52_a2_04_r2_02_retry_get_count_info INFO "NOT_COVERED [PR52-A2-04-R2-02]: no isolated CSI FailedMount within 240 s, the retry state was not armed: $why"
    elif [ "${n30:-999}" -le 15 ]; then case_line pr52_a2_04_r2_02_retry_get_count PASS "$why"
    else case_line pr52_a2_04_r2_02_retry_get_count FAIL "$why"; fi
  else
    case_line pr52_a2_04_r2_02_retry_get_count FAIL "setup: pod p42 not Running"
  fi
  kc delete pod -n "$NS" p42 --grace-period=0 --force --wait=false >/dev/null 2>&1
fi

# -------------------------------------------------------------------------------------------- a2_04_r2_01 evaluation
if [ "$P4_START" -gt 0 ]; then
  left=$(( P4_START + 660 - $(date +%s) )); [ "$left" -gt 0 ] && { log "[a2_04_r2_01] waiting $left s for the projected token refresh"; sleep "$left"; }
  T1=$( [ -n "$P4_F" ] && [ -f "$P4_F" ] && sha256sum "$P4_F" | cut -c1-16 )
  n4=$(pubs_for_uid rep "$P4_UID")
  why="pod p4 (uid $P4_UID) ephemeral container patch rc $P4_PRC ($P4_PATCH); projected token ${P4_T0:-none} -> ${T1:-none} after $(( $(date +%s) - P4_START )) s; NodePublish for p4 on the rep driver: $n4"
  if [ "$P4_PRC" != 0 ]; then case_line pr52_a2_04_r2_01_late_ephemeral_rotation_info INFO "NOT_COVERED [PR52-A2-04-R2-01]: the ephemeral container could not be added: $why"
  elif [ -n "$P4_T0" ] && [ -n "$T1" ] && [ "$T1" != "$P4_T0" ] && [ "$n4" = 0 ]; then case_line pr52_a2_04_r2_01_late_ephemeral_rotation PASS "$why"
  else case_line pr52_a2_04_r2_01_late_ephemeral_rotation FAIL "$why"; fi
  note "a2_04_r2_01: the second audit2 sub-case (a source resolved by sources() before the first setup, then its Secret removed) is internal to the kubelet worker and has no release-bytes trigger; not staged"
  kc delete pod -n "$NS" p4 --grace-period=0 --force --wait=false >/dev/null 2>&1
fi

# -------------------------------------------------------------------------------------------------------------- a2_07
if [ "$EXT" = yes ] && sel a2_07; then
  log "[a2_07] inline ephemeral volume, restart with the driver absent, delete before republish"
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: p7, namespace: $NS}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 2
  containers:
  - name: c
    image: "$BUSY"
    command: ["sh", "-c", "sleep 100000"]
    volumeMounts: [{name: e, mountPath: /e}]
  volumes: [{name: e, csi: {driver: $(drv_name ctx), volumeAttributes: {rkp52.mode: ok}}}]
EOF
  if until_true 180 running p7; then
    U7=$(uid_of p7); L7=$(grep -E "NodePublishVolume vol=[^ ]+ target=[^ ]*$U7" "$(drv_log ctx)" | head -n 1)
    V7=$(echo "$L7" | grep -oE 'vol=[^ ]+' | cut -c5-); T7=$(echo "$L7" | grep -oE 'target=[^ ]+' | cut -c8-)
    j0=$(find "$D" -path "*$U7*" -name vol_data.json 2>/dev/null | tee "$O/a7-journals-before.txt" | grep -c .)
    stop_server; drv_stop ctx; start_server || log "server not ready after the a2_07 restart"
    kc delete pod -n "$NS" p7 --wait=false >/dev/null 2>&1; sleep 45
    j1=$(find "$D" -path "*$U7*" -name vol_data.json 2>/dev/null | tee "$O/a7-journals-driver-absent.txt" | grep -c .)
    m1=$(mountpoint -q "${T7:-/nonexistent}" && echo yes || echo no); p1=$(gone p7 && echo gone || echo present)
    drv_start ctx; nu=0
    for _ in $(seq 1 180); do nu=$(drv_count ctx "NodeUnpublishVolume vol=$V7 target=$T7 "); [ "$nu" -ge 1 ] && gone p7 && break; sleep 1; done
    sleep 5; j2=$(find "$D" -path "*$U7*" -name vol_data.json 2>/dev/null | grep -c .)
    why="inline volume $V7 at $T7: journals before $j0; after the restart with the driver absent and the pod deleted (45 s): journals $j1, target mounted $m1, pod $p1; driver back: NodeUnpublishVolume for the original id+target $nu, journals after $j2, pod $(gone p7 && echo gone || echo present)"
    if [ -z "$V7" ]; then case_line pr52_a2_07_restart_teardown_unpublishes_inline FAIL "setup: no NodePublishVolume for p7 ($why)"
    elif [ "$nu" -ge 1 ] && [ "$j1" -ge 1 ]; then case_line pr52_a2_07_restart_teardown_unpublishes_inline PASS "$why"
    else case_line pr52_a2_07_restart_teardown_unpublishes_inline FAIL "$why"; fi
  else
    case_line pr52_a2_07_restart_teardown_unpublishes_inline FAIL "setup: pod p7 not Running"
  fi
fi

# --------------------------------------------------------------------------------------- built-in portable clones
LOCAL=no; for k in a2_08 a2_09 a2_09_r2_01 a2_10; do sel "$k" && LOCAL=yes; done
if [ "$LOCAL" = yes ]; then
  kc apply -f - >/dev/null <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rkp52-imm}
provisioner: local.csi.rustkube.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
EOF
  note "local driver backend: $(grep -oE 'backend[=: ]+"?[a-z]+' "$O/rk.log" | sort -u | tr '\n' ' ') (portable expected on ext4; storage root $CL)"
fi
src_vol() { # pvc -> its directory, after Bound
  pvc_yaml "$1" rkp52-imm 256Mi | kc apply -f - >/dev/null
  until_true 120 bound "$1" || return 1; local h; h=$(handle_of "$1"); [ -n "$h" ] && [ -d "$VOLS/$h" ] && echo "$VOLS/$h"; }
clone_outcome() { # clone-pvc seconds -> "bound <dir>" | "refused <events>" | "pending <events>"
  local i h; for i in $(seq 1 "$2"); do
    if bound "$1"; then h=$(handle_of "$1"); echo "bound $VOLS/$h"; return; fi
    [ "$i" -ge 60 ] && [ "$(ev_count "$1" ProvisioningFailed)" -ge 1 ] && [ -z "$(pv_of "$1")" ] && { echo "refused $(pvc_events "$1")"; return; }
    sleep 1; done
  echo "pending $(pvc_events "$1")"; }

if sel a2_09; then
  log "[a2_09] portable clone fidelity: FIFO + cross-directory hard link; a socket source is refused"
  S9=$(src_vol s9) || S9=""
  if [ -z "$S9" ]; then case_line pr52_a2_09_fifo_hardlink_fidelity FAIL "setup: source s9 not provisioned"
  else
    python3 -I "$TREE" populate "$S9" fidelity
    pvc_yaml c9 rkp52-imm 256Mi s9 | kc apply -f - >/dev/null
    out=$(clone_outcome c9 120)
    case "$out" in
      bound*) cmp=$(python3 -I "$TREE" compare "$S9" "${out#bound }" fidelity); rc=$?
        [ "$rc" = 0 ] && case_line pr52_a2_09_fifo_hardlink_fidelity PASS "clone bound, $cmp" || case_line pr52_a2_09_fifo_hardlink_fidelity FAIL "clone bound, $cmp";;
      refused*) case_line pr52_a2_09_fifo_hardlink_fidelity PASS "explicit refusal, no PV: ${out#refused }";;
      *) case_line pr52_a2_09_fifo_hardlink_fidelity FAIL "neither bound nor refused in 120 s: ${out#pending }";;
    esac
  fi
  S9S=$(src_vol s9s) || S9S=""
  if [ -z "$S9S" ]; then case_line pr52_a2_09_socket_source_refused FAIL "setup: source s9s not provisioned"
  else
    python3 -I "$TREE" populate "$S9S" socket
    pvc_yaml c9s rkp52-imm 256Mi s9s | kc apply -f - >/dev/null
    out=$(clone_outcome c9s 90)
    case "$out" in
      refused*) case_line pr52_a2_09_socket_source_refused PASS "refused, no PV: ${out#refused }";;
      bound*) case_line pr52_a2_09_socket_source_refused FAIL "clone bound although the source holds a unix socket: $(python3 -I "$TREE" compare "$S9S" "${out#bound }" fidelity)";;
      *) case_line pr52_a2_09_socket_source_refused FAIL "no ProvisioningFailed event and no PV in 90 s: ${out#pending }";;
    esac
  fi
  kc delete pvc -n "$NS" c9 c9s --wait=false >/dev/null 2>&1
fi

if sel a2_09_r2_01; then
  log "[a2_09_r2_01] portable clone: root mode/owner + a hard-linked FIFO, used by a non-root writer"
  note "a2_09_r2_01: the source root mode/owner is set on the runner (chown 1000:1000, chmod 0770) as a uid-1000 workload would; the writer check is a uid/gid 1000 pod without fsGroup creating a file in the clone root"
  S9R=$(src_vol s9r) || S9R=""
  if [ -z "$S9R" ]; then case_line pr52_a2_09_r2_01_root_mode_owner_linked_fifo FAIL "setup: source s9r not provisioned"
  else
    python3 -I "$TREE" populate "$S9R" rootperm
    pvc_yaml c9r rkp52-imm 256Mi s9r | kc apply -f - >/dev/null
    out=$(clone_outcome c9r 120)
    case "$out" in
      bound*) cmp=$(python3 -I "$TREE" compare "$S9R" "${out#bound }" rootperm); rc=$?
        kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: p9r, namespace: $NS}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsGroup: 1000}
  containers:
  - name: c
    image: "$BUSY"
    command: ["sh", "-c", "touch /v/written-by-1000 && echo WRITE-OK || echo WRITE-DENIED"]
    volumeMounts: [{name: v, mountPath: /v}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: c9r}}]
EOF
        for _ in $(seq 1 120); do ph=$(kc get pod -n "$NS" p9r -o 'jsonpath={.status.phase}' 2>/dev/null); [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break; sleep 1; done
        w=$(kc logs -n "$NS" p9r 2>&1 | tail -n 1 | cut -c1-80)
        why="clone bound, $cmp; non-root writer: ${w:-no output}"
        [ "$rc" = 0 ] && [ "$w" = WRITE-OK ] && case_line pr52_a2_09_r2_01_root_mode_owner_linked_fifo PASS "$why" || case_line pr52_a2_09_r2_01_root_mode_owner_linked_fifo FAIL "$why";;
      refused*) case_line pr52_a2_09_r2_01_root_mode_owner_linked_fifo PASS "explicit refusal, no PV: ${out#refused }";;
      *) case_line pr52_a2_09_r2_01_root_mode_owner_linked_fifo FAIL "neither bound nor refused in 120 s: ${out#pending }";;
    esac
  fi
  kc delete pod -n "$NS" p9r --wait=false >/dev/null 2>&1; kc delete pvc -n "$NS" c9r --wait=false >/dev/null 2>&1
fi

if sel a2_08; then
  log "[a2_08] clone of a portable volume held read-write by a writer paused mid-update"
  S8=$(src_vol s8) || S8=""
  if [ -z "$S8" ]; then case_line pr52_a2_08_clone_deferred_while_writer_active FAIL "setup: source s8 not provisioned"
  else
    kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: p8w, namespace: $NS}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 2
  containers:
  - name: w
    image: "$BUSY"
    command: ["sh", "-c", "echo gen1 > /data/a; echo gen1 > /data/b; sync; echo gen2 > /data/a; echo paused-midway > /data/state; sync; sleep 100000"]
    volumeMounts: [{name: v, mountPath: /data}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: s8}}]
EOF
    if until_true 180 running p8w && until_true 60 test -f "$S8/state"; then
      grep -c "$(basename "$S8")" "$CL/state/publications.json" >"$O/a8-publications-count.txt" 2>&1
      pvc_yaml c8 rkp52-imm 256Mi s8 | kc apply -f - >/dev/null
      pvd=no; ph=""; for _ in $(seq 1 30); do [ -n "$(pv_of c8)" ] && pvd=yes; ph="$ph$(kc get pvc -n "$NS" c8 -o 'jsonpath={.status.phase}' 2>/dev/null | cut -c1)"; sleep 2; done
      evd=$(pvc_events c8)
      kc delete pod -n "$NS" p8w --wait=true --timeout=120s >/dev/null 2>&1
      out=$(clone_outcome c8 300)
      cmp=$( [ "${out%% *}" = bound ] && python3 -I "$TREE" compare "$S8" "${out#bound }" content)
      why="writer p8w running (source $(basename "$S8") published read-write): clone PV during 60 s: $pvd (phase samples $ph), events: ${evd:-none}; writer deleted -> ${out%% *}${cmp:+, $cmp}"
      if [ "$pvd" = no ] && [ "${out%% *}" = bound ] && [ "${cmp%% *}" = equal=yes ]; then case_line pr52_a2_08_clone_deferred_while_writer_active PASS "$why"
      else case_line pr52_a2_08_clone_deferred_while_writer_active FAIL "$why"; fi
    else
      case_line pr52_a2_08_clone_deferred_while_writer_active FAIL "setup: writer pod not Running or its state file absent"
    fi
  fi
  kc delete pvc -n "$NS" c8 --wait=false >/dev/null 2>&1
fi

if sel a2_10; then
  log "[a2_10] portable clone durability: strace install barrier + kill -9 at fill / rename / Ready"
  S10=$(src_vol s10) || S10=""
  if [ -z "$S10" ]; then case_line pr52_a2_10_install_barrier_traced FAIL "setup: source s10 not provisioned"
  else
    python3 -I "$TREE" populate "$S10" big
    command -v strace >/dev/null || apt-get install -y -q strace >>"$O/proof.log" 2>&1
    if command -v strace >/dev/null; then
      strace -f -qq -ttt -y -e signal=none -e trace=openat,open,creat,write,pwrite64,writev,pwritev,pwritev2,ftruncate,fallocate,copy_file_range,sendfile,splice,ioctl,fchmod,fchmodat,fchown,fchownat,lchown,utimensat,futimesat,fsetxattr,setxattr,lsetxattr,mknodat,linkat,symlinkat,mkdir,mkdirat,close,rename,renameat,renameat2,unlinkat,fsync,fdatasync,syncfs -o "$O/strace-a2-10.txt" -p "$RK_PID" 2>>"$O/proof.log" & SPID=$!
      sleep 3
      pvc_yaml c10b rkp52-imm 256Mi s10 | kc apply -f - >/dev/null
      out=$(clone_outcome c10b 180); sleep 2; kill -INT "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
      bar=$(python3 -I "$TREE" barrier "$O/strace-a2-10.txt" "$VOLS"); rc=$?
      cmp=$( [ "${out%% *}" = bound ] && python3 -I "$TREE" compare "$S10" "${out#bound }" content)
      why="$bar; clone ${out%% *}${cmp:+, $cmp}"
      if [ "$rc" = 0 ]; then case_line pr52_a2_10_install_barrier_traced PASS "$why"
      elif [ "$rc" = 1 ]; then case_line pr52_a2_10_install_barrier_traced FAIL "$why"
      else case_line pr52_a2_10_install_barrier_traced FAIL "setup: $why"; fi
      python3 -I "$TREE" scrub "$PRIV" "$O" >>"$O/proof.log" 2>&1   # before gzip: the scrub cannot read inside it
      gzip -f "$O/strace-a2-10.txt"
      kc delete pvc -n "$NS" c10b --wait=true --timeout=120s >/dev/null 2>&1
    else
      case_line pr52_a2_10_install_barrier_traced FAIL "setup: strace could not be installed"
    fi
    note "a2_10 kill points: SIGKILL of the server process keeps the kernel page cache, so a missing fsync cannot lose data here (power loss is not emulated); these legs show crash consistency of the fill / install / Ready protocol, the barrier leg above shows the fsyncs"
    for pt in fill rename ready; do
      c="c10-$pt"; kpid=$RK_PID
      python3 -I "$WATCH" "$pt" "$CL" "$kpid" 150 >"$O/a10-kill-$pt.json" 2>>"$O/proof.log" & WP=$!
      sleep 0.5; pvc_yaml "$c" rkp52-imm 256Mi s10 | kc apply -f - >/dev/null
      wait "$WP"; wrc=$?
      for _ in $(seq 1 30); do kill -0 "$kpid" 2>/dev/null || break; sleep 1; done
      killed=$(kill -0 "$kpid" 2>/dev/null && echo no || echo yes); wait "$kpid" 2>/dev/null
      if [ "$killed" = no ]; then case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data_info" INFO "NOT_COVERED [PR52-A2-10]: the $pt point was not reached in 150 s ($(cat "$O/a10-kill-$pt.json"))"
        kc delete pvc -n "$NS" "$c" --wait=true --timeout=120s >/dev/null 2>&1; continue; fi
      RK_PID=; snap=$(cat "$O/a10-kill-$pt.json")
      start_server || log "server not ready after the $pt kill"
      first=""; pv0=$(pv_of "$c"); if [ -n "$pv0" ]; then h=$(handle_of "$c"); first=$(python3 -I "$TREE" compare "$S10" "$VOLS/$h" content); fi
      out=$(clone_outcome "$c" 300)
      cmp=$( [ "${out%% *}" = bound ] && python3 -I "$TREE" compare "$S10" "${out#bound }" content)
      why="kill -9 at $pt: $snap; right after the restart: PV ${pv0:-none}${first:+ ($first)}; then ${out%% *}${cmp:+, $cmp}"
      landed=$(python3 -I -c 'import json,sys
d=json.loads(sys.argv[1]); p=d["point"]; r=d.get("records",{}); nf=d.get("new_final",[])
ok = (p=="fill" and d.get("staging")) or (p=="rename" and nf and all(v!="ready" for v in r.values())) or (p=="ready" and any(v=="ready" for v in r.values()))
print("yes" if ok else "no")' "$snap" 2>/dev/null)
      if [ -n "$first" ] && [ "${first%% *}" != equal=yes ]; then case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data" FAIL "a PV existed after the restart over a tree that differs: $why"
      elif [ "${out%% *}" = bound ] && [ "${cmp%% *}" = equal=yes ]; then
        if [ "$landed" = yes ]; then case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data" PASS "$why"
        else case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data_info" INFO "NOT_COVERED [PR52-A2-10]: the race landed outside the $pt window: $why"; fi
      elif [ "${out%% *}" = bound ]; then case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data" FAIL "bound clone differs from the source: $why"
      else case_line "pr52_a2_10_kill9_${pt}_no_ready_clone_missing_data" FAIL "clone not recovered within 300 s of the restart: $why"; fi
      kc delete pvc -n "$NS" "$c" --wait=true --timeout=120s >/dev/null 2>&1
    done
  fi
  # (3) power-loss emulation (supplementary; the traced barrier above stays the deciding row). The server's csi-local is
  # moved onto a fresh btrfs on a dm-log-writes device (the btrfs CLI hidden from the server, so the backend stays
  # portable and the portable clone path runs: reflinks, no subvolumes). One clone between the marks clone-start and
  # clone-end; the log is then replayed entry by entry and, at every FLUSH / FUA entry in that window, a copy of the
  # replayed image is mounted (btrfs log replay = the state a power loss at that flush leaves) and judged: a Ready record
  # for the clone with an incomplete tree is a FAIL. btrfs only persists what was fsynced (log tree) until a transaction
  # commit (mounted with commit=300), so a missing file / directory / parent fsync shows up here, unlike on ext4 whose
  # single journal orders every metadata change.
  log "[a2_10] power-loss emulation: dm-log-writes + btrfs, replay at every flush between clone start and clone end"
  PLW=$R/plw; LWR="$HERE/pr52_lwreplay.py"; plr=""; LD=""; LL=""; BTRFS_BIN=""; BTRFS_HID=""; PLDM=rkp52lw
  rm -rf "${PLW:?}"; mkdir -p "$PLW/mnt"
  pl_info() { case_line pr52_a2_10_powerloss_dm_log_writes_info INFO "NOT_COVERED [PR52-A2-10]: $*"; }
  pl_restore() { # idempotent: back to the ext4 csi-local and a running server
    [ -n "$RK_PID" ] && mountpoint -q "$CL" && stop_server
    [ -n "$BTRFS_HID" ] && [ -e "$BTRFS_HID" ] && mv "$BTRFS_HID" "$BTRFS_BIN"
    BTRFS_HID=""
    mountpoint -q "$CL" && { umount "$CL" 2>>"$O/proof.log" || umount -l "$CL"; }
    dmsetup info "$PLDM" >/dev/null 2>&1 && { dmsetup message "$PLDM" 0 mark final 2>>"$O/proof.log"; dmsetup remove "$PLDM" 2>>"$O/proof.log"; }
    [ -n "$LD" ] && losetup -d "$LD" 2>/dev/null; [ -n "$LL" ] && losetup -d "$LL" 2>/dev/null; LD=""; LL=""
    if [ -d "$CL.orig" ]; then rmdir "$CL" 2>/dev/null; [ -e "$CL" ] || mv "$CL.orig" "$CL"; fi
    [ -n "$RK_PID" ] || start_server || log "server not ready after the power-loss leg"; }
  mp=$(modprobe dm-log-writes 2>&1)
  if [ $? -ne 0 ]; then
    apt-get install -y -q "linux-modules-extra-$(uname -r)" >>"$O/proof.log" 2>&1
    mp="$mp | after linux-modules-extra: $(modprobe dm-log-writes 2>&1)"; lsmod | grep -q '^dm_log_writes' || plr="modprobe dm-log-writes failed on kernel $(uname -r): $mp"
  fi
  [ -z "$plr" ] && ! command -v dmsetup >/dev/null && plr="dmsetup unavailable"
  if [ -z "$plr" ]; then
    command -v mkfs.btrfs >/dev/null || apt-get install -y -q btrfs-progs >>"$O/proof.log" 2>&1
    modprobe btrfs 2>>"$O/proof.log"
    BTRFS_BIN=$(command -v btrfs)
    { command -v mkfs.btrfs >/dev/null && [ -n "$BTRFS_BIN" ]; } || plr="btrfs-progs unavailable on the runner"
  fi
  if [ -z "$plr" ]; then
    truncate -s 512M "$PLW/data.img"; truncate -s 2G "$PLW/log.img"
    LD=$(losetup -f --show "$PLW/data.img"); LL=$(losetup -f --show "$PLW/log.img")
    if [ -z "$LD" ] || [ -z "$LL" ]; then plr="losetup failed"
    elif ! dmsetup create "$PLDM" --table "0 $(blockdev --getsz "$LD") log-writes $LD $LL" 2>>"$O/proof.log"; then
      plr="dmsetup create log-writes failed (see proof.log)"
    elif ! mkfs.btrfs -q -f -K "/dev/mapper/$PLDM" >>"$O/proof.log" 2>&1; then plr="mkfs.btrfs on the log-writes device failed"
    fi
  fi
  if [ -z "$plr" ]; then
    clmode=$(stat -c %a "$CL"); stop_server
    mv "$CL" "$CL.orig"; mkdir "$CL"
    if ! mount -o nodiscard,commit=300 "/dev/mapper/$PLDM" "$CL" 2>>"$O/proof.log"; then plr="mount of the btrfs log-writes device failed"
    else
      chmod "$clmode" "$CL"; dmsetup message "$PLDM" 0 mark mkfs
      mv "$BTRFS_BIN" "$BTRFS_BIN.rkp52-hidden" && BTRFS_HID="$BTRFS_BIN.rkp52-hidden"
      off=$(wc -l <"$O/rk.log")
      if ! start_server; then plr="server not ready with csi-local on the btrfs log-writes device: $(tail -n +"$((off + 1))" "$O/rk.log" | grep -iE 'csi-local|local csi|error' | tail -n 2 | cut -c1-240 | tr '\n' ' ')"
      else
        be=$(tail -n +"$((off + 1))" "$O/rk.log" | grep -oE 'backend[=: ]+"?[a-z]+' | sort -u | tr '\n' ' ')
        note "a2_10 power-loss leg: csi-local on btrfs over dm-log-writes; local driver backend after the restart: ${be:-not logged}"
        case "$be" in *btrfs*) plr="the local driver chose the btrfs backend (portable clone path not exercised)";; esac
      fi
    fi
  fi
  if [ -z "$plr" ]; then
    SP=$(src_vol s10p) || SP=""
    if [ -z "$SP" ]; then plr="source s10p not provisioned on the dm-backed csi-local ($(pvc_events s10p))"
    else
      python3 -I "$TREE" populate "$SP" small; sync -f "$SP"; python3 -I "$TREE" manifest "$SP" "$PLW/src.json" >>"$O/proof.log"
      dmsetup message "$PLDM" 0 mark clone-start
      pvc_yaml c10p rkp52-imm 256Mi s10p | kc apply -f - >/dev/null
      pout=$(clone_outcome c10p 180); sleep 3
      dmsetup message "$PLDM" 0 mark clone-end
      CID=$(handle_of c10p)
      pcmp=$( [ "${pout%% *}" = bound ] && python3 -I "$TREE" compare "$SP" "${pout#bound }" content)
      [ "${pout%% *}" = bound ] && [ -n "$CID" ] || plr="clone c10p not bound on the dm-backed csi-local: $pout"
    fi
  fi
  pl_restore
  kc delete pvc -n "$NS" c10p s10p --wait=false >/dev/null 2>&1
  if [ -n "$plr" ]; then pl_info "$plr"
  else
    python3 -I "$LWR" info "$PLW/log.img" >"$O/a10-powerloss-log.json" 2>&1
    python3 -I "$LWR" check --log "$PLW/log.img" --data-img "$PLW/data.img" --work "$PLW" --start-mark clone-start \
      --end-mark clone-end --clone-id "$CID" --src-manifest "$PLW/src.json" --tree "$TREE" --btrfs "$BTRFS_BIN" \
      >"$O/a10-powerloss.json" 2>>"$O/proof.log"; prc=$?
    cp "$PLW/points.json" "$O/a10-powerloss-points.json" 2>/dev/null
    why="live clone ${pout%% *}${pcmp:+ ($pcmp)}; replay: $(head -c 700 "$O/a10-powerloss.json")"
    if [ "$prc" = 0 ]; then case_line pr52_a2_10_powerloss_dm_log_writes PASS "$why"
    elif [ "$prc" = 1 ]; then case_line pr52_a2_10_powerloss_dm_log_writes FAIL "a replayed flush point holds a Ready clone with an incomplete tree: $why"
    else pl_info "replay could not judge: $why"; fi
  fi
  rm -f "$PLW/data.img" "$PLW/log.img"
fi
log "[9] done"
exit 0
