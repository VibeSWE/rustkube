#!/usr/bin/env bash
# cases.sh <side> <side-bin> <out-dir> <kubectl> <k3s-bin> [<pod-image>]
# migrate fidelity r11 (rollback of adopted K3s local-path PVs) on release bytes. Writes
#   CASE <id> PASS|FAIL <ledger tag> <detail>   (tags: RC16FA-11-B recreated PV, RC16FA-11-F refused export, else [parity])
# to <out>/cases.txt (the verdict job reads the id suffix: *_info lines are reported only).
#
# Flow (one lineage, as root on the runner):
#   K3s v1.37.3 source (embedded etcd, --cluster-init, no agent) holds two ADOPTABLE local-path volumes: a
#   rancher.io/local-path hostPath PV (provisioned-by annotation, storageClassName local-path, hostPath type
#   DirectoryOrCreate as the provisioner writes it, Retain as the import guard requires, one-node hostname affinity,
#   <pv>_<ns>_<pvc> directory) bound to its PVC: pvA (stays unchanged) and pvB (recreated later).
#   -> k3s etcd-snapshot save -> `rustkube migrate import-snapshot` (the import keeps such PVs in source form and the
#   kubelet adopts them; that is "adopted" in r10b: migrate/plan.rs check_pv_adoption_guard, export_convert.rs
#   export_local_path_pv) -> `rustkube server --no-agent` boot -> stop -> `ctl snapshot save` (good.rksnap)
#   -> restart, delete pvB and recreate it with the same name (new uid) -> stop -> save (bad.rksnap).
#
# Counted cases:
#   fid_same_name_recreated_pv_refused          export-snapshot of bad.rksnap to a fresh dir: nonzero exit, the output
#                                               (stdout+stderr) names pvB, the output dir stays empty
#   fid_unchanged_adopted_pv_exports_directory  export-snapshot of good.rksnap, restored into the source K3s with
#                                               `--cluster-reset --cluster-reset-restore-path`; `kubectl get pv pvA`
#                                               on K3s: spec.hostPath.type == Directory, reclaimPolicy Retain
#   fid_refused_export_keeps_previous_restore_pair  good.rksnap exported to D/k3s.db (restore pair: link, manifest
#                                               link, <FILE>.d/ generation; every entry and sha256 recorded), then
#                                               bad.rksnap exported to the SAME --out with --force (so an existing
#                                               --out is not the reason for a refusal): nonzero exit, the file set and
#                                               every sha256 / link target byte-identical
#   fid_k3s_restore_missing_dir_fails_mount     the restored K3s started WITH its agent (node fid-node); pvA's host
#                                               directory does not exist; a pod on pvA's claim: FailedMount event,
#                                               never Running, and the directory still does not exist afterwards.
#                                               If the agent node never gets Ready the case is reported only as
#                                               fid_k3s_restore_missing_dir_fails_mount_agent_unavailable_info
#                                               (not counted; the verdict shows it as INFO)
#   *_info                                      raw evidence (import / export JSON, rejects, sha lists, PV JSON)
#
# ASSUMPTIONS (r11 is not pushed; flags and semantics are read from r10b 01859da5f and wave5 1105fe6be):
#   A1 export-snapshot flags: <RKSNAP> --fence-rev R --out FILE [--force] --target-provider identity
#      --k3s-bootstrap-from SNAP -o json (both r10b and wave5 accept them); r11 keeps them.
#   A2 r11 refuses a same-name PV with a new uid from API state alone, whatever record it uses (an import-stamped
#      annotation, the import revision, ...); the recreated pvB keeps every label, annotation and the spec
#      (claimRef included) of the original, only server-assigned metadata is dropped.
#   A3 "no output written" is strict: after a refused export the fresh output dir has NO entry at all (a lock or
#      staging file left behind counts as output).
#   A4 the refusal names the PV by metadata.name somewhere in stdout or stderr.
# Redirects stay the runner user's files on purpose (results are uploaded without sudo):
# shellcheck disable=SC2024
set -uo pipefail
SIDE=$1; BIN=$2; O=$3; K=$4; K3S=$5; POD_IMAGE=${6:-registry.k8s.io/e2e-test-images/busybox:1.36.1-1}
# audit2 ledger ids (coordinator 2026-12-14); [parity] = general evidence; INFO / *_info lines carry no tag
declare -A TAG=([fid_same_name_recreated_pv_refused]="[RC16FA-11-B]" [fid_refused_export_keeps_previous_restore_pair]="[RC16FA-11-F]"
  [fid_unchanged_adopted_pv_exports_directory]="[parity]" [fid_k3s_restore_missing_dir_fails_mount]="[parity]")
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/fid.log"; }
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
oneline() { tr '\n' ' ' | cut -c1-"${1:-240}"; }
PORT=6543; K3S_PORT=6444
W=${RUNNER_TEMP:?}/fid; sudo rm -rf "${W:?}"; mkdir -p "$W"
NODE=fid-node
LPROOT=/var/lib/rancher/k3s/storage   # K3s's default local-path root; K3s here runs with its own --data-dir
PVA=pvc-f1d0a000-0000-4000-8000-00000000000a; PVCA=data-a; DIRA=$LPROOT/${PVA}_default_$PVCA
PVB=pvc-f1d0b000-0000-4000-8000-00000000000b; PVCB=data-b; DIRB=$LPROOT/${PVB}_default_$PVCB
CASES=(fid_same_name_recreated_pv_refused fid_unchanged_adopted_pv_exports_directory
  fid_refused_export_keeps_previous_restore_pair fid_k3s_restore_missing_dir_fails_mount)
fail_all() { local c; for c in "${CASES[@]}"; do case_line "$c" FAIL "$*"; done; }
DIR=""   # data dir of the running RustKube server (k() reads its admin.kubeconfig)
k() { sudo "$K" --kubeconfig "$DIR/admin.kubeconfig" --request-timeout=20s "$@"; }
KD=$W/k3s; KKC=$W/k3s.kubeconfig
kk() { sudo "$K" --kubeconfig "$KKC" --request-timeout=20s "$@"; }

start_srv() { # <bin> <data-dir> <log-name>   (template: f320-proof)
  DIR=$2; sudo mkdir -p "$DIR"
  sudo bash -c 'echo $$ >"$1"; shift; exec "$@"' _ "$W/pid" "$1" server --no-agent --data-dir "$2" \
    --bind-addr "127.0.0.1:$PORT" --disable coredns,metrics-api,csi --no-metrics >>"$O/$3.log" 2>&1 &
  local i
  for i in $(seq 1 180); do
    sleep 1
    if sudo test -s "$DIR/admin.kubeconfig" && [ "$(k get --raw=/readyz 2>/dev/null)" = ok ]; then
      log "server up ($3, ${i}s)"; return 0
    fi
    sudo kill -0 "$(cat "$W/pid" 2>/dev/null)" 2>/dev/null || { log "server exited ($3)"; tail -20 "$O/$3.log"; return 1; }
  done
  log "server not ready after 180s ($3)"; tail -20 "$O/$3.log"; stop_srv; return 1
}
stop_srv() {
  local pid i; pid=$(cat "$W/pid" 2>/dev/null) || return 0
  sudo kill -TERM "$pid" 2>/dev/null || return 0
  for i in $(seq 1 90); do sudo kill -0 "$pid" 2>/dev/null || { log "server stopped cleanly (${i}s)"; rm -f "${W:?}/pid"; return 0; }; sleep 1; done
  log "server ignored SIGTERM for 90s: SIGKILL (unclean)"; sudo kill -KILL "$pid"; sleep 2; rm -f "${W:?}/pid"; return 1
}
start_k3s() { # <log-name> <extra k3s server args...>
  local name=$1; shift
  sudo bash -c 'echo $$ >"$1"; shift; exec "$@"' _ "$W/k3s.pid" "$K3S" server --data-dir "$KD" \
    --https-listen-port "$K3S_PORT" --disable traefik,servicelb,metrics-server,coredns,local-storage \
    --write-kubeconfig "$KKC" --write-kubeconfig-mode 600 "$@" >>"$O/$name.log" 2>&1 &
  local i
  for i in $(seq 1 240); do
    sleep 1
    if sudo test -s "$KKC" && [ "$(kk get --raw=/readyz 2>/dev/null)" = ok ] && grep -q 'k3s is up and running' "$O/$name.log"; then
      sleep 2; log "K3s up ($name, ${i}s)"; return 0
    fi
    sudo kill -0 "$(cat "$W/k3s.pid" 2>/dev/null)" 2>/dev/null || { log "K3s exited ($name)"; tail -20 "$O/$name.log"; return 1; }
  done
  log "K3s not ready after 240s ($name)"; tail -20 "$O/$name.log"; return 1
}
stop_k3s() {
  local pid; pid=$(cat "$W/k3s.pid" 2>/dev/null) || return 0
  sudo kill -TERM "$pid" 2>/dev/null
  for _ in $(seq 1 60); do sudo kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  sudo kill -KILL "$pid" 2>/dev/null; rm -f "${W:?}/k3s.pid"
}
# Every entry under <dir> (type, relative path, link target) plus the sha256 of every regular file, sorted.
tree_sums() { # <dir>
  { sudo find "$1" -mindepth 1 -printf 'entry %y %P -> %l\n'
    sudo find "$1" -mindepth 1 -type f -printf '%P\0' | (cd "$1" && sudo xargs -0 -r sha256sum | sed 's/^/sha256 /'); } | sort
}
export_snap() { # <rksnap> <fence-rev> <out-file> <json-out> [extra flags...]
  local snap=$1 fr=$2 out=$3 js=$4; shift 4
  sudo "$BIN" migrate export-snapshot "$snap" --fence-rev "$fr" --out "$out" --target-provider identity \
    --k3s-bootstrap-from "$PRE" "$@" -o json >"$js" 2>"${js%.json}.err"
}
save_snap() { # <data-dir> <rksnap> <json-out>  -> prints head_rev
  sudo "$BIN" ctl snapshot save "$2" --data-dir "$1" --unsafe-allow-volatile -o json >"$3" 2>"${3%.json}.err" \
    && jq -r '.header.head_rev' "$3"
}

log "side=$SIDE bin=$(sha256sum "$BIN" | cut -c1-16) k3s=$(sha256sum "$K3S" | cut -c1-16) kubectl=$("$K" version --client -o json | grep -m1 gitVersion)"
sudo rm -rf "${LPROOT:?}"   # the host directories must not exist (case 4); the runner is disposable

# ---------------------------------------------------------------- setup: K3s source with two adoptable local-path PVs
log "[setup] K3s v1.37.3 source (embedded etcd, no agent)"
if ! start_k3s k3s-source --cluster-init --disable-agent; then
  fail_all "setup: K3s source did not start (k3s-source.log)"; exit 0
fi
mkpair() { # <pv> <pvc> <dir>
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF || return 1
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"$2","namespace":"default"},
 "spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"local-path","volumeName":"$1","resources":{"requests":{"storage":"1Gi"}}}}
EOF
  local uid; uid=$(kk get pvc "$2" -n default -o 'jsonpath={.metadata.uid}') || return 1
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"$1",
  "annotations":{"pv.kubernetes.io/provisioned-by":"rancher.io/local-path","local.path.provisioner/selected-node":"$NODE"}},
 "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain",
  "storageClassName":"local-path","volumeMode":"Filesystem","hostPath":{"path":"$3","type":"DirectoryOrCreate"},
  "claimRef":{"apiVersion":"v1","kind":"PersistentVolumeClaim","namespace":"default","name":"$2","uid":"$uid"},
  "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["$NODE"]}]}]}}}}
EOF
}
src_ok=1
mkpair "$PVA" "$PVCA" "$DIRA" || src_ok=0
mkpair "$PVB" "$PVCB" "$DIRB" || src_ok=0
for _ in $(seq 1 60); do
  [ "$(kk get pv "$PVA" "$PVB" -o 'jsonpath={.items[*].status.phase}' 2>/dev/null)" = "Bound Bound" ] && break; sleep 1
done
kk get pv,pvc -A -o json >"$O/k3s-source-pv.json" 2>&1
SRC_UID_A=$(kk get pv "$PVA" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
SRC_UID_B=$(kk get pv "$PVB" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
case_line k3s_source_pvs_info "$([ $src_ok = 1 ] && echo PASS || echo FAIL)" "K3s source: $PVA uid=$SRC_UID_A, $PVB uid=$SRC_UID_B, phases $(kk get pv "$PVA" "$PVB" -o 'jsonpath={.items[*].status.phase}' 2>&1 | oneline 60)"
sleep 3
sudo "$K3S" etcd-snapshot save --data-dir "$KD" --etcd-server "https://127.0.0.1:$K3S_PORT" --name pre-cutover \
  --etcd-snapshot-compress=false >"$O/k3s-etcd-snapshot.txt" 2>&1
PRE=$(sudo sh -c "ls -1 '$KD'/server/db/snapshots/pre-cutover* 2>/dev/null | head -n 1")
stop_k3s
if [ $src_ok = 0 ] || [ -z "$PRE" ]; then
  fail_all "setup: K3s source objects or etcd snapshot missing (k3s-source-setup.txt, k3s-etcd-snapshot.txt)"; exit 0
fi

# ---------------------------------------------------------------- setup: import, boot, good / bad snapshots
RK=$W/rk
sudo "$BIN" migrate import-snapshot "$PRE" --data-dir "$RK" --skip-rejects -o json >"$O/import.json" 2>"$O/import.err"; imp=$?
case_line import_info "$([ $imp = 0 ] && echo PASS || echo FAIL)" "import exit $imp; rejects=$(jq -c '[.rejects[]? | {key, reason}]' "$O/import.json" 2>/dev/null | cut -c1-200); pv_adoption_issues=$(jq -c '.pv_adoption_issues // []' "$O/import.json" 2>/dev/null | cut -c1-200) $(tail -2 "$O/import.err" | oneline 120)"
if [ $imp != 0 ]; then fail_all "setup: import-snapshot exit $imp (import.json / import.err)"; exit 0; fi
if ! start_srv "$BIN" "$RK" rk-boot1; then fail_all "setup: $SIDE bytes did not boot on the imported data dir"; exit 0; fi
k get pv -o json >"$O/rk-pv-boot1.json" 2>&1
case_line rk_imported_pvs_info PASS "on RustKube after import: $(jq -c '[.items[] | {n: .metadata.name, uid: .metadata.uid, hp: .spec.hostPath, csi: .spec.csi.driver, rp: .spec.persistentVolumeReclaimPolicy, ph: .status.phase}]' "$O/rk-pv-boot1.json" 2>/dev/null | cut -c1-400)"
stop_srv
FR_GOOD=$(save_snap "$RK" "$W/good.rksnap" "$O/save-good.json")
if ! [[ "$FR_GOOD" =~ ^[0-9]+$ ]]; then fail_all "setup: ctl snapshot save (good) failed: $(tail -2 "$O/save-good.err" | oneline 160)"; exit 0; fi

# Recreate pvB with the same name: everything but server-assigned metadata and status is kept (assumption A2).
BAD_OK=0
if start_srv "$BIN" "$RK" rk-boot2; then
  k get pv "$PVB" -o json >"$O/pvb-before.json" 2>&1
  UID_B0=$(jq -r '.metadata.uid' "$O/pvb-before.json" 2>/dev/null)
  jq 'del(.status, .metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields,
          .metadata.finalizers, .metadata.deletionTimestamp, .metadata.deletionGracePeriodSeconds, .metadata.generation,
          .metadata.selfLink)' "$O/pvb-before.json" >"$O/pvb-recreate.json"
  k delete pv "$PVB" --wait=false >"$O/pvb-recreate.txt" 2>&1
  k patch pv "$PVB" --type=merge -p '{"metadata":{"finalizers":null}}' >>"$O/pvb-recreate.txt" 2>&1
  for _ in $(seq 1 30); do k get pv "$PVB" >/dev/null 2>&1 || break; sleep 1; done
  k create -f "$O/pvb-recreate.json" >>"$O/pvb-recreate.txt" 2>&1
  k get pv "$PVB" -o json >"$O/pvb-after.json" 2>&1
  UID_B1=$(jq -r '.metadata.uid' "$O/pvb-after.json" 2>/dev/null)
  if [ -n "$UID_B1" ] && [ "$UID_B1" != null ] && [ "$UID_B1" != "$UID_B0" ]; then BAD_OK=1; fi
  case_line recreate_pvb_info "$([ $BAD_OK = 1 ] && echo PASS || echo FAIL)" "$PVB uid $UID_B0 -> $UID_B1 (same name, same spec/labels/annotations): $(oneline 160 <"$O/pvb-recreate.txt")"
  stop_srv
fi
FR_BAD=""
[ $BAD_OK = 1 ] && FR_BAD=$(save_snap "$RK" "$W/bad.rksnap" "$O/save-bad.json")
[[ "$FR_BAD" =~ ^[0-9]+$ ]] || BAD_OK=0

# ---------------------------------------------------------------- case 1: recreated same-name PV refused, nothing written
id=fid_same_name_recreated_pv_refused
if [ $BAD_OK = 1 ]; then
  D1=$W/c1; sudo mkdir -p "$D1"
  export_snap "$W/bad.rksnap" "$FR_BAD" "$D1/k3s.db" "$O/c1-export.json"; x1=$?
  left=$(sudo find "$D1" -mindepth 1 -printf '%y %P\n' | sort); echo "$left" >"$O/c1-left.txt"
  named=no; cat "$O/c1-export.json" "$O/c1-export.err" | grep -qF "$PVB" && named=yes
  case_line "${id}_info" "$([ $x1 = 0 ] && echo FAIL || echo PASS)" "export JSON: $(oneline 400 <"$O/c1-export.json") stderr: $(tail -3 "$O/c1-export.err" | oneline 200)"
  why="export of the recreated-pvB snapshot exit $x1; names $PVB: $named; entries left in the fresh output dir: $(printf '%s' "$left" | grep -c . ) ($(printf '%s' "$left" | oneline 160))"
  if [ $x1 != 0 ] && [ $named = yes ] && [ -z "$left" ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want nonzero, $PVB named, nothing written)"; fi
else
  case_line "$id" FAIL "setup: pvB was not recreated with a new uid / bad snapshot not saved (recreate_pvb_info, save-bad.err)"
fi

# ---------------------------------------------------------------- case 3: a refused export keeps the previous restore pair
id=fid_refused_export_keeps_previous_restore_pair
D3=$W/c3; sudo mkdir -p "$D3"
export_snap "$W/good.rksnap" "$FR_GOOD" "$D3/k3s.db" "$O/c3-export-good.json"; x3a=$?
tree_sums "$D3" >"$O/c3-before.txt"
if [ $x3a != 0 ] || ! sudo test -e "$D3/k3s.db"; then
  case_line "$id" FAIL "setup: the first (good) export failed exit $x3a: $(tail -2 "$O/c3-export-good.err" | oneline 200)"
elif [ $BAD_OK = 0 ]; then
  case_line "$id" FAIL "setup: no recreated-pvB snapshot to export"
else
  export_snap "$W/bad.rksnap" "$FR_BAD" "$D3/k3s.db" "$O/c3-export-bad.json" --force; x3b=$?
  tree_sums "$D3" >"$O/c3-after.txt"
  same=no; cmp -s "$O/c3-before.txt" "$O/c3-after.txt" && same=yes
  case_line "${id}_info" PASS "before ($(grep -c . "$O/c3-before.txt") lines): $(oneline 600 <"$O/c3-before.txt") | after: $(oneline 600 <"$O/c3-after.txt") | refused export: $(oneline 240 <"$O/c3-export-bad.json") $(tail -2 "$O/c3-export-bad.err" | oneline 160)"
  why="first export exit 0 ($(grep -c '^entry' "$O/c3-before.txt") entries, $(grep -c '^sha256' "$O/c3-before.txt") files); --force export of the recreated-pvB snapshot to the same --out exit $x3b; file set + sha256 + link targets unchanged: $same"
  if [ $x3b != 0 ] && [ $same = yes ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want nonzero and byte-identical previous pair; diff: $(diff "$O/c3-before.txt" "$O/c3-after.txt" | oneline 300))"; fi
fi

# ---------------------------------------------------------------- cases 2 + 4: restore the good export into K3s
D2=$W/c2; sudo mkdir -p "$D2"
export_snap "$W/good.rksnap" "$FR_GOOD" "$D2/k3s.db" "$O/c2-export.json"; x2=$?
case_line export_good_info "$([ $x2 = 0 ] && echo PASS || echo FAIL)" "export exit $x2: $(jq -c '{exported_keys, converted_local_pvs, rollback_volumes, node_verification, skipped}' "$O/c2-export.json" 2>/dev/null | cut -c1-400) $(tail -2 "$O/c2-export.err" | oneline 160)"
sudo "$BIN" migrate verify-export "$D2/k3s.db" -o json >"$O/c2-verify.json" 2>"$O/c2-verify.err"; vx=$?
case_line verify_export_info "$([ $vx = 0 ] && echo PASS || echo FAIL)" "verify-export exit $vx: $(jq -c 'del(.verified_volumes)' "$O/c2-verify.json" 2>/dev/null | cut -c1-300) $(tail -2 "$O/c2-verify.err" | oneline 120)"
k3s_up=0
if [ $x2 = 0 ]; then
  log "[cases 2+4] K3s --cluster-reset --cluster-reset-restore-path the good export"
  sudo timeout 600 "$K3S" server --data-dir "$KD" --https-listen-port "$K3S_PORT" --cluster-reset \
    --cluster-reset-restore-path "$D2/k3s.db" --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage >"$O/k3s-reset.log" 2>&1; rr=$?
  log "cluster-reset exit $rr"
  if [ $rr = 0 ] && start_k3s k3s-restored --node-name "$NODE"; then k3s_up=1; fi
fi
id=fid_unchanged_adopted_pv_exports_directory
if [ $k3s_up = 1 ]; then
  kk get pv "$PVA" -o json >"$O/k3s-pva.json" 2>&1
  t=$(jq -r '.spec.hostPath.type // "-"' "$O/k3s-pva.json" 2>/dev/null); rp=$(jq -r '.spec.persistentVolumeReclaimPolicy // "-"' "$O/k3s-pva.json" 2>/dev/null)
  u=$(jq -r '.metadata.uid // "-"' "$O/k3s-pva.json" 2>/dev/null)
  case_line "${id}_info" PASS "K3s pv $PVA: $(jq -c '{uid: .metadata.uid, ann: .metadata.annotations, spec: .spec, phase: .status.phase}' "$O/k3s-pva.json" 2>/dev/null | cut -c1-500)"
  why="restored K3s: $PVA hostPath.type=$t reclaimPolicy=$rp uid=$u (K3s source uid $SRC_UID_A)"
  if [ "$t" = Directory ] && [ "$rp" = Retain ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want Directory + Retain)"; fi
else
  case_line "$id" FAIL "no restored K3s to read: export exit $x2, cluster-reset exit ${rr:-n/a} (c2-export.err, k3s-reset.log, k3s-restored.log)"
fi

# ---------------------------------------------------------------- case 4: missing host dir fails the mount on K3s
id=fid_k3s_restore_missing_dir_fails_mount
if [ $k3s_up = 0 ]; then
  case_line "$id" FAIL "no restored K3s (export exit $x2, cluster-reset exit ${rr:-n/a})"
else
  ready=0
  for _ in $(seq 1 180); do
    [ "$(kk get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ] && { ready=1; break; }; sleep 1
  done
  if [ $ready = 0 ]; then
    # The agent (kubelet + embedded containerd) did not come up on this runner: not counted.
    case_line "${id}_agent_unavailable_info" FAIL "K3s agent node $NODE not Ready in 180s; case not run: $(kk get node -o wide 2>&1 | oneline 200) $(grep -iE 'error|fail' "$O/k3s-restored.log" | tail -3 | oneline 300)"
  elif sudo test -e "$DIRA"; then
    case_line "$id" FAIL "setup: $DIRA exists before the pod (the case needs it missing)"
  else
    kk create -f - >"$O/c4-pod.txt" 2>&1 <<EOF
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"fid-pod","namespace":"default"},
 "spec":{"automountServiceAccountToken":false,"terminationGracePeriodSeconds":1,
  "containers":[{"name":"c","image":"$POD_IMAGE","command":["sleep","3600"],"volumeMounts":[{"name":"d","mountPath":"/data"}]}],
  "volumes":[{"name":"d","persistentVolumeClaim":{"claimName":"$PVCA"}}]}}
EOF
    ran=no; fm=no; t0=$(date +%s); tfm=0
    while [ $(( $(date +%s) - t0 )) -lt 240 ]; do
      ph=$(kk get pod fid-pod -n default -o 'jsonpath={.status.phase}' 2>/dev/null)
      [ "$ph" = Running ] && { ran=yes; break; }
      if [ $fm = no ] && kk get events -n default --field-selector involvedObject.name=fid-pod,reason=FailedMount -o name 2>/dev/null | grep -q .; then
        fm=yes; tfm=$(date +%s)
      fi
      [ $fm = yes ] && [ $(( $(date +%s) - tfm )) -ge 45 ] && break
      sleep 3
    done
    kk get events -n default --field-selector involvedObject.name=fid-pod -o json >"$O/c4-events.json" 2>&1
    kk get pod fid-pod -n default -o json >"$O/c4-pod.json" 2>&1
    node=$(jq -r '.spec.nodeName // "-"' "$O/c4-pod.json" 2>/dev/null)
    ph=$(jq -r '.status.phase // "-"' "$O/c4-pod.json" 2>/dev/null)
    dir=absent; sudo test -e "$DIRA" && dir="EXISTS ($(sudo stat -c '%F %U' "$DIRA" 2>&1), entries $(sudo ls -A "$DIRA" 2>/dev/null | grep -c .))"
    msg=$(jq -r '[.items[] | select(.reason == "FailedMount") | .message][0] // "-"' "$O/c4-events.json" 2>/dev/null | oneline 200)
    case_line "${id}_info" PASS "events: $(jq -c '[.items[] | {reason, message, count}]' "$O/c4-events.json" 2>/dev/null | cut -c1-500)"
    why="pod on claim $PVCA (node $node): FailedMount=$fm ($msg), ever Running=$ran, phase now $ph; $DIRA afterwards: $dir"
    if [ $fm = yes ] && [ $ran = no ] && [ "$dir" = absent ]; then case_line "$id" PASS "$why"
    else case_line "$id" FAIL "$why (want FailedMount, never Running, directory still absent)"; fi
    kk delete pod fid-pod -n default --wait=false >/dev/null 2>&1
  fi
fi
stop_k3s
exit 0
