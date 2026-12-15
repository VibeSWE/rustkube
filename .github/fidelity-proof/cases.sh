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
# r12 rows (coordinator 2026-12-15, HELD until fidelity r12 READY; audit2 r11 CHANGES REQUIRED): a third adoptable PV
#   ($PVC_, storage class fast-local) in the K3s source; scenario copies of the imported data dir, one mutation each:
#   [RC16FA-11-R11-01] provisioned-by annotation removed (uid/spec kept) -> export exit 6 + nothing written (fresh --out),
#   and exit 6 with the published good pair byte-identical under --force and --force --skip-rejects; a same-name
#   replacement with another hostPath source -> exit 6; control: an unrelated unrecorded hostPath PV exports (exit 0, not
#   converted) and comes back unchanged from a K3s restore. [RC16FA-11-R11-02] local CSI PV, origin unset, handle pvc-a,
#   path .../pvc-b -> exit 6; control: origin provisioned with the canonical path exports (converted, path kept).
#   [ROLLBACK-PV-LOCAL-SPEC] (coordinator 2026-12-15): a rancher.io/local-path PV stored with spec.local.path (synthetic
#   path), in its OWN lineage (snapshot pre-local -> import -> export -> K3s restore, after every other case): spec.local
#   unchanged, no hostPath; a refusal there touches no other row. Control (good lineage): the hostPath
#   DirectoryOrCreate PV exports as Directory with a converted_local_pvs report entry.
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
  [fid_unchanged_adopted_pv_exports_directory]="[parity]" [fid_k3s_restore_missing_dir_fails_mount]="[parity]"
  [fid_r12_annotation_removed_refused_default]="[RC16FA-11-R11-01]" [fid_r12_annotation_removed_refused_force_pair_kept]="[RC16FA-11-R11-01]"
  [fid_r12_annotation_removed_refused_force_skip_rejects_pair_kept]="[RC16FA-11-R11-01]" [fid_r12_same_name_replacement_other_source_refused]="[RC16FA-11-R11-01]"
  [fid_r12_unrecorded_hostpath_exports]="[RC16FA-11-R11-01]" [fid_r12_unrecorded_hostpath_restored_unchanged]="[RC16FA-11-R11-01]"
  [fid_r12_local_csi_no_origin_path_mismatch_refused]="[RC16FA-11-R11-02]" [fid_r12_local_csi_provisioned_canonical_exports]="[RC16FA-11-R11-02]"
  [fid_r12_local_path_spec_local_restored_unchanged]="[ROLLBACK-PV-LOCAL-SPEC]" [fid_r12_hostpath_dirorcreate_exports_directory_reported]="[ROLLBACK-PV-LOCAL-SPEC]")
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
PVC_=pvc-f1d0c000-0000-4000-8000-00000000000c; PVCC=data-c; DIRC=$LPROOT/${PVC_}_default_$PVCC   # r12: custom class fast-local
PVD=pvc-f1d0d000-0000-4000-8000-00000000000d; PVCD=data-d; DIRD=$LPROOT/${PVD}_default_$PVCD   # r12: spec.local form (synthetic)
R12_CASES=(fid_r12_annotation_removed_refused_default fid_r12_annotation_removed_refused_force_pair_kept
  fid_r12_annotation_removed_refused_force_skip_rejects_pair_kept fid_r12_same_name_replacement_other_source_refused
  fid_r12_local_csi_no_origin_path_mismatch_refused fid_r12_local_csi_provisioned_canonical_exports
  fid_r12_unrecorded_hostpath_exports fid_r12_unrecorded_hostpath_restored_unchanged
  fid_r12_local_path_spec_local_restored_unchanged fid_r12_hostpath_dirorcreate_exports_directory_reported)
CASES=(fid_same_name_recreated_pv_refused fid_unchanged_adopted_pv_exports_directory
  fid_refused_export_keeps_previous_restore_pair fid_k3s_restore_missing_dir_fails_mount "${R12_CASES[@]}")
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
mkpair() { # <pv> <pvc> <dir> [storage class, default local-path]
  local sc=${4:-local-path}
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF || return 1
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"$2","namespace":"default"},
 "spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"$sc","volumeName":"$1","resources":{"requests":{"storage":"1Gi"}}}}
EOF
  local uid; uid=$(kk get pvc "$2" -n default -o 'jsonpath={.metadata.uid}') || return 1
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"$1",
  "annotations":{"pv.kubernetes.io/provisioned-by":"rancher.io/local-path","local.path.provisioner/selected-node":"$NODE"}},
 "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain",
  "storageClassName":"$sc","volumeMode":"Filesystem","hostPath":{"path":"$3","type":"DirectoryOrCreate"},
  "claimRef":{"apiVersion":"v1","kind":"PersistentVolumeClaim","namespace":"default","name":"$2","uid":"$uid"},
  "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["$NODE"]}]}]}}}}
EOF
}
src_ok=1
mkpair "$PVA" "$PVCA" "$DIRA" || src_ok=0
mkpair "$PVB" "$PVCB" "$DIRB" || src_ok=0
mkpair "$PVC_" "$PVCC" "$DIRC" fast-local || src_ok=0
# [ROLLBACK-PV-LOCAL-SPEC]: a rancher.io/local-path PV in the provisioner's "local" volume form (spec.local.path)
mkpair_local() { # <pv> <pvc> <dir>
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF || return 1
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"$2","namespace":"default"},
 "spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"local-path","volumeName":"$1","resources":{"requests":{"storage":"1Gi"}}}}
EOF
  local uid; uid=$(kk get pvc "$2" -n default -o 'jsonpath={.metadata.uid}') || return 1
  kk create -f - >>"$O/k3s-source-setup.txt" 2>&1 <<EOF
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"$1",
  "annotations":{"pv.kubernetes.io/provisioned-by":"rancher.io/local-path","local.path.provisioner/selected-node":"$NODE"}},
 "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain",
  "storageClassName":"local-path","volumeMode":"Filesystem","local":{"path":"$3"},
  "claimRef":{"apiVersion":"v1","kind":"PersistentVolumeClaim","namespace":"default","name":"$2","uid":"$uid"},
  "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["$NODE"]}]}]}}}}
EOF
}
for _ in $(seq 1 60); do
  [ "$(kk get pv "$PVA" "$PVB" "$PVC_" -o 'jsonpath={.items[*].status.phase}' 2>/dev/null)" = "Bound Bound Bound" ] && break; sleep 1
done
kk get pv,pvc -A -o json >"$O/k3s-source-pv.json" 2>&1
SRC_UID_A=$(kk get pv "$PVA" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
SRC_UID_B=$(kk get pv "$PVB" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
case_line k3s_source_pvs_info "$([ $src_ok = 1 ] && echo PASS || echo FAIL)" "K3s source: $PVA uid=$SRC_UID_A, $PVB uid=$SRC_UID_B, phases $(kk get pv "$PVA" "$PVB" -o 'jsonpath={.items[*].status.phase}' 2>&1 | oneline 60)"
sleep 3
sudo "$K3S" etcd-snapshot save --data-dir "$KD" --etcd-server "https://127.0.0.1:$K3S_PORT" --name pre-cutover \
  --etcd-snapshot-compress=false >"$O/k3s-etcd-snapshot.txt" 2>&1
PRE=$(sudo sh -c "ls -1 '$KD'/server/db/snapshots/pre-cutover* 2>/dev/null | head -n 1")
# [ROLLBACK-PV-LOCAL-SPEC] own lineage: the spec.local PV is added AFTER pre-cutover, snapshot pre-local (A, B, C + D),
# imported / exported / restored on its own so a refusal of it cannot touch the good-export rows
PRE_LOCAL=""
if mkpair_local "$PVD" "$PVCD" "$DIRD"; then
  for _ in $(seq 1 60); do [ "$(kk get pv "$PVD" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Bound ] && break; sleep 1; done
  kk get pv "$PVD" -o json >"$O/k3s-source-pvd.json" 2>&1
  sudo "$K3S" etcd-snapshot save --data-dir "$KD" --etcd-server "https://127.0.0.1:$K3S_PORT" --name pre-local \
    --etcd-snapshot-compress=false >>"$O/k3s-etcd-snapshot.txt" 2>&1
  PRE_LOCAL=$(sudo sh -c "ls -1 '$KD'/server/db/snapshots/pre-local* 2>/dev/null | head -n 1")
fi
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
sudo cp -a "$RK" "$W/rk-base" || log "r12: copy of the imported data dir failed"   # r12 scenarios start from here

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

# ---------------------------------------------------------------- r12 rows (coordinator 2026-12-15, audit2 r11 R11-01 / R11-02)
# Each scenario: a copy of the imported data dir taken right after good.rksnap (rk-base), booted with the side bytes,
# one API mutation, stopped, saved; exported on its own so no other refusal can be the reason.
scen() { # <name> <mutator> -> prints the fence rev of $W/<name>.rksnap (empty on failure)
  local d=$W/rk-$1 mrc
  sudo rm -rf "${d:?}"; sudo cp -a "$W/rk-base" "$d" || return 1
  start_srv "$BIN" "$d" "rk-$1" >/dev/null || return 1
  "$2" >"$O/$1-mutate.txt" 2>&1; mrc=$?
  stop_srv >/dev/null
  [ "$mrc" = 0 ] || return 1
  save_snap "$d" "$W/$1.rksnap" "$O/save-$1.json"
}
recreate() { # <pv-json-file> : delete the live PV (finalizers cleared) and create the given object under the same name
  local n; n=$(jq -r '.metadata.name' "$1")
  k delete pv "$n" --wait=false; k patch pv "$n" --type=merge -p '{"metadata":{"finalizers":null}}'
  for _ in $(seq 1 30); do k get pv "$n" >/dev/null 2>&1 || break; sleep 1; done
  k create -f "$1"
}
strip_srv() { jq 'del(.status, .metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields,
  .metadata.finalizers, .metadata.deletionTimestamp, .metadata.deletionGracePeriodSeconds, .metadata.generation, .metadata.selfLink)'; }
m_annot() {   # R11-01 (a): remove ONLY pv.kubernetes.io/provisioned-by from the recorded custom-class adopted PV
  k get pv "$PVC_" -o json >"$O/annot-before.json"
  k annotate pv "$PVC_" pv.kubernetes.io/provisioned-by- || return 1
  k get pv "$PVC_" -o json >"$O/annot-after.json"
  [ "$(jq -r '.metadata.uid' "$O/annot-before.json")" = "$(jq -r '.metadata.uid' "$O/annot-after.json")" ] || return 1
  [ "$(jq -r '.metadata.annotations["pv.kubernetes.io/provisioned-by"] // "absent"' "$O/annot-after.json")" = absent ] || return 1
  [ "$(jq -c '.spec' "$O/annot-before.json")" = "$(jq -c '.spec' "$O/annot-after.json")" ]
}
m_replace() { # R11-01 (b): same-name replacement with a different source (other host directory), outside the predicate
  k get pv "$PVC_" -o json | strip_srv | jq --arg p "$LPROOT/fid-other-dir" \
    'del(.metadata.annotations["pv.kubernetes.io/provisioned-by"]) | .spec.hostPath.path = $p' >"$O/replace-new.json" || return 1
  recreate "$O/replace-new.json" || return 1
  k get pv "$PVC_" -o json >"$O/replace-after.json"
  [ "$(jq -r '.spec.hostPath.path' "$O/replace-after.json")" = "$LPROOT/fid-other-dir" ]
}
csipv() { # <name> <handle> <path> [origin]
  local attrs; attrs=$(jq -cn --arg p "$3" --arg o "${4:-}" '{"local.csi.rustkube.io/path": $p} + (if $o == "" then {} else {"local.csi.rustkube.io/origin": $o} end)')
  k create -f - <<EOF
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"$1"},
 "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain","volumeMode":"Filesystem",
  "csi":{"driver":"local.csi.rustkube.io","volumeHandle":"$2","volumeAttributes":$attrs},
  "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["$NODE"]}]}]}}}}
EOF
}
CSIV=/var/lib/rustkube/csi-local/volumes
m_csi_noorigin() { csipv fid-csi-a pvc-a "$CSIV/pvc-b"; }               # R11-02: origin unset, handle pvc-a, path .../pvc-b
m_csi_prov() { csipv fid-csi-c pvc-c "$CSIV/pvc-c" provisioned; }       # R11-02 control: provisioned, canonical path
m_plain() {   # an unrelated, unrecorded hostPath PV (no provisioner annotation, its own class): passes through unchanged
  k create -f - <<EOF || return 1
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"fid-plain","labels":{"fid":"plain"}},
 "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain","storageClassName":"manual",
  "volumeMode":"Filesystem","hostPath":{"path":"/srv/fid-plain","type":"DirectoryOrCreate"}}}
EOF
  k get pv fid-plain -o json >"$O/plain-rk.json"
}
expect6_fresh() { # <id> <snap> <fr> <pv-name> <what>
  local id=$1 d=$W/x-$1 x left named=no
  sudo rm -rf "${d:?}"; sudo mkdir -p "$d"
  export_snap "$2" "$3" "$d/k3s.db" "$O/$1-export.json"; x=$?
  left=$(sudo find "$d" -mindepth 1 -printf '%y %P\n' | sort)
  cat "$O/$1-export.json" "$O/$1-export.err" | grep -qF "$4" && named=yes
  local why="$5: export (fresh --out) exit $x; names $4: $named; entries left: $(printf '%s' "$left" | grep -c .) ($(printf '%s' "$left" | oneline 120)); $(jq -c '.error // empty' "$O/$1-export.json" 2>/dev/null | cut -c1-200)"
  if [ "$x" = 6 ] && [ $named = yes ] && [ -z "$left" ]; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want exit 6, $4 named, nothing written)"; fi
}
expect6_pair() { # <id> <snap> <fr> <what> <flags...> : onto a published good pair; want exit 6 and the pair byte-identical
  local id=$1 snap=$2 fr=$3 what=$4 d=$W/p-$1 xa x same=no; shift 4
  sudo rm -rf "${d:?}"; sudo mkdir -p "$d"
  export_snap "$W/good.rksnap" "$FR_GOOD" "$d/k3s.db" "$O/$id-good.json"; xa=$?
  if [ "$xa" != 0 ]; then case_line "$id" FAIL "setup: the good export to publish the pair failed exit $xa: $(tail -2 "$O/$id-good.err" | oneline 160)"; return; fi
  tree_sums "$d" >"$O/$id-before.txt"
  export_snap "$snap" "$fr" "$d/k3s.db" "$O/$id-export.json" "$@"; x=$?
  tree_sums "$d" >"$O/$id-after.txt"; cmp -s "$O/$id-before.txt" "$O/$id-after.txt" && same=yes
  local why="$what: good pair published ($(grep -c '^entry' "$O/$id-before.txt") entries), then export $* exit $x; pair byte-identical: $same; $(jq -c '.error // empty' "$O/$id-export.json" 2>/dev/null | cut -c1-200)"
  if [ "$x" = 6 ] && [ $same = yes ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want exit 6, pair unchanged; diff: $(diff "$O/$id-before.txt" "$O/$id-after.txt" | oneline 200))"; fi
}
expect0() { # <id> <snap> <fr> <pv-name> <what> <jq check on the export JSON, true = ok>
  local id=$1 d=$W/x-$1 x chk
  sudo rm -rf "${d:?}"; sudo mkdir -p "$d"
  export_snap "$2" "$3" "$d/k3s.db" "$O/$1-export.json"; x=$?
  chk=$(jq -r "$6" "$O/$1-export.json" 2>/dev/null || echo false)
  local why="$5: export exit $x; check ($6) = $chk; converted: $(jq -c '[.converted_local_pvs[]? | {name, path, target_kind}]' "$O/$1-export.json" 2>/dev/null | cut -c1-240) $(tail -2 "$O/$1-export.err" | oneline 160)"
  if [ "$x" = 0 ] && [ "$chk" = true ] && sudo test -e "$d/k3s.db"; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want exit 0 and the check true)"; fi
}
if ! sudo test -d "$W/rk-base"; then
  for c in "${R12_CASES[@]}"; do case_line "$c" FAIL "setup: no copy of the imported data dir"; done
else
  FR=$(scen annot m_annot)
  if [[ "$FR" =~ ^[0-9]+$ ]]; then
    W1="recorded adopted local-path PV $PVC_ (class fast-local, Retain, DirectoryOrCreate) with only pv.kubernetes.io/provisioned-by removed (uid + spec unchanged)"
    expect6_fresh fid_r12_annotation_removed_refused_default "$W/annot.rksnap" "$FR" "$PVC_" "$W1"
    expect6_pair fid_r12_annotation_removed_refused_force_pair_kept "$W/annot.rksnap" "$FR" "$W1" --force
    expect6_pair fid_r12_annotation_removed_refused_force_skip_rejects_pair_kept "$W/annot.rksnap" "$FR" "$W1" --force --skip-rejects
  else for c in fid_r12_annotation_removed_refused_default fid_r12_annotation_removed_refused_force_pair_kept fid_r12_annotation_removed_refused_force_skip_rejects_pair_kept; do
    case_line "$c" FAIL "setup: annotation removal scenario failed ($(oneline 200 <"$O/annot-mutate.txt" 2>/dev/null))"; done; fi
  FR=$(scen replace m_replace)
  if [[ "$FR" =~ ^[0-9]+$ ]]; then expect6_fresh fid_r12_same_name_replacement_other_source_refused "$W/replace.rksnap" "$FR" "$PVC_" \
      "same-name replacement of $PVC_ (new uid, no provisioner annotation, hostPath $LPROOT/fid-other-dir)"
  else case_line fid_r12_same_name_replacement_other_source_refused FAIL "setup: replacement scenario failed ($(oneline 200 <"$O/replace-mutate.txt" 2>/dev/null))"; fi
  FR=$(scen csinoorigin m_csi_noorigin)
  if [[ "$FR" =~ ^[0-9]+$ ]]; then expect6_fresh fid_r12_local_csi_no_origin_path_mismatch_refused "$W/csinoorigin.rksnap" "$FR" fid-csi-a \
      "local.csi.rustkube.io PV fid-csi-a, origin unset, volumeHandle pvc-a, path $CSIV/pvc-b, pinned to $NODE"
  else case_line fid_r12_local_csi_no_origin_path_mismatch_refused FAIL "setup: CSI PV create failed ($(oneline 200 <"$O/csinoorigin-mutate.txt" 2>/dev/null))"; fi
  FR=$(scen csiprov m_csi_prov)
  if [[ "$FR" =~ ^[0-9]+$ ]]; then expect0 fid_r12_local_csi_provisioned_canonical_exports "$W/csiprov.rksnap" "$FR" fid-csi-c \
      "control: local.csi.rustkube.io PV fid-csi-c, origin provisioned, volumeHandle pvc-c, path $CSIV/pvc-c" \
      "[.converted_local_pvs[]? | select(.name == \"fid-csi-c\" and .path == \"$CSIV/pvc-c\")] | length == 1"
  else case_line fid_r12_local_csi_provisioned_canonical_exports FAIL "setup: CSI PV create failed ($(oneline 200 <"$O/csiprov-mutate.txt" 2>/dev/null))"; fi
  FR_PLAIN=$(scen plain m_plain)
  if [[ "$FR_PLAIN" =~ ^[0-9]+$ ]]; then expect0 fid_r12_unrecorded_hostpath_exports "$W/plain.rksnap" "$FR_PLAIN" fid-plain \
      "unrelated unrecorded hostPath PV fid-plain (/srv/fid-plain, DirectoryOrCreate, class manual)" \
      "[.converted_local_pvs[]? | select(.name == \"fid-plain\")] | length == 0"
  else case_line fid_r12_unrecorded_hostpath_exports FAIL "setup: plain PV create failed ($(oneline 200 <"$O/plain-mutate.txt" 2>/dev/null))"; fi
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
# control: the hostPath DirectoryOrCreate adopted PV exports as Directory with a report entry
id=fid_r12_hostpath_dirorcreate_exports_directory_reported
rep_a=$(jq -c --arg n "$PVA" '[.converted_local_pvs[]? | select(.name == $n)]' "$O/c2-export.json" 2>/dev/null)
why="good export exit $x2; report entry for $PVA: $(cut -c1-240 <<<"$rep_a"); restored hostPath.type ${t:-n/a}"
if [ "$x2" = 0 ] && [ "$(jq 'length' <<<"$rep_a" 2>/dev/null)" = 1 ] && [ "${t:-}" = Directory ]; then case_line "$id" PASS "$why"
else case_line "$id" FAIL "$why (want one report entry and type Directory after the restore)"; fi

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
# ---------------------------------------------------------------- r12: the unrecorded hostPath PV restored into K3s unchanged
id=fid_r12_unrecorded_hostpath_restored_unchanged
if [[ "${FR_PLAIN:-}" =~ ^[0-9]+$ ]] && sudo test -e "$W/x-fid_r12_unrecorded_hostpath_exports/k3s.db"; then
  sudo timeout 600 "$K3S" server --data-dir "$KD" --https-listen-port "$K3S_PORT" --cluster-reset \
    --cluster-reset-restore-path "$W/x-fid_r12_unrecorded_hostpath_exports/k3s.db" --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage >"$O/k3s-reset-plain.log" 2>&1; rp=$?
  if [ $rp = 0 ] && start_k3s k3s-restored-plain --disable-agent; then
    kk get pv fid-plain -o json >"$O/plain-k3s.json" 2>&1
    want=$(jq -c '{uid: .metadata.uid, labels: .metadata.labels, spec: (.spec | {hostPath, persistentVolumeReclaimPolicy, storageClassName, capacity, accessModes})}' "$O/plain-rk.json" 2>/dev/null)
    got=$(jq -c '{uid: .metadata.uid, labels: .metadata.labels, spec: (.spec | {hostPath, persistentVolumeReclaimPolicy, storageClassName, capacity, accessModes})}' "$O/plain-k3s.json" 2>/dev/null)
    why="fid-plain on RustKube: $(cut -c1-220 <<<"$want") | on the restored K3s: $(cut -c1-220 <<<"$got")"
    if [ -n "$want" ] && [ "$want" = "$got" ]; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want identical)"; fi
  else case_line "$id" FAIL "setup: K3s restore of the plain export failed (cluster-reset exit $rp; k3s-reset-plain.log, k3s-restored-plain.log)"; fi
  stop_k3s
else case_line "$id" FAIL "setup: no plain export to restore (fid_r12_unrecorded_hostpath_exports)"; fi
# ---------------------------------------------------------------- [ROLLBACK-PV-LOCAL-SPEC] own lineage
id=fid_r12_local_path_spec_local_restored_unchanged
lwhy=""; RKL=$W/rk-local; DL=$W/x-local; sudo mkdir -p "$DL"
[ -n "$PRE_LOCAL" ] || lwhy="setup: no pre-local snapshot (k3s-source-setup.txt, k3s-etcd-snapshot.txt)"
if [ -z "$lwhy" ]; then
  sudo "$BIN" migrate import-snapshot "$PRE_LOCAL" --data-dir "$RKL" --skip-rejects -o json >"$O/local-import.json" 2>"$O/local-import.err"; li=$?
  case_line local_import_info "$([ $li = 0 ] && echo PASS || echo FAIL)" "pre-local import exit $li; rejects naming $PVD: $(jq -c --arg n "$PVD" '[.rejects[]? | select((.key // "") | contains($n)) | {key, reason}]' "$O/local-import.json" 2>/dev/null | cut -c1-240)"
  [ $li = 0 ] || lwhy="pre-local import exit $li: $(tail -2 "$O/local-import.err" | oneline 160)"
fi
if [ -z "$lwhy" ]; then
  if start_srv "$BIN" "$RKL" rk-local; then k get pv "$PVD" -o json >"$O/rk-pvd.json" 2>&1; stop_srv; else lwhy="the side bytes did not boot the pre-local import"; fi
fi
if [ -z "$lwhy" ]; then
  FRL=$(save_snap "$RKL" "$W/local.rksnap" "$O/save-local.json")
  [[ "$FRL" =~ ^[0-9]+$ ]] || lwhy="ctl snapshot save (local) failed: $(tail -2 "$O/save-local.err" | oneline 160)"
fi
if [ -z "$lwhy" ]; then
  export_snap "$W/local.rksnap" "$FRL" "$DL/k3s.db" "$O/local-export.json"; xl=$?
  case_line local_export_info "$([ $xl = 0 ] && echo PASS || echo FAIL)" "export exit $xl: report for $PVD $(jq -c --arg n "$PVD" '[.converted_local_pvs[]? | select(.name == $n)]' "$O/local-export.json" 2>/dev/null | cut -c1-200); $(jq -c '.error // empty' "$O/local-export.json" 2>/dev/null | cut -c1-200) $(tail -2 "$O/local-export.err" | oneline 160)"
  [ $xl = 0 ] || lwhy="export of the spec.local lineage exit $xl (local-export.json)"
fi
if [ -z "$lwhy" ]; then
  sudo timeout 600 "$K3S" server --data-dir "$KD" --https-listen-port "$K3S_PORT" --cluster-reset \
    --cluster-reset-restore-path "$DL/k3s.db" --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage >"$O/k3s-reset-local.log" 2>&1; rl=$?
  if [ $rl = 0 ] && start_k3s k3s-restored-local --disable-agent; then
    kk get pv "$PVD" -o json >"$O/k3s-pvd.json" 2>&1
    src=$(jq -c '.spec.local' "$O/k3s-source-pvd.json" 2>/dev/null)
    got=$(jq -c '.spec.local // "absent"' "$O/k3s-pvd.json" 2>/dev/null); hp=$(jq -c '.spec.hostPath // "absent"' "$O/k3s-pvd.json" 2>/dev/null)
    why="K3s source spec.local=$src; on RustKube: $(jq -c '{local: .spec.local, hostPath: .spec.hostPath, csi: .spec.csi.driver}' "$O/rk-pvd.json" 2>/dev/null | cut -c1-200); restored K3s: spec.local=$got spec.hostPath=$hp"
    if [ -n "$src" ] && [ "$src" != null ] && [ "$got" = "$src" ] && [ "$hp" = '"absent"' ]; then case_line "$id" PASS "$why"
    else case_line "$id" FAIL "$why (want spec.local identical to the source and no hostPath)"; fi
  else lwhy="K3s restore of the spec.local export failed (cluster-reset exit $rl; k3s-reset-local.log, k3s-restored-local.log)"; fi
  stop_k3s
fi
[ -z "$lwhy" ] || case_line "$id" FAIL "$lwhy"
exit 0
