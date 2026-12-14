# Sourced by rehearsal.sh. Volume-hazard cases (coordinator 2026-12-14, for rc17; RC16FA-10 / RC16FC-04):
#   lp_ok       local-path PV written on K3s, patched to Retain + per-PV ownership-handoff on RustKube: the RustKube
#               reader sees the K3s bytes; after the rollback K3s reads them again (the real homelab path, 24 PVs)
#   lp_delete   local-path PV left at reclaimPolicy Delete: never deleted or re-provisioned; refusal or a required
#               Retain handoff (no RustKube pod may mount it); same PV uid and byte-identical data afterwards
#   foreign     hostPath PV (not local-path), path present with a sentinel: strict import refuses it; with the
#               --skip-rejects override it is held fail-closed (no pod mounts it) and its data is byte-identical
#   foreign_abs hostPath DirectoryOrCreate PV whose path is ABSENT: never created (no empty replacement dir)
# Every case prints `CASE <name> PASS|FAIL <why>` to $O/cases.txt; any FAIL fails the run.
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
HZ=/var/lib/rk-hazard
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
dirsum() { [ -d "$1" ] || { echo ABSENT; return; }; (cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-64); }
pod_yaml() { # name claim mode(write|read) [node]
  local cmd
  if [ "$3" = write ]; then cmd='head -c 65536 /dev/urandom > /v/sentinel.bin && sha256sum /v/sentinel.bin > /v/sentinel.sha && sync'
  else cmd='sha256sum -c /v/sentinel.sha'; fi
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default, labels: {rk-hazard: "1"}}
spec:
  restartPolicy: Never
  nodeName: $NODE
  tolerations: [{operator: Exists}]
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-ec", "cd /v && $cmd"], volumeMounts: [{name: v, mountPath: /v}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
pvc_yaml() { # name storageClass [volumeName]
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: "$2"
  ${3:+volumeName: $3}
  resources: {requests: {storage: 64Mi}}
EOF
}
hostpath_pv_yaml() { # name path
  cat <<EOF
apiVersion: v1
kind: PersistentVolume
metadata: {name: $1}
spec:
  capacity: {storage: 64Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  hostPath: {path: $2, type: DirectoryOrCreate}
EOF
}
wait_phase() { # kc pod phase timeout
  for _ in $(seq 1 "$4"); do [ "$(kc "$1" get pod "$2" -o 'jsonpath={.status.phase}' 2>/dev/null)" = "$3" ] && return 0; sleep 1; done; return 1; }
wait_sa() { # kc: the ServiceAccount controller creates default/default after the API is up
  for _ in $(seq 1 120); do kc "$1" get serviceaccount default -n default >/dev/null 2>&1 && return 0; sleep 1; done; echo "no default/default ServiceAccount"; return 1; }
pv_of() { kc "$1" get pvc "$2" -o 'jsonpath={.spec.volumeName}'; }
pv_path() { kc "$1" get pv "$2" -o 'jsonpath={.spec.hostPath.path}{.spec.local.path}'; }

hazards_on_k3s() { # K3s up (agent on, local-path provisioner): create the four volumes and record digests
  local kc=$K3S_KC p
  wait_sa "$kc" || return 1
  mkdir -p "$HZ/present"; head -c 32768 /dev/urandom > "$HZ/present/sentinel.bin"
  (cd "$HZ/present" && sha256sum sentinel.bin > sentinel.sha); rm -rf "$HZ/absent"
  hostpath_pv_yaml rr-foreign "$HZ/present" | kc "$kc" apply -f -
  hostpath_pv_yaml rr-foreign-abs "$HZ/absent" | kc "$kc" apply -f -
  pvc_yaml rr-foreign "" rr-foreign | kc "$kc" apply -f -
  pvc_yaml rr-foreign-abs "" rr-foreign-abs | kc "$kc" apply -f -
  pvc_yaml rr-lp-ok local-path | kc "$kc" apply -f -
  pvc_yaml rr-lp-del local-path | kc "$kc" apply -f -
  pod_yaml rr-w-lp-ok rr-lp-ok write | kc "$kc" apply -f -
  pod_yaml rr-w-lp-del rr-lp-del write | kc "$kc" apply -f -
  for p in rr-w-lp-ok rr-w-lp-del; do wait_phase "$kc" "$p" Succeeded 300 || { kc "$kc" describe pod "$p" | tail -20; return 1; }; done
  kc "$kc" delete pod rr-w-lp-ok rr-w-lp-del --wait=true >/dev/null
  rm -rf "$HZ/absent"   # K3s's own hostPath setup may have created it (DirectoryOrCreate); the case needs it absent
  PV_LP_OK=$(pv_of "$kc" rr-lp-ok); PV_LP_DEL=$(pv_of "$kc" rr-lp-del)
  kc "$kc" patch pv "$PV_LP_OK" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}' >/dev/null
  P_LP_OK=$(pv_path "$kc" "$PV_LP_OK"); P_LP_DEL=$(pv_path "$kc" "$PV_LP_DEL")
  for v in rr-foreign rr-foreign-abs "$PV_LP_OK" "$PV_LP_DEL"; do echo "$v $(kc "$kc" get pv "$v" -o 'jsonpath={.metadata.uid}')"; done > "$O/hazard-uids.txt"
  { echo "lp_ok $P_LP_OK $(dirsum "$P_LP_OK")"; echo "lp_delete $P_LP_DEL $(dirsum "$P_LP_DEL")"
    echo "foreign $HZ/present $(dirsum "$HZ/present")"; echo "foreign_abs $HZ/absent $(dirsum "$HZ/absent")"; } > "$O/hazard-digests.k3s.txt"
  cat "$O/hazard-uids.txt" "$O/hazard-digests.k3s.txt"
}

hazards_strict_import() { # pre-cutover snapshot -> import WITHOUT --skip-rejects into a scratch dir
  set +e; "$B/rustkube" migrate import-snapshot "$PRE_SNAP" --data-dir "$W/rk-strict" -o json >"$O/import-strict.json" 2>"$O/import-strict.err"; local rc=$?; set -e
  if [ $rc -ne 0 ] && grep -q -E 'rr-foreign' "$O/import-strict.json" "$O/import-strict.err"; then case_line foreign_strict PASS "strict import refused (rc=$rc) naming the hostPath PV"
  else case_line foreign_strict FAIL "strict import rc=$rc did not refuse the non-local-path PV"; fi
  rm -rf "$W/rk-strict"
}

hazards_on_rustkube() { # RustKube up with --adopt-k3s-local-path: hand off lp_ok only, then try every volume
  local kc=$RK_KC p
  wait_sa "$kc" || return 1
  kc "$kc" annotate pv "$PV_LP_OK" local.csi.rustkube.io/ownership-handoff=true --overwrite >/dev/null
  pod_yaml rr-r-lp-ok rr-lp-ok read | kc "$kc" apply -f -
  for p in lp-del:rr-lp-del foreign:rr-foreign foreign-abs:rr-foreign-abs; do pod_yaml "rr-r-${p%%:*}" "${p#*:}" read | kc "$kc" apply -f - || true; done
  if wait_phase "$kc" rr-r-lp-ok Succeeded 180; then case_line lp_ok_rustkube PASS "handed-off local-path PV mounted, K3s bytes verified on RustKube"
  else case_line lp_ok_rustkube FAIL "reader not Succeeded: $(kc "$kc" get pod rr-r-lp-ok -o 'jsonpath={.status.phase}' 2>&1)"; kc "$kc" describe pod rr-r-lp-ok | tail -15 >>"$O/rehearsal.log"; fi
  sleep 60
  for p in lp-del foreign foreign-abs; do
    ph=$(kc "$kc" get pod "rr-r-$p" -o 'jsonpath={.status.phase}' 2>/dev/null || echo absent)
    case $ph in Running|Succeeded) case_line "${p//-/_}_held" FAIL "a RustKube pod mounted it (phase $ph)";;
      *) case_line "${p//-/_}_held" PASS "no RustKube pod mounted it (phase ${ph:-none})";; esac
    kc "$kc" describe pod "rr-r-$p" 2>/dev/null | grep -E -A3 'Events:' | tail -4 >>"$O/rehearsal.log" || true
  done
  [ -e "$HZ/absent" ] && case_line foreign_abs_not_created FAIL "RustKube created the absent hostPath $HZ/absent" \
                      || case_line foreign_abs_not_created PASS "absent hostPath still absent"
  kc "$kc" delete pod -l rk-hazard=1 --wait=true --timeout=120s >/dev/null 2>&1 || true
  [ "$(kc "$kc" get pv "$PV_LP_DEL" -o 'jsonpath={.metadata.uid}' 2>/dev/null)" = "$(awk -v v="$PV_LP_DEL" '$1==v{print $2}' "$O/hazard-uids.txt")" ] \
    && case_line lp_delete_kept_rustkube PASS "Delete PV kept with its uid on RustKube" \
    || case_line lp_delete_kept_rustkube FAIL "Delete PV missing or replaced on RustKube"
}

hazards_after_rollback() { # K3s again: uids, bytes, absent path, and K3s reads the handed-off volume
  local kc=$K3S_KC n path sum now v uid
  while read -r n path sum; do
    now=$(dirsum "$path")
    [ "$now" = "$sum" ] && case_line "${n}_bytes" PASS "byte-identical after cutover+rollback ($sum)" \
                        || case_line "${n}_bytes" FAIL "digest $now != $sum at $path"
  done < "$O/hazard-digests.k3s.txt"
  while read -r v uid; do
    [ "$(kc "$kc" get pv "$v" -o 'jsonpath={.metadata.uid}' 2>/dev/null)" = "$uid" ] && case_line "pv_${v//-/_}_uid" PASS "same uid on K3s" \
      || case_line "pv_${v//-/_}_uid" FAIL "PV $v missing or uid changed after rollback"
  done < "$O/hazard-uids.txt"
  pod_yaml rr-k-lp-ok rr-lp-ok read | kc "$kc" apply -f -
  wait_phase "$kc" rr-k-lp-ok Succeeded 240 && case_line lp_ok_k3s PASS "K3s reads the handed-off volume after rollback" \
    || case_line lp_ok_k3s FAIL "K3s reader not Succeeded: $(kc "$kc" get pod rr-k-lp-ok -o 'jsonpath={.status.phase}' 2>&1)"
}
