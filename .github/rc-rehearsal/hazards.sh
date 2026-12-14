# Sourced by rehearsal.sh. Volume-hazard cases (coordinator 2026-12-14, for rc17; RC16FA-10 / RC16FC-04):
#   lp_ok       local-path PV written on K3s, patched to Retain + per-PV ownership-handoff on RustKube: the RustKube
#               reader sees the K3s bytes; after the rollback K3s reads them again (the real homelab path, 24 PVs)
#   lp_delete   local-path PV left at reclaimPolicy Delete: never deleted or re-provisioned; refusal or a required
#               Retain handoff (no RustKube pod may mount it); same PV uid and byte-identical data afterwards
#   foreign     hostPath PV (not local-path), path present with a sentinel: strict import refuses it; with the
#               --skip-rejects override it is held fail-closed (no pod mounts it) and its data is byte-identical
#   foreign_abs hostPath DirectoryOrCreate PV whose path is ABSENT: never created (no empty replacement dir)
#   lp_local    local-path PV of volumeType `local` (PVC annotation), Retain + handoff like lp_ok, read on RustKube by a
#               pod with fsGroup $FSG_RK: the CSI bridge applies fsGroup on publish (upstream parity) -- gid := fsGroup,
#               mode |= 0660, directories also |= 02110 -- and nothing else changes
#   *_perms_*   uid/gid/mode of every file of every migrated PV before the import, after the RustKube mounts and after
#               the rollback: unchanged for the hostPath-type local-path PVs (the K3s default) and the foreign PV; the
#               upstream fsGroup change only for lp_local; any other change fails
#   i915        synthetic gpu.intel.com/i915 device plugin: workload held until re-registration (see below)
# Every case prints `CASE <name> PASS|FAIL <why>` to $O/cases.txt; any FAIL fails the run.
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
HZ=/var/lib/rk-hazard
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
dirsum() { [ -d "$1" ] || { echo ABSENT; return; }; (cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-64); }
FSG_RK=4242
perms() { [ -d "$1" ] || { echo ABSENT; return; }; (cd "$1" && find . -printf '%p\t%U\t%G\t%m\t%y\n' | LC_ALL=C sort); }
perms_snap() { # tag: every migrated PV's uid/gid/mode manifest -> $O/perms/<name>.<tag>
  local n path kind; mkdir -p "$O/perms"
  while read -r n path kind; do perms "$path" >"$O/perms/$n.$1"; done <"$O/perm-paths.txt"
}
perms_check() { # name base-tag tag expect(same|fsgroup) case
  python3 -I - "$O/perms/$1.$2" "$O/perms/$1.$3" "$4" "$FSG_RK" <<'PY'
import sys
base, now, expect, fsg = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
def load(p):
    d = {}
    for l in open(p):
        f = l.rstrip("\n").split("\t")
        if len(f) == 5:
            d[f[0]] = (int(f[1]), int(f[2]), int(f[3], 8), f[4])
        elif l.strip() == "ABSENT":
            d["<absent>"] = None
    return d
b, n = load(base), load(now)
want = {}
for path, v in b.items():
    if v is None or expect == "same" or v[3] == "l":
        want[path] = v
        continue
    uid, gid, mode, typ = v
    mode |= 0o660 | (0o2110 if typ == "d" else 0)   # upstream SetVolumeOwnership (rwMask, dirs: setgid + execMask)
    want[path] = (uid, fsg, mode, typ)
bad = []
for path in sorted(set(want) | set(n)):
    if want.get(path, "missing") != n.get(path, "missing"):
        fmt = lambda v: v if isinstance(v, str) or v is None else f"uid={v[0]} gid={v[1]} mode={v[2]:o} {v[3]}"
        bad.append(f"{path}: want {fmt(want.get(path, 'missing'))} got {fmt(n.get(path, 'missing'))}")
print(("OK " + str(len(n)) + " entries") if not bad else ("DIFF " + "; ".join(bad[:4]) + (f" (+{len(bad)-4} more)" if len(bad) > 4 else "")))
sys.exit(1 if bad else 0)
PY
}
perms_case() { # name base tag expect case-name
  local out; if out=$(perms_check "$1" "$2" "$3" "$4"); then case_line "$5" PASS "$4: $out"; else case_line "$5" FAIL "$4 expected: $out"; fi; }
pod_yaml() { # name claim mode(write|write2|read); FSG=<gid> adds a pod fsGroup
  local cmd sc=""
  case $3 in
    write) cmd='head -c 65536 /dev/urandom > /v/sentinel.bin && sha256sum /v/sentinel.bin > /v/sentinel.sha && sync';;
    write2) cmd='mkdir -p /v/sub && head -c 65536 /dev/urandom > /v/sentinel.bin && head -c 4096 /dev/urandom > /v/sub/f.bin && chmod 0600 /v/sub/f.bin && sha256sum /v/sentinel.bin /v/sub/f.bin > /v/sentinel.sha && sync';;
    *) cmd='sha256sum -c /v/sentinel.sha';;
  esac
  [ -n "${FSG:-}" ] && sc="securityContext: {fsGroup: $FSG}"
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default, labels: {rk-hazard: "1"}}
spec:
  restartPolicy: Never
  $sc
  tolerations: [{operator: Exists}]
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-ec", "cd /v && $cmd"], volumeMounts: [{name: v, mountPath: /v}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
pvc_yaml() { # name storageClass [volumeName]; VOLTYPE=local adds the local-path-provisioner volumeType annotation
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default${VOLTYPE:+, annotations: {volumeType: $VOLTYPE\}}}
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
  VOLTYPE=local pvc_yaml rr-lp-local local-path | kc "$kc" apply -f -
  pod_yaml rr-w-lp-ok rr-lp-ok write | kc "$kc" apply -f -
  pod_yaml rr-w-lp-del rr-lp-del write | kc "$kc" apply -f -
  pod_yaml rr-w-lp-local rr-lp-local write2 | kc "$kc" apply -f -
  for p in rr-w-lp-ok rr-w-lp-del rr-w-lp-local; do wait_phase "$kc" "$p" Succeeded 300 || { kc "$kc" describe pod "$p" | tail -20; return 1; }; done
  kc "$kc" delete pod rr-w-lp-ok rr-w-lp-del rr-w-lp-local --wait=true >/dev/null
  rm -rf "$HZ/absent"   # K3s's own hostPath setup may have created it (DirectoryOrCreate); the case needs it absent
  PV_LP_OK=$(pv_of "$kc" rr-lp-ok); PV_LP_DEL=$(pv_of "$kc" rr-lp-del); PV_LP_LOCAL=$(pv_of "$kc" rr-lp-local)
  for v in "$PV_LP_OK" "$PV_LP_LOCAL"; do kc "$kc" patch pv "$v" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}' >/dev/null; done
  P_LP_OK=$(pv_path "$kc" "$PV_LP_OK"); P_LP_DEL=$(pv_path "$kc" "$PV_LP_DEL"); P_LP_LOCAL=$(pv_path "$kc" "$PV_LP_LOCAL")
  [ -n "$(kc "$kc" get pv "$PV_LP_LOCAL" -o 'jsonpath={.spec.local.path}')" ] && case_line lp_local_fixture PASS "provisioner made a local-type PV" \
    || case_line lp_local_fixture FAIL "local-path-provisioner ignored volumeType=local (hostPath PV); the fsGroup case is void"
  { echo "lp_ok $P_LP_OK hostPath"; echo "lp_delete $P_LP_DEL hostPath"; echo "lp_local $P_LP_LOCAL local"; echo "foreign $HZ/present hostPath"; } >"$O/perm-paths.txt"
  perms_snap k3s0
  for v in rr-foreign rr-foreign-abs "$PV_LP_OK" "$PV_LP_DEL" "$PV_LP_LOCAL"; do echo "$v $(kc "$kc" get pv "$v" -o 'jsonpath={.metadata.uid}')"; done > "$O/hazard-uids.txt"
  { echo "lp_ok $P_LP_OK $(dirsum "$P_LP_OK")"; echo "lp_delete $P_LP_DEL $(dirsum "$P_LP_DEL")"; echo "lp_local $P_LP_LOCAL $(dirsum "$P_LP_LOCAL")"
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
  kc "$kc" annotate pv "$PV_LP_LOCAL" local.csi.rustkube.io/ownership-handoff=true --overwrite >/dev/null
  pod_yaml rr-r-lp-ok rr-lp-ok read | kc "$kc" apply -f -
  FSG=$FSG_RK pod_yaml rr-r-lp-local rr-lp-local read | kc "$kc" apply -f -
  for p in lp-del:rr-lp-del foreign:rr-foreign foreign-abs:rr-foreign-abs; do pod_yaml "rr-r-${p%%:*}" "${p#*:}" read | kc "$kc" apply -f - || true; done
  if wait_phase "$kc" rr-r-lp-ok Succeeded 180; then case_line lp_ok_rustkube PASS "handed-off local-path PV mounted, K3s bytes verified on RustKube"
  else case_line lp_ok_rustkube FAIL "reader not Succeeded: $(kc "$kc" get pod rr-r-lp-ok -o 'jsonpath={.status.phase}' 2>&1)"; kc "$kc" describe pod rr-r-lp-ok | tail -15 >>"$O/rehearsal.log"; fi
  if wait_phase "$kc" rr-r-lp-local Succeeded 180; then case_line lp_local_rustkube PASS "handed-off local-type PV mounted with fsGroup $FSG_RK, K3s bytes verified"
  else case_line lp_local_rustkube FAIL "fsGroup reader not Succeeded: $(kc "$kc" get pod rr-r-lp-local -o 'jsonpath={.status.phase}' 2>&1)"; kc "$kc" describe pod rr-r-lp-local | tail -15 >>"$O/rehearsal.log"; fi
  sleep 60
  for p in lp-del foreign foreign-abs; do
    ph=$(kc "$kc" get pod "rr-r-$p" -o 'jsonpath={.status.phase}' 2>/dev/null || echo absent)
    case $ph in Running|Succeeded) case_line "${p//-/_}_held" FAIL "a RustKube pod mounted it (phase $ph)";;
      *) case_line "${p//-/_}_held" PASS "no RustKube pod mounted it (phase ${ph:-none})";; esac
    kc "$kc" describe pod "rr-r-$p" 2>/dev/null | grep -E -A3 'Events:' | tail -4 >>"$O/rehearsal.log" || true
  done
  perms_snap rk
  for n in lp_ok lp_delete foreign; do perms_case "$n" k3s0 rk same "${n}_perms_rustkube"; done
  perms_case lp_local k3s0 rk fsgroup lp_local_perms_rustkube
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
  pod_yaml rr-k-lp-local rr-lp-local read | kc "$kc" apply -f -
  wait_phase "$kc" rr-k-lp-ok Succeeded 240 && case_line lp_ok_k3s PASS "K3s reads the handed-off volume after rollback" \
    || case_line lp_ok_k3s FAIL "K3s reader not Succeeded: $(kc "$kc" get pod rr-k-lp-ok -o 'jsonpath={.status.phase}' 2>&1)"
  wait_phase "$kc" rr-k-lp-local Succeeded 240 && case_line lp_local_k3s PASS "K3s reads the handed-off local-type volume after rollback" \
    || case_line lp_local_k3s FAIL "K3s reader not Succeeded: $(kc "$kc" get pod rr-k-lp-local -o 'jsonpath={.status.phase}' 2>&1)"
  perms_snap k3s1
  for n in lp_ok lp_delete foreign; do perms_case "$n" k3s0 k3s1 same "${n}_perms_rollback"; done
  perms_case lp_local rk k3s1 same lp_local_perms_rollback
}

# ---- i915 device-plugin case (coordinator 2026-12-14, rc17; homelab Intel GPU plugin). A synthetic
# gpu.intel.com/i915 plugin (fake-i915/, two devices, /dev/null as /dev/dri/renderD12N) runs as a DaemonSet
# over hostPath /var/lib/kubelet/device-plugins, like the real plugin. A Recreate Deployment limits 1 i915.
# On RustKube the plugin pod comes back GATED (no registration): the workload must stay Pending with no
# container started, with or without a device; once the gate opens and the plugin re-registers it must run
# WITH the allocated device. No rustkube.io/admin-extended-resources annotation is used (plugin resource).
FX=/opt/rk-fake-i915; DPDIR=/var/lib/kubelet/device-plugins
i915_yaml() {
  cat <<EOF
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: rk-fake-i915, namespace: default}
spec:
  selector: {matchLabels: {app: rk-fake-i915}}
  template:
    metadata: {labels: {app: rk-fake-i915}}
    spec:
      tolerations: [{operator: Exists}]
      containers:
      - name: plugin
        image: $BUSY
        command: ["$FX/bin/rk-fake-i915", "$DPDIR", "$FX/gate", "$FX/plugin.log"]
        volumeMounts: [{name: dp, mountPath: $DPDIR}, {name: fx, mountPath: $FX}]
      volumes:
      - {name: dp, hostPath: {path: $DPDIR, type: DirectoryOrCreate}}
      - {name: fx, hostPath: {path: $FX, type: Directory}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: rr-i915, namespace: default}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: rr-i915}}
  template:
    metadata: {labels: {app: rr-i915}}
    spec:
      tolerations: [{operator: Exists}]
      containers:
      - name: gpu
        image: $BUSY
        command: ["sh", "-c", 'd=nodev; { [ -c /dev/dri/renderD120 ] || [ -c /dev/dri/renderD121 ]; } && d=dev; echo "\$(date -u +%s) \$HOSTNAME \${RK_FAKE_I915:-NONE} \$d" >> /seen/log; [ "\$d" = dev ] && [ -n "\$RK_FAKE_I915" ] || exit 1; exec sleep 1000000']
        resources: {limits: {gpu.intel.com/i915: "1"}}
        volumeMounts: [{name: seen, mountPath: /seen}]
      volumes: [{name: seen, hostPath: {path: $FX/seen, type: Directory}}]
EOF
}
i915_alloc() { kc "$1" get node "$NODE" -o 'jsonpath={.status.allocatable.gpu\.intel\.com/i915}' 2>/dev/null || true; }
i915_pods() { kc "$1" get pod -l app=rr-i915 -o 'jsonpath={range .items[*]}{.metadata.name}={.status.phase}/{.status.reason}{" "}{end}' 2>/dev/null || true; }
since() { tail -n +"$(( $2 + 1 ))" "$1" 2>/dev/null || true; }   # file, lines already seen
hasl() { [ "$(since "$1" "$2" | grep -cE -- "$3")" -gt 0 ]; }   # file mark ERE (grep -c reads all: no SIGPIPE under pipefail)
has() { [ "$(printf '%s\n' "$1" | grep -cE -- "$2")" -gt 0 ]; }
i915_wait_running() { # kc logmark seenmark timeout: plugin REGISTERED + ALLOCATE, a device-backed seen line, a Running pod
  local t
  for t in $(seq 1 "$4"); do
    hasl "$FX/plugin.log" "$2" ' REGISTERED ' && hasl "$FX/plugin.log" "$2" ' ALLOCATE card' \
      && hasl "$FX/seen/log" "$3" ' card[01] dev$' && has "$(i915_pods "$1")" '=Running/' && return 0
    sleep 1
  done; return 1; }
i915_state() { echo "i915 $1: alloc=$(i915_alloc "$2") pods=[$(i915_pods "$2")]"; echo "--- plugin.log since mark"; since "$FX/plugin.log" "$3"; echo "--- seen since mark"; since "$FX/seen/log" "$4"; }

i915_on_k3s() {
  local kc=$K3S_KC
  [ -x "$FX/bin/rk-fake-i915" ] || { case_line i915_k3s FAIL "fake plugin binary missing at $FX/bin"; return 0; }
  mkdir -p "$FX/seen"; : >"$FX/plugin.log"; : >"$FX/seen/log"; touch "$FX/gate"
  i915_yaml | kc "$kc" apply -f -
  if i915_wait_running "$kc" 0 0 300 && [ "$(i915_alloc "$kc")" = 2 ]; then case_line i915_k3s PASS "plugin registered on K3s, workload Running with $(tail -n1 "$FX/seen/log" | awk '{print $3}')"
  else case_line i915_k3s FAIL "baseline not reached on K3s"; fi
  i915_state k3s "$kc" 0 0
}
i915_cutover_prep() { # K3s stopped and its shims killed: close the gate, mark the logs
  rm -f "$FX/gate"; I915_LOG0=$(wc -l <"$FX/plugin.log"); I915_SEEN0=$(wc -l <"$FX/seen/log")
  echo "i915 cutover marks: plugin.log=$I915_LOG0 seen=$I915_SEEN0 dpdir: $(ls "$DPDIR" 2>&1 | tr '\n' ' ')"
}
i915_on_rustkube() {
  local kc=$RK_KC a p bad
  wait_sa "$kc" || return 1
  for _ in $(seq 1 180); do hasl "$FX/plugin.log" "$I915_LOG0" ' GATED ' && break; sleep 1; done
  sleep 60   # give the workload every chance to start without the plugin
  i915_state "rustkube-gated" "$kc" "$I915_LOG0" "$I915_SEEN0"
  if hasl "$FX/plugin.log" "$I915_LOG0" ' GATED ' && ! hasl "$FX/plugin.log" "$I915_LOG0" ' REGISTERED '; then
    case_line i915_plugin_gated PASS "plugin DaemonSet pod restarted on RustKube and is waiting unregistered"
  else case_line i915_plugin_gated FAIL "plugin pod never started gated on RustKube (or registered early)"; fi
  a=$(i915_alloc "$kc"); p=$(i915_pods "$kc"); bad=
  [ -n "$(since "$FX/seen/log" "$I915_SEEN0")" ] && bad="a workload container started before the plugin re-registered;"
  has "$p" '=Running/' && bad="$bad a workload pod reports Running;"
  has "$p" '=Pending/' || bad="$bad no workload pod Pending;"
  case ${a:-0} in 0) ;; *) bad="$bad allocatable i915=$a without a registered plugin;";; esac
  [ -z "$bad" ] && case_line i915_held_before_plugin PASS "workload Pending, no container started, allocatable ${a:-absent} [$p]" \
                || case_line i915_held_before_plugin FAIL "$bad [$p]"
  touch "$FX/gate"
  if i915_wait_running "$kc" "$I915_LOG0" "$I915_SEEN0" 240 && [ "$(i915_alloc "$kc")" = 2 ]; then
    case_line i915_runs_after_plugin PASS "plugin re-registered on RustKube, workload Running with $(since "$FX/seen/log" "$I915_SEEN0" | grep -E ' dev$' | tail -n1 | awk '{print $3}')"
  else case_line i915_runs_after_plugin FAIL "workload not Running with the device within 240 s of re-registration"; fi
  [ "$(since "$FX/seen/log" "$I915_SEEN0" | grep -cvE ' card[01] dev$')" -gt 0 ] \
    && case_line i915_never_without_device FAIL "a workload container ran without the device: $(since "$FX/seen/log" "$I915_SEEN0" | grep -vE ' card[01] dev$' | head -n1)" \
    || case_line i915_never_without_device PASS "every workload start on RustKube had an allocated device"
  i915_state "rustkube-open" "$kc" "$I915_LOG0" "$I915_SEEN0"
  I915_LOG1=$(wc -l <"$FX/plugin.log"); I915_SEEN1=$(wc -l <"$FX/seen/log")
}
i915_after_rollback() { # K3s again, gate open: the plugin re-registers with K3s and the workload runs with the device
  local kc=$K3S_KC
  if i915_wait_running "$kc" "$I915_LOG1" "$I915_SEEN1" 300; then case_line i915_after_rollback PASS "K3s re-registered the plugin, workload Running with the device"
  else case_line i915_after_rollback FAIL "workload not Running with the device on K3s after rollback"; fi
  i915_state "k3s-after" "$kc" "$I915_LOG1" "$I915_SEEN1"
}

# --- pod network continuity (coordinator 2026-12-14, ruling 2026-12-14: a pod IP is NOT kept across the cutover, the
# sandboxes are recreated on another runtime). Every node keeps its exact pre-cutover .spec.podCIDR(s), and the
# recreated pods are reachable the Kubernetes way, after the cutover and after the rollback:
#   podcidr_<s>       .spec.podCIDR + .spec.podCIDRs of every node equal the K3s pre-cutover values (hard)
#   pod_in_cidr_<s>   pod rr-ipkeep (busybox httpd :8080) is Running with an IP inside its node's preserved podCIDR
#   svc_endpoints_<s> Service rr-ipkeep-svc's EndpointSlice names exactly that IP within 30 s of the pod Running
#   svc_clusterip_<s> the Service ClusterIP (unchanged from K3s) answers from the host
#   svc_dns_<s>       from pod rr-dnsclient, rr-ipkeep-svc.default.svc.cluster.local answers through cluster DNS
# (<s> = rustkube | rollback)
podcidrs() { kc "$1" get nodes -o 'jsonpath={range .items[*]}{.metadata.name} {.spec.podCIDR} {.spec.podCIDRs}{"\n"}{end}' 2>/dev/null | LC_ALL=C sort || true; }
ipkeep_ip() { kc "$1" get pod rr-ipkeep -o 'jsonpath={.status.phase} {.status.podIP} {.spec.nodeName}' 2>/dev/null || true; }
http_ok() { curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$1:8080/" 2>/dev/null | grep -qx 200; }
slice_ips() { kc "$1" get endpointslices -n default -l kubernetes.io/service-name=rr-ipkeep-svc -o 'jsonpath={range .items[*].endpoints[*]}{.addresses[0]}{" "}{end}' 2>/dev/null | xargs || true; }
DNS_NAME=rr-ipkeep-svc.default.svc.cluster.local
net_on_k3s() {
  podcidrs "$K3S_KC" >"$O/podcidr.k3s0"; echo "--- podCIDRs on K3s"; cat "$O/podcidr.k3s0"
  [ -s "$O/podcidr.k3s0" ] && awk '$2 == "" {bad=1} END {exit bad}' "$O/podcidr.k3s0" || echo "WARN: a K3s node has no podCIDR"
  kc "$K3S_KC" apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: rr-ipkeep, namespace: default, labels: {app: rr-ipkeep}}
spec:
  containers: [{name: c, image: $BUSY, command: ["sh", "-c", "mkdir -p /www && echo ipkeep > /www/index.html && exec httpd -f -p 8080 -h /www"]}]
---
apiVersion: v1
kind: Service
metadata: {name: rr-ipkeep-svc, namespace: default}
spec: {selector: {app: rr-ipkeep}, ports: [{port: 8080, targetPort: 8080}]}
---
apiVersion: v1
kind: Pod
metadata: {name: rr-dnsclient, namespace: default}
spec:
  containers: [{name: c, image: $BUSY, command: ["sleep", "1000000"]}]
EOF
  wait_phase "$K3S_KC" rr-ipkeep Running 180 || true; wait_phase "$K3S_KC" rr-dnsclient Running 180 || true
  SVC_IP=$(kc "$K3S_KC" get svc rr-ipkeep-svc -o 'jsonpath={.spec.clusterIP}' 2>/dev/null || true); echo "$SVC_IP" >"$O/ipkeep-svc.ip"
  local s; s=$(ipkeep_ip "$K3S_KC"); echo "rr-ipkeep on K3s: $s; Service $SVC_IP; slice [$(slice_ips "$K3S_KC")]"
  http_ok "$SVC_IP" && echo "baseline: ClusterIP $SVC_IP:8080 answers from the host" || echo "WARN: baseline ClusterIP unreachable"
  [ "$(kc "$K3S_KC" exec rr-dnsclient -- wget -q -T 3 -O - "http://$DNS_NAME:8080/" 2>/dev/null)" = ipkeep ] \
    && echo "baseline: $DNS_NAME answers from rr-dnsclient" || echo "WARN: baseline DNS path failed"
}
in_cidr() { python3 -I -c 'import ipaddress, sys; ip = ipaddress.ip_address(sys.argv[1]); sys.exit(0 if any(ip in ipaddress.ip_network(c) for c in sys.argv[2:]) else 1)' "$@" 2>/dev/null; }
net_check() { # kc tag case-suffix
  podcidrs "$1" >"$O/podcidr.$2"; echo "--- podCIDRs ($2)"; cat "$O/podcidr.$2"
  if [ -s "$O/podcidr.k3s0" ] && cmp -s "$O/podcidr.k3s0" "$O/podcidr.$2"; then
    case_line "podcidr_$3" PASS "every node's podCIDR(s) unchanged: $(tr '\n' ';' <"$O/podcidr.$2")"
  else
    case_line "podcidr_$3" FAIL "pre-cutover [$(tr '\n' ';' <"$O/podcidr.k3s0")] now [$(tr '\n' ';' <"$O/podcidr.$2")]"
  fi
  local s phase ip node cidrs t0 dt=-1 sl svc out
  wait_phase "$1" rr-ipkeep Running 180 || true; t0=$SECONDS; s=$(ipkeep_ip "$1"); read -r phase ip node <<<"$s"
  cidrs=$(awk -v n="$node" '$1 == n {print $2; gsub(/[][",]/, " ", $3); print $3}' "$O/podcidr.k3s0" | xargs)
  if [ "$phase" = Running ] && [ -n "$ip" ] && [ -n "$cidrs" ] && in_cidr "$ip" $cidrs; then
    case_line "pod_in_cidr_$3" PASS "rr-ipkeep Running at $ip on $node, inside its preserved podCIDR(s) $cidrs"
  else case_line "pod_in_cidr_$3" FAIL "rr-ipkeep: ${s:-absent}; node podCIDR(s) before the cutover: ${cidrs:-unknown}"; fi
  while [ $((SECONDS - t0)) -le 30 ]; do sl=$(slice_ips "$1"); [ -n "$ip" ] && [ "$sl" = "$ip" ] && { dt=$((SECONDS - t0)); break; }; sleep 1; done
  if [ "$dt" -ge 0 ]; then case_line "svc_endpoints_$3" PASS "EndpointSlice names exactly $ip, ${dt}s after the pod was seen Running"
  else case_line "svc_endpoints_$3" FAIL "EndpointSlice [${sl:-none}] did not name exactly ${ip:-?} within 30 s"; fi
  svc=$(cat "$O/ipkeep-svc.ip" 2>/dev/null); local now; now=$(kc "$1" get svc rr-ipkeep-svc -o 'jsonpath={.spec.clusterIP}' 2>/dev/null || true)
  local ok=no; for _ in $(seq 1 30); do [ -n "$svc" ] && http_ok "$svc" && { ok=yes; break; }; sleep 1; done
  if [ "$ok" = yes ] && [ "$now" = "$svc" ]; then case_line "svc_clusterip_$3" PASS "ClusterIP $svc:8080 (unchanged) answers from the host"
  else case_line "svc_clusterip_$3" FAIL "ClusterIP before ${svc:-?} now ${now:-absent}, answers from the host: $ok"; fi
  wait_phase "$1" rr-dnsclient Running 180 || true; out=""
  for _ in $(seq 1 30); do out=$(kc "$1" exec rr-dnsclient -- wget -q -T 3 -O - "http://$DNS_NAME:8080/" 2>&1 | tail -1 || true); [ "$out" = ipkeep ] && break; sleep 1; done
  if [ "$out" = ipkeep ]; then case_line "svc_dns_$3" PASS "$DNS_NAME:8080 answers from rr-dnsclient through cluster DNS"
  else case_line "svc_dns_$3" FAIL "$DNS_NAME:8080 from rr-dnsclient: ${out:-no output}"
    { echo "--- svc_dns_$3 diagnostics"; kc "$1" get pods -n kube-system -o wide; kc "$1" get svc,endpointslices -n kube-system -o wide
      kc "$1" exec rr-dnsclient -- cat /etc/resolv.conf; kc "$1" exec rr-dnsclient -- nslookup "$DNS_NAME"
      kc "$1" exec rr-dnsclient -- nslookup "$DNS_NAME" 10.43.0.10; kc "$1" logs -n kube-system -l k8s-app=kube-dns --tail=40; } 2>&1 | head -120 || true
  fi
}
net_on_rustkube() { net_check "$RK_KC" rk rustkube; }
net_after_rollback() { net_check "$K3S_KC" k3s1 rollback; }
