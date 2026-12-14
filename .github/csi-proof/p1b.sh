# p1b.sh (sourced by proof.sh on RustKube and csi-j-kind.sh on kind v1.37.3): the r9 P1-1b controls, upstream contract:
#   a pod on a staged CSI volume is released (gone from the API) after its OWN NodeUnpublishVolume, while the stage stays
#   in Node.status.volumesInUse until NodeUnstageVolume succeeds; a volume shared by two pods is unstaged only after
#   the last user, exactly once.
# Caller provides: kc, p1b_drvlog (prints the hostpath driver log incl. gRPCCall lines), P1B_NODE, P1B_SC, P1B_BUSY, O,
# and p1b_out <case> <PASS|FAIL|INFO> <text> (RustKube: counted case lines; kind: reference lines). Writes VAL lines to
# $O/values.txt (p1b_*), compared with kind by the verdict as information.
# The driver's state.json writes are slowed by strace (delay per open/rename; the hostpath plugin writes its state on every
# Node{Un,}Publish/{Un,}Stage), so the pod-gone vs unstage-done order is observable instead of a 2 ms race.
p1b_epoch() { # klog line(s) on stdin -> epoch (float) of the first
  python3 -I -c 'import sys, datetime
for l in sys.stdin:
    p = l.split()
    if len(p) > 1 and len(p[0]) == 5 and p[0][0] in "IWEF":
        y = datetime.datetime.now(datetime.timezone.utc).year
        t = datetime.datetime.strptime(f"{y}{p[0][1:]} {p[1]}", "%Y%m%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc)
        print(f"{t.timestamp():.3f}"); break' || true; }
p1b_val() { printf 'VAL %s %s\n' "$1" "$2" >>"$O/values.txt"; }
p1b_calls() { p1b_drvlog | grep -F gRPCCall | grep -F "$1" | grep -F -- "$2" || true; }   # method handle
p1b_viu() { kc get node "$P1B_NODE" -o 'jsonpath={.status.volumesInUse}' 2>/dev/null | grep -c -F -- "$1" || true; }
p1b_gone() { ! kc get pod "$1" >/dev/null 2>&1; }
p1b_wait() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
p1b_running() { [ "$(kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
p1b_bound() { [ "$(kc get pvc "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Bound ]; }
p1b_handle() { kc get pv "$(kc get pvc "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true; }
p1b_pvc() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: "$P1B_SC", resources: {requests: {storage: 16Mi}}}
EOF
}
p1b_pod() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $P1B_NODE
  terminationGracePeriodSeconds: 1
  containers:
  - {name: c, image: $P1B_BUSY, command: ["sh", "-c", "exec sleep 3600"], volumeMounts: [{name: v, mountPath: /data}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
p1b_driver_pid() { for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = hostpathplugin ] && echo "${p#/proc/}"; done | head -n 1 || true; }

p1b_run() {
  command -v strace >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace >/dev/null 2>&1 || true
  # (1) shared volume: two pods on one claim; the first deletion leaves the stage, the last one unstages it once
  p1b_pvc rk-p1s; p1b_wait 120 p1b_bound rk-p1s || true
  p1b_pod p1s-a rk-p1s; p1b_pod p1s-b rk-p1s
  p1b_wait 180 p1b_running p1s-a || true; p1b_wait 180 p1b_running p1s-b || true
  local hs; hs=$(p1b_handle rk-p1s)
  if [ -z "$hs" ] || ! p1b_running p1s-a || ! p1b_running p1s-b; then
    p1b_out csi_p1b_shared_volume_unstaged_after_last_user FAIL "setup: shared claim rk-p1s handle '${hs:-none}', p1s-a $(kc get pod p1s-a -o 'jsonpath={.status.phase}' 2>/dev/null), p1s-b $(kc get pod p1s-b -o 'jsonpath={.status.phase}' 2>/dev/null)"
  else
    local st0 ua0 ga gb ua1 vb1 ub2 vb2 ta; st0=$(p1b_calls NodeStageVolume "$hs" | wc -l); ua0=$(p1b_calls NodeUnstageVolume "$hs" | wc -l)
    ta=$(date +%s); kc delete pod p1s-a --wait=false >/dev/null 2>&1 || true
    ga=no; p1b_wait 120 p1b_gone p1s-a && ga="yes after $(( $(date +%s) - ta )) s"; sleep 20
    ua1=$(( $(p1b_calls NodeUnstageVolume "$hs" | wc -l) - ua0 )); vb1=$(p1b_viu "$hs")
    kc delete pod p1s-b --wait=false >/dev/null 2>&1 || true
    gb=no; p1b_wait 120 p1b_gone p1s-b && gb=yes
    for _ in $(seq 1 90); do [ "$(p1b_viu "$hs")" = 0 ] && [ "$(( $(p1b_calls NodeUnstageVolume "$hs" | wc -l) - ua0 ))" -ge 1 ] && break; sleep 1; done
    sleep 5; ub2=$(( $(p1b_calls NodeUnstageVolume "$hs" | wc -l) - ua0 )); vb2=$(p1b_viu "$hs")
    local w="two pods on $hs (NodeStage calls before: $st0): p1s-a deleted -> gone $ga; 20 s later NodeUnstage $ua1, volumesInUse $vb1; p1s-b deleted -> gone $gb; then NodeUnstage $ub2, volumesInUse $vb2"
    p1b_val p1b_shared_after_first "unstage=$ua1 inuse=$([ "$vb1" -ge 1 ] && echo yes || echo no)"
    p1b_val p1b_shared_after_last "unstage=$ub2 inuse=$([ "$vb2" -ge 1 ] && echo yes || echo no)"
    if [ "$ua1" -eq 0 ] && [ "$vb1" -ge 1 ] && [ "$ub2" -eq 1 ] && [ "$vb2" -eq 0 ]; then p1b_out csi_p1b_shared_volume_unstaged_after_last_user PASS "$w"
    else p1b_out csi_p1b_shared_volume_unstaged_after_last_user FAIL "$w (want: no unstage + still in use after the first, exactly 1 unstage + cleared after the last)"; fi
  fi
  # (2) single pod with the driver slowed: the pod is released after its unpublish, before the unstage completes, and the
  # volume stays in volumesInUse until the unstage succeeds
  p1b_pvc rk-p1d; p1b_wait 120 p1b_bound rk-p1d || true; p1b_pod p1d-1 rk-p1d; p1b_wait 180 p1b_running p1d-1 || true
  local hd dp stp=''; hd=$(p1b_handle rk-p1d); dp=$(p1b_driver_pid)
  if [ -z "$hd" ] || ! p1b_running p1d-1; then
    p1b_out csi_p1b_pod_released_volumesinuse_until_unstage FAIL "setup: claim rk-p1d handle '${hd:-none}', p1d-1 $(kc get pod p1d-1 -o 'jsonpath={.status.phase}' 2>/dev/null)"
    return 0
  fi
  if [ -n "$dp" ] && command -v strace >/dev/null 2>&1; then
    strace -f -qq -o "$O/p1b-strace.txt" -p "$dp" -P /csi-data-dir/state.json -e trace=openat,renameat,renameat2 \
      -e inject=openat,renameat,renameat2:delay_enter=6000000 & stp=$!
    sleep 3
  fi
  local smp td tg='' t_unp t_unst nd seen_before=0 cleared_after=no
  : >"$O/p1b-viu.txt"
  ( for _ in $(seq 1 480); do echo "$(date +%s.%N) $(p1b_viu "$hd") $(kc get pod p1d-1 >/dev/null 2>&1 && echo pod || echo gone)"; sleep 0.5; done >>"$O/p1b-viu.txt" ) & smp=$!
  td=$(date +%s.%N); kc delete pod p1d-1 --wait=false >/dev/null 2>&1 || true
  for _ in $(seq 1 240); do p1b_gone p1d-1 && { tg=$(date +%s.%N); break; }; sleep 0.5; done
  for _ in $(seq 1 240); do [ -n "$(p1b_calls NodeUnstageVolume "$hd")" ] && break; sleep 1; done
  sleep 15; [ -n "$stp" ] && { kill "$stp" 2>/dev/null || true; wait "$stp" 2>/dev/null || true; }
  kill "$smp" 2>/dev/null || true; wait "$smp" 2>/dev/null || true
  nd=$(grep -c DELAYED "$O/p1b-strace.txt" 2>/dev/null) || nd=0
  t_unp=$(p1b_calls NodeUnpublishVolume "$hd" | p1b_epoch); t_unst=$(p1b_calls NodeUnstageVolume "$hd" | p1b_epoch)
  read -r seen_before cleared_after < <(python3 -I - "$O/p1b-viu.txt" "${tg:-}" "${t_unst:-}" <<'PY'
import sys
rows = [l.split() for l in open(sys.argv[1]) if len(l.split()) == 3]
tg = float(sys.argv[2]) if sys.argv[2] else None; tu = float(sys.argv[3]) if sys.argv[3] else None
between = [r for r in rows if tg and tu and tg <= float(r[0]) < tu]
held = sum(1 for r in between if r[1] != "0")
after = [r for r in rows if tu and float(r[0]) > tu + 0.5]
print(f"{held}/{len(between)}", "yes" if after and all(r[1] == "0" for r in after[-4:]) else "no")
PY
  )
  local w; w=$(python3 -I -c 'import sys
td, tg, tp, tu = (float(x) if x else None for x in sys.argv[1:5])
f = lambda t: "%+.1f s" % (t - td) if t is not None and td is not None else "n/a"
print(f"relative to the DELETE: NodeUnpublish done {f(tp)}, pod gone {f(tg)}, NodeUnstage done {f(tu)}")' "$td" "${tg:-}" "${t_unp:-}" "${t_unst:-}")
  w="$hd (strace-delayed state writes: $nd): $w; volumesInUse samples holding the volume between pod gone and unstage: $seen_before; cleared after the unstage: $cleared_after"
  local order=n/a; [ -n "$tg" ] && [ -n "$t_unst" ] && order=$(python3 -I -c 'import sys; print("pod_gone_before_unstage" if float(sys.argv[1]) < float(sys.argv[2]) else "pod_gone_after_unstage")' "$tg" "$t_unst")
  p1b_val p1b_release_order "$order"
  p1b_val p1b_inuse_until_unstage "$([ "${seen_before%%/*}" -ge 1 ] 2>/dev/null && [ "${seen_before%%/*}" = "${seen_before#*/}" ] && echo yes || echo no) cleared=$cleared_after"
  if [ "$nd" -lt 1 ] || [ -z "$t_unst" ] || [ -z "$tg" ]; then
    p1b_out csi_p1b_pod_released_volumesinuse_until_unstage FAIL "setup/observation: $w (want a delayed driver, a pod-gone time and an unstage time)"
  elif [ "$order" = pod_gone_before_unstage ] && [ "${seen_before%%/*}" -ge 1 ] && [ "${seen_before%%/*}" = "${seen_before#*/}" ] && [ "$cleared_after" = yes ]; then
    p1b_out csi_p1b_pod_released_volumesinuse_until_unstage PASS "$w"
  else p1b_out csi_p1b_pod_released_volumesinuse_until_unstage FAIL "$w (want: pod gone after its unpublish and before the unstage completes, volumesInUse holding the volume in every sample until the unstage, cleared after)"; fi
  kc delete pvc rk-p1s rk-p1d --wait=false >/dev/null 2>&1 || true
}
