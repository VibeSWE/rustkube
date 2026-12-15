# shellcheck shell=bash
# F-321 r10 legs (coordinator 2026-12-15; audit2 csi-topology-labels-r9.json on 524cd2263): sourced by proof.sh inside its
# PROOF_MODE=topo fake-plugin section (single-node server, fakes on this host; uses kc, case_line, val, fake helpers, csin,
# nid, nid_for, plugin_up, stop_server, start_server, until_true, NODE, KR, KC, O, FP, FPIDS, DRV). NEG = r9 524cd2263,
# POS = r10 at READY. Counted:
#   topo_r10_r9_1_deregistered_withdrawn_under_bad_annotation  [F-321-A2-4-R9-1] a published fake driver X is deregistered
#        (socket removed) while the nodeid annotation is "{": X leaves the CSINode, the annotation stays byte-identical "{",
#        the live hostpath entry stays (upstream nodeinfomanager uninstalls from the CSINode before parsing)
#   topo_r10_r9_1_failed_restart_withdrawn_under_bad_annotation  [F-321-A2-4-R9-1] the same with X's NodeGetInfo failing at a
#        server restart while hold sockets keep the initial scan open: X absent before the scan completes, annotation "{"
#   topo_r10_r9_2_label_conflict_never_recreates_removed  [F-321-A2-2-R9-2] fakes a / b claim rkf.example.com/za / zb (=one);
#        one PATCH drifts both to two, a second deletes zb a few ms later (delay sweep, 32 trials) so a restore pass planned on
#        the first can 409 on a's patch: zb must never come back. Probabilistic window: the hit count is reported; NEG with
#        zero re-adds reads NOT DISCRIMINATING in the verdict
#   topo_r10_r9_3_lower_version_duplicate_refused_incumbent_kept  [F-321-A2-4-R9-3] X 1.1.0 healthy on socket A; X 1.0.0 on
#        socket B with a failing NodeGetInfo: B refused at validation (0 NodeGetInfo calls), X stays published from A
#   topo_r10_r9_3_equal_version_duplicate_refused_incumbent_kept  [F-321-A2-4-R9-3] the same with B at 1.1.0
#   topo_r10_r9_4_same_path_replacement_entry_kept_until_node_write  [F-321-A2-4-R9-4] X/r-1 replaced at the SAME
#        registration path (socket renamed over it) by X/r-2: from timestamped Node + CSINode watch streams, the CSINode
#        never lacks X before the Node's nodeid annotation carries r-2 (resourceVersion order: one store revision)
# Regression legs (fixed before r10; NEG r9 is expected to pass them too):
#   topo_r10_r8_4_fresh_drift_repaired_after_label_contention  [F-321-A2-4-R8-4] label-only Node contention (healthy watch:
#        100 competing annotation writes/s for 25 s while za drifted); a fresh drift right after the contention stops is
#        repaired within the 30 s ceiling
#   topo_r10_r8_5_prescan_nodegetinfo_failure_withdrawn  [F-321-A2-4-R8-5] a known driver whose NodeGetInfo fails during the
#        initial scan (hold sockets keep it open) is withdrawn from the CSINode and the nodeid annotation before it completes
# Controls / INFO: topo_r10_r9_3_higher_version_failure_unregisters_posonly (a strictly newer duplicate passes validation;
#   its NodeGetInfo failure unregisters the name: upstream R9-A); NOT_COVERED lines for the stalled watch, R9-BACKOFF patch
#   counts, R9-EVIDENCE (unit-test clock permits) and the integrated-release topology matrix.
TAG+=([topo_r10_r9_1_deregistered_withdrawn_under_bad_annotation]="[F-321-A2-4-R9-1]"
  [topo_r10_r9_1_failed_restart_withdrawn_under_bad_annotation]="[F-321-A2-4-R9-1]"
  [topo_r10_r9_2_label_conflict_never_recreates_removed]="[F-321-A2-2-R9-2]"
  [topo_r10_r9_3_lower_version_duplicate_refused_incumbent_kept]="[F-321-A2-4-R9-3]"
  [topo_r10_r9_3_equal_version_duplicate_refused_incumbent_kept]="[F-321-A2-4-R9-3]"
  [topo_r10_r9_4_same_path_replacement_entry_kept_until_node_write]="[F-321-A2-4-R9-4]"
  [topo_r10_r8_4_fresh_drift_repaired_after_label_contention]="[F-321-A2-4-R8-4]"
  [topo_r10_r8_5_prescan_nodegetinfo_failure_withdrawn]="[F-321-A2-4-R8-5]")
NA=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/nodeapi.py
na() { python3 -I "$NA" "$KC" "$@"; }
declare -A FPID=()
fake2() { # key mode name node-id regtag [csi-name]: a fake plugin (env TOPO / VERSIONS / REG_ATOMIC / HOLD_S honoured)
  TOPO=${TOPO:-} VERSIONS=${VERSIONS:-1.0.0} REG_ATOMIC=${REG_ATOMIC:-} HOLD_S=${HOLD_S:-100} python3 -I "$FP" "$2" "$3" "$4" \
    "$KR/plugins_registry/$5-reg.sock" "$KR/plugins/$5/${6:-csi}.sock" "$O/fake-$5.log" >>"$O/fake-$5.out" 2>&1 &
  FPIDS+=($!); FPID[$1]=$!; }
fake_kill() { # key regtag [keep]: stop one fake; its registration socket is removed (a deregistration) unless keep
  local p=${FPID[$1]:-}
  if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  [ -n "${3:-}" ] || rm -f "$KR/plugins_registry/$2-reg.sock"; }
csin_id() { kc get csinode "$NODE" -o json 2>/dev/null | python3 -I -c 'import json,sys
try: print(next((d.get("nodeID", "?") for d in json.load(sys.stdin)["spec"].get("drivers") or [] if d["name"] == sys.argv[1]), "-"))
except Exception: print("?")' "$1"; }
lblk() { kc get node "$NODE" -o json 2>/dev/null | python3 -I -c 'import json,sys
try: print((json.load(sys.stdin)["metadata"].get("labels") or {}).get(sys.argv[1], ""))
except Exception: print("?")' "$1"; }
pub_l() { [ "$(csin_id "$1")" = "$2" ] && [ "$(nid_for "$1")" = "$2" ]; }
unpub_l() { [ "$(csin "$1")" -eq 0 ] && [ -z "$(nid_for "$1")" ]; }
bi_n() { csin local.csi.rustkube.io; }
ann_without() { # driver: the current nodeid annotation without that driver's entry, as JSON ("" if unparsable)
  nid | python3 -I -c 'import json,sys
s=sys.stdin.read().strip()
try: d=json.loads(s) if s else {}; d.pop(sys.argv[1], None); print(json.dumps(d, separators=(",", ":")))
except ValueError: print("")' "$1"; }
restore_ann() { # json: put a valid JSON nodeid annotation back, then make sure the hostpath driver is registered again
  if [ -n "$1" ] && [ "$1" != "{}" ]; then kc annotate node "$NODE" "csi.volume.kubernetes.io/nodeid=$1" --overwrite >/dev/null 2>&1 || true
  else kc annotate node "$NODE" "csi.volume.kubernetes.io/nodeid-" >/dev/null 2>&1 || true; fi
  if ! until_true 60 plugin_up; then kc delete pod -n default csi-hostpathplugin-0 --wait=false >/dev/null 2>&1 || true; until_true 240 plugin_up || log "r10: hostpath not registered again"; fi; }

log "[3r10a] R9-1: a deregistered driver is withdrawn from the CSINode while the nodeid annotation is unparsable"
X=rkf-x.csi.example.com; c=topo_r10_r9_1_deregistered_withdrawn_under_bad_annotation
fake2 x1 ok "$X" x-1 r10-rkf-x
if ! until_true 90 pub_l "$X" x-1; then case_line $c FAIL "setup: $X (x-1) never published (CSINode id '$(csin_id "$X")', nodeid '$(nid_for "$X")')"
else
  keep=$(ann_without "$X"); bi0=$(bi_n)
  kc annotate node "$NODE" "csi.volume.kubernetes.io/nodeid={" --overwrite >/dev/null 2>"$O/r10-r91-annotate.err" || true; sleep 3
  if [ "$(nid)" != "{" ]; then case_line $c FAIL "setup: annotation '$(nid | head -c 80)' (want '{')"
  else
    fake_kill x1 r10-rkf-x; t0=$SECONDS; gone=-
    for _ in $(seq 1 60); do [ "$(csin "$X")" -eq 0 ] && { gone=$((SECONDS - t0)); break; }; sleep 1; done
    sleep 5; ann=$(nid); z=$(csin "$DRV"); bi1=$(bi_n); still=$(csin "$X")
    why="$X (x-1) published; nodeid annotation set to '{'; $X's socket removed (deregistered): gone from the CSINode after ${gone} s (limit 60 s), listed 5 s later: $still; annotation now '$(printf %s "$ann" | head -c 60)' (want '{' untouched); live $DRV entry: $z; built-in entry $bi0 -> $bi1"
    if [ "$gone" != - ] && [ "$still" -eq 0 ] && [ "$ann" = "{" ] && [ "$z" -ge 1 ] && [ "$bi1" -ge "$bi0" ]; then case_line $c PASS "$why"
    else case_line $c FAIL "$why (want X withdrawn, the annotation and the live entries kept)"; fi
  fi
  restore_ann "$keep"
fi
fake_kill x1 r10-rkf-x

log "[3r10b] R9-1 at a restart: X's NodeGetInfo fails during the initial scan, the annotation unparsable"
c=topo_r10_r9_1_failed_restart_withdrawn_under_bad_annotation
fake2 x2 ok "$X" x-1 0a-r10-rkf-x
if ! until_true 90 pub_l "$X" x-1; then case_line $c FAIL "setup: $X (x-1) never published again (CSINode id '$(csin_id "$X")', nodeid '$(nid_for "$X")')"
else
  keep=$(ann_without "$X")
  kc annotate node "$NODE" "csi.volume.kubernetes.io/nodeid={" --overwrite >/dev/null 2>&1 || true; sleep 3; a0=$(nid)
  stop_server; fake_kill x2 0a-r10-rkf-x keep
  fake2 x3 fail "$X" x-1 0a-r10-rkf-x csi3
  for i in 1 2 3 4 5 6; do HOLD_S=30 fake2 "h$i" hold "rkf-h1$i.csi.example.com" "h-1$i" "0b$i-r10-rkf-h"; done
  sleep 3; ok=yes; start_server || ok="server not ready"
  gone=-; t0=$SECONDS; for _ in $(seq 1 120); do [ "$(csin "$X")" -eq 0 ] && { gone=$((SECONDS - t0)); break; }; sleep 0.5; done
  tobs=$(date +%s); nh=$(cat "$O"/fake-0b*-r10-rkf-h.log 2>/dev/null | grep -c hold-start || true)
  lastst=$(cat "$O"/fake-0b*-r10-rkf-h.log 2>/dev/null | awk '/hold-start/{if (int($1) > t) t = int($1)} END{print t + 0}')
  open=no; if [ "$nh" -lt 6 ] || [ $((tobs - lastst)) -lt 10 ]; then open=yes; fi
  nf=$(grep -c 'NodeGetInfo FAILED' "$O/fake-0a-r10-rkf-x.log" 2>/dev/null || true); ann=$(nid)
  why="$([ "$ok" = yes ] || echo "$ok; ")annotation '{' before the restart: $([ "$a0" = "{" ] && echo yes || echo no); X's NodeGetInfo failed ${nf:-0} time(s); X gone from the CSINode ${gone} s after the server was ready (limit 60 s) with the initial scan still open: $open (hold sockets reached $nh/6); annotation now '$(printf %s "$ann" | head -c 60)'; $DRV listed: $(csin "$DRV") (reported: its own registration also meets the annotation)"
  if [ "$gone" = - ] || [ "$ann" != "{" ] || [ "${nf:-0}" -lt 1 ]; then case_line $c FAIL "$why (want X withdrawn and the annotation untouched)"
  elif [ "$open" != yes ]; then case_line ${c}_info INFO "[F-321-A2-4-R9-1] withdrawn only after the initial scan :: $why"
  else case_line $c PASS "$why"; fi
  for _ in $(seq 1 90); do [ "$(cat "$O"/fake-0b*-r10-rkf-h.log 2>/dev/null | grep -c hold-start || true)" -ge 6 ] && break; sleep 1; done
  sleep 12; for i in 1 2 3 4 5 6; do fake_kill "h$i" "0b$i-r10-rkf-h"; done
  restore_ann "$keep"
fi
fake_kill x3 0a-r10-rkf-x; fake_kill x2 0a-r10-rkf-x

log "[3r10c] R8-5 (regression): the same failure during the initial scan with a valid JSON annotation"
c=topo_r10_r8_5_prescan_nodegetinfo_failure_withdrawn; Y=rkf-y.csi.example.com
fake2 y1 ok "$Y" y-1 0a-r10-rkf-y
if ! until_true 90 pub_l "$Y" y-1; then case_line $c FAIL "setup: $Y (y-1) never published"
else
  stop_server; fake_kill y1 0a-r10-rkf-y keep; fake2 y2 fail "$Y" y-1 0a-r10-rkf-y csi2
  for i in 1 2 3 4 5 6; do HOLD_S=30 fake2 "g$i" hold "rkf-h2$i.csi.example.com" "h-2$i" "0c$i-r10-rkf-h"; done
  sleep 3; ok=yes; start_server || ok="server not ready"
  gone=-; t0=$SECONDS; for _ in $(seq 1 120); do unpub_l "$Y" && { gone=$((SECONDS - t0)); break; }; sleep 0.5; done
  tobs=$(date +%s); nh=$(cat "$O"/fake-0c*-r10-rkf-h.log 2>/dev/null | grep -c hold-start || true)
  lastst=$(cat "$O"/fake-0c*-r10-rkf-h.log 2>/dev/null | awk '/hold-start/{if (int($1) > t) t = int($1)} END{print t + 0}')
  open=no; if [ "$nh" -lt 6 ] || [ $((tobs - lastst)) -lt 10 ]; then open=yes; fi
  nf=$(grep -c 'NodeGetInfo FAILED' "$O/fake-0a-r10-rkf-y.log" 2>/dev/null || true)
  why="$([ "$ok" = yes ] || echo "$ok; ")Y's NodeGetInfo failed ${nf:-0} time(s) at the restart; Y gone from the CSINode and the nodeid annotation after ${gone} s (limit 60 s), initial scan still open: $open (hold sockets $nh/6)"
  if [ "$gone" = - ] || [ "${nf:-0}" -lt 1 ]; then case_line $c FAIL "$why"
  elif [ "$open" != yes ]; then case_line ${c}_info INFO "[F-321-A2-4-R8-5] withdrawn only after the initial scan :: $why"
  else case_line $c PASS "$why"; fi
  for _ in $(seq 1 90); do [ "$(cat "$O"/fake-0c*-r10-rkf-h.log 2>/dev/null | grep -c hold-start || true)" -ge 6 ] && break; sleep 1; done
  sleep 12; for i in 1 2 3 4 5 6; do fake_kill "g$i" "0c$i-r10-rkf-h"; done
  until_true 240 plugin_up || log "r10: hostpath not registered after the R8-5 leg"
fi
fake_kill y2 0a-r10-rkf-y; fake_kill y1 0a-r10-rkf-y

log "[3r10d] R9-3: duplicate registrations of one name on distinct sockets (lower / equal / higher version)"
V=rkf-v.csi.example.com
r93() { # case b-versions key kind(refused|control)
  local c=$1 bv=$2 k=$3 kind=$4 lost=0 n=0 ngi nack err fin
  VERSIONS=1.1.0 fake2 "va$k" ok "$V" v-1 "r10-rkf-va$k"
  if ! until_true 90 pub_l "$V" v-1; then case_line "$c" FAIL "setup: $V 1.1.0 (v-1) never published on socket A"; fake_kill "va$k" "r10-rkf-va$k"; return 0; fi
  VERSIONS=$bv fake2 "vb$k" fail "$V" v-2 "r10-rkf-vb$k"
  for _ in $(seq 1 50); do n=$((n + 1)); pub_l "$V" v-1 || lost=$((lost + 1)); sleep 0.5; done
  ngi=$(grep -c ' NodeGetInfo' "$O/fake-r10-rkf-vb$k.log" 2>/dev/null || true)
  nack=$(grep -c 'registered=False' "$O/fake-r10-rkf-vb$k.log" 2>/dev/null || true)
  err=$(grep -m1 'registered=False' "$O/fake-r10-rkf-vb$k.log" 2>/dev/null | cut -d' ' -f4- | cut -c1-200 || true)
  fin=$(csin_id "$V")/$(nid_for "$V")
  local why="$V 1.1.0 published from socket A; a second socket B announces $bv with a failing NodeGetInfo: B's NodeGetInfo calls ${ngi:-0}, NotifyRegistrationStatus(false) ${nack:-0} (${err:-no error text}); polls over 25 s with $V not published as v-1: $lost/$n; CSINode/nodeid at the end: $fin"
  if [ "$kind" = refused ]; then
    if [ "$lost" -eq 0 ] && [ "$fin" = v-1/v-1 ] && [ "${ngi:-0}" -eq 0 ]; then case_line "$c" PASS "$why"
    else case_line "$c" FAIL "$why (want B refused at validation before any CSI call and the incumbent kept, as upstream validateVersions)"; fi
  else
    if [ "${ngi:-0}" -ge 1 ] && [ "$fin" = "-/" ]; then case_line "$c" PASS "$why (newer duplicate validated; its NodeGetInfo failure unregistered the name: upstream)"
    else case_line "$c" FAIL "$why (want B's NodeGetInfo tried and the name unregistered after it failed)"; fi
  fi
  fake_kill "vb$k" "r10-rkf-vb$k"; fake_kill "va$k" "r10-rkf-va$k"; until_true 30 unpub_l "$V" || log "r10: $V still published after its sockets left"
  return 0; }
r93 topo_r10_r9_3_lower_version_duplicate_refused_incumbent_kept 1.0.0 1 refused
r93 topo_r10_r9_3_equal_version_duplicate_refused_incumbent_kept 1.1.0 2 refused
r93 topo_r10_r9_3_higher_version_failure_unregisters_posonly 1.2.0 3 control

log "[3r10e] R9-4: same-path replacement X/r-1 -> X/r-2, CSINode and Node watched"
c=topo_r10_r9_4_same_path_replacement_entry_kept_until_node_write; RX=rkf-r.csi.example.com
fake2 r1 ok "$RX" r-1 r10-rkf-r
if ! until_true 90 pub_l "$RX" r-1; then case_line $c FAIL "setup: $RX (r-1) never published"
else
  : >"$O/r94-node.txt"; : >"$O/r94-csinode.txt"
  na watch node "$NODE" "$RX" "$O/r94-node.txt" 45 2>>"$O/r94-watch.err" & W1=$!
  na watch csinode "$NODE" "$RX" "$O/r94-csinode.txt" 45 2>>"$O/r94-watch.err" & W2=$!
  sleep 3; date +%s.%N >"$O/r94-t0.txt"
  REG_ATOMIC=1 fake2 r2 ok "$RX" r-2 r10-rkf-r csi2
  until_true 60 pub_l "$RX" r-2 || true
  sleep 3; fake_kill r1 r10-rkf-r keep
  wait "$W1" 2>/dev/null || true; wait "$W2" 2>/dev/null || true
  read -r v why < <(python3 -I - "$O/r94-node.txt" "$O/r94-csinode.txt" "$(cat "$O/r94-t0.txt")" <<'PY'
import sys
def rows(p):
    out = []
    for l in open(p, encoding="utf-8", errors="replace"):
        f = l.split()
        if len(f) >= 4:
            out.append((float(f[0]), f[1], f[2], f[3]))
    return out
node, csi, t0 = rows(sys.argv[1]), rows(sys.argv[2]), float(sys.argv[3])
def num(rv):
    try:
        return int(rv)
    except ValueError:
        return None
nw = next((r for r in node if r[0] >= t0 and r[3] == "r-2"), None)
gap = next((r for r in csi if r[0] >= t0 and r[3] == "-"), None)
new = next((r for r in csi if r[0] >= t0 and r[3] == "r-2"), None)
fin_c = csi[-1][3] if csi else "?"; fin_n = node[-1][3] if node else "?"
seq = " ".join("%s:%s@%.3f" % (r[1], r[3], r[0] - t0) for r in csi if r[0] >= t0)[:300]
nseq = " ".join("%s:%s@%.3f" % (r[1], r[3], r[0] - t0) for r in node if r[0] >= t0 and r[3] in ("r-1", "r-2", "-", "UNPARSABLE"))[:200]
if nw is None or new is None:
    v = "FAIL"; why = "replacement not completed in the streams"
elif gap is None:
    v = "PASS"; why = "the CSINode never lacked X (nodeid r-2 at rv %s)" % nw[1]
else:
    a, b = num(gap[1]), num(nw[1])
    if a is not None and b is not None:
        before = a < b; how = "rv %s (X absent) vs rv %s (nodeid r-2)" % (gap[1], nw[1])
    else:
        before = gap[0] < nw[0]; how = "t %.3f vs %.3f (resourceVersions not numeric)" % (gap[0] - t0, nw[0] - t0)
    v = "FAIL" if before else "PASS"
    why = ("X left the CSINode BEFORE the Node write: " if before else "X left the CSINode only after the Node write: ") + how
print(v, "%s; final CSINode %s, nodeid %s; CSINode stream [%s]; Node stream [%s]" % (why, fin_c, fin_n, seq, nseq))
PY
)
  why="$RX r-1 replaced at the same registration path by r-2 (socket renamed over it): $why"
  if [ "$v" = PASS ]; then case_line $c PASS "$why"; else case_line $c FAIL "$why (want the live entry kept until the Node update succeeded, upstream InstallCSIDriver order)"; fi
fi
fake_kill r2 r10-rkf-r; fake_kill r1 r10-rkf-r; until_true 30 unpub_l "$RX" || log "r10: $RX still published after its socket left"

log "[3r10f] R9-2: a 409 on one label restore must not recreate another label the admin removed"
c=topo_r10_r9_2_label_conflict_never_recreates_removed; LA=rkf-a.csi.example.com; LB=rkf-b.csi.example.com
KA=rkf.example.com/za; KB=rkf.example.com/zb
TOPO="$KA=one" fake2 la ok "$LA" a-1 r10-rkf-la; TOPO="$KB=one" fake2 lb ok "$LB" b-1 r10-rkf-lb
if ! until_true 90 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o jsonpath='{.metadata.labels.rkf\.example\.com/za}{.metadata.labels.rkf\.example\.com/zb}')\" = oneone ]"; then
  case_line $c FAIL "setup: labels za='$(lblk $KA)' zb='$(lblk $KB)' after registering a and b (want one/one; CSINode a '$(csin_id "$LA")' b '$(csin_id "$LB")')"
else
  hits=0; n=0; detail=""
  for d in 0 1 2 3 4 5 6 8 10 12 15 18 22 26 30 40 0 1 2 3 4 5 6 8 10 12 15 18 22 26 30 40; do
    [ "$(lblk $KB)" = one ] || kc label node "$NODE" "$KB=one" --overwrite >/dev/null 2>&1 || true
    for _ in $(seq 1 12); do [ "$(lblk $KA)" = one ] && break; sleep 1; done
    [ "$(lblk $KA)" = one ] || kc label node "$NODE" "$KA=one" --overwrite >/dev/null 2>&1 || true
    sleep 1; n=$((n + 1))
    r=$(na seq "$NODE" "$d" "{\"metadata\":{\"labels\":{\"$KA\":\"two\",\"$KB\":\"two\"}}}" "{\"metadata\":{\"labels\":{\"$KB\":null}}}" 2>&1 | tail -1)
    sleep 3; zb=$(lblk $KB)
    if [ -n "$zb" ]; then hits=$((hits + 1)); detail="$detail d=${d}ms:zb=$zb"; fi
    echo "trial $n d=$d seq=[$r] zb_after='$zb' za_after='$(lblk $KA)'" >>"$O/r10-r92-trials.txt"
  done
  za_back=-; t0=$SECONDS; for _ in $(seq 1 35); do [ "$(lblk $KA)" = one ] && { za_back=$((SECONDS - t0)); break; }; sleep 1; done
  conf=$(grep -ciE 'conflict|409' "$O/rk.log" || true)
  why="a claims $KA, b claims $KB (=one); $n trials: one PATCH drifts both to two, a second deletes $KB 0-40 ms later (trials in r10-r92-trials.txt): $KB recreated in $hits trial(s)${detail:+ [$detail]}; $KA restored ${za_back} s after the last trial; conflict/409 lines in the server log so far: $conf"
  val r10_r92_removed_label_recreated_trials "$hits"
  if [ "$hits" -eq 0 ] && [ "$za_back" != - ]; then case_line $c PASS "$why"
  else case_line $c FAIL "$why (want the removed $KB never recreated, as A2-2)"; fi

  log "[3r10g] R8-4 (regression) + label-only contention with a healthy watch"
  c=topo_r10_r8_4_fresh_drift_repaired_after_label_contention
  kc label node "$NODE" "$KA=one" --overwrite >/dev/null 2>&1 || true; sleep 2
  na bump "$NODE" 25 100 >"$O/r10-r84-bump.txt" 2>&1 & BP=$!
  sleep 3; kc label node "$NODE" "$KA=two" --overwrite >/dev/null 2>&1 || true
  seen=0; while kill -0 "$BP" 2>/dev/null; do [ "$(lblk $KA)" = one ] && seen=$((seen + 1)); sleep 1; done
  wait "$BP" 2>/dev/null || true; sleep 1
  kc label node "$NODE" "$KA=four" --overwrite >/dev/null 2>&1 || true; t0=$SECONDS; rec=-
  for _ in $(seq 1 60); do [ "$(lblk $KA)" = one ] && { rec=$((SECONDS - t0)); break; }; sleep 0.5; done
  why="competing Node writes for 25 s ($(cat "$O/r10-r84-bump.txt" 2>/dev/null | tr '\n' ' ')writes/errors) with $KA drifted to two at +3 s (seconds it read one during the contention: $seen, reported); a fresh drift to four 1 s after the contention stopped: restored after ${rec} s (ceiling 30 s)"
  if [ "$rec" != - ] && [ "$rec" -le 30 ]; then case_line $c PASS "$why"; else case_line $c FAIL "$why"; fi
fi
fake_kill la r10-rkf-la; fake_kill lb r10-rkf-lb
kc label node "$NODE" "$KA-" "$KB-" >/dev/null 2>&1 || true
case_line topo_r10_label_contention_stalled_watch_info INFO "NOT_COVERED (needs_verifier_run): the server's own Node watch cannot be stalled from outside a release binary; the healthy-watch contention leg above runs"
case_line topo_r10_r9_backoff_patch_count_info INFO "NOT_COVERED [F-321-R9-BACKOFF] (nonblocking, [parity]): the server's conflicting PATCH attempts are not visible from the API (only accepted writes); recovery after contention is the R8-4 leg"
case_line topo_r10_r9_evidence_info INFO "NOT_COVERED [F-321-R9-EVIDENCE] (nonblocking, [parity]): clock permits of the unit tests; not a release-binary property"
case_line topo_r10_integrated_matrix_info INFO "NOT_COVERED: the integrated-release topology matrix (three voters, voter failover, opt-in CRI, rc16 replay, rollback over persisted objects) belongs to the post-cut A1/shard run, not this pair"
