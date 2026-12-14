# shellcheck shell=bash
# r56_scale.sh: RC16FC-07 audit2 R5-6 (nonblocking) "large-node first-sync time and memory remain unverified".
# Sourced by dataplane-keep.sh after all its other cases. Uses its on/k/ka/helper/ready_server/node_ready/case_line/log
# and $O $T $CP $WK $BUSY $RID. Everything runs on rkA (the server node) inside its own netns.
#
# r56_probe <entries> <stale> <services> <label> [<stop entries> <stop stale>]:
#   (the optional pair sizes only the stop-latency load, so SIGTERM can land mid-sweep on a small profile; dp r7 run
#   49277946234: the 1000-stale homelab sweep ended at 0.24 s, before the TERM)
#   <services> UDP Services (port 5353) all selecting one serving pod (LIVE); a second pod (OLD) is withdrawn
#   (deleted) so its IP is a non-serving backend. With the server stopped by the default stop (proxy table kept),
#   r56_ct.py inserts <entries> synthetic IPv4 conntrack entries over ctnetlink (no forked conntrack -I):
#   <stale> stale UDP (orig dst = a Service ClusterIP:5353, reply src = OLD:5353), the rest UDP kept (reply src
#   LIVE:5353), UDP to unrelated addresses, and TCP ESTABLISHED with the stale tuple, each kind under its own ct mark.
#   Then the server starts again and r56_ct.py monitor times it:
#     first sync  `component=controller-manager event=started` (rk-proxy's informers + initial sync start right after
#                 it) -> `component=rk-proxy event=started` (logged only once wait_synced returned, i.e. after the
#                 initial sync_full incl. the UDP conntrack dump + reconcile); the sweep itself is timed from
#                 nf_conntrack_count (10 ms samples)
#     readyz      start -> first /readyz = ok
#     rss delta   VmHWM of the new server (VmRSS also sampled every 100 ms) minus the old server's VmRSS just before
#                 the stop; a control restart with no synthetic entries is reported alongside
#     stale gone  stale-mark entries left after the sync (kept kinds reported too)
#     stop        the same load again, restart, SIGTERM to the MainPID as soon as the sweep is under way
#                 (nf_conntrack_count falls), time until the pid is gone
#   Thresholds (INFO): first sync <= 5 s, readyz <= 15 s, rss delta <= 64 MiB, stop <= 5 s, stale left 0.
#   FAIL (availability blocker): readyz > 15 s (or never), stop > 15 s (or SIGKILL after 60 s).
#   A setup failure writes `FAIL setup: ...` for every line of that label not measured yet; it never aborts the run.
# shellcheck disable=SC2154  # O T CP WK BUSY RID are set by dataplane-keep.sh, which sources this file

R56_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
R56_RID=${RID:-$(cat "$O/run-id" 2>/dev/null || true)}
R56_SLOG=/var/lib/rk-two-node/rk2n-$R56_RID-server/server.log
R56_DROP=--drop=--stop-runtime-on-exit
R56_UNIT=""; R56_CTMAX_NODE=""; R56_CTMAX_HOST=""

r56_v() { awk -v k="$2" '$1 == "R56" && $2 == k {print $3; f=1; exit} END {if (!f) print "-"}' "$1" 2>/dev/null; }
r56_ct() { on rkA "sudo -n python3 -I $T/r56_ct.py $*"; }
r56_sub() { awk -v a="$1" -v b="$2" 'BEGIN {if (a == "-" || b == "-" || a == "" || b == "") print "-"; else printf "%.2f", a - b}'; }
r56_le() { awk -v a="$1" -v b="$2" 'BEGIN {exit !(a != "-" && a != "" && a + 0 <= b + 0)}'; }
r56_mib() { awk -v a="$1" -v b="$2" 'BEGIN {if (a + 0 <= 0 || b + 0 <= 0) print "-"; else printf "%.1f", (a - b) / 1024}'; }
r56_mon() { # out-file [--term-on-sweep] --stale S
  local f=$1; shift
  on rkA "sudo -n python3 -I $T/r56_ct.py monitor --tnc $T --rid $R56_RID --unit $R56_UNIT --log $R56_SLOG --k $T/k $R56_DROP $*" >"$f" 2>&1
}
r56_recover() { # bring the server back with the default stop semantics
  on rkA "sudo -n systemctl reset-failed $R56_UNIT" >/dev/null 2>&1 || true
  helper stop server >>"$O/dp.log" 2>&1 || true
  helper start server "$R56_DROP" >>"$O/dp.log" 2>&1 || true
  ready_server
}

r56_ctmax_raise() { # need notes-file
  local cur
  cur=$(on rkA "cat /proc/sys/net/netfilter/nf_conntrack_max") || return 1
  echo "nf_conntrack_max $cur (need $1)" >>"$2"
  [ "$cur" -ge "$1" ] && return 0
  if on rkA "sudo -n sysctl -qw net.netfilter.nf_conntrack_max=$1" >/dev/null 2>&1; then R56_CTMAX_NODE=$cur
  elif [ "${GITHUB_ACTIONS:-}" = true ] && sudo -n sysctl -qw "net.netfilter.nf_conntrack_max=$1" >/dev/null 2>&1; then
    R56_CTMAX_HOST=$cur   # read-only in a non-init netns: the limit is the runner VM's own
  fi
  cur=$(on rkA "cat /proc/sys/net/netfilter/nf_conntrack_max") || return 1
  echo "nf_conntrack_max now $cur (${R56_CTMAX_NODE:+raised on rkA, old $R56_CTMAX_NODE}${R56_CTMAX_HOST:+raised on the runner, old $R56_CTMAX_HOST})" >>"$2"
  [ "$cur" -ge "$1" ]
}
r56_ctmax_restore() {
  if [ -n "$R56_CTMAX_NODE" ]; then on rkA "sudo -n sysctl -qw net.netfilter.nf_conntrack_max=$R56_CTMAX_NODE" >/dev/null 2>&1 || true; fi
  if [ -n "$R56_CTMAX_HOST" ]; then sudo -n sysctl -qw "net.netfilter.nf_conntrack_max=$R56_CTMAX_HOST" >/dev/null 2>&1 || true; fi
  R56_CTMAX_NODE=""; R56_CTMAX_HOST=""
}

r56_body() { # entries stale services label; fills R[] (from r56_probe) and R56_WHY on a setup failure
  local N=$1 S=$2 NSVC=$3 ns=r56-$4 d=$O/r56-$4 i live old n cur
  local SN=${5:-$1} SS=${6:-$2}   # stop-test load (defaults: the measured load)
  mkdir -p "$d"
  [ -n "$R56_RID" ] || { R56_WHY="no run id"; return 1; }
  on rkA "sudo -n tee $T/r56_ct.py >/dev/null" <"$R56_DIR/r56_ct.py" || { R56_WHY="staging r56_ct.py on rkA"; return 1; }
  R56_UNIT=$(helper unit server) && [ -n "$R56_UNIT" ] || { R56_WHY="no server unit name"; return 1; }
  ready_server || r56_recover || { R56_WHY="server not ready before the probe"; return 1; }
  r56_ct flush >"$d/flush-pre.txt" 2>&1 || true

  log "[r56 $4] $NSVC UDP Services, a serving pod and a withdrawn one"
  { printf 'apiVersion: v1\nkind: Namespace\nmetadata: {name: %s}\n' "$ns"
    for i in $(seq 0 $((NSVC - 1))); do
      printf -- '---\napiVersion: v1\nkind: Service\nmetadata: {name: r56-%d, namespace: %s}\nspec: {selector: {app: r56-be}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}\n' "$i" "$ns"
    done; } | ka || { R56_WHY="apply $NSVC Services"; return 1; }
  for _ in $(seq 1 60); do k get serviceaccount default -n "$ns" >/dev/null 2>&1 && break; sleep 1; done
  for i in live old; do printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {name: r56-%s, namespace: %s, labels: {app: r56-be}}\nspec: {nodeName: %s, terminationGracePeriodSeconds: 0, containers: [{name: c, image: "%s", command: [sleep, "86400"]}]}\n' "$i" "$ns" "$WK" "$BUSY"; done \
    | ka || { R56_WHY="apply backend pods"; return 1; }
  for _ in $(seq 1 90); do
    live=$(k get pod r56-live -n "$ns" -o 'jsonpath={.status.podIP}' 2>/dev/null || true); old=$(k get pod r56-old -n "$ns" -o 'jsonpath={.status.podIP}' 2>/dev/null || true)
    [ -n "$live" ] && [ -n "$old" ] && k get endpointslices -n "$ns" -l kubernetes.io/service-name=r56-0 -o 'jsonpath={.items[*].endpoints[*].addresses[*]}' 2>/dev/null | grep -qw "$old" && break; sleep 2
  done
  [ -n "$live" ] && [ -n "$old" ] || { R56_WHY="backend pods got no IP (live='$live' old='$old')"; return 1; }
  k delete pod r56-old -n "$ns" --grace-period=0 --force >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do
    k get endpointslices -n "$ns" -o 'jsonpath={range .items[*]}{.endpoints[*].addresses[*]}{"\n"}{end}' >"$d/eps.txt" 2>/dev/null || true
    n=$(grep -cx "$live" "$d/eps.txt" || true); [ "$n" -ge "$NSVC" ] && ! grep -qw "$old" "$d/eps.txt" && break; sleep 2
  done
  if [ "$n" -lt "$NSVC" ] || grep -qw "$old" "$d/eps.txt"; then R56_WHY="EndpointSlices not settled to the live backend only ($n/$NSVC)"; return 1; fi
  k get svc -n "$ns" -o 'jsonpath={range .items[*]}{.spec.clusterIP}{"\n"}{end}' >"$d/svc-ips" 2>/dev/null || true
  [ "$(grep -c . "$d/svc-ips")" -eq "$NSVC" ] || { R56_WHY="ClusterIPs: $(grep -c . "$d/svc-ips")/$NSVC"; return 1; }
  on rkA "sudo -n tee $T/r56-svc-ips >/dev/null" <"$d/svc-ips" || { R56_WHY="copy ClusterIPs to rkA"; return 1; }
  echo "live=$live old(withdrawn)=$old services=$NSVC entries=$N stale=$S" >"$d/notes"
  cur=$(on rkA "cat /proc/sys/net/netfilter/nf_conntrack_count") || cur=0
  r56_ctmax_raise $((cur + (SN > N ? SN : N) + 20000)) "$d/notes" || { R56_WHY="nf_conntrack_max too low for $N entries ($(tail -1 "$d/notes"))"; return 1; }

  log "[r56 $4] control restart (no synthetic entries)"
  r56_ct rss --unit "$R56_UNIT" >"$d/control-base.txt" 2>&1 || true
  helper stop server >>"$O/dp.log" 2>&1
  r56_mon "$d/control.txt" --stale "$S" || true
  [ "$(r56_v "$d/control.txt" ready)" != - ] || r56_recover || { R56_WHY="server not ready after the control restart"; return 1; }

  log "[r56 $4] measured restart: $N entries ($S stale UDP) loaded while the server is down"
  sleep 5; r56_ct rss --unit "$R56_UNIT" >"$d/base.txt" 2>&1 || true
  helper stop server >>"$O/dp.log" 2>&1
  r56_ct load --svc-file "$T/r56-svc-ips" --old "$old" --live "$live" --entries "$N" --stale "$S" >"$d/load.txt" 2>&1 || true
  [ "$(r56_v "$d/load.txt" load_ok)" = "$N" ] || { R56_WHY="load: $(r56_v "$d/load.txt" load_ok)/$N inserted ($(grep load_err "$d/load.txt" || tail -1 "$d/load.txt"))"; r56_recover || true; return 1; }
  r56_ct count >"$d/count-pre.txt" 2>&1 || true
  r56_mon "$d/run.txt" --stale "$S" || true
  r56_ct count >"$d/count-post.txt" 2>&1 || true
  r56_report_run "$N" "$S" "$d"
  [ "$(r56_v "$d/run.txt" ready)" != - ] || r56_recover || { R56_WHY="server not ready after the measured restart"; return 1; }

  log "[r56 $4] stop latency: the same load again, SIGTERM during the sweep"
  helper stop server >>"$O/dp.log" 2>&1
  r56_ct flush >"$d/flush-mid.txt" 2>&1 || true
  r56_ct load --svc-file "$T/r56-svc-ips" --old "$old" --live "$live" --entries "$SN" --stale "$SS" >"$d/load2.txt" 2>&1 || true
  [ "$(r56_v "$d/load2.txt" load_ok)" = "$SN" ] || { R56_WHY="reload for the stop test: $(r56_v "$d/load2.txt" load_ok)/$SN"; r56_recover || true; return 1; }
  echo "stop test load: entries=$SN stale=$SS" >>"$d/notes"
  r56_mon "$d/stop.txt" --term-on-sweep --stale "$SS" || true
  r56_report_stop "$SS" "$d"
  r56_recover || { R56_WHY="server not ready after the stop test"; return 1; }
  r56_ct count >"$d/count-recovered.txt" 2>&1 || true
  echo "after the stop test + restart: stale left $(r56_v "$d/count-recovered.txt" n_stale_udp)" >>"$d/notes"
}

r56_report_run() { # entries stale dir
  local N=$1 S=$2 d=$3 f=$3/run.txt c=$3/control.txt cm ps rd ss sd fs cfs base hwm peak chwm left why
  cm=$(r56_v "$f" cm_started); ps=$(r56_v "$f" proxy_started); rd=$(r56_v "$f" ready); ss=$(r56_v "$f" sweep_start); sd=$(r56_v "$f" sweep_done)
  fs=$(r56_sub "$ps" "$cm"); cfs=$(r56_sub "$(r56_v "$c" proxy_started)" "$(r56_v "$c" cm_started)")
  why="first sync (controller-manager started -> rk-proxy started) ${fs}s, threshold 5 s: $(r56_le "$fs" 5 && echo within || echo OVER); start -> rk-proxy started ${ps}s"
  why+=", conntrack sweep ${ss}..${sd}s after start; control restart without entries: ${cfs}s; $N entries loaded in $(r56_v "$d/load.txt" load_s)s over ctnetlink"
  [ "$(r56_v "$f" proxy_failed)" = - ] || why+="; rk-proxy start_failed at $(r56_v "$f" proxy_failed)s"
  R[first_sync]="INFO $why"
  why="start -> /readyz ok ${rd}s (deadline 15 s; control restart $(r56_v "$c" ready)s; t0 = node_helper start, its ~1 s included)"
  if r56_le "$rd" 15; then R[readyz]="INFO $why"
  elif [ "$rd" = - ]; then R[readyz]="FAIL not ready within 90 s: $why"
  else R[readyz]="FAIL over 15 s: $why"; fi
  base=$(r56_v "$d/base.txt" rss_kb); hwm=$(r56_v "$f" hwm_kb); peak=$(r56_v "$f" rss_peak_kb); chwm=$(r56_v "$c" hwm_kb)
  local delta; delta=$(r56_mib "$hwm" "$base")
  R[rss_delta]="INFO peak RSS (VmHWM ${hwm} kB, 100 ms VmRSS peak ${peak} kB) - pre-stop VmRSS ${base} kB = ${delta} MiB, threshold 64 MiB: $(r56_le "$delta" 64 && echo within || echo OVER); vs the control restart's VmHWM ${chwm} kB: $(r56_mib "$hwm" "$chwm") MiB"
  left=$(r56_v "$d/count-post.txt" n_stale_udp)
  why="stale UDP left after the sync: ${left}/${S} (threshold 0); kept UDP $(r56_v "$d/count-post.txt" n_kept_udp)/$(r56_v "$d/load.txt" made_kept_udp), other UDP $(r56_v "$d/count-post.txt" n_other_udp)/$(r56_v "$d/load.txt" made_other_udp), TCP same tuple $(r56_v "$d/count-post.txt" n_kept_tcp)/$(r56_v "$d/load.txt" made_kept_tcp) (all kept kinds must stay)"
  R[stale_gone]="INFO $why"
}

r56_report_stop() { # stale dir
  local S=$1 f=$2/stop.txt t x st why
  t=$(r56_v "$f" term); x=$(r56_v "$f" exited); st=$(r56_sub "$x" "$t")
  if [ "$t" = - ]; then R[stop]="FAIL setup: no SIGTERM sent (pid $(r56_v "$f" pid), sweep_start $(r56_v "$f" sweep_start), limit $(r56_v "$f" limit_hit))"; return; fi
  why="SIGTERM at ${t}s after start ($( [ "$(r56_v "$f" no_sweep_seen)" = - ] && echo "sweep under way, ~$(r56_v "$f" term_left) of $S stale left" || echo "no sweep seen, TERM after the sync")) -> pid gone ${st}s, threshold 5 s: $(r56_le "$st" 5 && echo within || echo OVER)"
  if [ "$(r56_v "$f" killed)" != - ]; then R[stop]="FAIL still running 60 s after SIGTERM (SIGKILLed); $why"
  elif r56_le "$st" 15; then R[stop]="INFO $why"
  else R[stop]="FAIL over 15 s: $why"; fi
}

r56_probe() { # entries stale services label: always writes its 5 case lines, never fails
  local L=$4 R56_WHY="" c v
  local -A R=()
  log "[r56 $L] R5-6 large-node conntrack probe: $1 entries, $2 stale UDP, $3 UDP Services"
  r56_body "$@" || log "[r56 $L] setup failed: $R56_WHY"
  r56_ct flush >"$O/r56-$L/flush-end.txt" 2>&1 || true
  k delete ns "r56-$L" --wait=false >/dev/null 2>&1 || true
  r56_ctmax_restore
  for c in first_sync readyz rss_delta stale_gone stop; do
    v=${R[$c]:-}
    if [ -n "$v" ]; then case_line "r56_${L}_$c" "${v%% *}" "${v#* }"
    else case_line "r56_${L}_$c" FAIL "setup: ${R56_WHY:-not measured}"; fi
  done
  return 0
}

r56_probe 100000 10000 200 large || true
r56_probe 10000 1000 200 homelab 40000 10000 || true
