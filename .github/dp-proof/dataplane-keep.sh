#!/usr/bin/env bash
# dataplane-keep.sh <bin-dir> <out-dir> [<upgrade-bin-dir> [<rc16-bin-dir> [<kind-r9-sets.jsonl>]]]: RC16FC-07 on release bytes, two booted nspawn nodes
# (rkA server, rkB joined agent; tools/nightly-conformance/setup-nspawn.sh) driven over ssh by the runner user.
# A ClusterIP Service (backends on both nodes) is probed by a client pod on each node every 0.25 s (wget, 2 s
# timeout) for the whole run. Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt):
#   server_restart / server_upgrade      default stop -> start (same bytes / server: the <upgrade-bin-dir> bytes
#   agent_restart  / agent_upgrade       installed IN PLACE over the installed binary, as install-service upgrades;
#                                        agent: bytes at another path): zero client failures from stop to 20 s after
#                                        ready, forwarding seen while the process is down, `inet rustkube_proxy` present
#                                        throughout and its nft table handle unchanged (adopted, not recreated), and
#                                        no pod on that node restarted or recreated (uids + restart counts)
#   server_upgrade_newpath_info          (reported only) the server started from a NEW binary path: the runtime is
#                                        not adopted and its pods are recreated; acceptable for rc17
#   udp_nodeport_flow_moves              (A2-2, real conntrack) a host UDP flow to the agent node's IP:NodePort made
#                                        while the agent is down moves to the new endpoint after adoption (its stale
#                                        entry deleted)
#   udp_overlap_clusterip_kept           a flow to another Service's ClusterIP on a port equal to that NodePort
#                                        number keeps its conntrack entry (no DESTROY) and its backend
#   udp_draining_flow_kept               a flow to a backend deleted while the agent is down (Terminating, still
#                                        serving) keeps its conntrack entry and keeps answering
#   live_anchor_death_removes            (A2-3) a running server whose rustkube-anchor is SIGKILLed stops and its
#                                        proxy table is gone
#   agent_fake_runtime_proxy_removes     (A2-1, R3-5) agent --fake-runtime --enable-proxy keeps/programs the table;
#                                        a restart with --fake-runtime alone retires it
#   degraded_boot_retires                (A2-1, R3-4) default stop kept the table; an undecodable persisted RBAC entry
#                                        (planted offline by the rk_offline_put harness tool) makes the next start
#                                        boot DEGRADED (no rk-proxy run): the table is gone
#   terminal_stop_retires                (R3-4) the same degraded boot with --stop-runtime-on-exit, then a stop: no
#                                        table left (the start's retire is reported; repaired with store delete-key)
# Every cycle saves `kubectl logs --timestamps` of both clients (cycle-<case>-client-<x>.log) to place a lone
# failure in or out of the down window.
#   hybrid_server_restart                the same with the server in --proxy-mode hybrid (the agent has no hybrid mode)
#   server_stop_runtime_removes          --stop-runtime-on-exit stop deletes the table
#   server_uninstall_removes / agent_uninstall_removes   after a default stop kept it, `rustkube uninstall` deletes it
#   server_node_probe_clean              server_restart window on the server node: pod client 0 failures, answers while
#                                        down, longest pod-log silence <= 3 s; host probe (if usable) 0 failures
#   udp_downtime_flow_moves              (FC-07 A2-2) agent down: a host UDP flow (fixed source port) to a ClusterIP
#                                        starts through the kept table, the endpoint moves x -> y while the agent is
#                                        down; after the agent adopts the table the SAME flow answers from y (<= 30 s)
#   agent_disable_proxy_removes          (A2-1) default stop kept the table; agent start with --disable-proxy: no
#   server_disable_proxy_removes         table and no rule naming the ClusterIP left (server: --no-proxy)
#   anchor_death_startup_removes         (A2-3) default stop kept the table; the server restarts CPU-throttled and its
#                                        adopted rustkube-anchor is SIGKILLed after "runtime ready", before readiness:
#                                        the start aborts and the table is gone
#   r9_<scenario>_<live|down>            (r9: stateless UDP conntrack cleanup = upstream v1.37.3) the r9_oracle.sh
#                                        scenarios on the agent node: PASS when the role set of the surviving injected
#                                        UDP conntrack entries equals the kind (kube-proxy v1.37.3 iptables) role set of
#                                        the same scenario in <kind-r9-sets.jsonl> (written by r9_kind.sh); no kind
#                                        record = FAIL. udp_overlap_clusterip_kept stays RustKube-only (the deliberate
#                                        deviation: a ClusterIP:port destination is never swept by the NodePort filter)
# The r7/r8 cases (r7_cases.sh, r8_cases.sh: the old ownership / "reconcile owed" semantics) still run, but every line
# they write is INFO (`<id>_info INFO would-be PASS|FAIL`), never counted.
set -euo pipefail
B=$1; O=$2; B2=${3:-$1}; B16=${4:-$1}   # <rc16-bin-dir>: the rollback target bytes (R4-5)
# r10 (coordinator 2026-12-14): r9x_extip_port_eq_other_nodeport_live_kept [RC16FC-07-R9-1] and
#   r9x_reject_only_local_vip_serving_nodeport_live_info (R9-2, r12: [parity] INFO, upstream deletes): a live UDP session survives an agent restart (no
#   conntrack DESTROY) while a stale NodePort entry on the same port (reply from no endpoint) is deleted (guard sub-check).
#   Judged against the live-VIP requirement, no kind comparison (upstream's port-only rule deletes both). LB ingress leg not run.
R9K=${5:-}   # the kind oracle's r9 role sets (r9_kind.sh); missing = every r9 case FAILs "no kind oracle record"
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); H=$REPO/tools/two-node-cluster
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/dp.log"; }
# audit2 ledger tags (user rule 2026-12-14; coordinator FC-07 r9 rulings after shake 49320124514): the discriminating cases
# (the 6 r9 role sets NEG got wrong + udp_dup_vip_owner) carry the FC-07 blocker ids (PENDING until the worker's r9 ready
# report maps them); the regression guards (NEG already passes: 3 r9 role sets + 7 others) are [parity] and listed as GUARD,
# never counted as proof; every other counted case is [parity].
# worker r9 mapping (coordinator 2026-12-14): R8-6/7 are superseded and counted as r9-upstream cases; udp_dup_vip_owner is
# [parity]-counted (the accepted owner rule)
declare -A TAG=([r9_restart_udp_slice_down]="[RC16FC-07-R8-2]" [r9_endpoint_removed_live]="[RC16FC-07-R8-1]"
  [r9_endpoint_removed_down]="[RC16FC-07-R8-1]" [r9_service_emptied_live]="[RC16FC-07-R8-3]" [r9_nodeport_backend_changed_live]="[RC16FC-07-R8-6]"
  [r9_nodeport_backend_changed_down]="[RC16FC-07-R8-7]"
  [r9x_extip_port_eq_other_nodeport_live_kept]="[RC16FC-07-R9-1]"
  [r56_large_first_sync]="[RC16FC-07-R10-3]" [r56_large_readyz]="[RC16FC-07-R10-3]" [r56_large_stop]="[RC16FC-07-R10-3]"
  [r9_r10_shared_np_extip_withdrawn_live]="[RC16FC-07-R10-1]" [r9_r10_np_no_serving_entry_live]="[RC16FC-07-R10-2]"
  [r11_nonlocal_extip_last_endpoint_withdrawn_cleared]="[RC16FC-07-R10-1]" [r9_r10_local_shared_np_extip_withdrawn_live]="[FC07-USER-SVCPROT]"
  [r12_r11_1_pna_dr_first_udp]="[RC16FC-07-R11-1]" [r12_r11_1_pna_dr_first_tcp]="[RC16FC-07-R11-1]" [r12_r11_1_pna_rep_first_udp]="[RC16FC-07-R11-1]"
  [r12_r11_1_pna_rep_first_tcp]="[RC16FC-07-R11-1]" [r12_r9_1_extip_agent_live_kept]="[RC16FC-07-R9-1]" [r12_r9_1_lb_agent_live_kept]="[RC16FC-07-R9-1]"
  [r12_r9_1_extip_server_live_kept]="[RC16FC-07-R9-1]" [r12_r9_1_lb_server_live_kept]="[RC16FC-07-R9-1]"
  [udp_reject_vip_nodeport_collision]="[RC16FC07-R12-REJVIP]" [udp_overlap_externalip_falls_through]="[FC07-USER-SVCPROT]"
  [r13_extip_backend_removed_destroy]="[RC16FC-07-R9-1]" [r13b_1_itp_local_no_local_endpoint]="[RC16FC-07-R13-1]"
  [r13b_2_itp_local_fallback_no_external_shield]="[RC16FC-07-R13-1]" [r13b_3_etp_local_fallback_shields_only_its_vip]="[RC16FC-07-R13-1]"
  [r13b_nodeport_flow_not_shielded_by_extip]="[RC16FC-07-R13-1]")
GUARDS=" r9_restart_no_udp_slice_down r9_service_only_change_live r9_service_emptied_down udp_reject_vip_nodeport_collision udp_disable_reenable_reconciles live_anchor_death_removes agent_fake_runtime_proxy_removes server_stop_runtime_removes rollback_rc16_proxy_off rollback_rc16_proxy_on_after_reboot "
# r13c (coordinator 2026-12-15): the local shared-NodePort ExternalIP case ties to the user's Service-protection decision:
# reported INFO, never counted
INFO_IDS=" r9_r10_local_shared_np_extip_withdrawn_live "
case_line() { # id PASS|FAIL text; with CASE_INFO set (the superseded r7/r8 semantics) the line is INFO, never counted
  # a guard keeps its counted tag when it has one (r13b printed udp_reject_vip_nodeport_collision as "[parity] guard" although
  # it carries [RC16FC07-R12-REJVIP])
  local t="${TAG[$1]:-[parity]}"; [ "${GUARDS/ $1 /}" != "$GUARDS" ] && t="$t guard"
  if [ "${INFO_IDS/ $1 /}" != "$INFO_IDS" ]; then echo "CASE ${1}_info INFO $t (would-be $2): ${*:3}" | tee -a "$O/cases.txt"; return; fi
  if [ -n "${CASE_INFO:-}" ]; then echo "CASE ${1}_info INFO (would-be $2; $CASE_INFO): ${*:3}"; else echo "CASE $1 $2 $t ${*:3}"; fi | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local n=$1; shift; ssh "${SSHO[@]}" "$n" "$@"; }
P=/opt/rk-dp/bin; P2=/opt/rk-dp/bin2; P16=/opt/rk-dp/bin16; C=/opt/rk-dp/cni; K=/opt/rk-dp/kubectl; T=/var/tmp/rkdp
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

log "[0] stage $(sha256sum "$B/rustkube" | cut -c1-16) (upgrade bytes $(sha256sum "$B2/rustkube" | cut -c1-16)) on rkA, rkB"
tar -C "$B" -czf "$O/.b1.tgz" . ; tar -C "$B2" -czf "$O/.b2.tgz" . ; tar -C "$B16" -czf "$O/.b16.tgz" .
for n in rkA rkB; do
  scp -q "${SSHO[@]}" "$O/.b1.tgz" "$O/.b2.tgz" "$O/.b16.tgz" "$H/two_node_cluster.py" "$HERE/node_helper.py" "$HERE/udp_flow.py" "$HERE/tcp_once.py" "$n:/var/tmp/" || die "scp $n"
  on "$n" "set -e; sudo -n rm -rf /opt/rk-dp $T; sudo -n mkdir -p $P $P2 $P16 $C $T
    sudo -n tar -xzf /var/tmp/.b1.tgz -C $P; sudo -n tar -xzf /var/tmp/.b2.tgz -C $P2; sudo -n tar -xzf /var/tmp/.b16.tgz -C $P16; sudo -n chown -R root:root /opt/rk-dp
    (cd $P && sha256sum -c --quiet SHA256SUMS); (cd $P2 && sha256sum -c --quiet SHA256SUMS); (cd $P16 && sha256sum -c --quiet SHA256SUMS)
    sudo -n cp /var/tmp/two_node_cluster.py /var/tmp/node_helper.py /var/tmp/udp_flow.py /var/tmp/tcp_once.py $T/
    f() { curl -fsSL --retry 3 -o \"\$3\" \"\$1\" && echo \"\$2  \$3\" | sha256sum -c --quiet -; }
    f https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c /var/tmp/kubectl
    f https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 /var/tmp/cni.tgz
    sudo -n install -m 0755 /var/tmp/kubectl $K; sudo -n tar -xzf /var/tmp/cni.tgz -C $C
    command -v nft >/dev/null || { sudo -n apt-get install -y -q nftables >/dev/null; }
    mountpoint -q /sys/fs/bpf || sudo -n mount -t bpf bpf /sys/fs/bpf || true
    echo STAGED" | grep -q STAGED || die "stage $n"
done
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
for n in rkA rkB; do on "$n" "sudo -n sysctl -qw net.netfilter.nf_conntrack_events=1 2>/dev/null || sudo -n modprobe nf_conntrack 2>/dev/null; sudo -n sysctl -qw net.netfilter.nf_conntrack_events=1; echo \"\$(hostname) nf_conntrack_events=\$(sysctl -n net.netfilter.nf_conntrack_events)\"" >>"$O/dp.log" 2>&1 || true; done
log "[1] cluster up run $RID"
"$H/run.sh" up --server-host rkA --agent-host rkB --server-bin-dir $P --agent-bin-dir $P --server-cni-bin-dir $C \
  --agent-cni-bin-dir $C --kubectl $K --run-id "$RID" --cni-profile conformance --iface host0 --report "$O/cluster-up.json" \
  >"$O/cluster-up.log" 2>&1 || { tail -30 "$O/cluster-up.log"; die "cluster up"; }
echo "$RID" >"$O/run-id"
KC=/var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig
on rkA "printf '#!/bin/sh\nexec $K --kubeconfig $KC --request-timeout=15s \"\$@\"\n' | sudo -n tee $T/k >/dev/null; sudo -n chmod 0755 $T/k"
k() { on rkA "sudo -n $T/k $(printf '%q ' "$@")"; }
ka() { on rkA "sudo -n $T/k apply -f -" >/dev/null; }
helper() { # op role [args]  (printf %q with no args would emit '' = an empty argument)
  local n=rkA x=""; [ "$2" = agent ] && n=rkB; [ $# -gt 2 ] && x=$(printf '%q ' "${@:3}")
  on "$n" "sudo -n python3 $T/node_helper.py $T $RID $2 $1 $x"; }
CP=rk2n-$RID-cp; WK=rk2n-$RID-wk
node_of() { [ "$1" = server ] && echo rkA || echo rkB; }
handle() { on "$1" "sudo -n nft -a list table inet rustkube_proxy 2>/dev/null | head -1" | grep -oE 'handle [0-9]+' || true; }
ready_server() { for _ in $(seq 1 180); do [ "$(k get --raw=/readyz 2>/dev/null)" = ok ] && return 0; sleep 1; done; return 1; }
node_ready() { [ "$(k get node "$1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
ready_all() { ready_server || return 1; for _ in $(seq 1 120); do node_ready "$CP" && node_ready "$WK" && return 0; sleep 1; done; return 1; }
DROP=(--drop=--stop-runtime-on-exit)   # = form: argparse refuses a dash-led value otherwise

log "[2] server back to the default stop (no --stop-runtime-on-exit) before any workload"
helper stop server; helper start server "${DROP[@]}"; ready_all || die "server not ready after the default-stop restart"

log "[3] workloads: backends + Service + a probing client on each node"
ka <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: rkdp}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-svc, namespace: rkdp}
spec: {selector: {app: rkdp-backend}, ports: [{port: 80, targetPort: 8080}]}
EOF
for _ in $(seq 1 60); do k get serviceaccount default -n rkdp >/dev/null 2>&1 && break; sleep 1; done
SVC=$(k get svc rkdp-svc -n rkdp -o 'jsonpath={.spec.clusterIP}'); [ -n "$SVC" ] || die "no ClusterIP"
for pair in a:$CP b:$WK; do s=${pair%%:*}; nn=${pair#*:}; ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: backend-$s, namespace: rkdp, labels: {app: rkdp-backend}}
spec:
  nodeName: $nn
  containers: [{name: c, image: $BUSY, command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && exec httpd -f -p 8080 -h /www"], readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 2}}]
---
apiVersion: v1
kind: Pod
metadata: {name: client-$s, namespace: rkdp}
spec:
  nodeName: $nn
  containers: [{name: c, image: $BUSY, command: ["sh", "-c", "i=0; while true; do i=\$((i+1)); if wget -q -T 2 -O /dev/null http://$SVC/; then echo \"\$(date +%s) OK \$i\"; else echo \"\$(date +%s) FAIL \$i\"; fi; sleep 0.25; done"]}]
EOF
done
counts() { # client from to -> "ok fail"
  k logs -n rkdp "client-$1" 2>/dev/null | awk -v a="$2" -v b="$3" '$1>=a && $1<=b {if ($2=="OK") o++; else f++} END {print o+0, f+0}'; }
for _ in $(seq 1 120); do
  n=$(date +%s); read -r oa fa < <(counts a $((n-10)) "$n"); read -r ob fb < <(counts b $((n-10)) "$n")
  [ "$oa" -ge 20 ] && [ "$ob" -ge 20 ] && [ "$fa" -eq 0 ] && [ "$fb" -eq 0 ] && break; sleep 2
done
[ "$oa" -ge 20 ] && [ "$ob" -ge 20 ] && [ "$fa" -eq 0 ] && [ "$fb" -eq 0 ] || die "Service path not healthy before the cycles (a: $oa/$fa b: $ob/$fb)"
log "Service $SVC healthy from both nodes"
# Host-side probes (node netns, ClusterIP through the node's own proxy table), independent of container logging:
# run 49200457219 showed the server-node client pod writing few lines while the server was down (blocked or lost).
for n in rkA rkB; do
  on "$n" "sudo -n setsid bash -c 'while :; do t=\$(date +%s); if curl -s -m 2 -o /dev/null http://$SVC/; then echo \"\$t OK\"; else echo \"\$t FAIL\"; fi; sleep 0.25; done' >/var/tmp/rkdp-probe.log 2>&1 < /dev/null & disown" || true
done
sleep 8
hcounts() { on "$1" "awk -v a=$2 -v b=$3 '\$1>=a && \$1<=b {if (\$2==\"OK\") o++; else f++} END {print o+0, f+0}' /var/tmp/rkdp-probe.log" 2>/dev/null || echo "0 0"; }
gap() { # client from to -> longest silence (s) between consecutive client log lines in the window
  k logs -n rkdp "client-$1" 2>/dev/null | awk -v a="$2" -v b="$3" '$1>=a && $1<=b {if (p && $1-p>g) g=$1-p; p=$1} END {print g+0}'; }
n=$(date +%s); read -r hao haf < <(hcounts rkA $((n-6)) "$n"); read -r hbo hbf < <(hcounts rkB $((n-6)) "$n")
if [ "$hao" -ge 10 ] && [ "$hbo" -ge 10 ] && [ "$haf" -eq 0 ] && [ "$hbf" -eq 0 ]; then HOSTP=1; log "host probes healthy (rkA $hao ok, rkB $hbo ok)"
else HOSTP=0; log "host probes NOT usable (rkA $hao/$haf rkB $hbo/$hbf): cases use the pod probes only"; fi

podsnap() { # node -> {"ns/pod": [uid, total restarts]} of the pods on that node
  k get pods -A --field-selector "spec.nodeName=$1" -o json 2>/dev/null | python3 -I -c 'import json,sys
d=json.load(sys.stdin); print(json.dumps({i["metadata"]["namespace"]+"/"+i["metadata"]["name"]: [i["metadata"]["uid"],
  sum(c.get("restartCount",0) for c in i.get("status",{}).get("containerStatuses",[]))] for i in d["items"]}))' 2>/dev/null || echo "{}"; }
cycle() { # case role start-args...  (PRESTART: a command run on the node between the stop and the start)
  local cs=$1 role=$2; shift 2
  local node; node=$(node_of "$role"); local cl=a; [ "$role" = agent ] && cl=b
  local h0 h1 t0 tstop tstart t1 down=yes nn=$CP p0 p1; [ "$role" = agent ] && nn=$WK
  p0=$(podsnap "$nn"); h0=$(handle "$node"); t0=$(date +%s)
  helper stop "$role" >>"$O/dp.log"; tstop=$(date +%s)
  if [ -n "${PRESTART:-}" ]; then on "$node" "$PRESTART" >>"$O/dp.log" 2>&1 || log "prestart failed: $PRESTART"; fi
  for _ in 1 2 3; do [ -n "$(handle "$node")" ] || down=no; sleep 3; done
  helper start "$role" "$@" >>"$O/dp.log" || { case_line "$cs" FAIL "$role did not start: $(on "$node" "sudo -n tail -c 600 /var/lib/rk-two-node/rk2n-$RID-$role/$role.log" | tr '\n' ' ')"; return 1; }
  tstart=$(date +%s)
  if [ "$role" = server ]; then ready_all || { case_line "$cs" FAIL "server never ready again"; return 1; }
  else for _ in $(seq 1 90); do node_ready "$WK" && break; sleep 1; done; fi
  sleep 20; t1=$(date +%s); h1=$(handle "$node"); p1=$(podsnap "$nn")
  for c in a b; do k logs --timestamps -n rkdp "client-$c" >"$O/cycle-$cs-client-$c.log" 2>&1 || true; done
  local pr; pr=$(python3 -I -c 'import json,sys
a,b=json.loads(sys.argv[1] or "{}"),json.loads(sys.argv[2] or "{}")
gone=[n for n in a if n not in b]; new=[n for n in b if n not in a]; same=[n for n in a if n in b]
rec=[n for n in same if a[n][0]!=b[n][0]]; rst=[n for n in same if a[n][0]==b[n][0] and b[n][1]>a[n][1]]
print(len(gone)+len(rec)+len(rst), "recreated=%s restarted=%s gone=%s new=%s" % (rec, rst, gone, new))' "$p0" "$p1")
  local oa fa ob fb od fd
  read -r oa fa < <(counts a "$t0" "$t1"); read -r ob fb < <(counts b "$t0" "$t1"); read -r od fd < <(counts "$cl" "$tstop" "$tstart")
  local hn=rkA; [ "$role" = agent ] && hn=rkB
  local hao=0 haf=0 hbo=0 hbf=0 hdo=0 hdf=0 g
  if [ "$HOSTP" = 1 ]; then read -r hao haf < <(hcounts rkA "$t0" "$t1"); read -r hbo hbf < <(hcounts rkB "$t0" "$t1"); read -r hdo hdf < <(hcounts "$hn" "$tstop" "$tstart"); fi
  g=$(gap "$cl" "$tstop" "$tstart")
  local why="pods on $nn changed: ${pr}; handle ${h0:-none} -> ${h1:-none}, table present while down: $down, client-a ok/fail $oa/$fa, client-b $ob/$fb, client-$cl while down $od/$fd (longest log silence ${g}s), host rkA $hao/$haf rkB $hbo/$hbf, host $hn while down $hdo/$hdf ($((tstart - tstop)) s down)"
  local hok=1; [ "$HOSTP" = 1 ] && { [ "$haf" -eq 0 ] && [ "$hbf" -eq 0 ] && [ "$hdo" -gt 0 ] || hok=0; }
  CY_FA=$fa CY_OD=$od CY_FD=$fd CY_GAP=$g CY_HDO=$hdo CY_HDF=$hdf CY_HAF=$haf CY_DOWN=$((tstart - tstop))
  if [ -n "$h0" ] && [ "$h0" = "$h1" ] && [ "$down" = yes ] && [ "$fa" -eq 0 ] && [ "$fb" -eq 0 ] && [ "$od" -gt 0 ] && [ "$hok" = 1 ] && [ "${pr%% *}" = 0 ]; then case_line "$cs" PASS "$why"
  else case_line "$cs" FAIL "$why"; fi
}
log "[4] default stop/start + binary upgrade cycles"
CY_FA=x; cycle server_restart server "${DROP[@]}" || true
if [ "$CY_FA" = x ]; then case_line server_node_probe_clean FAIL "server_restart cycle did not complete"
else
  why="server_restart window: client-a fail $CY_FA, client-a ok/fail while down $CY_OD/$CY_FD, longest client-a log silence ${CY_GAP}s, host rkA while down $CY_HDO/$CY_HDF, host rkA fail over the window $CY_HAF (host probe usable: $HOSTP, ${CY_DOWN}s down)"
  if [ "$CY_FA" -eq 0 ] && [ "$CY_OD" -gt 0 ] && [ "$CY_FD" -eq 0 ] && [ "$CY_GAP" -le 3 ] && { [ "$HOSTP" = 0 ] || { [ "$CY_HDO" -gt 0 ] && [ "$CY_HDF" -eq 0 ] && [ "$CY_HAF" -eq 0 ]; }; }
  then case_line server_node_probe_clean PASS "$why"; else case_line server_node_probe_clean FAIL "$why"; fi
fi
# the supported upgrade: new bytes installed IN PLACE at the installed path (atomic rename, as install-service does)
PRESTART="sudo -n install -m 0755 $P2/rustkube $P/.rustkube.new && sudo -n mv -f $P/.rustkube.new $P/rustkube && sha256sum $P/rustkube" \
  cycle server_upgrade server "${DROP[@]}" || true
cycle agent_restart agent || true
cycle agent_upgrade agent --bin-dir $P2 || true

log "[4r9] r9: surviving UDP conntrack entries vs the kind oracle (upstream kube-proxy v1.37.3 iptables), live + down/adoption"
on rkB "command -v conntrack >/dev/null || sudo -n apt-get install -y -q conntrack >/dev/null" || true
R9_OUT=$O/r9; R9_NODEIP=$(k get node "$WK" -o 'jsonpath={.status.addresses[?(@.type=="InternalIP")].address}'); R9_BNODE=$CP; R9_IMG=$BUSY
R9_VERSION="rustkube $(sha256sum "$B/rustkube" | cut -c1-16)"
r9k() { k "$@"; }
r9ka() { ka; }
r9n() { on rkB "sudo -n bash -s"; }
r9_stop() { helper stop agent >>"$O/dp.log" 2>&1 || true; }
r9_start() { helper start agent >>"$O/dp.log" 2>&1 || true; agent_ready || log "r9: agent not Ready after its start"; sleep 20; }
r9_sync() { local w=$(($1 + 15 - $(date +%s))); [ "$w" -gt 0 ] && sleep "$w"; true; }   # >= 1 s run spacing + retry: 15 s
r9_ev() { echo -; }
r9_emit() { local v; v=$(python3 -I "$HERE/r9_roles.py" verdict "$R9_SETS" "${R9K:-/nonexistent}" "$1" --want-version v1.37.3 2>&1) || v="FAIL verdict tool: $v"
  case_line "r9_$1" "${v%% *}" "${v#* }"; }
# shellcheck source=.github/dp-proof/r9_oracle.sh
. "$HERE/r9_oracle.sh"
[ -s "${R9K:-/nonexistent}" ] || log "r9: no kind oracle sets (${R9K:-not given}): every r9 case will FAIL"
r9_all || true
agent_ready || { helper stop agent >/dev/null 2>&1; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the r9 cases"; }

log "[4b] UDP flow created while the agent is down moves to the new backend after adoption (A2-2)"
ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: rkdp-udp, namespace: rkdp}
spec: {selector: {app: rkdp-udp}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}
---
apiVersion: v1
kind: Pod
metadata: {name: udp-x, namespace: rkdp, labels: {app: rkdp-udp}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "udp-x"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: udp-y, namespace: rkdp, labels: {app: rkdp-udp-standby}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "udp-y"]}]}
EOF
slice_names() { k get endpointslices -n rkdp -l kubernetes.io/service-name=rkdp-udp -o 'jsonpath={.items[*].endpoints[*].targetRef.name}' 2>/dev/null; }
for _ in $(seq 1 90); do [ "$(slice_names)" = udp-x ] && [ "$(k get pod udp-y -n rkdp -o 'jsonpath={.status.phase}')" = Running ] && break; sleep 2; done
USVC=$(k get svc rkdp-udp -n rkdp -o 'jsonpath={.spec.clusterIP}')
udp_case() {
  local pre tstop tmove tstart tready tend slice
  pre=$(on rkB "python3 $T/udp_flow.py $USVC 40001 once" 2>&1 | tail -1)
  [ "$pre" = udp-x ] || { case_line udp_downtime_flow_moves FAIL "setup: one-shot UDP probe to $USVC before the downtime answered '$pre' (want udp-x; slice: $(slice_names))"; return; }
  helper stop agent >>"$O/dp.log"; tstop=$(date +%s)
  on rkB "sudo -n rm -f /var/tmp/rkdp-udp.log; sudo -n setsid python3 $T/udp_flow.py $USVC 40000 loop >/var/tmp/rkdp-udp.log 2>&1 </dev/null & echo \$! | sudo -n tee /var/tmp/rkdp-udp.pid >/dev/null"
  sleep 6
  k label pod -n rkdp udp-x app=rkdp-udp-retired --overwrite >/dev/null; k label pod -n rkdp udp-y app=rkdp-udp --overwrite >/dev/null
  for _ in $(seq 1 30); do slice=$(slice_names); [ "$slice" = udp-y ] && break; sleep 1; done
  sleep 6; tmove=$(date +%s)
  helper start agent >>"$O/dp.log" || { case_line udp_downtime_flow_moves FAIL "agent did not start"; return; }
  tstart=$(date +%s); for _ in $(seq 1 90); do node_ready "$WK" && break; sleep 1; done; tready=$(date +%s)
  sleep 30; tend=$(date +%s)
  on rkB "sudo -n kill \$(cat /var/tmp/rkdp-udp.pid) 2>/dev/null; cat /var/tmp/rkdp-udp.log" >"$O/udp-flow.log" 2>&1 || true
  # columns: epoch reply (udp-x | udp-y | T = no answer in 0.5 s)
  local st; st=$(awk -v s="$tstop" -v m="$tmove" -v r="$tready" -v e="$tend" '
    $1>=s && $1<m {d[$2]++} $1>=m && $1<r {g[$2]++}
    $1>=r && $1<=e {a[$2]++; if ($2=="udp-y" && !fy) fy=$1; if ($2=="udp-x") lx=$1}
    $1>e-10 && $1<=e {l[$2]++}
    END {printf "%d %d %d %d %d %d %d %d %d %d", d["udp-x"], d["T"], g["udp-x"], g["udp-y"], a["udp-x"], a["udp-y"], (fy ? fy - r : -1), l["udp-y"], l["udp-x"] + l["T"], (lx ? lx - r : -1)}' "$O/udp-flow.log")
  local dx dt gx gy ax ay fy ly lbad lx; read -r dx dt gx gy ax ay fy ly lbad lx <<<"$st"
  local why="flow 40000 -> $USVC:5353; before the move (agent down): x=$dx noanswer=$dt; moved (slice: ${slice:-?}), agent still down: x=$gx y=$gy; after the agent was ready ($((tready - tstart)) s start): x=$ax y=$ay, first y +${fy}s, last x +${lx}s; last 10 s: y=$ly other=$lbad"
  if [ "$ly" -ge 5 ] && [ "$lbad" -eq 0 ] && [ "$fy" -ge 0 ] && [ "$fy" -le 30 ] && [ "$slice" = udp-y ]; then case_line udp_downtime_flow_moves PASS "$why"
  else case_line udp_downtime_flow_moves FAIL "$why"; fi
}
udp_case || true

log "[4c] restarts with the proxy disabled retire the kept table (A2-1)"
disable_case() { # case role node ready-fn start-args...  (the last start-arg adds the disabling flag)
  local cs=$1 role=$2 node=$3 rdy=$4; shift 4
  local before after dnat
  helper stop "$role" >>"$O/dp.log"; before=$(handle "$node")
  if helper start "$role" "$@" >>"$O/dp.log" && "$rdy"; then
    sleep 8; after=$(handle "$node")
    dnat=$(on "$node" "sudo -n nft list ruleset 2>/dev/null | grep -c -F '$SVC' || true")
    local why="kept after the default stop: ${before:-none}; after the proxy-disabled start: table ${after:-none}, ruleset lines naming $SVC: $dnat"
    if [ -n "$before" ] && [ -z "$after" ] && [ "$dnat" = 0 ]; then case_line "$cs" PASS "$why"; else case_line "$cs" FAIL "$why"; fi
  else
    case_line "$cs" FAIL "$role did not start/ready with ${*: -1}: $(on "$node" "sudo -n tail -c 600 /var/lib/rk-two-node/rk2n-$RID-$role/$role.log" | tr '\n' ' ')"
  fi
}
agent_ready() { for _ in $(seq 1 90); do node_ready "$WK" && return 0; sleep 1; done; return 1; }
# the harness starts the agent with --enable-proxy, which the agent refuses next to --disable-proxy: drop it first
disable_case agent_disable_proxy_removes agent rkB agent_ready --drop=--enable-proxy --add=--disable-proxy || true
helper stop agent >>"$O/dp.log"; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the proxy-enabled restart"
disable_case server_disable_proxy_removes server rkA ready_all "${DROP[@]}" --add=--no-proxy || true
helper stop server >>"$O/dp.log"; helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "server not ready after the proxy-enabled restart"
sleep 10

log "[4d] anchor death during startup retires the kept table (A2-3)"
anchor_case() {
  local before anchors unit slog off ev after hit=no
  helper stop server >>"$O/dp.log"; before=$(handle rkA)
  anchors=$(on rkA "pgrep -x rustkube-anchor" | xargs)
  [ "$(wc -w <<<"$anchors")" = 1 ] || { case_line anchor_death_startup_removes FAIL "setup: want exactly one detached rustkube-anchor on rkA, found '$anchors'"; return; }
  unit=$(helper unit server); slog=/var/lib/rk-two-node/rk2n-$RID-server/server.log
  off=$(on rkA "sudo -n stat -c %s $slog")
  on rkA "sudo -n systemctl set-property --runtime $unit CPUQuota=2%"
  helper start server "${DROP[@]}" >>"$O/dp.log" || true
  for _ in $(seq 1 360); do
    if on rkA "sudo -n tail -c +$((off + 1)) $slog | grep -q 'runtime ready: rustkube-anchor pid=$anchors '"; then
      on rkA "sudo -n kill -9 $anchors" && hit=yes; break; fi
    sleep 0.5
  done
  for _ in $(seq 1 240); do on rkA "systemctl is-active --quiet $unit" || break; sleep 0.5; done
  ev=$(on rkA "sudo -n tail -c +$((off + 1)) $slog | grep -E 'runtime ready:|startup aborted|removed the Service proxy table|ready in [0-9]|error:' | tail -6" | tr '\n' ' ')
  after=$(handle rkA)
  on rkA "sudo -n systemctl set-property --runtime $unit CPUQuota=" || true
  local why="kept after the default stop: ${before:-none}; adopted anchor $anchors killed after 'runtime ready': $hit; table after the aborted start: ${after:-none}; log: $ev"
  if [ "$hit" = yes ] && [ -n "$before" ] && [ -z "$after" ] && grep -q 'startup aborted' <<<"$ev" && ! grep -qE 'ready in [0-9]' <<<"$ev"; then case_line anchor_death_startup_removes PASS "$why"
  elif grep -qE 'ready in [0-9]' <<<"$ev"; then case_line anchor_death_startup_removes FAIL "HARNESS: startup finished before the kill (window missed); $why"
  else case_line anchor_death_startup_removes FAIL "$why"; fi
}
anchor_case || true
helper stop server >/dev/null 2>&1 || true; helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "server not ready after the anchor case"
for _ in $(seq 1 120); do n=$(date +%s); read -r oa fa < <(counts a $((n-10)) "$n"); [ "$oa" -ge 20 ] && [ "$fa" -eq 0 ] && break; sleep 2; done
log "after the anchor case: client-a last 10 s ok/fail $oa/$fa"

log "[4e] live anchor death: a running server whose anchor dies stops and retires the table (A2-3)"
live_anchor_case() {
  local before anchors unit slog off ev after st=active
  before=$(handle rkA); anchors=$(on rkA "pgrep -x rustkube-anchor" | xargs)
  [ "$(wc -w <<<"$anchors")" = 1 ] || { case_line live_anchor_death_removes FAIL "setup: want exactly one rustkube-anchor on rkA, found '$anchors'"; return; }
  unit=$(helper unit server); slog=/var/lib/rk-two-node/rk2n-$RID-server/server.log; off=$(on rkA "sudo -n stat -c %s $slog")
  on rkA "sudo -n kill -9 $anchors"
  for _ in $(seq 1 240); do on rkA "systemctl is-active --quiet $unit" || { st=stopped; break; }; sleep 0.5; done
  after=$(handle rkA)
  ev=$(on rkA "sudo -n tail -c +$((off + 1)) $slog | grep -E 'anchor|removed the Service proxy table|error:' | tail -5" | tr '\n' ' ')
  local why="table before ${before:-none}; anchor $anchors SIGKILLed; server unit: $st; table after: ${after:-none}; log: $ev"
  if [ -n "$before" ] && [ "$st" = stopped ] && [ -z "$after" ]; then case_line live_anchor_death_removes PASS "$why"
  else case_line live_anchor_death_removes FAIL "$why"; fi
}
live_anchor_case || true
helper stop server >/dev/null 2>&1 || true; helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "server not ready after the live anchor case"
for _ in $(seq 1 150); do n=$(date +%s); read -r oa fa < <(counts a $((n-10)) "$n"); [ "$oa" -ge 20 ] && [ "$fa" -eq 0 ] && break; sleep 2; done
log "after the live anchor case: client-a last 10 s ok/fail $oa/$fa"

log "[4g] real conntrack sweep after adoption: NodePort move, overlapping ClusterIP port, draining endpoint (A2-2)"
NP=31533; WKIP=$(k get node "$WK" -o 'jsonpath={.status.addresses[?(@.type=="InternalIP")].address}')
ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: rkdp-np, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-np}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-ov, namespace: rkdp}
spec: {selector: {app: rkdp-ov}, ports: [{name: u, protocol: UDP, port: $NP, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-ovx, namespace: rkdp}
spec: {selector: {app: rkdp-ov}, externalIPs: [10.77.0.207], ports: [{name: u, protocol: UDP, port: $NP, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-dr, namespace: rkdp}
spec: {selector: {app: rkdp-dr}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}
---
apiVersion: v1
kind: Pod
metadata: {name: np-x, namespace: rkdp, labels: {app: rkdp-np}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "np-x"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: np-y, namespace: rkdp, labels: {app: rkdp-np-standby}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "np-y"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: ov-x, namespace: rkdp, labels: {app: rkdp-ov}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "ov-x"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: dr-x, namespace: rkdp, labels: {app: rkdp-dr}}
spec:
  nodeName: $CP
  terminationGracePeriodSeconds: 400
  containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "dr-x"], lifecycle: {preStop: {exec: {command: ["sleep", "300"]}}}}]
EOF
eps() { k get endpointslices -n rkdp -l "kubernetes.io/service-name=$1" -o "jsonpath={.items[*].endpoints[*].targetRef.name}" 2>/dev/null; }
for _ in $(seq 1 90); do [ "$(eps rkdp-np)" = np-x ] && [ "$(eps rkdp-ov)" = ov-x ] && [ "$(eps rkdp-dr)" = dr-x ] && [ "$(k get pod np-y -n rkdp -o 'jsonpath={.status.phase}')" = Running ] && break; sleep 2; done
OVIP=$(k get svc rkdp-ov -n rkdp -o 'jsonpath={.spec.clusterIP}'); DRIP=$(k get svc rkdp-dr -n rkdp -o 'jsonpath={.spec.clusterIP}')
echo "CASE ipv6_conntrack_gap INFO COVERAGE GAP (not a pass): NOT RUN, IPv4 single-stack venue; the IPv6 cleanup path is owed by worker unit/netns tests (coordinator 2026-12-14)" | tee -a "$O/cases.txt"
echo "CASE r9_3_v4_cleanup_error_v6_cleaned_info INFO NOT_COVERED [RC16FC-07-R9-3]: the IPv4-only venue can neither inject a v4 conntrack cleanup error nor observe v6 cleanup; owed by worker unit/netns tests" | tee -a "$O/cases.txt"
echo "CASE r9_6_concentrated_stale_100k_info INFO NOT_COVERED [RC16FC-07-R9-6]: only the mixed 100k profile (r56_large: 10k stale across 200 UDP Services) runs; no concentrated single-Service stale profile in this harness" | tee -a "$O/cases.txt"
for g in "r10_3_slow_multipart_dump_delayed_ack_interrupted_dump:slow multipart conntrack dumps, a delayed last ACK and an interrupted dump with a healthy second family need netlink fault injection the venue does not have" \
  "r10_3_uninstall_three_attempt_failure_overlay_warning:the overlay warning and the three-attempt uninstall failure need a failing uninstall target (not staged)" \
  "r10_ipv6_legs:every R10-1/R10-2 leg is IPv4 only (single-stack venue)" \
  "r10_server_node_and_multi_voter_legs:flows are measured on the joined agent rkB of a one-server cluster; no server-node (single-node) flow leg and no three-voter HA joined worker" \
  "r10_rollback_hybrid_mode:normal detach, disabled-proxy retirement and the rc16 rollback run in standard mode only (guards above); hybrid mode is not staged"; do
  echo "CASE ${g%%:*}_info INFO NOT_COVERED: ${g#*:}" | tee -a "$O/cases.txt"; done
ct_case() {
  local p1 p2 p3 p4 tstart tready tend
  on rkB "command -v conntrack >/dev/null || sudo -n apt-get install -y -q conntrack >/dev/null" || true
  p1=$(on rkB "python3 $T/udp_flow.py $WKIP 40030 once $NP" 2>&1 | tail -1); p2=$(on rkB "python3 $T/udp_flow.py $OVIP 40031 once $NP" 2>&1 | tail -1)
  p3=$(on rkB "python3 $T/udp_flow.py $DRIP 40032 once" 2>&1 | tail -1); p4=$(on rkB "python3 $T/udp_flow.py 10.77.0.207 40033 once $NP" 2>&1 | tail -1)
  if [ "$p1/$p2/$p3" != "np-x/ov-x/dr-x" ]; then
    for c in udp_nodeport_flow_moves udp_overlap_clusterip_kept udp_draining_flow_kept; do
      case_line "$c" FAIL "setup: one-shot probes before the downtime answered $p1/$p2/$p3 (want np-x/ov-x/dr-x; $WKIP:$NP, $OVIP:$NP, $DRIP:5353)"; done; return; fi
  helper stop agent >>"$O/dp.log"
  on rkB "sudo -n rm -f /var/tmp/rkdp-ct.log /var/tmp/rkdp-f*.log
    sudo -n setsid stdbuf -oL conntrack -E -e DESTROY -p udp -o timestamp >/var/tmp/rkdp-ct.log 2>&1 </dev/null & echo \$! | sudo -n tee /var/tmp/rkdp-ct.pid >/dev/null
    for f in '40020 $WKIP $NP' '40021 $OVIP $NP' '40022 $DRIP 5353' '40023 10.77.0.207 $NP'; do set -- \$f
      sudo -n setsid python3 $T/udp_flow.py \$2 \$1 loop \$3 >/var/tmp/rkdp-f\$1.log 2>&1 </dev/null & echo \$! | sudo -n tee -a /var/tmp/rkdp-f.pids >/dev/null; done"
  sleep 6
  k label pod -n rkdp np-x app=rkdp-np-retired --overwrite >/dev/null; k label pod -n rkdp np-y app=rkdp-np --overwrite >/dev/null
  k delete pod -n rkdp dr-x --wait=false >/dev/null
  local term=""
  for _ in $(seq 1 40); do term=$(k get endpointslices -n rkdp -l kubernetes.io/service-name=rkdp-dr -o 'jsonpath={.items[*].endpoints[*].conditions.serving}/{.items[*].endpoints[*].conditions.terminating}' 2>/dev/null)
    [ "$(eps rkdp-np)" = np-y ] && [ "$term" = "true/true" ] && break; sleep 1; done
  sleep 6
  helper start agent >>"$O/dp.log" || { for c in udp_nodeport_flow_moves udp_overlap_clusterip_kept udp_draining_flow_kept; do case_line "$c" FAIL "agent did not start"; done; return; }
  tstart=$(date +%s); for _ in $(seq 1 90); do node_ready "$WK" && break; sleep 1; done; tready=$(date +%s)
  sleep 30; tend=$(date +%s)
  on rkB "sudo -n kill \$(cat /var/tmp/rkdp-f.pids) \$(cat /var/tmp/rkdp-ct.pid) 2>/dev/null; true"
  for f in 40020 40021 40022 40023; do on rkB "cat /var/tmp/rkdp-f$f.log" >"$O/udp-flow-$f.log" 2>&1 || true; done
  on rkB "cat /var/tmp/rkdp-ct.log" >"$O/conntrack-destroy.log" 2>&1 || true
  stat_of() { awk -v r="$tready" -v e="$tend" -v want="$2" '$1>=r && $1<=e {a[$2]++; if ($2==want && !f) f=$1} $1>e-10 && $1<=e {if ($2==want) l++; else b++}
    END {printf "%d %d %d %d", (f ? f - r : -1), l+0, b+0, a["T"]+0}' "$O/udp-flow-$1.log"; }
  dcount() { grep -c "sport=$1 " "$O/conntrack-destroy.log" || true; }
  local fy ly lb lt d
  read -r fy ly lb lt < <(stat_of 40020 np-y); d=$(dcount 40020)
  local why="flow 40020 -> $WKIP:$NP (NodePort): endpoint np-x -> np-y while the agent was down; after ready ($((tready - tstart)) s): first np-y +${fy}s, last 10 s np-y=$ly other=$lb, no-answer $lt; conntrack DESTROY for it: $d"
  if [ "$fy" -ge 0 ] && [ "$fy" -le 30 ] && [ "$ly" -ge 5 ] && [ "$lb" -eq 0 ]; then case_line udp_nodeport_flow_moves PASS "$why"; else case_line udp_nodeport_flow_moves FAIL "$why"; fi
  read -r fy ly lb lt < <(stat_of 40021 ov-x); d=$(dcount 40021)
  why="flow 40021 -> $OVIP:$NP (ClusterIP port = the NodePort number, backend unchanged): after ready last 10 s ov-x=$ly other=$lb, no-answer $lt; conntrack DESTROY for it: $d"
  if [ "$d" -eq 0 ] && [ "$ly" -ge 5 ] && [ "$lb" -eq 0 ] && [ "$lt" -eq 0 ]; then case_line udp_overlap_clusterip_kept PASS "$why"; else case_line udp_overlap_clusterip_kept FAIL "$why"; fi
  read -r fy ly lb lt < <(stat_of 40022 dr-x); d=$(dcount 40022)
  why="flow 40022 -> $DRIP:5353, dr-x deleted while the agent was down (EndpointSlice serving/terminating: ${term:-?}): after ready last 10 s dr-x=$ly other=$lb, no-answer $lt; conntrack DESTROY for it: $d"
  if [ "$term" = "true/true" ] && [ "$d" -eq 0 ] && [ "$ly" -ge 5 ] && [ "$lb" -eq 0 ]; then case_line udp_draining_flow_kept PASS "$why"; else case_line udp_draining_flow_kept FAIL "$why"; fi
  # r13b (coordinator 2026-12-15): named udp_overlap_externalip_falls_through again (audit2's name) but KEPT is the expectation,
  # tagged [FC07-USER-SVCPROT] (user Service-IP protection decision), not a kind-parity row: kind deletes it by design.
  # r13 (coordinator ruling on the r12 pair, R9-1 + user decision): an ExternalIP on a port equal to a NodePort whose
  # endpoints changed keeps its live flow on the same backend (no DESTROY); the r6 "falls through" expectation is superseded.
  read -r fy ly lb lt < <(stat_of 40023 ov-x); d=$(dcount 40023)
  why="flow 40023 -> 10.77.0.207:$NP (ExternalIP of rkdp-ovx, port = the NodePort number, backend ov-x unchanged): conntrack DESTROY for it: $d; after ready last 10 s ov-x=$ly other=$lb, no-answer $lt"
  if [ "$p4" != ov-x ]; then case_line udp_overlap_externalip_falls_through FAIL "setup: one-shot probe to the ExternalIP before the downtime answered '${p4:-nothing}' (want ov-x; $why)"
  elif [ "$d" -eq 0 ] && [ "$ly" -ge 5 ] && [ "$lb" -eq 0 ]; then case_line udp_overlap_externalip_falls_through PASS "$why"
  else case_line udp_overlap_externalip_falls_through FAIL "$why (want kept: no DESTROY, same backend)"; fi
}
ct_case || true
k delete pod -n rkdp dr-x --grace-period=0 --force >/dev/null 2>&1 || true
agent_ready || { helper stop agent >/dev/null 2>&1; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the conntrack case"; }

log "[4h] degraded boot (corrupt persisted RBAC) retires the kept table; terminal stop of a degraded server (R3-4)"
SDATA=/var/lib/rk-two-node/rk2n-$RID-server/server-data; SLOG=/var/lib/rk-two-node/rk2n-$RID-server/server.log
BADKEY=/registry/clusterroles/rkdp-corrupt-rbac; BADHEX=ffffffff00$(printf 'corrupt-protobuf' | od -An -tx1 | tr -d ' \n')
plant() { on rkA "sudo -n $P/rk_offline_put $SDATA $BADKEY $BADHEX" 2>&1 | tail -1; }
unplant() { on rkA "sudo -n $P/rustkube-server-single store delete-key --data-dir $SDATA $BADKEY" >>"$O/dp.log" 2>&1; }
degraded_start() { # start-args... -> prints "yes|no <log evidence>" after waiting for the DEGRADED banner
  local off; off=$(on rkA "sudo -n stat -c %s $SLOG")
  helper start server "$@" >>"$O/dp.log" || true
  local seen=no; for _ in $(seq 1 120); do on rkA "sudo -n tail -c +$((off + 1)) $SLOG | grep -q DEGRADED" && { seen=yes; break; }; sleep 1; done
  sleep 10
  echo "$seen $(on rkA "sudo -n tail -c +$((off + 1)) $SLOG | grep -E 'DEGRADED|Service proxy table|proxy table|error:' | tail -4" | tr '\n' ' ' | cut -c1-400)"; }
degraded_cases() {
  local before put ds after t_start t_stop
  helper stop server >>"$O/dp.log"; before=$(handle rkA)
  put=$(plant)
  ds=$(degraded_start "${DROP[@]}"); after=$(handle rkA)
  local why="kept after the default stop: ${before:-none}; planted: $put; DEGRADED boot: ${ds%% *}; table after the degraded start: ${after:-none}; log: ${ds#* }"
  if [ -n "$before" ] && [ "${ds%% *}" = yes ] && [ -z "$after" ]; then case_line degraded_boot_retires PASS "$why"; else case_line degraded_boot_retires FAIL "$why"; fi
  # terminal stop: back to a healthy server with a kept table, then a degraded boot WITH --stop-runtime-on-exit and a stop
  helper stop server >>"$O/dp.log"; unplant
  helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "server not ready after the delete-key repair"
  sleep 10; helper stop server >>"$O/dp.log"; before=$(handle rkA); put=$(plant)
  ds=$(degraded_start); t_start=$(handle rkA)
  local off; off=$(on rkA "sudo -n stat -c %s $SLOG"); helper stop server >>"$O/dp.log"; t_stop=$(handle rkA)
  local slog; slog=$(on rkA "sudo -n tail -c +$((off + 1)) $SLOG | grep -iE 'proxy table|retire|error:' | tail -3" | tr '\n' ' ' | cut -c1-300)
  why="kept before: ${before:-none}; planted: $put; DEGRADED boot (--stop-runtime-on-exit): ${ds%% *}; table after that start: ${t_start:-none}; after the terminal stop: ${t_stop:-none}; stop log: ${slog:-none}"
  if [ -n "$before" ] && [ "${ds%% *}" = yes ] && [ -z "$t_stop" ]; then case_line terminal_stop_retires PASS "$why"; else case_line terminal_stop_retires FAIL "$why"; fi
  unplant
}
degraded_cases || true
helper stop server >/dev/null 2>&1 || true; unplant || true
helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "server not ready after the degraded cases"
for _ in $(seq 1 150); do n=$(date +%s); read -r oa fa < <(counts a $((n-10)) "$n"); [ "$oa" -ge 20 ] && [ "$fa" -eq 0 ] && break; sleep 2; done

log "[4i] r5: UDP conntrack reconciled like upstream CleanStaleEntries, on the real kernel (RC16FC-07-R4-1..5)"
on rkB "command -v conntrack >/dev/null || sudo -n apt-get install -y -q conntrack >/dev/null" || true
BIP=$WKIP
ctlog_start() { on "${FN:-rkB}" "sudo -n rm -f /var/tmp/rkdp-ct-$1.log; sudo -n setsid stdbuf -oL conntrack -E -e DESTROY -o timestamp ${2:-} >/var/tmp/rkdp-ct-$1.log 2>&1 </dev/null & echo \$! | sudo -n tee /var/tmp/rkdp-ct-$1.pid >/dev/null"; }
ctlog_stop() { on "${FN:-rkB}" "sudo -n kill \$(cat /var/tmp/rkdp-ct-$1.pid) 2>/dev/null; sleep 1; cat /var/tmp/rkdp-ct-$1.log" >"$O/conntrack-$1.log" 2>&1 || true; }
flow_start() { on "${FN:-rkB}" "sudo -n rm -f /var/tmp/rkdp-f$1.log; sudo -n setsid python3 $T/udp_flow.py $2 $1 loop ${3:-5353} ${4:-} >/var/tmp/rkdp-f$1.log 2>&1 </dev/null & echo \$! | sudo -n tee /var/tmp/rkdp-f$1.pid >/dev/null"; }
flow_stop() { on "${FN:-rkB}" "sudo -n kill \$(cat /var/tmp/rkdp-f$1.pid) 2>/dev/null; cat /var/tmp/rkdp-f$1.log" >"$O/udp-flow-$1.log" 2>&1 || true; }
destroys() { # log sport [from to] -> DESTROY lines for that source port inside [from, to] (conntrack -o timestamp: [epoch.usec])
  awk -v sp="sport=$2 " -v a="${3:-0}" -v b="${4:-9999999999}" 'index($0, sp) {t=$1; gsub(/[][]/, "", t); if (t + 0 >= a && t + 0 <= b) n++} END {print n + 0}' "$O/conntrack-$1.log"; }
answers() { # sport want from to -> "want other noanswer"
  awk -v w="$2" -v a="$3" -v b="$4" '$1>=a && $1<=b {if ($2==w) x++; else if ($2=="T") t++; else o++} END {print x + 0, o + 0, t + 0}' "$O/udp-flow-$1.log"; }
translated() { # sport -> conntrack entries of that UDP source port whose reply source differs from the original destination
  on "${FN:-rkB}" "sudo -n conntrack -L -p udp --orig-port-src $1 2>/dev/null" | awk '{n=0; for (i=1;i<=NF;i++) if ($i ~ /^dst=/ && !d) d=substr($i,5); else if ($i ~ /^src=/) {n++; if (n==2) r=substr($i,5)}; if (d && r && d!=r) c++; d=""; r=""} END {print c + 0}'; }
podip() { k get pod "$1" -n rkdp -o 'jsonpath={.status.podIP}' 2>/dev/null; }
ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: rkdp-dn, namespace: rkdp}
spec: {selector: {app: rkdp-dn}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-wd, namespace: rkdp}
spec: {selector: {app: rkdp-wd}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}
---
apiVersion: v1
kind: Pod
metadata: {name: dn-x, namespace: rkdp, labels: {app: rkdp-dn}}
spec:
  nodeName: $CP
  terminationGracePeriodSeconds: 400
  containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "dn-x"], volumeMounts: [{name: r, mountPath: /r}], readinessProbe: {exec: {command: ["test", "-f", "/r/ready"]}, periodSeconds: 1, failureThreshold: 1}, lifecycle: {preStop: {exec: {command: ["sleep", "300"]}}}}]
  volumes: [{name: r, hostPath: {path: /var/tmp/rkdp-dn-ready, type: DirectoryOrCreate}}]
---
apiVersion: v1
kind: Pod
metadata: {name: wd-x, namespace: rkdp, labels: {app: rkdp-wd}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "wd-x"]}]}
EOF
on rkA "sudo -n mkdir -p /var/tmp/rkdp-dn-ready && sudo -n touch /var/tmp/rkdp-dn-ready/ready" || true
for _ in $(seq 1 90); do [ "$(eps rkdp-dn)" = dn-x ] && [ "$(eps rkdp-wd)" = wd-x ] && break; sleep 2; done
DNIP=$(k get svc rkdp-dn -n rkdp -o 'jsonpath={.spec.clusterIP}'); WDIP=$(k get svc rkdp-wd -n rkdp -o 'jsonpath={.spec.clusterIP}')
dn_cond() { k get endpointslices -n rkdp -l kubernetes.io/service-name=rkdp-dn -o 'jsonpath={.items[*].endpoints[*].conditions.serving}/{.items[*].endpoints[*].conditions.terminating}' 2>/dev/null; }

draining_nonserving_case() { # R4-1: a draining (serving) endpoint keeps its flow; once it stops serving, without any restart, the flow goes
  local p tdel tns tend c=""
  p=$(on rkB "python3 $T/udp_flow.py $DNIP 40050 once" 2>&1 | tail -1)
  [ "$p" = dn-x ] || { echo "CASE udp_draining_nonserving_evicted_info INFO BLOCKED-BY-F-334 (would-be FAIL): setup: probe to $DNIP answered '$p'" | tee -a "$O/cases.txt"; return; }
  ctlog_start dn "-p udp"; flow_start 40050 "$DNIP"; sleep 6
  k delete pod -n rkdp dn-x --wait=false >/dev/null
  # Deleted with a 400 s grace (preStop sleeps 300 s): terminating=true and still serving while its readiness passes. The
  # readiness file lives on the node (hostPath): 15 s into the drain the harness removes it there, so the readiness probe
  # (which upstream keeps running during termination) fails and the endpoint goes serving=false, terminating=true.
  for _ in $(seq 1 40); do c=$(dn_cond); [ "$c" = "true/true" ] && break; sleep 1; done; tdel=$(date +%s)
  sleep 15; on rkA "sudo -n rm -f /var/tmp/rkdp-dn-ready/ready" || true; local tunready; tunready=$(date +%s)
  for _ in $(seq 1 75); do c=$(dn_cond); [ "${c%%/*}" = false ] && break; sleep 1; done; tns=$(date +%s)
  local rdy; rdy=$(k get pod dn-x -n rkdp -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  [ "${c%%/*}" = false ] || log "NOTE udp_draining_nonserving_evicted: readiness file removed at +$((tunready - tdel)) s but the endpoint stayed serving for 75 s (pod Ready=$rdy): the kubelet did not re-probe the terminating pod (upstream keeps readiness probes running during termination)"
  sleep 20; tend=$(date +%s)
  ctlog_stop dn; flow_stop 40050
  local db da x o t; db=$(destroys dn 40050 "$tdel" "$tns"); da=$(destroys dn 40050 "$tns" "$tend"); read -r x o t < <(answers 40050 dn-x $((tdel + 1)) "$tns")
  local why="flow 40050 -> $DNIP:5353: draining (serving/terminating true/true) $((tns - tdel)) s (node-side readiness file removed at +$((tunready - tdel)) s, pod Ready=$rdy): DESTROY $db, answers dn-x=$x other=$o none=$t; then non-serving (conditions now $c): DESTROY within $((tend - tns)) s: $da"
  if [ "$db" -eq 0 ] && [ "$x" -ge 10 ] && [ "$t" -eq 0 ] && [ "${c%%/*}" = false ] && [ "$da" -ge 1 ]; then echo "CASE udp_draining_nonserving_evicted_info INFO BLOCKED-BY-F-334 (would-be PASS): $why" | tee -a "$O/cases.txt"
  else echo "CASE udp_draining_nonserving_evicted_info INFO BLOCKED-BY-F-334 (would-be FAIL): $why" | tee -a "$O/cases.txt"; fi
  k delete pod -n rkdp dn-x --grace-period=0 --force >/dev/null 2>&1 || true
}
draining_nonserving_case || true

withdrawn_case() { # R4: an endpoint address withdrawn (no restart) loses its flow; restored, the flow answers from it again
  local p twd trl trs tend
  p=$(on rkB "python3 $T/udp_flow.py $WDIP 40060 once" 2>&1 | tail -1)
  [ "$p" = wd-x ] || { case_line udp_withdrawn_restored FAIL "setup: probe to $WDIP answered '$p'"; return; }
  ctlog_start wd "-p udp"; flow_start 40060 "$WDIP"; sleep 6
  local tlo tr1 tr3; tlo=$(date +%s.%N); k label pod -n rkdp wd-x app=rkdp-wd-off --overwrite >/dev/null
  sleep 1; tr1=$(translated 40060)
  for _ in $(seq 1 30); do [ -z "$(eps rkdp-wd)" ] && break; sleep 1; done; twd=$(date +%s.%N); sleep 2; tr3=$(translated 40060); sleep 13
  trl=$(date +%s.%N)   # the label-on time: the withdrawn window is [label-off + 1 s, label-on)
  k label pod -n rkdp wd-x app=rkdp-wd --overwrite >/dev/null
  for _ in $(seq 1 30); do [ "$(eps rkdp-wd)" = wd-x ] && break; sleep 1; done; trs=$(date +%s); sleep 20; tend=$(date +%s)
  ctlog_stop wd; flow_stop 40060
  local dw x o t lx lo lt w0 w1; w0=$(python3 -I -c "print(f'{$tlo + 1:.3f}')"); w1=$(python3 -I -c "print(f'{$trl - 0.001:.3f}')")
  dw=$(destroys wd 40060 "$tlo" "$trl"); read -r x o t < <(answers 40060 wd-x "$w0" "$w1"); read -r lx lo lt < <(answers 40060 wd-x $((tend - 10)) "$tend")
  awk -v a="$w0" -v b="$w1" '$1>=a && $1<=b && $2=="wd-x"' "$O/udp-flow-40060.log" >"$O/withdrawn-window-answers.txt" 2>/dev/null || true
  local dte; dte=$(python3 -I -c "print(round($twd - $tlo, 1))")
  local why="flow 40060 -> $WDIP:5353: label-off -> endpoints empty $dte s; translated entries 1 s / ~3 s after the label-off: $tr1 / $tr3; answers wd-x in [label-off + 1 s, label-on) $x (other $o; withdrawn-window-answers.txt); restored ($((trs - ${trl%.*})) s to the endpoint): last 10 s wd-x=$lx other=$lo none=$lt"
  if [ "$x" -eq 0 ] && [ "$o" -eq 0 ] && [ "$lx" -ge 5 ] && [ "$lo" -eq 0 ]; then case_line udp_withdrawn_restored PASS "$why"; else case_line udp_withdrawn_restored FAIL "$why"; fi
  echo "CASE udp_withdrawn_destroy_info INFO DESTROY for flow 40060 in [label-off, label-on): $dw with nf_conntrack_events=1 set before the flow started (r5 saw 0 without it; reported only)" | tee -a "$O/cases.txt"
}
withdrawn_case || true

E2=10.77.0.203
dup_owner_case() { # R4-2: two Services claim one external IP:port: the dataplane owner's flow survives a reconcile, the other's entry goes
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: dupa, namespace: rkdp, labels: {app: rkdp-dupa}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "dupa"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: dupb, namespace: rkdp, labels: {app: rkdp-dupb}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "dupb"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-dupa, namespace: rkdp}
spec: {selector: {app: rkdp-dupa}, externalIPs: [$E2], ports: [{name: u, protocol: UDP, port: 5400, targetPort: 5353}]}
EOF
  sleep 3
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: rkdp-dupb, namespace: rkdp}
spec: {selector: {app: rkdp-dupb}, externalIPs: [$E2], ports: [{name: u, protocol: UDP, port: 5400, targetPort: 5353}]}
EOF
  for _ in $(seq 1 60); do [ "$(eps rkdp-dupa)" = dupa ] && [ "$(eps rkdp-dupb)" = dupb ] && break; sleep 2; done
  local own other oip p tstart tend
  sleep 5; own=$(on rkB "python3 $T/udp_flow.py $E2 40065 once 5400" 2>&1 | tail -1)
  case "$own" in dupa) other=dupb ;; dupb) other=dupa ;; *) case_line udp_dup_vip_owner FAIL "setup: $E2:5400 answered '$own' (want dupa or dupb)"; return ;; esac
  # r9 (coordinator 2026-12-14): no kind comparison (upstream's winner between two Services on one VIP depends on map
  # order). Counted instead: after each of two agent restarts the surviving set of injected entries is exactly ONE of
  # upstream's two possible outcomes (only dupa's entry, or only dupb's), it is the dataplane owner's, the owner's live
  # flow keeps answering, and the outcome is the same in both legs (RustKube's first-claimant rule).
  local aip bip; aip=$(podip dupa); bip=$(podip dupb)
  ctlog_start dup "-p udp"; flow_start 40066 "$E2" 5400; sleep 5
  inj() { on rkB "sudo -n conntrack -I -p udp -s $BIP -d $E2 --sport $1 --dport 5400 -r $2 -q $BIP --reply-port-src 5353 --reply-port-dst $1 -t 600" >>"$O/dp.log" 2>&1 || true; }
  present() { on rkB "sudo -n conntrack -L -p udp --orig-port-src $1 2>/dev/null | grep -c . || true"; }
  local legs="" whys="" n pa pb ia ib sa sb surv x o t tend d66 tstart
  for n in 1 2; do
    pa=$((40065 + 2 * n)); pb=$((pa + 1)); inj "$pa" "$aip"; inj "$pb" "$bip"
    ia=$(present "$pa"); ib=$(present "$pb")
    helper stop agent >>"$O/dp.log"; sleep 3; tstart=$(date +%s); helper start agent >>"$O/dp.log"; agent_ready; sleep 20; tend=$(date +%s)
    sa=$(present "$pa"); sb=$(present "$pb")
    surv=; [ "${sa:-0}" -ge 1 ] && surv=${surv}dupa; [ "${sb:-0}" -ge 1 ] && surv=${surv}${surv:+,}dupb
    # r13c: the local flow log is written only by flow_stop, so snapshot the live log first (r13b read a missing file)
    on "${FN:-rkB}" "cat /var/tmp/rkdp-f40066.log" >"$O/udp-flow-40066.log" 2>/dev/null || true
    read -r x o t < <(answers 40066 "$own" $((tend - 10)) "$tend")
    legs="$legs ${surv:-none}"
    whys="$whys | leg $n: injected dupa:$pa ($ia) dupb:$pb ($ib) -> surviving [${surv:-none}]; owner flow last 10 s $own=$x other=$o none=$t"
    [ "$x" -ge 5 ] && [ "$o" -eq 0 ] || legs="$legs flowbad"
    [ "${ia:-0}" -ge 1 ] && [ "${ib:-0}" -ge 1 ] || legs="$legs injectbad"
  done
  ctlog_stop dup; flow_stop 40066
  d66=$(destroys dup 40066 0 "$(date +%s)")
  local why="$E2:5400 claimed by rkdp-dupa then rkdp-dupb: dataplane owner answers '$own'; owner flow 40066 DESTROY $d66;$whys"
  if [ "$legs" = " $own $own" ] && [ "$d66" -eq 0 ]; then case_line udp_dup_vip_owner PASS "$why"
  else case_line udp_dup_vip_owner FAIL "$why (want both legs exactly [$own], owner flow kept)"; fi
  k delete svc -n rkdp rkdp-dupa rkdp-dupb --wait=false >/dev/null 2>&1 || true
}
dup_owner_case || true

NP2=31544
reject_collision_case() { # R4-2: a reject-only external IP on a node address colliding with another Service's NodePort: a flow the
  # NodePort translated to A, after the NodePort moved A -> B, is deleted (upstream fall-through to the NodePort check)
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: np2-a, namespace: rkdp, labels: {app: rkdp-np2}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "np2-a"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: np2-b, namespace: rkdp, labels: {app: rkdp-np2-standby}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "np2-b"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-np2, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-np2}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP2}]}
EOF
  for _ in $(seq 1 60); do [ "$(eps rkdp-np2)" = np2-a ] && [ "$(k get pod np2-b -n rkdp -o 'jsonpath={.status.phase}')" = Running ] && break; sleep 2; done
  local p aip tmv tend
  p=$(on rkB "python3 $T/udp_flow.py $WKIP 40070 once $NP2" 2>&1 | tail -1)
  [ "$p" = np2-a ] || { case_line udp_reject_vip_nodeport_collision FAIL "setup: $WKIP:$NP2 answered '$p'"; return; }
  aip=$(podip np2-a)
  ctlog_start rj "-p udp"; flow_start 40071 "$WKIP" $NP2; sleep 6
  # selectorless Service: external IP = the worker's address, port = the NodePort, only a serving-but-not-ready A (reject-only)
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: rkdp-rj, namespace: rkdp}
spec: {externalIPs: [$WKIP], ports: [{name: u, protocol: UDP, port: $NP2, targetPort: 5353}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: rkdp-rj-1, namespace: rkdp, labels: {kubernetes.io/service-name: rkdp-rj}}
addressType: IPv4
ports: [{name: u, protocol: UDP, port: 5353}]
endpoints: [{addresses: ["$aip"], conditions: {ready: false, serving: true, terminating: false}}]
EOF
  sleep 5
  k label pod -n rkdp np2-a app=rkdp-np2-retired --overwrite >/dev/null; k label pod -n rkdp np2-b app=rkdp-np2 --overwrite >/dev/null
  for _ in $(seq 1 30); do [ "$(eps rkdp-np2)" = np2-b ] && break; sleep 1; done; tmv=$(date +%s); sleep 20; tend=$(date +%s)
  ctlog_stop rj; flow_stop 40071
  local d x o t; d=$(destroys rj 40071 $((tmv - 2)) "$tend"); read -r x o t < <(answers 40071 np2-a $((tend - 10)) "$tend")
  local why="flow 40071 -> $WKIP:$NP2 translated by NodePort to np2-a ($aip); reject-only rkdp-rj on $WKIP:$NP2 (A not ready, serving); NodePort moved to np2-b: DESTROY within $((tend - tmv)) s: $d; last 10 s np2-a=$x other=$o none=$t"
  if [ "$d" -ge 1 ] && [ "$x" -eq 0 ]; then case_line udp_reject_vip_nodeport_collision PASS "$why"; else case_line udp_reject_vip_nodeport_collision FAIL "$why"; fi
  k delete svc -n rkdp rkdp-rj --wait=false >/dev/null 2>&1 || true; k delete endpointslice -n rkdp rkdp-rj-1 >/dev/null 2>&1 || true
}
reject_collision_case || true

# r10 (coordinator 2026-12-14, audit2 on r9 877e568a5): R9-1 / R9-2 live-session cases, judged against the live-VIP
# requirement (not kind: upstream's port-only rule deletes both). One agent restart (an otherwise unchanged restart runs
# the first full cleanup); guards: a stale NodePort entry per port (reply from no endpoint) must still be deleted.
NP3=31553; NP4=31554; E3=10.77.0.209; R9X_FAKE=10.244.1.250
r9x_present() { on "${FN:-rkB}" "sudo -n conntrack -L -p udp --orig-port-src $1 2>/dev/null | grep -c . || true"; }
r9x_cases() {
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: r91-a, namespace: rkdp, labels: {app: rkdp-r91a}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "r91-a"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: r91-b, namespace: rkdp, labels: {app: rkdp-r91b}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "r91-b"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: r92-b, namespace: rkdp, labels: {app: rkdp-r92b}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "r92-b"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r91np, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-r91a}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP3}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r91x, namespace: rkdp}
spec: {selector: {app: rkdp-r91b}, externalIPs: [$E3], ports: [{name: u, protocol: UDP, port: $NP3, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r92np, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-r92b}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP4}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r92rj, namespace: rkdp}
spec: {externalIPs: [$WKIP], ports: [{name: u, protocol: UDP, port: $NP4, targetPort: 5353}]}
EOF
  for _ in $(seq 1 60); do [ "$(eps rkdp-r91np)" = r91-a ] && [ "$(eps rkdp-r91x)" = r91-b ] && [ "$(eps rkdp-r92np)" = r92-b ] && break; sleep 2; done
  sleep 5
  local p1 p2 p3; p1=$(on rkB "python3 $T/udp_flow.py $E3 40100 once $NP3" 2>&1 | tail -1); p2=$(on rkB "python3 $T/udp_flow.py $WKIP 40101 once $NP3" 2>&1 | tail -1)
  p3=$(on rkB "python3 $T/udp_flow.py $WKIP 40102 once $NP4" 2>&1 | tail -1)
  local ok1=yes ok2=yes; [ "$p1" = r91-b ] && [ "$p2" = r91-a ] || ok1=no; [ "$p3" = r92-b ] || ok2=no
  [ "$ok1" = yes ] || case_line r9x_extip_port_eq_other_nodeport_live_kept_info INFO "NOT_COVERED: setup answers $E3:$NP3 '$p1' (want r91-b), $WKIP:$NP3 '$p2' (want r91-a)"
  [ "$ok2" = yes ] || case_line r9x_reject_only_local_vip_serving_nodeport_live_kept_info INFO "NOT_COVERED: setup answer $WKIP:$NP4 '$p3' (want r92-b through the NodePort beside the reject-only rkdp-r92rj)"
  if [ "$ok1" = yes ] || [ "$ok2" = yes ]; then
    ctlog_start r9x "-p udp"; flow_start 40103 "$E3" $NP3; flow_start 40104 "$WKIP" $NP4; sleep 6
    local sp; for sp in 40105:$NP3 40106:$NP4; do
      on rkB "sudo -n conntrack -I -p udp -s $BIP -d $WKIP --sport ${sp%%:*} --dport ${sp#*:} -r $R9X_FAKE -q $BIP --reply-port-src 5353 --reply-port-dst ${sp%%:*} -t 600" >>"$O/dp.log" 2>&1 || true; done
    local i5 i6 l3 l4 tstart tend; i5=$(r9x_present 40105); i6=$(r9x_present 40106); l3=$(r9x_present 40103); l4=$(r9x_present 40104)
    helper stop agent >>"$O/dp.log"; sleep 3; tstart=$(date +%s); helper start agent >>"$O/dp.log"; agent_ready; sleep 20; tend=$(date +%s)
    ctlog_stop r9x; flow_stop 40103; flow_stop 40104
    local s5 s6 d3 d4 x3 o3 t3 x4 o4 t4; s5=$(r9x_present 40105); s6=$(r9x_present 40106)
    d3=$(destroys r9x 40103 $((tstart - 5)) "$tend"); d4=$(destroys r9x 40104 $((tstart - 5)) "$tend")
    read -r x3 o3 t3 < <(answers 40103 r91-b $((tend - 10)) "$tend"); read -r x4 o4 t4 < <(answers 40104 r92-b $((tend - 10)) "$tend")
    if [ "$ok1" = yes ]; then
      local w1="live flow 40103 -> ExternalIP $E3:$NP3 (rkdp-r91x, backend r91-b; entries before $l3) while rkdp-r91np's NodePort $NP3 serves r91-a; agent restart: DESTROY for 40103: $d3; last 10 s r91-b=$x3 other=$o3 none=$t3; guard: stale NodePort entry 40105 ($WKIP:$NP3 reply $R9X_FAKE) $i5 -> $s5"
      if [ "$d3" -eq 0 ] && [ "$x3" -ge 5 ] && [ "$o3" -eq 0 ] && [ "${i5:-0}" -ge 1 ] && [ "${s5:-1}" -eq 0 ]; then case_line r9x_extip_port_eq_other_nodeport_live_kept PASS "$w1"
      else case_line r9x_extip_port_eq_other_nodeport_live_kept FAIL "$w1 (want no DESTROY for the live ExternalIP flow, the guard entry deleted)"; fi
    fi
    if [ "$ok2" = yes ]; then
      local w2="live flow 40104 -> $WKIP:$NP4 served by rkdp-r92np's NodePort (r92-b; entries before $l4) beside the reject-only ExternalIP rkdp-r92rj ($WKIP:$NP4, no slice); agent restart: DESTROY for 40104: $d4; last 10 s r92-b=$x4 other=$o4 none=$t4; guard: stale NodePort entry 40106 ($WKIP:$NP4 reply $R9X_FAKE) $i6 -> $s6"
      # r12 ruling (coordinator): R9-2 is upstream parity (cleanup.go deletes this flow); reported only, never counted
      local k2=deleted; [ "$d4" -eq 0 ] && [ "$x4" -ge 5 ] && [ "$o4" -eq 0 ] && k2=kept
      case_line r9x_reject_only_local_vip_serving_nodeport_live_info INFO "[parity] R9-2 not counted (upstream deletes): flow $k2; $w2"
    fi
  fi
  k delete svc -n rkdp rkdp-r91np rkdp-r91x rkdp-r92np rkdp-r92rj --wait=false >/dev/null 2>&1 || true
  k delete pod -n rkdp r91-a r91-b r92-b --wait=false >/dev/null 2>&1 || true
}
r9x_cases || true

# r11 (coordinator 2026-12-14, audit2 on r10 8aec24fd3): a live UDP flow to a nonlocal ExternalIP whose last endpoint is withdrawn
# must be cleared (upstream deletes the stale service-IP entries) even though another Service's NodePort on the same port number
# still serves that same pod. Guard: the NodePort still answers from the pod afterwards.
NP5=31555; E4=10.77.0.211
r11_withdrawn_extip_case() {
  ka <<EOF2
apiVersion: v1
kind: Pod
metadata: {name: r11-a, namespace: rkdp, labels: {r11x: "on", r11y: "on"}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "r11-a"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r11x, namespace: rkdp}
spec: {selector: {r11x: "on"}, externalIPs: [$E4], ports: [{name: u, protocol: UDP, port: $NP5, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r11np, namespace: rkdp}
spec: {type: NodePort, selector: {r11y: "on"}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP5}]}
EOF2
  for _ in $(seq 1 60); do [ "$(eps rkdp-r11x)" = r11-a ] && [ "$(eps rkdp-r11np)" = r11-a ] && break; sleep 2; done
  sleep 5
  local p1 p2; p1=$(on rkB "python3 $T/udp_flow.py $E4 40110 once $NP5" 2>&1 | tail -1); p2=$(on rkB "python3 $T/udp_flow.py $WKIP 40111 once $NP5" 2>&1 | tail -1)
  if [ "$p1" != r11-a ] || [ "$p2" != r11-a ]; then
    case_line r11_nonlocal_extip_last_endpoint_withdrawn_cleared_info INFO "NOT_COVERED: setup answers $E4:$NP5 '$p1', $WKIP:$NP5 '$p2' (want r11-a for both)"
  else
    local tw tend l0; ctlog_start r11 "-p udp"; flow_start 40112 "$E4" $NP5; sleep 6; l0=$(r9x_present 40112)
    k label pod -n rkdp r11-a r11x- >/dev/null
    for _ in $(seq 1 30); do [ -z "$(eps rkdp-r11x)" ] && break; sleep 1; done; tw=$(date +%s); sleep 20; tend=$(date +%s)
    local g; g=$(on rkB "python3 $T/udp_flow.py $WKIP 40113 once $NP5" 2>&1 | tail -1)
    ctlog_stop r11; flow_stop 40112
    local d x o t; d=$(destroys r11 40112 $((tw - 2)) "$tend"); read -r x o t < <(answers 40112 r11-a $((tend - 10)) "$tend")
    local why="live flow 40112 -> nonlocal ExternalIP $E4:$NP5 (rkdp-r11x -> r11-a; entries before $l0); r11-a withdrawn from rkdp-r11x while rkdp-r11np's NodePort $NP5 still selects it: DESTROY within $((tend - tw)) s: $d; last 10 s r11-a=$x other=$o none=$t; guard $WKIP:$NP5 after: '$g' (want r11-a)"
    if [ "$d" -ge 1 ] && [ "$x" -eq 0 ] && [ "$g" = r11-a ]; then case_line r11_nonlocal_extip_last_endpoint_withdrawn_cleared PASS "$why"
    else case_line r11_nonlocal_extip_last_endpoint_withdrawn_cleared FAIL "$why (want the flow DESTROYed and unanswered, like upstream; the NodePort still serving)"; fi
  fi
  k delete svc -n rkdp rkdp-r11x rkdp-r11np --wait=false >/dev/null 2>&1 || true; k delete pod -n rkdp r11-a --wait=false >/dev/null 2>&1 || true
}
r11_withdrawn_extip_case || true
# R10-1 local control (audit2: "with X local the same entry must survive"): ExternalIP = the worker's own address, port = another
# Service's NodePort, both serving one pod; the pod withdrawn from the ExternalIP Service: the live flow (= the NodePort flow) is kept
NP7=31557
r11_local_extip_case() {
  ka <<EOF2
apiVersion: v1
kind: Pod
metadata: {name: r11-l, namespace: rkdp, labels: {r11lx: "on", r11ly: "on"}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "r11-l"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r11lx, namespace: rkdp}
spec: {selector: {r11lx: "on"}, externalIPs: [$WKIP], ports: [{name: u, protocol: UDP, port: $NP7, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: rkdp-r11lnp, namespace: rkdp}
spec: {type: NodePort, selector: {r11ly: "on"}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $NP7}]}
EOF2
  for _ in $(seq 1 60); do [ "$(eps rkdp-r11lx)" = r11-l ] && [ "$(eps rkdp-r11lnp)" = r11-l ] && break; sleep 2; done
  sleep 5
  local p1; p1=$(on rkB "python3 $T/udp_flow.py $WKIP 40114 once $NP7" 2>&1 | tail -1)
  if [ "$p1" != r11-l ]; then case_line r11_local_extip_withdrawn_nodeport_flow_kept_info INFO "NOT_COVERED: setup answer $WKIP:$NP7 '$p1' (want r11-l)"
  else
    local tw tend; ctlog_start r11l "-p udp"; flow_start 40115 "$WKIP" $NP7; sleep 6
    k label pod -n rkdp r11-l r11lx- >/dev/null
    for _ in $(seq 1 30); do [ -z "$(eps rkdp-r11lx)" ] && break; sleep 1; done; tw=$(date +%s); sleep 20; tend=$(date +%s)
    ctlog_stop r11l; flow_stop 40115
    local d x o t; d=$(destroys r11l 40115 $((tw - 2)) "$tend"); read -r x o t < <(answers 40115 r11-l $((tend - 10)) "$tend")
    local why="live flow 40115 -> local ExternalIP $WKIP:$NP7 (= rkdp-r11lnp's NodePort, both -> r11-l); r11-l withdrawn from rkdp-r11lx: DESTROY within $((tend - tw)) s: $d; last 10 s r11-l=$x other=$o none=$t"
    # r12 ruling: kind (upstream cleanup.go) is the expectation; the counted local case is r9_r10_local_shared_np_extip_withdrawn_live
    case_line r11_local_extip_withdrawn_nodeport_flow_info INFO "live-flow view (expected = kind, see r9_r10_local_shared_np_extip_withdrawn_live): $why"
  fi
  k delete svc -n rkdp rkdp-r11lx rkdp-r11lnp --wait=false >/dev/null 2>&1 || true; k delete pod -n rkdp r11-l --wait=false >/dev/null 2>&1 || true
}
r11_local_extip_case || true

# r12 (coordinator 2026-12-14, FC-07 r12 READY cff59b47f): counted R11-1 + R9-1 legs.
# [RC16FC-07-R11-1] publishNotReadyAddresses reuse: a selectorless Service (publishNotReadyAddresses: true, TCP + UDP)
#   with two slices for ONE address: a draining copy (ready, serving, terminating) and its replacement (ready, not serving,
#   not terminating), in both slice orders (name order = creation order: draining first / replacement first). Upstream
#   (endpointslicecache.go duplicate resolution, topology.go IsReady) keeps the replacement and routes it: the ClusterIP
#   answers from the pod over TCP and UDP. Probed from the joined agent rkB.
# [RC16FC-07-R9-1] an ExternalIP and a LoadBalancer ingress (foreign class, status set by hand) that translate a live UDP
#   session on port P keep it across a proxy restart while another Service's NodePort P serves a different backend on the
#   same node; guard: a stale NodePort entry on <node IP>:P (reply from no endpoint) is still deleted. Legs: the joined
#   agent rkB (agent restart) and the server node rkA (single-node proxy, server restart).
R111_POD=r111
r12_r111_cases() {
  local ok=yes cip dip du dt why sv first
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $R111_POD, namespace: rkdp, labels: {app: rkdp-r111}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["sh", "-c", "udpsvd 0 5353 echo r111 & exec tcpsvd 0 5353 echo r111"]}]}
EOF
  for _ in $(seq 1 60); do [ "$(k get pod $R111_POD -n rkdp -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ] && [ -n "$(podip $R111_POD)" ] && break; sleep 2; done
  dip=$(podip $R111_POD); sleep 3
  du=$(on rkB "python3 $T/udp_flow.py $dip 40300 once 5353" 2>&1 | tail -1); dt=$(on rkB "python3 $T/tcp_once.py $dip 5353" 2>&1 | tail -1)
  if [ "$du" != r111 ] || [ "$dt" != r111 ]; then
    for sv in dr_first rep_first; do for pr in udp tcp; do
      case_line "r12_r11_1_pna_${sv}_${pr}_info" INFO "NOT_COVERED: pod-direct control $dip:5353 udp '$du' tcp '$dt' (want r111 for both)"; done; done
    k delete pod -n rkdp $R111_POD --wait=false >/dev/null 2>&1 || true; return
  fi
  for sv in dr_first rep_first; do
    local s=rkdp-r111-${sv//_/}
    local dr="{addresses: [\"$dip\"], nodeName: $CP, conditions: {ready: true, serving: true, terminating: true}}"
    local rp="{addresses: [\"$dip\"], nodeName: $CP, conditions: {ready: true, serving: false, terminating: false}}"
    local e1=$dr e2=$rp; [ "$sv" = rep_first ] && { e1=$rp; e2=$dr; }
    ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $s, namespace: rkdp}
spec: {publishNotReadyAddresses: true, ports: [{name: u, protocol: UDP, port: 53, targetPort: 5353}, {name: t, protocol: TCP, port: 53, targetPort: 5353}]}
EOF
    sleep 2
    ka <<EOF
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $s-1, namespace: rkdp, labels: {kubernetes.io/service-name: $s, endpointslice.kubernetes.io/managed-by: rkdp-manual}}
addressType: IPv4
ports: [{name: u, protocol: UDP, port: 5353}, {name: t, protocol: TCP, port: 5353}]
endpoints: [$e1]
EOF
    sleep 2
    ka <<EOF
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $s-2, namespace: rkdp, labels: {kubernetes.io/service-name: $s, endpointslice.kubernetes.io/managed-by: rkdp-manual}}
addressType: IPv4
ports: [{name: u, protocol: UDP, port: 5353}, {name: t, protocol: TCP, port: 5353}]
endpoints: [$e2]
EOF
    cip=$(k get svc "$s" -n rkdp -o 'jsonpath={.spec.clusterIP}')
    local nsl pr; nsl=$(k get endpointslices -n rkdp -l "kubernetes.io/service-name=$s" -o name 2>/dev/null | grep -c . || true)
    if [ "$nsl" != 2 ]; then   # r12b: r12's slices were refused (label value with '/'): never measure an unstaged case
      for pr in udp tcp; do case_line "r12_r11_1_pna_${sv}_${pr}" FAIL "setup: $nsl of 2 manual EndpointSlices of $s exist"; done
      k delete svc -n rkdp "$s" --wait=false >/dev/null 2>&1 || true; continue
    fi
    local au=T at=T i sp=40301; [ "$sv" = rep_first ] && sp=40311
    for i in $(seq 1 12); do
      sleep 2
      [ "$au" = r111 ] || au=$(on rkB "python3 $T/udp_flow.py $cip $((sp + i % 8)) once 53" 2>&1 | tail -1)
      [ "$at" = r111 ] || at=$(on rkB "python3 $T/tcp_once.py $cip 53" 2>&1 | tail -1)
      [ "$au" = r111 ] && [ "$at" = r111 ] && break
    done
    first="draining copy (ready, serving, terminating) in $s-1, replacement (ready, not serving, not terminating) in $s-2"
    [ "$sv" = rep_first ] && first="replacement (ready, not serving, not terminating) in $s-1, draining copy (ready, serving, terminating) in $s-2"
    why="publishNotReadyAddresses Service $s ClusterIP $cip:53, one address $dip: $first (created in that order); pod-direct control udp/tcp r111"
    [ "$au" = r111 ] && case_line "r12_r11_1_pna_${sv}_udp" PASS "$why; UDP $cip:53 from rkB answered '$au'" \
      || case_line "r12_r11_1_pna_${sv}_udp" FAIL "$why; UDP $cip:53 from rkB answered '$au' for 24 s (want r111: the Ready replacement routes, as upstream)"
    [ "$at" = r111 ] && case_line "r12_r11_1_pna_${sv}_tcp" PASS "$why; TCP $cip:53 from rkB answered '$at'" \
      || case_line "r12_r11_1_pna_${sv}_tcp" FAIL "$why; TCP $cip:53 from rkB answered '$at' for 24 s (want r111: the Ready replacement routes, as upstream)"
    k get endpointslices -n rkdp -l "kubernetes.io/service-name=$s" -o yaml >"$O/r12-r111-$sv-slices.yaml" 2>&1 || true
    k delete svc -n rkdp "$s" --wait=false >/dev/null 2>&1 || true; k delete endpointslice -n rkdp "$s-1" "$s-2" >/dev/null 2>&1 || true
  done
  k delete pod -n rkdp $R111_POD --wait=false >/dev/null 2>&1 || true
}
log "[4r12a] r12: publishNotReadyAddresses reuse (RC16FC-07-R11-1), TCP + UDP, both slice orders"
r12_r111_cases || true

r12_r91() { # node role node-ip nodeport extip lbip sport-base suffix
  local FN=$1 role=$2 nip=$3 np=$4 ex=$5 lb=$6 sb=$7 sfx=$8
  local a=r12a-$sfx b=r12b-$sfx nps=rkdp-r12np-$sfx xs=rkdp-r12x-$sfx ls=rkdp-r12lb-$sfx where
  where="joined agent rkB (agent restart)"; [ "$role" = server ] && where="server node rkA (single-node proxy, server restart)"
  on "$FN" "command -v conntrack >/dev/null || sudo -n apt-get install -y -q conntrack >/dev/null" || true
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $a, namespace: rkdp, labels: {app: rkdp-$a}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$a"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: $b, namespace: rkdp, labels: {app: rkdp-$b}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$b"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: $nps, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-$a}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $np}]}
---
apiVersion: v1
kind: Service
metadata: {name: $xs, namespace: rkdp}
spec: {selector: {app: rkdp-$b}, externalIPs: [$ex], ports: [{name: u, protocol: UDP, port: $np, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: $ls, namespace: rkdp}
spec: {type: LoadBalancer, loadBalancerClass: rkdp.example/none, allocateLoadBalancerNodePorts: false, selector: {app: rkdp-$b}, ports: [{name: u, protocol: UDP, port: $np, targetPort: 5353}]}
EOF
  k patch svc "$ls" -n rkdp --subresource=status --type=merge -p "{\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"$lb\"}]}}}" >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do [ "$(eps "$nps")" = "$a" ] && [ "$(eps "$xs")" = "$b" ] && [ "$(eps "$ls")" = "$b" ] && break; sleep 2; done
  sleep 5
  local pn px pl okx=yes okl=yes ing; ing=$(k get svc "$ls" -n rkdp -o 'jsonpath={.status.loadBalancer.ingress[*].ip}')
  pn=$(on "$FN" "python3 $T/udp_flow.py $nip $sb once $np" 2>&1 | tail -1)
  px=$(on "$FN" "python3 $T/udp_flow.py $ex $((sb + 1)) once $np" 2>&1 | tail -1)
  pl=$(on "$FN" "python3 $T/udp_flow.py $lb $((sb + 2)) once $np" 2>&1 | tail -1)
  [ "$pn" = "$a" ] && [ "$px" = "$b" ] || okx=no; [ "$pn" = "$a" ] && [ "$pl" = "$b" ] || okl=no
  [ "$okx" = yes ] || case_line "r12_r9_1_extip_${role}_live_kept_info" INFO "NOT_COVERED ($where): setup answers NodePort $nip:$np '$pn' (want $a), ExternalIP $ex:$np '$px' (want $b)"
  [ "$okl" = yes ] || case_line "r12_r9_1_lb_${role}_live_kept_info" INFO "NOT_COVERED ($where): setup answers NodePort $nip:$np '$pn' (want $a), LB ingress $lb:$np '$pl' (want $b; status ingress '$ing')"
  if [ "$okx" = yes ] || [ "$okl" = yes ]; then
    local fx=$((sb + 3)) fl=$((sb + 4)) gx=$((sb + 5)) gl=$((sb + 6)) R9X_FAKE=10.244.1.250
    ctlog_start "r12$sfx" "-p udp"; flow_start $fx "$ex" "$np"; flow_start $fl "$lb" "$np"; sleep 6
    local g; for g in $gx $gl; do
      on "$FN" "sudo -n conntrack -I -p udp -s $nip -d $nip --sport $g --dport $np -r $R9X_FAKE -q $nip --reply-port-src 5353 --reply-port-dst $g -t 600" >>"$O/dp.log" 2>&1 || true; done
    local igx igl lx ll tstart tend; igx=$(r9x_present $gx); igl=$(r9x_present $gl); lx=$(r9x_present $fx); ll=$(r9x_present $fl)
    helper stop "$role" >>"$O/dp.log"; sleep 3; tstart=$(date +%s)
    if [ "$role" = server ]; then helper start server "${DROP[@]}" >>"$O/dp.log"; ready_all || log "r12: server not ready after its restart"
    else helper start agent >>"$O/dp.log"; agent_ready || log "r12: agent not Ready after its start"; fi
    sleep 20; tend=$(date +%s)
    ctlog_stop "r12$sfx"; flow_stop $fx; flow_stop $fl
    local sgx sgl dx dl xx ox tx xl ol tl; sgx=$(r9x_present $gx); sgl=$(r9x_present $gl)
    dx=$(destroys "r12$sfx" $fx $((tstart - 5)) "$tend"); dl=$(destroys "r12$sfx" $fl $((tstart - 5)) "$tend")
    read -r xx ox tx < <(answers $fx "$b" $((tend - 10)) "$tend"); read -r xl ol tl < <(answers $fl "$b" $((tend - 10)) "$tend")
    if [ "$okx" = yes ]; then
      local w="$where: live flow $fx -> ExternalIP $ex:$np ($xs, backend $b; entries before $lx) while $nps's NodePort $np serves $a; restart: DESTROY for $fx: $dx; last 10 s $b=$xx other=$ox none=$tx; guard: stale NodePort entry $gx ($nip:$np reply $R9X_FAKE) $igx -> $sgx"
      if [ "$dx" -eq 0 ] && [ "$xx" -ge 5 ] && [ "$ox" -eq 0 ] && [ "${igx:-0}" -ge 1 ] && [ "${sgx:-1}" -eq 0 ]; then case_line "r12_r9_1_extip_${role}_live_kept" PASS "$w"
      else case_line "r12_r9_1_extip_${role}_live_kept" FAIL "$w (want no DESTROY for the live ExternalIP flow, the guard entry deleted)"; fi
    fi
    if [ "$okl" = yes ]; then
      local w="$where: live flow $fl -> LB ingress $lb:$np ($ls, foreign class, backend $b; entries before $ll) while $nps's NodePort $np serves $a; restart: DESTROY for $fl: $dl; last 10 s $b=$xl other=$ol none=$tl; guard: stale NodePort entry $gl ($nip:$np reply $R9X_FAKE) $igl -> $sgl"
      if [ "$dl" -eq 0 ] && [ "$xl" -ge 5 ] && [ "$ol" -eq 0 ] && [ "${igl:-0}" -ge 1 ] && [ "${sgl:-1}" -eq 0 ]; then case_line "r12_r9_1_lb_${role}_live_kept" PASS "$w"
      else case_line "r12_r9_1_lb_${role}_live_kept" FAIL "$w (want no DESTROY for the live LB flow, the guard entry deleted)"; fi
    fi
  fi
  k delete svc -n rkdp "$nps" "$xs" "$ls" --wait=false >/dev/null 2>&1 || true
  k delete pod -n rkdp "$a" "$b" --wait=false >/dev/null 2>&1 || true
}
log "[4r12b] r12: ExternalIP / LB live UDP sessions beside a same-port NodePort, joined agent + server node (RC16FC-07-R9-1)"
R12_SIP=$(k get node "$CP" -o 'jsonpath={.status.addresses[?(@.type=="InternalIP")].address}')
r12_r91 rkB agent "$WKIP" 31561 10.77.0.241 10.77.0.243 40320 ag || true
r12_r91 rkA server "$R12_SIP" 31562 10.77.0.242 10.77.0.244 40340 sv || true
r13_extip_backend_removed() { # R9-1 boundary: the ExternalIP Service's backend is removed -> the live flow is DESTROYed (upstream),
  # even though that pod is still the backend of a same-port NodePort (r13 rule: keep only a current endpoint of the Service IP)
  local c1=r13c1 c2=r13c2 xs=rkdp-r13x nps=rkdp-r13n np=31563 ex=10.77.0.245 sp=40360 p0 tsw tend d x1 x2 t2
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $c1, namespace: rkdp, labels: {app: rkdp-$c1}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$c1"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: $c2, namespace: rkdp, labels: {app: rkdp-$c2}}
spec: {nodeName: $CP, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$c2"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: $xs, namespace: rkdp}
spec: {selector: {app: rkdp-$c1}, externalIPs: [$ex], ports: [{name: u, protocol: UDP, port: $np, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: $nps, namespace: rkdp}
spec: {type: NodePort, selector: {app: rkdp-$c1}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $np}]}
EOF
  for _ in $(seq 1 60); do [ "$(eps "$xs")" = "$c1" ] && [ "$(eps "$nps")" = "$c1" ] && [ -n "$(podip $c2)" ] && break; sleep 2; done; sleep 5
  p0=$(on rkB "python3 $T/udp_flow.py $ex $((sp + 1)) once $np" 2>&1 | tail -1)
  if [ "$p0" != "$c1" ]; then case_line r13_extip_backend_removed_destroy FAIL "setup: ExternalIP $ex:$np answered '${p0:-nothing}' (want $c1)"
  else
    ctlog_start r13x "-p udp"; flow_start $sp "$ex" $np; sleep 6; tsw=$(date +%s)
    k patch svc "$xs" -n rkdp --type=merge -p "{\"spec\":{\"selector\":{\"app\":\"rkdp-$c2\"}}}" >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do [ "$(eps "$xs")" = "$c2" ] && break; sleep 1; done
    sleep 20; tend=$(date +%s); ctlog_stop r13x; flow_stop $sp
    d=$(destroys r13x $sp "$tsw" "$tend"); read -r x2 x1 t2 < <(answers $sp "$c2" $((tend - 10)) "$tend")
    local w="live flow $sp -> ExternalIP $ex:$np ($xs, backend $c1; $nps NodePort $np still serves $c1); selector switched to $c2 ($c1 no longer an ExternalIP endpoint, eps now '$(eps "$xs")'): DESTROY for $sp within 20 s: $d; last 10 s $c2=$x2 other=$x1 none=$t2"
    if [ "$d" -ge 1 ] && [ "$x2" -ge 5 ] && [ "$x1" -eq 0 ]; then case_line r13_extip_backend_removed_destroy PASS "$w"
    else case_line r13_extip_backend_removed_destroy FAIL "$w (want the flow DESTROYed, as upstream, and answers from $c2)"; fi
  fi
  k delete svc -n rkdp "$xs" "$nps" --wait=false >/dev/null 2>&1 || true; k delete pod -n rkdp "$c1" "$c2" --wait=false >/dev/null 2>&1 || true
}
log "[4r13] r13: ExternalIP backend removed under a live UDP flow (R9-1 boundary: DESTROY)"
r13_extip_backend_removed || true
# r13b (coordinator 2026-12-15, audit2 R13-1): the protected UDP backends of a Service IP come from that address's own
# dispatch (ClusterIP: internal endpoints; ExternalIP / LB VIP: external endpoints, + cluster endpoints under
# externalTrafficPolicy Local), as upstream. Live host flows (fixed source ports) on the joined agent rkB; every change
# happens while the agent is down, then the agent adopts its kept table and reconciles. A Service-IP flow whose backend
# is not in that address's dispatch falls through to the same-port NodePort (whose endpoints moved) and is deleted.
r13b_pod() { # name app node [drain] -> Pod YAML (drain: Terminating keeps serving for 300 s)
  local g="" l=""; [ -n "${4:-}" ] && { g=" terminationGracePeriodSeconds: 400,"; l=', lifecycle: {preStop: {exec: {command: ["sleep", "300"]}}}'; }
  printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: rkdp, labels: {app: %s}}\nspec: {nodeName: %s,%s containers: [{name: c, image: %s, command: ["udpsvd", "0", "5353", "echo", "%s"]%s}]}\n' \
    "$1" "$2" "$3" "$g" "$BUSY" "$1" "$l"; }
r13b_np() { # prefix nodeport -> NodePort Service rkdp-<prefix>-n (UDP 5353, selector rkdp-<prefix>-a) + pods <prefix>-a/-a2 on the server node
  printf -- '---\napiVersion: v1\nkind: Service\nmetadata: {name: rkdp-%s-n, namespace: rkdp}\nspec: {type: NodePort, selector: {app: rkdp-%s-a}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: %s}]}\n' "$1" "$1" "$2"
  r13b_pod "$1-a" "rkdp-$1-a" "$CP"; r13b_pod "$1-a2" "rkdp-$1-a2" "$CP"; }
r13b_vip() { # prefix port itp etp extip|- -> LoadBalancer Service rkdp-<prefix>-v (foreign class, no node ports) on UDP <port>
  local x=""; [ "$5" != - ] && x=", externalIPs: [$5]"
  printf -- '---\napiVersion: v1\nkind: Service\nmetadata: {name: rkdp-%s-v, namespace: rkdp}\nspec: {type: LoadBalancer, loadBalancerClass: rkdp.example/none, allocateLoadBalancerNodePorts: false, internalTrafficPolicy: %s, externalTrafficPolicy: %s%s, selector: {app: rkdp-%s-v}, ports: [{name: u, protocol: UDP, port: %s, targetPort: 5353}]}\n' \
    "$1" "$3" "$4" "$x" "$1" "$2"; }
r13b_ing() { k patch svc "rkdp-$1-v" -n rkdp --subresource=status --type=merge -p "{\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"$2\"}]}}}" >/dev/null 2>&1 || true; }
r13b_epset() { eps "$1" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'; }
r13b_cond() { k get endpointslices -n rkdp -l "kubernetes.io/service-name=$1" -o 'jsonpath={range .items[*].endpoints[*]}{.targetRef.name}={.conditions.serving}/{.conditions.terminating} {end}' 2>/dev/null; }
r13b_mode() { # sport -> the reply seen most often so far in that live flow's log (none = no reply)
  on rkB "cat /var/tmp/rkdp-f$1.log 2>/dev/null" | awk '$2 != "T" {n[$2]++} END {m = 0; b = "none"; for (k in n) if (n[k] > m) {m = n[k]; b = k}; print b}'; }
r13b_judge() { # ctlog sport kept|moved|dropped pod from to -> "ok|bad <sport> <want>:<pod> d=<destroys> last10=<pod>/<other>/<none>"
  local d x o t ok=bad; d=$(destroys "$1" "$2" "$5" "$6"); read -r x o t < <(answers "$2" "$4" $(($6 - 10)) "$6")
  case $3 in
    kept) [ "$d" -eq 0 ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ] && ok=ok ;;
    moved) [ "$d" -ge 1 ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ] && ok=ok ;;
    dropped) [ "$d" -ge 1 ] && [ "$x" -eq 0 ] && [ "$o" -eq 0 ] && ok=ok ;;
  esac
  echo "$ok $2 $3:$4 d=$d last10=$x/$o/$t"; }
r13b_cycle() { # np-prefix wait-cond-cmd... : agent down, move the NodePort's backend a -> a2, run the caller's change, wait, agent up
  local pf=$1; shift
  helper stop agent >>"$O/dp.log"; R13B_TDOWN=$(date +%s)
  k label pod -n rkdp "$pf-a" "app=rkdp-$pf-retired" --overwrite >/dev/null; k label pod -n rkdp "$pf-a2" "app=rkdp-$pf-a" --overwrite >/dev/null
  "$@"
  R13B_DOWNSTATE=""; R13B_PRE=miss; for _ in $(seq 1 30); do [ "$(eps "rkdp-$pf-n")" = "$pf-a2" ] && r13b_ready_cond && { R13B_PRE=ok; break; }; sleep 1; done
  R13B_DOWNSTATE="np eps '$(eps "rkdp-$pf-n")', vip eps '$(r13b_cond "rkdp-$pf-v")', vip pods Ready '$(k get pods -n rkdp -l "app=rkdp-$pf-v" -o 'jsonpath={range .items[*]}{.metadata.name}={.status.conditions[?(@.type=="Ready")].status} {end}' 2>/dev/null)', node $WK Ready '$(k get node "$WK" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)' ($(( $(date +%s) - R13B_TDOWN )) s after the agent stop)"; sleep 2
  helper start agent >>"$O/dp.log"; agent_ready || log "r13b: agent not Ready after its start"
  sleep 20; R13B_TEND=$(date +%s); }
r13b_verdict() { # case-id why judge-lines... -> PASS when every judge line is ok (NOT_COVERED when the down-state precondition was
  # never reached: r13b run 49440942420 r13b_3 judged flows against a Terminating pod that was no longer serving)
  local id=$1 why=$2 all=ok l; shift 2
  if [ "${R13B_PRE:-ok}" != ok ]; then
    case_line "${id}_info" INFO "NOT_COVERED [RC16FC-07-R13-1]: the down-state precondition was not reached within 30 s ($R13B_DOWNSTATE), so the expectations do not apply; $why; flows (reported only): $*"; return; fi
  for l in "$@"; do [ "${l%% *}" = ok ] || all=bad; done
  if [ "$all" = ok ]; then case_line "$id" PASS "$why; flows: $*"; else case_line "$id" FAIL "$why; flows: $* (want every flow ok)"; fi; }
r13b_clean() { k delete svc -n rkdp "rkdp-$1-n" "rkdp-$1-v" --wait=false >/dev/null 2>&1 || true
  k delete pod -n rkdp "${@:2}" --grace-period=0 --force >/dev/null 2>&1 || true; }

r13b_1() { # ITP Cluster -> Local with no local endpoint: the ClusterIP routes nothing, ExternalIP + LB VIP still route to remote V
  local pf=r13b1 np=31564 ex=10.77.0.246 lb=10.77.0.247 cip c=40380 x=40381 l=40382 j=()
  { r13b_np $pf $np; r13b_vip $pf $np Cluster Cluster $ex; r13b_pod $pf-v rkdp-$pf-v "$CP"; } | ka; r13b_ing $pf $lb
  for _ in $(seq 1 60); do [ "$(eps rkdp-$pf-n)" = $pf-a ] && [ "$(eps rkdp-$pf-v)" = $pf-v ] && [ -n "$(podip $pf-a2)" ] && break; sleep 2; done; sleep 5
  cip=$(k get svc rkdp-$pf-v -n rkdp -o 'jsonpath={.spec.clusterIP}')
  ctlog_start $pf "-p udp"; flow_start $c "$cip" $np; flow_start $x $ex $np; flow_start $l $lb $np; sleep 6
  local m; m="$(r13b_mode $c)/$(r13b_mode $x)/$(r13b_mode $l)"
  if [ "$m" != "$pf-v/$pf-v/$pf-v" ]; then ctlog_stop $pf; flow_stop $c; flow_stop $x; flow_stop $l
    case_line r13b_1_itp_local_no_local_endpoint FAIL "setup: ClusterIP $cip:$np / ExternalIP $ex:$np / LB $lb:$np answered $m (want $pf-v x3, internal+external policy Cluster)"; r13b_clean $pf $pf-a $pf-a2 $pf-v; return; fi
  r13b_ready_cond() { k get svc rkdp-$pf-v -n rkdp -o 'jsonpath={.spec.internalTrafficPolicy}' | grep -qx Local; }
  r13b_cycle $pf k patch svc rkdp-$pf-v -n rkdp --type=merge -p '{"spec":{"internalTrafficPolicy":"Local"}}'
  ctlog_stop $pf; flow_stop $c; flow_stop $x; flow_stop $l
  j+=("$(r13b_judge $pf $c dropped $pf-v "$R13B_TDOWN" "$R13B_TEND")" "$(r13b_judge $pf $x kept $pf-v "$R13B_TDOWN" "$R13B_TEND")" "$(r13b_judge $pf $l kept $pf-v "$R13B_TDOWN" "$R13B_TEND")")
  r13b_verdict r13b_1_itp_local_no_local_endpoint "agent down: rkdp-$pf-v internalTrafficPolicy Cluster -> Local (its only endpoint $pf-v is on the server node), rkdp-$pf-n NodePort $np backend $pf-a -> $pf-a2 ($R13B_DOWNSTATE); flow $c ClusterIP $cip:$np must be DESTROYed and get no reply (upstream: the ClusterIP routes nothing, the NodePort lacks $pf-v), flows $x ExternalIP $ex:$np and $l LB $lb:$np kept on $pf-v" "${j[@]}"
  r13b_clean $pf $pf-a $pf-a2 $pf-v; }

r13b_2() { # ITP Local + ETP Cluster: local T (Ready -> Terminating, the internal Local fallback) + remote Ready B
  local pf=r13b2 np=31565 ex=10.77.0.248 lb=10.77.0.249 cip s m j=() cs=(40390 40391) xs=(40392 40393 40394 40395 40396 40397 40398 40399) ls=(40400 40401 40402 40403 40404 40405 40406 40407)
  { r13b_np $pf $np; r13b_vip $pf $np Local Cluster $ex; r13b_pod $pf-t rkdp-$pf-v "$WK" drain; r13b_pod $pf-b rkdp-$pf-v "$CP"; } | ka; r13b_ing $pf $lb
  for _ in $(seq 1 60); do [ "$(eps rkdp-$pf-n)" = $pf-a ] && [ "$(r13b_epset rkdp-$pf-v)" = "$pf-b $pf-t" ] && [ -n "$(podip $pf-a2)" ] && break; sleep 2; done; sleep 5
  cip=$(k get svc rkdp-$pf-v -n rkdp -o 'jsonpath={.spec.clusterIP}')
  ctlog_start $pf "-p udp"; for s in "${cs[@]}"; do flow_start "$s" "$cip" $np; done
  for s in "${xs[@]}"; do flow_start "$s" $ex $np; done; for s in "${ls[@]}"; do flow_start "$s" $lb $np; done; sleep 6
  local -A ini=(); local nt=0 nb=0 cbad=""
  for s in "${cs[@]}" "${xs[@]}" "${ls[@]}"; do ini[$s]=$(r13b_mode "$s"); done
  for s in "${cs[@]}"; do [ "${ini[$s]}" = $pf-t ] || cbad="$cbad $s=${ini[$s]}"; done
  for s in "${xs[@]}" "${ls[@]}"; do case ${ini[$s]} in "$pf"-t) nt=$((nt + 1)) ;; "$pf"-b) nb=$((nb + 1)) ;; *) cbad="$cbad $s=${ini[$s]}" ;; esac; done
  if [ -n "$cbad" ] || [ $nt -eq 0 ] || [ $nb -eq 0 ]; then
    for s in "${cs[@]}" "${xs[@]}" "${ls[@]}"; do flow_stop "$s"; done; ctlog_stop $pf
    if [ -n "$cbad" ]; then case_line r13b_2_itp_local_fallback_no_external_shield FAIL "setup: replies before the change:$cbad (want ClusterIP flows on the local $pf-t, external flows on $pf-t or $pf-b)"
    else case_line r13b_2_itp_local_fallback_no_external_shield_info INFO "NOT_COVERED: the 16 external flows landed $nt on $pf-t / $nb on $pf-b (need both)"; fi
    r13b_clean $pf $pf-a $pf-a2 $pf-t $pf-b; return; fi
  r13b_ready_cond() { r13b_cond rkdp-$pf-v | grep -q "$pf-t=true/true"; }
  r13b_cycle $pf k delete pod -n rkdp $pf-t --wait=false
  for s in "${cs[@]}" "${xs[@]}" "${ls[@]}"; do flow_stop "$s"; done; ctlog_stop $pf
  for s in "${cs[@]}"; do j+=("$(r13b_judge $pf "$s" kept $pf-t "$R13B_TDOWN" "$R13B_TEND")"); done
  for s in "${xs[@]}" "${ls[@]}"; do if [ "${ini[$s]}" = $pf-t ]; then m=moved; else m=kept; fi; j+=("$(r13b_judge $pf "$s" $m $pf-b "$R13B_TDOWN" "$R13B_TEND")"); done
  r13b_verdict r13b_2_itp_local_fallback_no_external_shield "rkdp-$pf-v internalTrafficPolicy Local, externalTrafficPolicy Cluster; agent down: local $pf-t deleted (Terminating, still serving: the ClusterIP's Local fallback), remote $pf-b Ready, rkdp-$pf-n NodePort $np $pf-a -> $pf-a2 ($R13B_DOWNSTATE); ClusterIP $cip flows stay on $pf-t; ExternalIP $ex / LB $lb flows on $pf-t ($nt) are DESTROYed and move to $pf-b (upstream), those on $pf-b ($nb) kept" "${j[@]}"
  r13b_clean $pf $pf-a $pf-a2 $pf-t $pf-b; }

r13b_3() { # LB, ETP Local: local D (Ready -> Terminating, the external Local fallback) + remote Ready B; host traffic to the VIP
  # is short-circuited to the cluster endpoints
  local pf=r13b3 np=31566 lb=10.77.0.250 cip s m j=() ls=(40410 40411 40412 40413 40414 40415 40416 40417) cs=(40420 40421 40422 40423 40424 40425 40426 40427)
  { r13b_np $pf $np; r13b_vip $pf $np Cluster Local -; r13b_pod $pf-d rkdp-$pf-v "$WK" drain; r13b_pod $pf-b rkdp-$pf-v "$CP"; } | ka; r13b_ing $pf $lb
  for _ in $(seq 1 60); do [ "$(eps rkdp-$pf-n)" = $pf-a ] && [ "$(r13b_epset rkdp-$pf-v)" = "$pf-b $pf-d" ] && [ -n "$(podip $pf-a2)" ] && break; sleep 2; done; sleep 5
  cip=$(k get svc rkdp-$pf-v -n rkdp -o 'jsonpath={.spec.clusterIP}')
  ctlog_start $pf "-p udp"; for s in "${ls[@]}"; do flow_start "$s" $lb $np; done; for s in "${cs[@]}"; do flow_start "$s" "$cip" $np; done; sleep 6
  local -A ini=(); local ld=0 lbb=0 cd=0 cb=0 bad=""
  for s in "${ls[@]}" "${cs[@]}"; do ini[$s]=$(r13b_mode "$s"); done
  for s in "${ls[@]}"; do case ${ini[$s]} in "$pf"-d) ld=$((ld + 1)) ;; "$pf"-b) lbb=$((lbb + 1)) ;; *) bad="$bad $s=${ini[$s]}" ;; esac; done
  for s in "${cs[@]}"; do case ${ini[$s]} in "$pf"-d) cd=$((cd + 1)) ;; "$pf"-b) cb=$((cb + 1)) ;; *) bad="$bad $s=${ini[$s]}" ;; esac; done
  if [ -n "$bad" ] || [ $cd -eq 0 ] || [ $cb -eq 0 ]; then
    for s in "${ls[@]}" "${cs[@]}"; do flow_stop "$s"; done; ctlog_stop $pf
    if [ -n "$bad" ]; then case_line r13b_3_etp_local_fallback_shields_only_its_vip FAIL "setup: replies before the change:$bad (want $pf-d or $pf-b)"
    else case_line r13b_3_etp_local_fallback_shields_only_its_vip_info INFO "NOT_COVERED: the 8 ClusterIP flows landed $cd on $pf-d / $cb on $pf-b (need both)"; fi
    r13b_clean $pf $pf-a $pf-a2 $pf-d $pf-b; return; fi
  r13b_ready_cond() { r13b_cond rkdp-$pf-v | grep -q "$pf-d=true/true"; }
  r13b_cycle $pf k delete pod -n rkdp $pf-d --wait=false
  for s in "${ls[@]}" "${cs[@]}"; do flow_stop "$s"; done; ctlog_stop $pf
  for s in "${ls[@]}"; do j+=("$(r13b_judge $pf "$s" kept "${ini[$s]}" "$R13B_TDOWN" "$R13B_TEND")"); done
  for s in "${cs[@]}"; do if [ "${ini[$s]}" = $pf-d ]; then m=moved; else m=kept; fi; j+=("$(r13b_judge $pf "$s" $m $pf-b "$R13B_TDOWN" "$R13B_TEND")"); done
  local lcov="LB flows on $pf-d $ld / on $pf-b $lbb"; [ $ld -eq 0 ] || [ $lbb -eq 0 ] && lcov="$lcov (partial: one LB backend class not exercised)"
  r13b_verdict r13b_3_etp_local_fallback_shields_only_its_vip "LoadBalancer rkdp-$pf-v externalTrafficPolicy Local; agent down: local $pf-d deleted (Terminating, still serving: the VIP's external Local fallback), remote $pf-b Ready, rkdp-$pf-n NodePort $np $pf-a -> $pf-a2 ($R13B_DOWNSTATE); every LB $lb flow kept on its backend ($lcov); ClusterIP $cip flows on $pf-d ($cd) are DESTROYed and move to $pf-b (upstream), those on $pf-b ($cb) kept" "${j[@]}"
  r13b_clean $pf $pf-a $pf-a2 $pf-d $pf-b; }

r13b_np_side() { # the NodePort's backend moves while an ExternalIP on the same port still selects the old pod: the NodePort flow
  # is not shielded by the other frontend's backend (DESTROY, moves), the ExternalIP flow is kept
  local pf=r13b4 np=31567 ex=10.77.0.251 n=40430 x=40431 j=() m
  { r13b_np $pf $np; printf -- '---\napiVersion: v1\nkind: Service\nmetadata: {name: rkdp-%s-v, namespace: rkdp}\nspec: {selector: {app: rkdp-%s-a}, externalIPs: [%s], ports: [{name: u, protocol: UDP, port: %s, targetPort: 5353}]}\n' $pf $pf $ex $np; } | ka
  for _ in $(seq 1 60); do [ "$(eps rkdp-$pf-n)" = $pf-a ] && [ "$(eps rkdp-$pf-v)" = $pf-a ] && [ -n "$(podip $pf-a2)" ] && break; sleep 2; done; sleep 5
  ctlog_start $pf "-p udp"; flow_start $n "$WKIP" $np; flow_start $x $ex $np; sleep 6
  m="$(r13b_mode $n)/$(r13b_mode $x)"
  if [ "$m" != "$pf-a/$pf-a" ]; then flow_stop $n; flow_stop $x; ctlog_stop $pf
    case_line r13b_nodeport_flow_not_shielded_by_extip FAIL "setup: NodePort $WKIP:$np / ExternalIP $ex:$np answered $m (want $pf-a x2)"; r13b_clean $pf $pf-a $pf-a2; return; fi
  # the ExternalIP Service keeps selecting the OLD pod: pin it to the original label before the cycle relabels the pods
  k label pod -n rkdp $pf-a rkdp-r13b4-x=1 --overwrite >/dev/null
  k patch svc rkdp-$pf-v -n rkdp --type=merge -p '{"spec":{"selector":{"app":null,"rkdp-r13b4-x":"1"}}}' >/dev/null
  for _ in $(seq 1 30); do [ "$(eps rkdp-$pf-v)" = $pf-a ] && break; sleep 1; done
  r13b_ready_cond() { [ "$(eps rkdp-$pf-v)" = $pf-a ]; }
  r13b_cycle $pf true
  flow_stop $n; flow_stop $x; ctlog_stop $pf
  j+=("$(r13b_judge $pf $n moved $pf-a2 "$R13B_TDOWN" "$R13B_TEND")" "$(r13b_judge $pf $x kept $pf-a "$R13B_TDOWN" "$R13B_TEND")")
  r13b_verdict r13b_nodeport_flow_not_shielded_by_extip "agent down: rkdp-$pf-n NodePort $np backend $pf-a -> $pf-a2 while ExternalIP $ex:$np (rkdp-$pf-v) still routes to $pf-a ($R13B_DOWNSTATE); NodePort flow $n ($WKIP:$np) must be DESTROYed and move to $pf-a2, ExternalIP flow $x kept on $pf-a" "${j[@]}"
  r13b_clean $pf $pf-a $pf-a2; }
log "[4r13b] r13b: per-address protected UDP backends (ITP Local / ETP Local / NodePort side) through agent restart adoption (RC16FC-07-R13-1)"
r13b_1 || true
r13b_2 || true
r13b_3 || true
r13b_np_side || true
echo "CASE r13b_policy_ipv6_info INFO NOT_COVERED [RC16FC-07-R13-1]: the r13b policy legs run IPv4 only (single-stack venue); IPv6 is owed by the worker unit tests (udp_r13.rs, both families)" | tee -a "$O/cases.txt"
echo "CASE r12_r9_1_r11_1_ipv6_gap INFO COVERAGE GAP (not a pass): NOT RUN, IPv4 single-stack venue; the IPv6 R9-1 / R11-1 legs are owed by worker unit/netns tests" | tee -a "$O/cases.txt"
echo "CASE r12_r9_1_three_voter_ha_worker_info INFO NOT_COVERED: one-server venue; the joined worker leg is rkB of a one-voter cluster, no three-voter HA" | tee -a "$O/cases.txt"
echo "CASE r12_r11_1_local_itp_info INFO NOT_COVERED: R11-1 is probed with internalTrafficPolicy Cluster only (client on rkB, backend on the server node)" | tee -a "$O/cases.txt"

reenable_case() { # R4: proxy disabled (table retired, the flow untranslated), then re-enabled: its first commit reconciles the flow
  local tre tend have
  ctlog_start re "-p udp"; flow_start 40080 "$USVC"; sleep 5
  helper stop agent >>"$O/dp.log"; helper start agent --drop=--enable-proxy --add=--disable-proxy >>"$O/dp.log"; agent_ready; sleep 12
  local off; off=$(handle rkB)
  helper stop agent >>"$O/dp.log"; tre=$(date +%s); helper start agent >>"$O/dp.log"; agent_ready; sleep 25; tend=$(date +%s); have=$(handle rkB)
  ctlog_stop re; flow_stop 40080
  local x o t dx do_ dt; read -r dx do_ dt < <(answers 40080 udp-y $((tre - 12)) "$tre"); read -r x o t < <(answers 40080 udp-y $((tend - 10)) "$tend")
  local why; why="flow 40080 -> $USVC:5353; proxy disabled: table ${off:-none}, answers udp-y=$dx other=$do_ none=$dt; re-enabled: table ${have:-none}, last 10 s udp-y=$x other=$o none=$t, DESTROY after re-enable $(destroys re 40080 "$tre" "$tend")"
  if [ -z "$off" ] && [ -n "$have" ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ] && [ "$t" -eq 0 ]; then case_line udp_disable_reenable_reconciles PASS "$why"; else case_line udp_disable_reenable_reconciles FAIL "$why"; fi
}
reenable_case || true

bulk_case() { # R4-1..4 at scale: a few thousand entries, the first commit's dump+reconcile; TCP/SCTP with the same stale tuple untouched
  local N=3000 STALE=192.0.2.77 KEEP=192.0.2.99 ts tf tl inj nst nkp ntcp nsctp
  helper stop agent >>"$O/dp.log"; sleep 2
  inj=$(on rkB "sudo -n bash -c 'ok=0; for p in \$(seq 20000 $((20000 + N - 1))); do conntrack -I -p udp -s $BIP -d $USVC --sport \$p --dport 5353 -r $STALE -q $BIP --reply-port-src 5353 --reply-port-dst \$p -t 900 >/dev/null 2>&1 && ok=\$((ok+1)); done
    for p in \$(seq 30000 $((30000 + N - 1))); do conntrack -I -p udp -s $BIP -d $KEEP --sport \$p --dport 6000 -r $KEEP -q $BIP --reply-port-src 6000 --reply-port-dst \$p -t 900 >/dev/null 2>&1 && ok=\$((ok+1)); done
    t=0; conntrack -I -p tcp -s $BIP -d $USVC --sport 41000 --dport 5353 -r $STALE -q $BIP --reply-port-src 5353 --reply-port-dst 41000 --state ESTABLISHED -t 900 >/dev/null 2>&1 && t=1
    s=0; conntrack -I -p sctp -s $BIP -d $USVC --sport 41001 --dport 5353 -r $STALE -q $BIP --reply-port-src 5353 --reply-port-dst 41001 --state ESTABLISHED -t 900 >/dev/null 2>&1 && s=1
    echo \$ok \$t \$s'")
  ctlog_start bulk ""
  sleep 2; ts=$(date +%s.%N); helper start agent >>"$O/dp.log"; agent_ready; sleep 25
  ctlog_stop bulk
  nst=$(on rkB "sudo -n conntrack -L -p udp -d $USVC --reply-src $STALE 2>/dev/null | grep -c . || true")
  nkp=$(on rkB "sudo -n conntrack -L -p udp -d $KEEP 2>/dev/null | grep -c . || true")
  ntcp=$(on rkB "sudo -n conntrack -L -p tcp --orig-port-src 41000 2>/dev/null | grep -c . || true")
  nsctp=$(on rkB "sudo -n conntrack -L -p sctp --orig-port-src 41001 2>/dev/null | grep -c . || true")
  read -r tf tl nd < <(awk -v d="dst=$USVC" -v ts="$ts" '$0 ~ /[[:space:]]udp[[:space:]]/ && index($0, d) && index($0, "src=192.0.2.77") {t=$1; gsub(/[][]/, "", t); t+=0; if (!f || t<f) f=t; if (t>l) l=t; n++} END {printf "%.2f %.2f %d", (f ? f - ts : -1), (l ? l - ts : -1), n}' "$O/conntrack-bulk.log")
  read -r iu it is_ <<<"$inj"
  echo "CASE ct_first_commit_dump_info INFO $((iu + 0)) injected UDP entries (half stale to $USVC:5353 via $STALE, half unrelated): agent start -> first stale DESTROY ${tf}s, last ${tl}s (the dump + reconcile on the first commit, agent startup included)" | tee -a "$O/cases.txt"
  local why="injected udp=$iu tcp=$it sctp=$is_ while the agent was down; after its start: stale UDP left $nst (DESTROY $nd), unrelated UDP left $nkp/$N, TCP same tuple $ntcp, SCTP same tuple $nsctp"
  # The table is the evidence (stale entries carry -t 900, so "left 0" cannot be expiry): `conntrack -E` drops events under a
  # 3000-entry burst (run 49222564952: stale left 0, DESTROY 0), so the DESTROY count is reported, not gated.
  if [ "$iu" -eq $((2 * N)) ] && [ "$nst" -eq 0 ] && [ "$nkp" -eq "$N" ] && [ "$it" = 1 ] && [ "$ntcp" -eq 1 ]; then case_line ct_bulk_reconcile_tcp_untouched PASS "$why"
  else case_line ct_bulk_reconcile_tcp_untouched FAIL "$why"; fi
  if [ "$is_" = 1 ]; then { [ "$nsctp" -eq 1 ] && [ "$nst" -eq 0 ]; } && case_line ct_sctp_untouched PASS "SCTP entry with the stale UDP tuple kept ($nsctp) while the UDP ones went" || case_line ct_sctp_untouched FAIL "SCTP entry left $nsctp (stale UDP left $nst)"
  else echo "CASE ct_sctp_untouched_gap INFO COVERAGE GAP (not a pass): NOT RUN, conntrack -I -p sctp refused in the venue (no SCTP conntrack); the SCTP path is owed by worker unit/netns tests" | tee -a "$O/cases.txt"; fi
  on rkB "sudo -n conntrack -D -p udp -d $KEEP >/dev/null 2>&1; sudo -n conntrack -D -p tcp --orig-port-src 41000 >/dev/null 2>&1; sudo -n conntrack -D -p sctp --orig-port-src 41001 >/dev/null 2>&1; true"
}
bulk_case || true

log "[4j] r7: drain then remove-all / Service delete / LB source-range narrowing; port-only edit and IPv6-only change keep unrelated same-port IPv4 DNATs; new flows during a worker stop + narrowed ranges (RC16FC-07 r6 audit2)"
# r7/r8 encode the superseded ownership semantics: reported as INFO only (CASE_INFO), never counted
CASE_INFO="r7 ownership semantics, superseded by r9"
# shellcheck source=.github/dp-proof/r7_cases.sh
. "$HERE/r7_cases.sh"

log "[4j8] r8: exact dispatch oracle cases (RC16FC-07 r7 audit2): selectorless Service delete, non-local ExternalIP removal, foreign DNAT, reject-only ExternalIP + last NodePort backend withdrawn"
CASE_INFO="r8 exact-dispatch / reconcile-owed semantics, superseded by r9"
# shellcheck source=.github/dp-proof/r8_cases.sh
. "$HERE/r8_cases.sh"
CASE_INFO=""

log "[4k] R5-6: large-table first sync, readyz, RSS and stop latency on a table-keeping server restart (INFO; readyz/stop > 15 s = availability FAIL)"
# shellcheck source=.github/dp-proof/r56_scale.sh
. "$HERE/r56_scale.sh"
agent_ready || { helper stop agent >/dev/null 2>&1; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the r5 cases"; }

log "[4f] upgrade to a NEW binary path (reported only)"
cycle server_upgrade_newpath_info server "${DROP[@]}" --bin-dir $P2 || true

log "[5] hybrid proxy mode (server)"
helper stop server >>"$O/dp.log"
if helper start server "${DROP[@]}" --bin-dir $P2 --add="--proxy-mode hybrid" >>"$O/dp.log" && ready_all; then
  on rkA "sudo -n grep -iE 'hybrid|socket.?lb' /var/lib/rk-two-node/rk2n-$RID-server/server.log | tail -5" >"$O/hybrid-evidence.txt" 2>&1 || true
  sleep 15
  cycle hybrid_server_restart server "${DROP[@]}" --bin-dir $P2 --add="--proxy-mode hybrid" || true
else
  case_line hybrid_server_restart FAIL "server did not start/ready in --proxy-mode hybrid: $(on rkA "sudo -n tail -c 600 /var/lib/rk-two-node/rk2n-$RID-server/server.log" | tr '\n' ' ')"
  helper stop server >/dev/null 2>&1 || true; helper start server "${DROP[@]}" --bin-dir $P2 >/dev/null; ready_all || true
fi

log "[5b] agent --fake-runtime --enable-proxy -> --fake-runtime retires the table (A2-1, R3-5)"
fake_case() {
  local kept prog after dnat FR=(--drop-opt=--runtime-socket --drop-opt=--cgroup-parent --add=--fake-runtime)
  helper stop agent >>"$O/dp.log"; kept=$(handle rkB)
  if ! { helper start agent "${FR[@]}" >>"$O/dp.log" && agent_ready; }; then
    case_line agent_fake_runtime_proxy_removes FAIL "agent --fake-runtime --enable-proxy did not start/ready: $(on rkB "sudo -n tail -c 600 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" | tr '\n' ' ')"; return; fi
  sleep 8; prog=$(handle rkB); helper stop agent >>"$O/dp.log"
  if ! { helper start agent "${FR[@]}" --drop=--enable-proxy >>"$O/dp.log" && agent_ready; }; then
    case_line agent_fake_runtime_proxy_removes FAIL "agent --fake-runtime did not start/ready: $(on rkB "sudo -n tail -c 600 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" | tr '\n' ' ')"; return; fi
  sleep 8; after=$(handle rkB); dnat=$(on rkB "sudo -n nft list ruleset 2>/dev/null | grep -c -F '$SVC' || true")
  local why="kept after the real-runtime stop: ${kept:-none}; with --fake-runtime --enable-proxy: ${prog:-none}; after the --fake-runtime start: ${after:-none}, ruleset lines naming $SVC: $dnat"
  if [ -n "$prog" ] && [ -z "$after" ] && [ "$dnat" = 0 ]; then case_line agent_fake_runtime_proxy_removes PASS "$why"; else case_line agent_fake_runtime_proxy_removes FAIL "$why"; fi
}
fake_case || true
helper stop agent >/dev/null 2>&1 || true; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the fake-runtime case"

log "[6] removal paths"
helper stop server >>"$O/dp.log"; helper start server --bin-dir $P2 >>"$O/dp.log"; ready_all || true   # full argv: --stop-runtime-on-exit
[ -n "$(handle rkA)" ] || log "note: no proxy table right after the --stop-runtime-on-exit start"
helper stop server >>"$O/dp.log"
[ -z "$(handle rkA)" ] && case_line server_stop_runtime_removes PASS "--stop-runtime-on-exit stop deleted inet rustkube_proxy" \
                       || case_line server_stop_runtime_removes FAIL "table still present after a --stop-runtime-on-exit stop ($(handle rkA))"
uninst() { # node role bin-dir
  local before; helper stop "$2" >>"$O/dp.log" 2>&1 || true; before=$(handle "$1")
  on "$1" "sudo -n $3/rustkube uninstall --bin $3/rustkube -o json" >"$O/uninstall-$2.json" 2>&1 || true
  if [ -z "$before" ]; then case_line "$2_uninstall_removes" FAIL "no table to remove after a default stop (it was not kept)"
  elif [ -z "$(handle "$1")" ]; then case_line "$2_uninstall_removes" PASS "default stop kept $before, uninstall deleted it"
  else case_line "$2_uninstall_removes" FAIL "table still present after uninstall ($(handle "$1"))"; fi
}
helper start server "${DROP[@]}" --bin-dir $P2 >>"$O/dp.log"; ready_all || true
rb_evidence() { # <tag>: what the rollback node holds (routes, RustKube nft tables, the probe flows' conntrack entries)
  on rkB "set +e; echo '## ip route'; ip route; echo '## nft tables'; sudo -n nft list tables; echo '## nft rustkube_proxy (head)'; sudo -n nft list table inet rustkube_proxy 2>&1 | head -80
    echo '## conntrack udp 4009x'; for sp in 40090 40091 40093 40094; do sudo -n conntrack -L -p udp --orig-port-src \$sp 2>/dev/null; done
    echo '## sysctl'; sysctl net.ipv4.ip_forward net.ipv4.conf.all.route_localnet 2>/dev/null" >"$O/rollback-$1.txt" 2>&1 || true; }
reboot_rkB() { # nspawn reboot (coordinator 2026-12-14: poweroff + start), then the venue's own plumbing (not RustKube state)
  local routes; routes=$(on rkB "ip route show | grep -E ' via 10\.77\.0\.11 ' | grep -v ' proto 82'")
  echo "$routes" >"$O/rkB-venue-routes.txt"
  sudo machinectl poweroff rkB >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do sudo machinectl show rkB >/dev/null 2>&1 || break; sleep 1; done
  sudo machinectl show rkB >/dev/null 2>&1 && return 1
  sudo machinectl start rkB || return 1
  for _ in $(seq 1 90); do on rkB true 2>/dev/null && break; sleep 2; done
  on rkB "grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu | sudo -n tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null; sudo -n mount --make-rshared / || true" || return 1
  while read -r r; do [ -n "$r" ] && on rkB "sudo -n ip route replace $r"; done <<<"$routes"
  on rkB "echo up=\$(cut -d. -f1 /proc/uptime)s"; }
uninst_flush_case() { # R4-5: agent `uninstall --keep-data` deletes the kept table AND its UDP translations (NFT_MSG_GETSETELEM dump of
  # its dispatch sets), then the rc16 rollback: rc16 bytes with the proxy enabled, then disabled
  local before after tun step dc dn tc tn
  ctlog_start un "-p udp"; flow_start 40090 "$USVC"; flow_start 40091 "$WKIP" $NP; sleep 6
  helper stop agent >>"$O/dp.log"; before=$(handle rkB); sleep 4
  tc=$(translated 40090); tn=$(translated 40091)
  on rkB "sudo -n rm -rf /var/tmp/rk-un && sudo -n mkdir -p /var/tmp/rk-un && sudo -n cp $P/rustkube /var/tmp/rk-un/rustkube"
  tun=$(date +%s)
  on rkB "sudo -n /var/tmp/rk-un/rustkube uninstall --keep-data --bin /var/tmp/rk-un/rustkube -o json" >"$O/uninstall-agent-keepdata.json" 2>&1 || true
  sleep 6; after=$(handle rkB)
  step=$(python3 -I -c 'import json,sys
try: d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
except (OSError, ValueError, IndexError): print("no-json"); sys.exit()
s = [x for x in d.get("steps", []) if x.get("action", "").startswith("delete-nft") or "rustkube_proxy" in json.dumps(x)]
print(";".join("%s:%s:%s" % (x.get("action"), x.get("status"), (x.get("error") or "")[:120]) for x in s) or "no-step", "ok=%s" % d.get("ok"))' "$O/uninstall-agent-keepdata.json")
  dc=$(on rkB "sudo -n cat /var/tmp/rkdp-ct-un.log" | awk -v a="$tun" 'index($0, "sport=40090 ") {t=$1; gsub(/[][]/, "", t); if (t + 0 >= a) n++} END {print n + 0}')
  dn=$(on rkB "sudo -n cat /var/tmp/rkdp-ct-un.log" | awk -v a="$tun" 'index($0, "sport=40091 ") {t=$1; gsub(/[][]/, "", t); if (t + 0 >= a) n++} END {print n + 0}')
  local tc2 tn2; tc2=$(translated 40090); tn2=$(translated 40091)
  local why="kept table ${before:-none} with translated flows ClusterIP 40090: $tc, NodePort 40091: $tn; uninstall --keep-data: $step; table after ${after:-none}; DESTROY since the uninstall 40090=$dc 40091=$dn; translated entries left 40090=$tc2 40091=$tn2"
  if [ -n "$before" ] && [ -z "$after" ] && [ "$tc" -ge 1 ] && [ "$tn" -ge 1 ] && [ "$dc" -ge 1 ] && [ "$dn" -ge 1 ] && [ "$tc2" -eq 0 ] && [ "$tn2" -eq 0 ]; then
    case_line uninstall_flushes_udp_conntrack PASS "$why"
  else case_line uninstall_flushes_udp_conntrack FAIL "$why"; fi
  if grep -q ':done:' <<<"$step" && [ "$dc" -ge 1 ] && [ "$dn" -ge 1 ]; then case_line nft_getsetelem_dump_real PASS "uninstall read the kept table's UDP frontends (ClusterIP and NodePort sets) by NFT_MSG_GETSETELEM and flushed both flows ($step)"
  else case_line nft_getsetelem_dump_real FAIL "$step; DESTROY 40090=$dc 40091=$dn"; fi
  local rbq; rbq=$(python3 -I -c 'import json,sys
t = open(sys.argv[1]).read()
try: d = json.loads(t.strip().splitlines()[-1])
except (ValueError, IndexError): d = {}
print("reboot_required=%s reason=%s text=%s" % (d.get("reboot_required"), str(d.get("reboot_reason"))[:120].replace(" ", "_"), "yes" if "reboot required" in t.lower() else "no"))' "$O/uninstall-agent-keepdata.json")
  if [[ "$rbq" == "reboot_required=True "* ]] && [ -n "$before" ] && [ -z "$after" ]; then case_line uninstall_reports_reboot_required PASS "uninstall --keep-data deleted the kept proxy table and reported $rbq (R5-4)"
  else case_line uninstall_reports_reboot_required FAIL "table ${before:-none} -> ${after:-none}; $rbq (want reboot_required=true on a run that deleted a proxy table)"; fi
  if [ -n "$before" ] && [ -z "$after" ]; then case_line agent_uninstall_removes PASS "default stop kept $before, uninstall --keep-data deleted it"
  else case_line agent_uninstall_removes FAIL "kept ${before:-none}, after uninstall ${after:-none}"; fi
  # rollback to rc16 bytes (fake runtime: uninstall stopped this node's runtime), proxy enabled, then disabled
  local FR=(--drop-opt=--runtime-socket --drop-opt=--cgroup-parent --add=--fake-runtime) t1 t2 x o t x2 o2 hon hoff tr1
  if helper start agent --bin-dir "$P16" "${FR[@]}" >>"$O/dp.log" && agent_ready; then
    sleep 20; t1=$(date +%s); hon=$(handle rkB)
    flow_stop 40090; flow_stop 40091
    read -r x o t < <(answers 40090 udp-y $((t1 - 10)) "$t1"); read -r x2 o2 _ < <(answers 40091 np-y $((t1 - 10)) "$t1")
    rb_evidence proxy-on
    local why2="rc16 agent (proxy on) after uninstall --keep-data: table ${hon:-none}; last 10 s ClusterIP flow udp-y=$x other=$o none=$t, NodePort flow np-y=$x2 other=$o2"
    local v2=FAIL; [ -n "$hon" ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ] && [ "$x2" -ge 5 ] && [ "$o2" -eq 0 ] && v2=PASS
    echo "CASE rollback_rc16_proxy_on_noreboot_info INFO would-be $v2: $why2 (no reboot: kernel NULL-NAT conntrack entries refreshed by live traffic survive the flush; the documented rollback reboots -> rollback_rc16_proxy_on_after_reboot counts)" | tee -a "$O/cases.txt"
  else echo "CASE rollback_rc16_proxy_on_noreboot_info INFO rc16 agent did not start/ready: $(on rkB "sudo -n tail -c 500 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" | tr '\n' ' ')" | tee -a "$O/cases.txt"; flow_stop 40090; flow_stop 40091; fi
  helper stop agent >>"$O/dp.log" 2>&1 || true
  on rkB "sudo -n nft delete table inet rustkube_proxy 2>/dev/null; true"   # rc16's own table (rc16 is the rollback target, not under test)
  on rkB "sudo -n /var/tmp/rk-un/rustkube uninstall --keep-data --bin /var/tmp/rk-un/rustkube -o json" >"$O/uninstall-agent-keepdata-2.json" 2>&1 || true
  flow_start 40092 "$USVC"; sleep 4
  if helper start agent --bin-dir "$P16" "${FR[@]}" --drop=--enable-proxy --add=--disable-proxy >>"$O/dp.log" && agent_ready; then
    sleep 15; hoff=$(handle rkB); tr1=$(translated 40092)
    flow_stop 40092; t2=$(date +%s); read -r x o t < <(answers 40092 udp-y $((t2 - 10)) "$t2")
    local why3="rc16 agent --disable-proxy after uninstall --keep-data: table ${hoff:-none}; flow 40092 translated entries $tr1, last 10 s udp-y=$x none=$t (no proxy: unanswered is expected; never a retired backend)"
    if [ -z "$hoff" ] && [ "$tr1" -eq 0 ] && [ "$x" -eq 0 ]; then case_line rollback_rc16_proxy_off PASS "$why3"; else case_line rollback_rc16_proxy_off FAIL "$why3"; fi
  else case_line rollback_rc16_proxy_off FAIL "rc16 agent --disable-proxy did not start/ready"; flow_stop 40092; fi
  # Variant (coordinator 2026-12-14): uninstall --keep-data -> REBOOT -> rc16 proxy on. Passing here while the no-reboot case
  # fails = the leftover is kernel state (covered by the reboot-based rollback); failing here = persisted on disk (blocker).
  helper stop agent >>"$O/dp.log" 2>&1 || true
  on rkB "sudo -n nft delete table inet rustkube_proxy 2>/dev/null; true"
  on rkB "sudo -n /var/tmp/rk-un/rustkube uninstall --keep-data --bin /var/tmp/rk-un/rustkube -o json" >"$O/uninstall-agent-keepdata-3.json" 2>&1 || true
  local up t3 x3 o3 n3 x4 o4 h3
  if up=$(reboot_rkB); then
    rb_evidence after-reboot-before-rc16
    flow_start 40093 "$USVC"; flow_start 40094 "$WKIP" $NP; sleep 4
    if helper start agent --bin-dir "$P16" "${FR[@]}" >>"$O/dp.log" && agent_ready; then
      sleep 20; t3=$(date +%s); h3=$(handle rkB); rb_evidence proxy-on-after-reboot
      flow_stop 40093; flow_stop 40094
      read -r x3 o3 n3 < <(answers 40093 udp-y $((t3 - 10)) "$t3"); read -r x4 o4 _ < <(answers 40094 np-y $((t3 - 10)) "$t3")
      local why4="uninstall --keep-data -> reboot ($up) -> rc16 agent (proxy on): table ${h3:-none}; last 10 s ClusterIP flow udp-y=$x3 other=$o3 none=$n3, NodePort flow np-y=$x4 other=$o4"
      if [ -n "$h3" ] && [ "$x3" -ge 5 ] && [ "$o3" -eq 0 ] && [ "$x4" -ge 5 ] && [ "$o4" -eq 0 ]; then case_line rollback_rc16_proxy_on_after_reboot PASS "$why4"; else case_line rollback_rc16_proxy_on_after_reboot FAIL "$why4"; fi
    else case_line rollback_rc16_proxy_on_after_reboot FAIL "rc16 agent did not start/ready after the reboot: $(on rkB "sudo -n tail -c 500 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" | tr '\n' ' ')"; flow_stop 40093; flow_stop 40094; fi
    helper stop agent >>"$O/dp.log" 2>&1 || true
  else case_line rollback_rc16_proxy_on_after_reboot FAIL "reboot of rkB failed"; fi
  ctlog_stop un
}
uninst_flush_case || true
uninst rkA server $P2
on rkA "sudo -n tail -c 200000 /var/lib/rk-two-node/rk2n-$RID-server/server.log" >"$O/server.log" 2>&1 || true
on rkB "sudo -n tail -c 200000 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" >"$O/agent.log" 2>&1 || true
for c in a b; do k logs -n rkdp "client-$c" >"$O/client-$c.log" 2>&1 || true; done
for n in rkA rkB; do on "$n" "cat /var/tmp/rkdp-probe.log" >"$O/host-probe-$n.log" 2>&1 || true; done
for p in udp-x udp-y; do k logs -n rkdp "$p" >"$O/$p.log" 2>&1 || true; done
log "cases: $(grep -cE '^CASE [^ ]+ PASS ' "$O/cases.txt" || true) PASS, $(grep -cE '^CASE [^ ]+ FAIL ' "$O/cases.txt" || true) FAIL, $(grep -cE '^CASE [^ ]+ INFO ' "$O/cases.txt" || true) INFO"
