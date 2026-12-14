#!/usr/bin/env bash
# dataplane-keep.sh <bin-dir> <out-dir> [<upgrade-bin-dir>]: RC16FC-07 on release bytes, two booted nspawn nodes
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
set -euo pipefail
B=$1; O=$2; B2=${3:-$1}
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); H=$REPO/tools/two-node-cluster
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/dp.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local n=$1; shift; ssh "${SSHO[@]}" "$n" "$@"; }
P=/opt/rk-dp/bin; P2=/opt/rk-dp/bin2; C=/opt/rk-dp/cni; K=/opt/rk-dp/kubectl; T=/var/tmp/rkdp
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

log "[0] stage $(sha256sum "$B/rustkube" | cut -c1-16) (upgrade bytes $(sha256sum "$B2/rustkube" | cut -c1-16)) on rkA, rkB"
tar -C "$B" -czf "$O/.b1.tgz" . ; tar -C "$B2" -czf "$O/.b2.tgz" .
for n in rkA rkB; do
  scp -q "${SSHO[@]}" "$O/.b1.tgz" "$O/.b2.tgz" "$H/two_node_cluster.py" "$HERE/node_helper.py" "$HERE/udp_flow.py" "$n:/var/tmp/" || die "scp $n"
  on "$n" "set -e; sudo -n rm -rf /opt/rk-dp $T; sudo -n mkdir -p $P $P2 $C $T
    sudo -n tar -xzf /var/tmp/.b1.tgz -C $P; sudo -n tar -xzf /var/tmp/.b2.tgz -C $P2; sudo -n chown -R root:root /opt/rk-dp
    (cd $P && sha256sum -c --quiet SHA256SUMS); (cd $P2 && sha256sum -c --quiet SHA256SUMS)
    sudo -n cp /var/tmp/two_node_cluster.py /var/tmp/node_helper.py /var/tmp/udp_flow.py $T/
    f() { curl -fsSL --retry 3 -o \"\$3\" \"\$1\" && echo \"\$2  \$3\" | sha256sum -c --quiet -; }
    f https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c /var/tmp/kubectl
    f https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 /var/tmp/cni.tgz
    sudo -n install -m 0755 /var/tmp/kubectl $K; sudo -n tar -xzf /var/tmp/cni.tgz -C $C
    command -v nft >/dev/null || { sudo -n apt-get install -y -q nftables >/dev/null; }
    mountpoint -q /sys/fs/bpf || sudo -n mount -t bpf bpf /sys/fs/bpf || true
    echo STAGED" | grep -q STAGED || die "stage $n"
done
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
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
echo "NOTE ipv6_conntrack NOT RUN: venue gap accepted for rc17 (IPv4 single-stack venue and homelab; unit tests cover v6)" | tee -a "$O/cases.txt"
ct_case() {
  local p1 p2 p3 tstart tready tend
  on rkB "command -v conntrack >/dev/null || sudo -n apt-get install -y -q conntrack >/dev/null" || true
  p1=$(on rkB "python3 $T/udp_flow.py $WKIP 40030 once $NP" 2>&1 | tail -1); p2=$(on rkB "python3 $T/udp_flow.py $OVIP 40031 once $NP" 2>&1 | tail -1)
  p3=$(on rkB "python3 $T/udp_flow.py $DRIP 40032 once" 2>&1 | tail -1)
  if [ "$p1/$p2/$p3" != "np-x/ov-x/dr-x" ]; then
    for c in udp_nodeport_flow_moves udp_overlap_clusterip_kept udp_draining_flow_kept; do
      case_line "$c" FAIL "setup: one-shot probes before the downtime answered $p1/$p2/$p3 (want np-x/ov-x/dr-x; $WKIP:$NP, $OVIP:$NP, $DRIP:5353)"; done; return; fi
  helper stop agent >>"$O/dp.log"
  on rkB "sudo -n rm -f /var/tmp/rkdp-ct.log /var/tmp/rkdp-f*.log
    sudo -n setsid stdbuf -oL conntrack -E -e DESTROY -p udp -o timestamp >/var/tmp/rkdp-ct.log 2>&1 </dev/null & echo \$! | sudo -n tee /var/tmp/rkdp-ct.pid >/dev/null
    for f in '40020 $WKIP $NP' '40021 $OVIP $NP' '40022 $DRIP 5353'; do set -- \$f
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
  for f in 40020 40021 40022; do on rkB "cat /var/tmp/rkdp-f$f.log" >"$O/udp-flow-$f.log" 2>&1 || true; done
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
uninst rkA server $P2
uninst rkB agent $P2
on rkA "sudo -n tail -c 200000 /var/lib/rk-two-node/rk2n-$RID-server/server.log" >"$O/server.log" 2>&1 || true
on rkB "sudo -n tail -c 200000 /var/lib/rk-two-node/rk2n-$RID-agent/agent.log" >"$O/agent.log" 2>&1 || true
for c in a b; do k logs -n rkdp "client-$c" >"$O/client-$c.log" 2>&1 || true; done
for n in rkA rkB; do on "$n" "cat /var/tmp/rkdp-probe.log" >"$O/host-probe-$n.log" 2>&1 || true; done
for p in udp-x udp-y; do k logs -n rkdp "$p" >"$O/$p.log" 2>&1 || true; done
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
