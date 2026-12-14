# shellcheck shell=bash
# r8 (RC16FC-07 r7 audit2 blockers; r8 = exact dispatch oracle per in-scope DNATed UDP entry, one durable "reconcile owed"
# obligation, no port-only global sweep): sourced by dataplane-keep.sh after the r7 cases; uses the r7 helpers (r7_pod,
# r7_running, r7_eps, r7_wait_eps, r7_slice, r7_clean, r7_down, r7_up, r7_kept, r7_gone, r7_verdict) and dataplane-keep's
# (k, ka, on, ctlog_start/stop, flow_start/stop, destroys, answers, podip, case_line). Each case runs "live" (change with
# the agent running) and "down" (change made while the agent is stopped, reconciled by the restarted agent's adoption).
#   udp_r8_selectorless_service_delete_unrelated_kept_<m>
#                    selectorless rk8-a (manual slice -> rk7-x) and unrelated rk8-au (selector rk7-y) on the same port 5356;
#                    rk8-a is deleted, its slice left unchanged: the unrelated flow is untouched (no DESTROY, answers rk7-y).
#                    INFO line: what happened to rk8-a's own flow
#   udp_r8_nonlocal_externalip_removed_<m>
#                    NodePort Service whose non-local ExternalIP X uses the NodePort's number, one backend: X is removed
#                    from externalIPs: the X flow is deleted (DESTROY, silent from +3 s); the NodePort flow on the worker's
#                    address (same number, same backend) is untouched
#   udp_r8_foreign_dnat_kept_nodeport_flow_deleted_<m>
#                    NodePort Service, one backend; an injected foreign DNAT 198.51.100.50:<nodeport> -> that backend (not
#                    an address of this cluster) and a real flow to the worker's NodePort: the Service becomes ClusterIP,
#                    then its last endpoint is removed: the foreign entry survives both (no DESTROY, still listed), the
#                    local NodePort flow is deleted (DESTROY, silent at the end)
#   udp_r8_reject_externalip_nodeport_last_backend_withdrawn_<m>
#                    NodePort flow to the worker's address translated to A; a reject-only selectorless Service on
#                    ExternalIP = the worker's address, port = the NodePort (A serving, not ready); then the NodePort's last
#                    backend is withdrawn (A relabelled off, none left): the flow is deleted (DESTROY, silent from +3 s)

r8_np() { # name app port nodePort [externalIP]
  local ext=""; [ -n "${5:-}" ] && ext="externalIPs: [$5], "
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: rkdp}
spec: {type: NodePort, ${ext}selector: {app: $2}, ports: [{name: u, protocol: UDP, port: $3, targetPort: 5353, nodePort: $4}]}
EOF
}
r8_pod() { # name app (no preStop: removals take effect at once)
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: rkdp, labels: {app: $2}}
spec: {nodeName: $CP, terminationGracePeriodSeconds: 0, containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$1"]}]}
EOF
}
r8_present() { on rkB "sudo -n conntrack -L -p udp --orig-port-src $1 2>/dev/null | grep -c . || true" 2>/dev/null | tail -1; }

r8_svcdel_case() { # mode sport-base
  local m=$1 p=$2 s=rk8-a-$1 u=rk8-au-$1 xip is iu pv t0 teff tend r1 d x o t
  xip=$(podip rk7-x)
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $s, namespace: rkdp}
spec: {ports: [{name: u, protocol: UDP, port: 5356, targetPort: 5353}]}
EOF
  r7_slice "$s-1" "$s" IPv4 "$xip"
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $u, namespace: rkdp}
spec: {selector: {app: rk7-y}, ports: [{name: u, protocol: UDP, port: 5356, targetPort: 5353}]}
EOF
  r7_wait_eps "$u" rk7-y || true; sleep 3
  is=$(k get svc "$s" -n rkdp -o 'jsonpath={.spec.clusterIP}'); iu=$(k get svc "$u" -n rkdp -o 'jsonpath={.spec.clusterIP}')
  pv=$(on rkB "python3 $T/udp_flow.py $is $((p + 9)) once 5356" 2>&1 | tail -1)
  if [ "$pv" != rk7-x ]; then case_line "udp_r8_selectorless_service_delete_unrelated_kept_$m" FAIL "setup: selectorless $s $is:5356 (slice -> $xip) answered '${pv:-nothing}' (want rk7-x)"
    r7_clean "$s" "$u"; k delete endpointslice -n rkdp "$s-1" >/dev/null 2>&1 || true; return; fi
  ctlog_start "$s" "-p udp"; flow_start $((p + 1)) "$is" 5356; flow_start $((p + 2)) "$iu" 5356
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  k delete svc "$s" -n rkdp --wait=false >/dev/null
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); flow_stop $((p + 2)); ctlog_stop "$s"
  local sl; sl=$(k get endpointslice "$s-1" -n rkdp -o 'jsonpath={.endpoints[*].addresses[*]}' 2>/dev/null)
  r1=$(r7_kept "$s" $((p + 2)) rk7-y "$t0" "$tend")
  r7_verdict "udp_r8_selectorless_service_delete_unrelated_kept_$m" "$r1 (unrelated $u $iu:5356; selectorless $s $is deleted, its slice left: [${sl:-gone}], $m, effective +$((teff - t0)) s)"
  d=$(destroys "$s" $((p + 1)) "$t0" "$tend"); read -r x o t < <(answers $((p + 1)) rk7-x $((teff + 3)) "$tend")
  echo "CASE udp_r8_selectorless_service_delete_own_flow_info_$m INFO the deleted $s's own flow $is:5356: DESTROY $d, from +3 s rk7-x=$x other=$o none=$t" | tee -a "$O/cases.txt"
  r7_clean "$u"; k delete endpointslice -n rkdp "$s-1" >/dev/null 2>&1 || true
}

r8_extip_case() { # mode sport-base nodeport external-ip
  local m=$1 p=$2 np=$3 x=$4 c=rk8-b-$1 a=rk8-b-$1-a pre1 pre2 t0 teff tend r1 r2
  local cn=udp_r8_nonlocal_externalip_removed_$m
  r8_pod "$a" "$c"; r8_np "$c" "$c" "$np" "$np" "$x"
  if ! r7_wait_eps "$c" "$a"; then case_line "$cn" FAIL "setup: endpoints '$(r7_eps "$c")' (want $a)"; r7_clean "$c" -- "$a"; return; fi
  pre1=$(on rkB "python3 $T/udp_flow.py $x $((p + 8)) once $np" 2>&1 | tail -1); pre2=$(on rkB "python3 $T/udp_flow.py $WKIP $((p + 9)) once $np" 2>&1 | tail -1)
  if [ "$pre1" != "$a" ] || [ "$pre2" != "$a" ]; then case_line "$cn" FAIL "setup: $x:$np answered '${pre1:-nothing}', NodePort $WKIP:$np answered '${pre2:-nothing}' (want $a for both)"; r7_clean "$c" -- "$a"; return; fi
  ctlog_start "$c" "-p udp"; flow_start $((p + 1)) "$x" "$np"; flow_start $((p + 2)) "$WKIP" "$np"
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  k patch svc "$c" -n rkdp --type=json -p '[{"op":"remove","path":"/spec/externalIPs"}]' >/dev/null
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); flow_stop $((p + 2)); ctlog_stop "$c"
  r1=$(r7_gone "$c" $((p + 1)) "$a" "$t0" "$teff" "$tend" 1); r2=$(r7_kept "$c" $((p + 2)) "$a" "$t0" "$tend")
  r7_verdict "$cn" "$r1 (ExternalIP $x:$np removed, $m, effective +$((teff - t0)) s)" "$r2 (NodePort $WKIP:$np, same number and backend, kept)"
  r7_clean "$c" -- "$a"
}

r8_foreign_case() { # mode sport-base nodeport
  local m=$1 p=$2 np=$3 c=rk8-c-$1 a=rk8-c-$1-a aip pre fp t0 t1 teff tend d x o t dl xl ol tl fpost
  local cn=udp_r8_foreign_dnat_kept_nodeport_flow_deleted_$m
  r8_pod "$a" "$c"; r8_np "$c" "$c" 5357 "$np"
  if ! r7_wait_eps "$c" "$a"; then case_line "$cn" FAIL "setup: endpoints '$(r7_eps "$c")' (want $a)"; r7_clean "$c" -- "$a"; return; fi
  aip=$(podip "$a")
  pre=$(on rkB "python3 $T/udp_flow.py $WKIP $((p + 9)) once $np" 2>&1 | tail -1)
  if [ "$pre" != "$a" ]; then case_line "$cn" FAIL "setup: NodePort $WKIP:$np answered '${pre:-nothing}' (want $a)"; r7_clean "$c" -- "$a"; return; fi
  ctlog_start "$c" "-p udp"; flow_start $((p + 1)) "$WKIP" "$np"
  # the foreign DNAT: a remote address (TEST-NET-2, no address of this cluster) on the same port number, same backend
  on rkB "sudo -n conntrack -I -p udp -s $WKIP -d 198.51.100.50 --sport $((p + 2)) --dport $np -r $aip -q $WKIP --reply-port-src 5353 --reply-port-dst $((p + 2)) -t 600" >>"$O/dp.log" 2>&1 || true
  fp=$(r8_present $((p + 2)))
  if [ "${fp:-0}" -lt 1 ]; then case_line "$cn" FAIL "setup: the foreign conntrack entry (sport $((p + 2))) could not be injected"; flow_stop $((p + 1)); ctlog_stop "$c"; r7_clean "$c" -- "$a"; return; fi
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  # NodePort -> ClusterIP: drop the nodePort (and externalTrafficPolicy, if the server keeps it) with the type
  local tp
  tp=$(k patch svc "$c" -n rkdp --type=json -p '[{"op":"replace","path":"/spec/type","value":"ClusterIP"},{"op":"remove","path":"/spec/ports/0/nodePort"}]' 2>&1) \
    || tp=$(k patch svc "$c" -n rkdp --type=json -p '[{"op":"replace","path":"/spec/type","value":"ClusterIP"},{"op":"remove","path":"/spec/ports/0/nodePort"},{"op":"remove","path":"/spec/externalTrafficPolicy"}]' 2>&1) \
    || log "r8 foreign $m: NodePort -> ClusterIP patch refused: $tp"
  [ "$m" = live ] && sleep 15
  t1=$(date +%s)
  k label pod -n rkdp "$a" "app=$c-off" --overwrite >/dev/null
  for _ in $(seq 1 30); do [ -z "$(r7_eps "$c")" ] && break; sleep 1; done
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); fpost=$(r8_present $((p + 2))); ctlog_stop "$c"
  d=$(destroys "$c" $((p + 2)) "$t0" "$tend")
  dl=$(destroys "$c" $((p + 1)) "$t0" "$tend"); read -r xl ol tl < <(answers $((p + 1)) "$a" $((tend - 10)) "$tend")
  read -r x o t < <(answers $((p + 1)) "$a" $((t0 + 3)) "$t1")
  local f=FAIL l=FAIL
  [ "$d" -eq 0 ] && [ "${fpost:-0}" -ge 1 ] && f=PASS
  [ "$dl" -ge 1 ] && [ "$xl" -eq 0 ] && l=PASS
  local ty; ty=$(k get svc "$c" -n rkdp -o 'jsonpath={.spec.type}' 2>/dev/null)
  [ "$ty" = ClusterIP ] || l=FAIL
  r7_verdict "$cn" "$f foreign 198.51.100.50:$np -> $aip:5353 (sport $((p + 2))): DESTROY $d, still listed at the end: ${fpost:-0}" \
    "$l local NodePort flow $WKIP:$np (sport $((p + 1))): DESTROY $dl, last 10 s $a=$xl other=$ol none=$tl (between NodePort->ClusterIP and the endpoint removal: $a=$x other=$o none=$t); type now ${ty:-?}; $m, effective +$((teff - t0)) s"
  on rkB "sudo -n conntrack -D -p udp --orig-port-src $((p + 2)) >/dev/null 2>&1; true"
  r7_clean "$c" -- "$a"
}

r8_reject_case() { # mode sport-base nodeport
  local m=$1 p=$2 np=$3 c=rk8-d-$1 r=rk8-dr-$1 a=rk8-d-$1-a aip pre t0 teff tend r1
  local cn=udp_r8_reject_externalip_nodeport_last_backend_withdrawn_$m
  r8_pod "$a" "$c"; r8_np "$c" "$c" 5358 "$np"
  if ! r7_wait_eps "$c" "$a"; then case_line "$cn" FAIL "setup: endpoints '$(r7_eps "$c")' (want $a)"; r7_clean "$c" -- "$a"; return; fi
  aip=$(podip "$a")
  pre=$(on rkB "python3 $T/udp_flow.py $WKIP $((p + 9)) once $np" 2>&1 | tail -1)
  if [ "$pre" != "$a" ]; then case_line "$cn" FAIL "setup: NodePort $WKIP:$np answered '${pre:-nothing}' (want $a)"; r7_clean "$c" -- "$a"; return; fi
  ctlog_start "$c" "-p udp"; flow_start $((p + 1)) "$WKIP" "$np"; sleep 4
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $r, namespace: rkdp}
spec: {externalIPs: [$WKIP], ports: [{name: u, protocol: UDP, port: $np, targetPort: 5353}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $r-1, namespace: rkdp, labels: {kubernetes.io/service-name: $r, endpointslice.kubernetes.io/managed-by: rkdp-proof}}
addressType: IPv4
ports: [{name: u, protocol: UDP, port: 5353}]
endpoints: [{addresses: ["$aip"], conditions: {ready: false, serving: true, terminating: false}}]
EOF
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  k label pod -n rkdp "$a" "app=$c-off" --overwrite >/dev/null
  for _ in $(seq 1 30); do [ -z "$(r7_eps "$c")" ] && break; sleep 1; done
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); ctlog_stop "$c"
  r1=$(r7_gone "$c" $((p + 1)) "$a" "$t0" "$teff" "$tend" 1)
  r7_verdict "$cn" "$r1 (NodePort $WKIP:$np -> $a; reject-only $r on ExternalIP $WKIP:$np ($a serving, not ready); the NodePort's last backend withdrawn, $m, effective +$((teff - t0)) s)"
  r7_clean "$c" "$r" -- "$a"; k delete endpointslice -n rkdp "$r-1" >/dev/null 2>&1 || true
}

r7_pod rk7-x rk7-x || true; r7_pod rk7-y rk7-y || true; r7_running rk7-x || true; r7_running rk7-y || true
r8_svcdel_case live 41300 || true
r8_svcdel_case down 41310 || true
r8_extip_case live 41320 31621 10.77.0.231 || true
r8_extip_case down 41330 31622 10.77.0.232 || true
r8_foreign_case live 41340 31623 || true
r8_foreign_case down 41350 31624 || true
r8_reject_case live 41360 31625 || true
r8_reject_case down 41370 31626 || true
r7_clean -- rk7-x rk7-y
agent_ready || { helper stop agent >/dev/null 2>&1; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the r8 cases"; }
