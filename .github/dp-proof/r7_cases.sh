# shellcheck shell=bash
# r7 (RC16FC-07 r6 audit2 blockers): sourced by dataplane-keep.sh after [4i]; uses its helpers (k, ka, on, helper, eps,
# ctlog_start/stop, flow_start/stop, destroys, answers, podip, agent_ready, case_line, log) and $CP $WKIP $BUSY $T $O.
# Every case keeps a sustained UDP flow (udp_flow.py loop, fixed source port) running on rkB across the change, and runs
# twice: "live" (change applied with the agent running) and "down" (the change is made while the agent is stopped and
# reconciled by the restarted agent's adoption). NEG = rc16.
#   udp_r7_drain_then_remove_all_<m>     A draining (serving, terminating) with B ready keeps its flow; then every
#                                        endpoint is removed (both pods relabelled off, still alive): A's entry is deleted
#                                        (DESTROY) and A answers nothing from 3 s after the change
#   udp_r7_drain_then_service_delete_<m> same drain, then the Service is deleted (pods alive): DESTROY, A silent
#   udp_r7_drain_then_lb_narrow_<m>      LoadBalancer (ingress IP from status, foreign class), flows from two sources
#                                        pinned to A, A drained with B ready, then loadBalancerSourceRanges narrowed to
#                                        exclude one source: the excluded source's flow gets no answer from 3 s after
#                                        the change; the allowed source's flow is untouched (no DESTROY, answers A)
#   udp_r7_port_edit_unrelated_kept_<m>  a port-only edit (5354 -> 5355) of one Service: unrelated ClusterIP DNATs on
#                                        the old port (5354) and on the new port (5355) are untouched (no DESTROY, answer)
#   udp_r7_ipv6_change_ipv4_kept_<m>     an IPv6-only EndpointSlice change of a selectorless Service: its own IPv4 flow
#                                        and an unrelated same-port IPv4 flow are untouched
#   udp_r7_new_flow_down_lb_narrow       new flows from two sources created while the worker is stopped, then the source
#                                        ranges narrowed before the adoption: excluded source dropped, allowed kept
# Info only: udp_r7_port_edit_old_port_info (what happened to the edited Service's own old-port flow).

R7SEC=$(on rkB "ip -4 -o addr show dev host0" 2>/dev/null | python3 -I -c '
import ipaddress, sys
for line in sys.stdin:
    f = line.split()
    if "inet" not in f:
        continue
    i = ipaddress.ip_interface(f[f.index("inet") + 1])
    if str(i.ip) == sys.argv[1]:
        c = i.network.broadcast_address - 5
        c = c - 1 if c == i.ip else c
        print(f"{c}/{i.network.prefixlen}")
        break' "$WKIP" || true)
R7SECIP=${R7SEC%/*}
if [ -n "$R7SEC" ]; then on rkB "sudo -n ip addr add $R7SEC dev host0" >>"$O/dp.log" 2>&1 || true; fi
log "r7: second client source on rkB host0: ${R7SEC:-none (LB cases will report setup)}"

r7_pod() { # name app -> a UDP echo pod on the server node; preStop keeps a deleted pod alive (draining) for 300 s
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: rkdp, labels: {app: $2}}
spec:
  nodeName: $CP
  terminationGracePeriodSeconds: 400
  containers: [{name: c, image: $BUSY, command: ["udpsvd", "0", "5353", "echo", "$1"], lifecycle: {preStop: {exec: {command: ["sleep", "300"]}}}}]
EOF
}
r7_running() { for _ in $(seq 1 60); do [ "$(k get pod "$1" -n rkdp -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ] && return 0; sleep 1; done; return 1; }
r7_eps() { eps "$1" | tr ' ' '\n' | sed '/^$/d' | sort | xargs; }
r7_wait_eps() { for _ in $(seq 1 90); do [ "$(r7_eps "$1")" = "$2" ] && return 0; sleep 1; done; return 1; }
r7_cond() { k get endpointslices -n rkdp -l "kubernetes.io/service-name=$1" -o 'jsonpath={range .items[*].endpoints[*]}{.targetRef.name}={.conditions.serving}/{.conditions.terminating} {end}' 2>/dev/null; }
r7_svc() { # name selector-app port [lb-ip]  (lb-ip: type LoadBalancer, foreign class, both sources allowed, ingress set via status)
  if [ -n "${4:-}" ]; then
    ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: rkdp}
spec: {type: LoadBalancer, loadBalancerClass: rkdp.example/none, allocateLoadBalancerNodePorts: false, selector: {app: $2}, loadBalancerSourceRanges: [$WKIP/32, $R7SECIP/32], ports: [{name: u, protocol: UDP, port: $3, targetPort: 5353}]}
EOF
    k patch svc "$1" -n rkdp --subresource=status --type=merge -p "{\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"$4\"}]}}}" >/dev/null || true
  else
    ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: rkdp}
spec: {selector: {app: $2}, ports: [{name: u, protocol: UDP, port: $3, targetPort: 5353}]}
EOF
  fi
}
r7_clean() { # svc... -- pod...
  local s=1 x; for x in "$@"; do if [ "$x" = -- ]; then s=0; continue; fi
    if [ $s = 1 ]; then k delete svc "$x" -n rkdp --wait=false >/dev/null 2>&1 || true
    else k delete pod "$x" -n rkdp --grace-period=0 --force >/dev/null 2>&1 || true; fi; done; }
r7_down() { if [ "$1" = down ]; then helper stop agent >>"$O/dp.log" 2>&1 || true; fi; }
r7_up() { # mode -> the effective change time: now (live) or the agent's Ready time (down)
  if [ "$1" = down ]; then helper start agent >>"$O/dp.log" 2>&1 || true; agent_ready || true; fi; date +%s; }
r7_kept() { # ct-tag sport want from tend -> "PASS|FAIL <detail>": no DESTROY in [from, tend]; last 10 s answers want only
  local d x o t; d=$(destroys "$1" "$2" "$4" "$5"); read -r x o t < <(answers "$2" "$3" $(($5 - 10)) "$5")
  if [ "$d" -eq 0 ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ]; then echo "PASS sport $2: DESTROY $d, last 10 s $3=$x other=$o none=$t"
  else echo "FAIL sport $2: DESTROY $d, last 10 s $3=$x other=$o none=$t"; fi; }
r7_gone() { # ct-tag sport want from teff tend need-destroy(1|0) -> "PASS|FAIL <detail>": no answer from want in [teff+3, tend]
  local d x o t; d=$(destroys "$1" "$2" "$4" "$6"); read -r x o t < <(answers "$2" "$3" $(($5 + 3)) "$6")
  if [ "$x" -eq 0 ] && { [ "$7" = 0 ] || [ "$d" -ge 1 ]; }; then echo "PASS sport $2: DESTROY $d, from +3 s $3=$x other=$o none=$t"
  else echo "FAIL sport $2: DESTROY $d, from +3 s $3=$x other=$o none=$t"; fi; }
r7_verdict() { # case "PASS ..."... -> one counted line (PASS only if every part passed)
  local c=$1 v=PASS p w=""; shift; for p in "$@"; do [ "${p%% *}" = PASS ] || v=FAIL; w+="${p#* }; "; done; case_line "$c" "$v" "$w"; }

r7_drain_case() { # kind(remove_all|service_delete|lb_narrow) mode sport-base lb-ip
  local kind=$1 m=$2 p=$3 lb=${4:-} c a b ip term tdr t0 teff tend pre x o t r1 r2 dpre
  c=rk7-${kind//_/-}-$m; a=$c-a; b=$c-b
  local cn=udp_r7_drain_then_${kind}_$m
  if [ "$kind" = lb_narrow ] && [ -z "$R7SECIP" ]; then case_line "$cn" FAIL "setup: no second source address on rkB"; return; fi
  r7_svc "$c" "$c" 5353 "$lb"; r7_pod "$a" "$c"; r7_pod "$b" "$c-hold"
  if ! r7_wait_eps "$c" "$a" || ! r7_running "$b"; then case_line "$cn" FAIL "setup: endpoints '$(r7_eps "$c")' (want $a), $b not Running"; r7_clean "$c" -- "$a" "$b"; return; fi
  ip=$(k get svc "$c" -n rkdp -o 'jsonpath={.spec.clusterIP}'); [ -n "$lb" ] && ip=$lb
  if [ -n "$lb" ]; then
    pre=$(on rkB "python3 $T/udp_flow.py $lb $((p + 9)) once 5353 $WKIP" 2>&1 | tail -1)
    if [ "$pre" != "$a" ]; then case_line "$cn" FAIL "setup: one-shot probe to the LB ingress $lb from $WKIP answered '${pre:-nothing}' (want $a; status.loadBalancer.ingress=$(k get svc "$c" -n rkdp -o 'jsonpath={.status.loadBalancer.ingress[*].ip}'))"; r7_clean "$c" -- "$a" "$b"; return; fi
  fi
  ctlog_start "$c" "-p udp"; flow_start $((p + 1)) "$ip" 5353 "$WKIP"; [ "$kind" = lb_narrow ] && flow_start $((p + 2)) "$ip" 5353 "$R7SECIP"
  sleep 5
  k label pod -n rkdp "$b" "app=$c" --overwrite >/dev/null; r7_wait_eps "$c" "$a $b" || true
  k delete pod -n rkdp "$a" --wait=false >/dev/null; tdr=$(date +%s)
  for _ in $(seq 1 30); do term=$(r7_cond "$c"); [[ "$term" == *"$a=true/true"* ]] && break; sleep 1; done
  sleep 8; t0=$(date +%s)
  r7_down "$m"
  case $kind in
    remove_all) k label pod -n rkdp "$a" "app=$c-off" --overwrite >/dev/null; k label pod -n rkdp "$b" "app=$c-off" --overwrite >/dev/null
      for _ in $(seq 1 30); do [ -z "$(r7_eps "$c")" ] && break; sleep 1; done ;;
    service_delete) k delete svc "$c" -n rkdp --wait=false >/dev/null ;;
    lb_narrow) k patch svc "$c" -n rkdp --type=merge -p "{\"spec\":{\"loadBalancerSourceRanges\":[\"$WKIP/32\"]}}" >/dev/null ;;
  esac
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); [ "$kind" = lb_narrow ] && flow_stop $((p + 2)); ctlog_stop "$c"
  # precondition: while A drained with B ready (before the change), A's flow(s) kept answering A with no DESTROY
  dpre=$(destroys "$c" $((p + 1)) "$tdr" $((t0 - 1))); read -r x o t < <(answers $((p + 1)) "$a" "$tdr" "$t0")
  local predesc="drain [$term]: $a=$x other=$o none=$t DESTROY $dpre"
  local prev=PASS; { [[ "$term" == *"$a=true/true"* ]] && [ "$dpre" -eq 0 ] && [ "$x" -ge 5 ] && [ "$o" -eq 0 ]; } || prev=FAIL
  case $kind in
    remove_all|service_delete) r1=$(r7_gone "$c" $((p + 1)) "$a" "$t0" "$teff" "$tend" 1)
      r7_verdict "$cn" "$prev $predesc" "$r1 ($m: endpoints removed / Service deleted; effective +$((teff - t0)) s)" ;;
    lb_narrow) r1=$(r7_kept "$c" $((p + 1)) "$a" "$t0" "$tend"); r2=$(r7_gone "$c" $((p + 2)) "$a" "$t0" "$teff" "$tend" 0)
      r7_verdict "$cn" "$prev $predesc" "$r1 (allowed $WKIP)" "$r2 (excluded $R7SECIP, narrowed to $WKIP/32)" ;;
  esac
  r7_clean "$c" -- "$a" "$b"
}

r7_slice() { # name svc address-type address  (a manual EndpointSlice of a selectorless Service)
  ka <<EOF
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $1, namespace: rkdp, labels: {kubernetes.io/service-name: $2, endpointslice.kubernetes.io/managed-by: rkdp-proof}}
addressType: $3
endpoints: [{addresses: ["$4"], conditions: {ready: true}}]
ports: [{name: u, protocol: UDP, port: 5353}]
EOF
}

r7_port_edit_case() { # mode sport-base
  local m=$1 p=$2 e=rk7-pe-$1 u4=rk7-pu4-$1 u5=rk7-pu5-$1 ie i4 i5 t0 teff tend r1 r2 x o t d
  r7_svc "$e" rk7-x 5354; r7_svc "$u4" rk7-y 5354; r7_svc "$u5" rk7-y 5355
  if ! r7_wait_eps "$e" rk7-x || ! r7_wait_eps "$u4" rk7-y || ! r7_wait_eps "$u5" rk7-y; then
    case_line "udp_r7_port_edit_unrelated_kept_$m" FAIL "setup: endpoints $(r7_eps "$e")/$(r7_eps "$u4")/$(r7_eps "$u5")"; r7_clean "$e" "$u4" "$u5"; return; fi
  ie=$(k get svc "$e" -n rkdp -o 'jsonpath={.spec.clusterIP}'); i4=$(k get svc "$u4" -n rkdp -o 'jsonpath={.spec.clusterIP}'); i5=$(k get svc "$u5" -n rkdp -o 'jsonpath={.spec.clusterIP}')
  ctlog_start "$e" "-p udp"; flow_start $((p + 1)) "$ie" 5354; flow_start $((p + 2)) "$i4" 5354; flow_start $((p + 3)) "$i5" 5355
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  k patch svc "$e" -n rkdp --type=json -p '[{"op":"replace","path":"/spec/ports/0/port","value":5355}]' >/dev/null
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); flow_stop $((p + 2)); flow_stop $((p + 3)); ctlog_stop "$e"
  r1=$(r7_kept "$e" $((p + 2)) rk7-y "$t0" "$tend"); r2=$(r7_kept "$e" $((p + 3)) rk7-y "$t0" "$tend")
  r7_verdict "udp_r7_port_edit_unrelated_kept_$m" "$r1 (unrelated $u4 $i4:5354 = the old port)" "$r2 (unrelated $u5 $i5:5355 = the new port; $e $ie edited 5354 -> 5355, $m, effective +$((teff - t0)) s)"
  d=$(destroys "$e" $((p + 1)) "$t0" "$tend"); read -r x o t < <(answers $((p + 1)) rk7-x $((teff + 3)) "$tend")
  echo "CASE udp_r7_port_edit_old_port_info_$m INFO $e's own flow to the removed port $ie:5354: DESTROY $d, from +3 s rk7-x=$x other=$o none=$t" | tee -a "$O/cases.txt"
  r7_clean "$e" "$u4" "$u5"
}

r7_ipv6_case() { # mode sport-base
  local m=$1 p=$2 v=rk7-v6-$1 u=rk7-vu-$1 xip iv iu t0 teff tend r1 r2
  xip=$(podip rk7-x)
  ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $v, namespace: rkdp}
spec: {ports: [{name: u, protocol: UDP, port: 5354, targetPort: 5353}]}
EOF
  r7_slice "$v-v4" "$v" IPv4 "$xip"; r7_slice "$v-v6" "$v" IPv6 fd00:77::10; r7_svc "$u" rk7-y 5354
  r7_wait_eps "$u" rk7-y || true; sleep 3
  iv=$(k get svc "$v" -n rkdp -o 'jsonpath={.spec.clusterIP}'); iu=$(k get svc "$u" -n rkdp -o 'jsonpath={.spec.clusterIP}')
  local pv; pv=$(on rkB "python3 $T/udp_flow.py $iv $((p + 9)) once 5354" 2>&1 | tail -1)
  if [ "$pv" != rk7-x ]; then case_line "udp_r7_ipv6_change_ipv4_kept_$m" FAIL "setup: selectorless $v $iv:5354 (IPv4 slice -> $xip) answered '${pv:-nothing}' (want rk7-x)"; r7_clean "$v" "$u"; k delete endpointslice -n rkdp "$v-v4" "$v-v6" >/dev/null 2>&1 || true; return; fi
  ctlog_start "$v" "-p udp"; flow_start $((p + 1)) "$iv" 5354; flow_start $((p + 2)) "$iu" 5354
  sleep 6; t0=$(date +%s)
  r7_down "$m"
  r7_slice "$v-v6" "$v" IPv6 fd00:77::11
  teff=$(r7_up "$m"); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); flow_stop $((p + 2)); ctlog_stop "$v"
  r1=$(r7_kept "$v" $((p + 1)) rk7-x "$t0" "$tend"); r2=$(r7_kept "$v" $((p + 2)) rk7-y "$t0" "$tend")
  r7_verdict "udp_r7_ipv6_change_ipv4_kept_$m" "$r1 ($v's own IPv4 endpoint, unchanged)" "$r2 (unrelated $u $iu:5354; IPv6 slice fd00:77::10 -> ::11, $m, effective +$((teff - t0)) s)"
  r7_clean "$v" "$u"; k delete endpointslice -n rkdp "$v-v4" "$v-v6" >/dev/null 2>&1 || true
}

r7_new_flow_down_case() { # sport-base lb-ip
  local p=$1 lb=$2 c=rk7-nd a=rk7-nd-a pre tf tn teff tend x o t x2 o2 t2 r1 r2
  local cn=udp_r7_new_flow_down_lb_narrow
  [ -n "$R7SECIP" ] || { case_line "$cn" FAIL "setup: no second source address on rkB"; return; }
  r7_svc "$c" "$c" 5353 "$lb"; r7_pod "$a" "$c"
  r7_wait_eps "$c" "$a" || { case_line "$cn" FAIL "setup: endpoints '$(r7_eps "$c")'"; r7_clean "$c" -- "$a"; return; }
  pre=$(on rkB "python3 $T/udp_flow.py $lb $((p + 9)) once 5353 $WKIP" 2>&1 | tail -1)
  [ "$pre" = "$a" ] || { case_line "$cn" FAIL "setup: one-shot probe to the LB ingress $lb answered '${pre:-nothing}' (want $a)"; r7_clean "$c" -- "$a"; return; }
  helper stop agent >>"$O/dp.log" 2>&1 || true
  ctlog_start "$c" "-p udp"; tf=$(date +%s); flow_start $((p + 1)) "$lb" 5353 "$WKIP"; flow_start $((p + 2)) "$lb" 5353 "$R7SECIP"
  sleep 8; tn=$(date +%s)
  k patch svc "$c" -n rkdp --type=merge -p "{\"spec\":{\"loadBalancerSourceRanges\":[\"$WKIP/32\"]}}" >/dev/null; sleep 3
  teff=$(r7_up down); sleep 20; tend=$(date +%s)
  flow_stop $((p + 1)); flow_stop $((p + 2)); ctlog_stop "$c"
  read -r x o t < <(answers $((p + 1)) "$a" "$tf" "$tn"); read -r x2 o2 t2 < <(answers $((p + 2)) "$a" "$tf" "$tn")
  local prev=PASS; { [ "$x" -ge 5 ] && [ "$x2" -ge 5 ]; } || prev=FAIL
  r1=$(r7_kept "$c" $((p + 1)) "$a" "$tn" "$tend"); r2=$(r7_gone "$c" $((p + 2)) "$a" "$tn" "$teff" "$tend" 0)
  r7_verdict "$cn" "$prev new flows while the worker was stopped (kept table): allowed $a=$x/other=$o/none=$t, excluded $a=$x2/other=$o2/none=$t2" "$r1 (allowed $WKIP)" "$r2 (excluded $R7SECIP; ranges narrowed to $WKIP/32 before the adoption, agent Ready +$((teff - tn)) s)"
  r7_clean "$c" -- "$a"
}

r7_pod rk7-x rk7-x || true; r7_pod rk7-y rk7-y || true; r7_running rk7-x || true; r7_running rk7-y || true
r7_drain_case remove_all live 41100 || true
r7_drain_case remove_all down 41110 || true
r7_drain_case service_delete live 41120 || true
r7_drain_case service_delete down 41130 || true
r7_drain_case lb_narrow live 41140 10.77.0.221 || true
r7_drain_case lb_narrow down 41150 10.77.0.222 || true
r7_port_edit_case live 41160 || true
r7_port_edit_case down 41170 || true
r7_ipv6_case live 41180 || true
r7_ipv6_case down 41190 || true
r7_new_flow_down_case 41200 10.77.0.223 || true
# rk7-x / rk7-y stay for the r8 cases (r8_cases.sh deletes them)
if [ -n "$R7SEC" ]; then on rkB "sudo -n ip addr del $R7SEC dev host0" >>"$O/dp.log" 2>&1 || true; fi
agent_ready || { helper stop agent >/dev/null 2>&1; helper start agent >>"$O/dp.log"; agent_ready || log "agent not Ready after the r7 cases"; }
