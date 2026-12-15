# shellcheck shell=bash
# r9_oracle.sh (RC16FC-07 r9): the UDP conntrack cleanup is a port of upstream kube-proxy's STATELESS cleanup
# (kubernetes v1.37.3 pkg/proxy/conntrack/cleanup.go, run by the iptables proxier after a sync whose endpoint update
# touched a UDP Service's EndpointSlice). The oracle is EMPIRICAL: the same scenarios run on upstream kube-proxy
# v1.37.3 (iptables mode, kind; r9_kind.sh) and on RustKube (dataplane-keep.sh, the agent node), and the surviving UDP
# conntrack entries are compared as ROLE sets (r9_roles.py norm/verdict).
#
# Sourced by a venue driver that defines (the adapter):
#   r9k ARGS...        kubectl against the venue's cluster
#   r9ka               kubectl apply -f - (stdin)
#   r9n                run stdin as a root bash script on the MEASURED node (its netns: its conntrack table)
#   r9_stop            stop that node's proxy, leaving its dataplane in place (RustKube: default agent stop, table
#                      kept; kind: kube-proxy DaemonSet nodeSelector patched to nothing, iptables rules stay)
#   r9_start           start it again and wait for its first sync after the start (+ settle)
#   r9_sync TEFF       wait for the first sync after a live change that the API showed at epoch TEFF (+ settle)
#   r9_ev              one-line proxy evidence (kind: kube-proxy sync / conntrack-reconciler metrics; RustKube: -)
#   r9_emit ID         turn the record of ID into a CASE line (RustKube: counted verdict vs kind; kind: INFO)
# and the variables R9_OUT (out dir), R9_NODEIP (the measured node's InternalIP = the client address of every entry),
# R9_BNODE (node name for the backend pods), R9_IMG (busybox image), R9_VERSION (what the venue runs).
#
# Every scenario injects synthetic UDP conntrack entries on the measured node (conntrack -I, 1200 s timeout, one fixed
# client source port per entry, so nothing but the proxy can remove them within the run) right before the change,
# then reads back which of them survive after the proxy's first sync following the change. Roles: client (the node
# address as source), NodeAddr (the node address as NodePort destination), ClusterIP, ExternalIP(2), Z-ClusterIP /
# Z-ExternalIP (a selectorless UDP Service with NO EndpointSlice), foreign (198.51.100.50, no cluster address), pod-A /
# pod-B / pod-C (backend pods; C never serves the scenario's Service); ports: port (5353), nodePort, p<n>.
# Standard entries of a scenario Service S (UDP 5353, NodePort, one ExternalIP):
#   ClusterIP:port => pod-A, pod-B, pod-C, ClusterIP:port (un-NATed);  NodeAddr:nodePort => pod-A, pod-B, pod-C,
#   NodeAddr:nodePort (un-NATed);  ExternalIP:port => pod-A, pod-B;  foreign:nodePort => pod-A, pod-B (a foreign DNAT on
#   the NodePort number);  foreign:port => foreign:port (unrelated, un-NATed).
# No scenario puts a ClusterIP:port equal to a NodePort number: that overlap is RustKube's one deliberate deviation
# (a ClusterIP:port destination is never swept by the port-only NodePort filter) and stays a RustKube-only case
# (udp_overlap_clusterip_kept in dataplane-keep.sh), never compared with kind.
# Scenarios (ID = <scenario>_<mode>; live = change made with the proxy running, down = change made while it is
# stopped and reconciled by the restarted proxy = adoption):
#   restart_no_udp_slice_down        no UDP EndpointSlice anywhere in the cluster (premise checked), a selectorless UDP
#                                    Service Z: restart, no change
#   restart_udp_slice_down           Z plus S (backend A): restart, no change (live endpoints' entries must survive)
#   service_only_change_live         S (A): annotation + a second ExternalIP added; the EndpointSlice is NOT rewritten
#                                    (premise: its resourceVersion is unchanged)
#   endpoint_removed_{live,down}     S (A, B): B's label removed -> S has A
#   service_emptied_{live,down}      S (A, B): S's selector set to match nothing (one EndpointSlice update) -> empty
#   nodeport_backend_changed_{live,down}  S (A): B labelled on, then A off -> S has B
# shellcheck disable=SC2154  # R9_OUT R9_NODEIP R9_BNODE R9_IMG R9_VERSION come from the venue driver

R9_HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
R9_ROLES=$R9_HERE/r9_roles.py
R9_NS=rkr9; R9_FOREIGN=198.51.100.50; R9_SETS=$R9_OUT/r9-sets.jsonl
mkdir -p "$R9_OUT"; : >"$R9_SETS"
r9log() { echo "$(date -u +%FT%TZ) r9 $*" | tee -a "$R9_OUT/r9.log" >&2; }
r9len() { python3 -I -c 'import json, sys
try: print(len(json.load(sys.stdin)))
except ValueError: print(-1)'; }
r9_svcip() { r9k get svc "$1" -n "$R9_NS" -o 'jsonpath={.spec.clusterIP}' 2>/dev/null; }
r9_podip() { r9k get pod "$1" -n "$R9_NS" -o 'jsonpath={.status.podIP}' 2>/dev/null; }
r9_eps() { # svc -> sorted endpoint pod names of its EndpointSlices
  r9k get endpointslices -n "$R9_NS" -l "kubernetes.io/service-name=$1" -o 'jsonpath={range .items[*].endpoints[*]}{.targetRef.name}{"\n"}{end}' 2>/dev/null | sed '/^$/d' | sort | xargs; }
r9_wait_eps() { for _ in $(seq 1 90); do [ "$(r9_eps "$1")" = "$2" ] && return 0; sleep 1; done; return 1; }
r9_slice_rv() { r9k get endpointslices -n "$R9_NS" -l "kubernetes.io/service-name=$1" -o 'jsonpath={range .items[*]}{.metadata.name}@{.metadata.resourceVersion} {end}' 2>/dev/null; }
r9_udp_slices() { # -> "<count> <ns/name>..." of every EndpointSlice in the cluster with a UDP port
  r9k get endpointslices -A -o json 2>/dev/null | python3 -I -c 'import json, sys
try: d = json.load(sys.stdin)
except ValueError: print("-1 unreadable"); sys.exit()
u = [s["metadata"]["namespace"] + "/" + s["metadata"]["name"] for s in d.get("items", [])
     if any((p.get("protocol") or "TCP") == "UDP" for p in (s.get("ports") or []))]
print(len(u), " ".join(u))'; }
r9_label() { # key on|off pod-letter...
  local key=$1 v=$2 p; shift 2
  for p in "$@"; do
    if [ "$v" = on ]; then r9k label pod -n "$R9_NS" "r9-$p" "$key=on" --overwrite >/dev/null
    else r9k label pod -n "$R9_NS" "r9-$p" "$key-" >/dev/null 2>&1 || true; fi
  done; }

r9_pods() { # the shared backends A, B, C (UDP echo on 5353); scenarios select them by a per-scenario label key
  local p
  r9ka <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $R9_NS}
EOF
  for _ in $(seq 1 60); do r9k get serviceaccount default -n "$R9_NS" >/dev/null 2>&1 && break; sleep 1; done
  for p in a b c; do r9ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: r9-$p, namespace: $R9_NS, labels: {r9-pod: "$p"}}
spec:
  nodeName: $R9_BNODE
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers: [{name: c, image: "$R9_IMG", command: ["udpsvd", "0", "5353", "echo", "r9-$p"]}]
EOF
  done
  for _ in $(seq 1 120); do
    R9_A=$(r9_podip r9-a); R9_B=$(r9_podip r9-b); R9_C=$(r9_podip r9-c)
    [ -n "$R9_A" ] && [ -n "$R9_B" ] && [ -n "$R9_C" ] && [ "$(r9k get pods -n "$R9_NS" -o 'jsonpath={.items[*].status.phase}')" = "Running Running Running" ] && return 0
    sleep 1; done
  return 1; }

r9_svc() { # name nodePort selector-key externalIP...
  local n=$1 np=$2 key=$3; shift 3
  local ext; ext=$(printf '%s, ' "$@"); ext=${ext%, }
  r9ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $n, namespace: $R9_NS}
spec: {type: NodePort, externalIPs: [$ext], selector: {$key: "on"}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $np}]}
EOF
}
r9_zsvc() { # name externalIP: selectorless UDP Service, no EndpointSlice
  r9ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: $R9_NS}
spec: {externalIPs: [$2], ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353}]}
EOF
}

r9_std() { # id nodePort externalIP initial-backend-letter...: Service S of the scenario + its standard entries
  local id=$1 np=$2 ext=$3 cip; shift 3
  R9_KEY=r9-${id//_/-}; R9_SVC=$R9_KEY; R9_NP=$np; R9_EXT=$ext
  [ $# -gt 0 ] && r9_label "$R9_KEY" on "$@"
  r9_svc "$R9_SVC" "$np" "$R9_KEY" "$ext"; R9_CLEAN+=("$R9_SVC")
  local want; want=$(for p in "$@"; do echo "r9-$p"; done | sort | xargs)
  r9_wait_eps "$R9_SVC" "$want" || { R9_SETUP_ERR="$R9_SVC endpoints '$(r9_eps "$R9_SVC")' (want '$want')"; return 1; }
  cip=$(r9_svcip "$R9_SVC"); [ -n "$cip" ] || { R9_SETUP_ERR="$R9_SVC has no ClusterIP"; return 1; }
  R9_E+=("$cip 5353 $R9_A 5353" "$cip 5353 $R9_B 5353" "$cip 5353 $R9_C 5353" "$cip 5353 $cip 5353"
    "$R9_NODEIP $np $R9_A 5353" "$R9_NODEIP $np $R9_B 5353" "$R9_NODEIP $np $R9_C 5353" "$R9_NODEIP $np $R9_NODEIP $np"
    "$ext 5353 $R9_A 5353" "$ext 5353 $R9_B 5353"
    "$R9_FOREIGN $np $R9_A 5353" "$R9_FOREIGN $np $R9_B 5353" "$R9_FOREIGN 5353 $R9_FOREIGN 5353")
  R9_ROLEARGS+=(--role "ClusterIP=$cip" --role "ExternalIP=$ext" --port "nodePort=$np")
}
r9_z() { # id externalIP: the selectorless Service Z + its entries
  local z=r9z-${1//_/-} zip; R9_CLEAN+=("$z")
  r9_zsvc "$z" "$2"
  for _ in $(seq 1 30); do zip=$(r9_svcip "$z"); [ -n "$zip" ] && break; sleep 1; done
  [ -n "$zip" ] || { R9_SETUP_ERR="$z has no ClusterIP"; return 1; }
  [ -z "$(r9_slice_rv "$z")" ] || { R9_SETUP_ERR="selectorless $z has an EndpointSlice: $(r9_slice_rv "$z")"; return 1; }
  R9_E+=("$zip 5353 $R9_A 5353" "$zip 5353 $zip 5353" "$2 5353 $R9_A 5353")
  R9_ROLEARGS+=(--role "Z-ClusterIP=$zip" --role "Z-ExternalIP=$2")
}

r9_inject() { # base -> number of entries injected (R9_E, client source ports base..)
  local base=$1 i=0 e d dp r rp s="ok=0"
  for e in "${R9_E[@]}"; do
    read -r d dp r rp <<<"$e"
    s+=$'\n'"conntrack -I -p udp -s $R9_NODEIP -d $d --sport $((base + i)) --dport $dp -r $r -q $R9_NODEIP --reply-port-src $rp --reply-port-dst $((base + i)) -t 1200 >/dev/null 2>&1 && ok=\$((ok + 1))"
    i=$((i + 1))
  done
  s+=$'\necho $ok'
  r9n <<<"$s" 2>>"$R9_OUT/r9.log" | tail -1; }
r9_capture() { # base n -> JSON role list of the surviving injected entries
  r9n <<<"conntrack -L -p udp -s $R9_NODEIP 2>/dev/null; true" 2>>"$R9_OUT/r9.log" \
    | python3 -I "$R9_ROLES" norm --client "$R9_NODEIP" --sports "$1-$(($1 + $2 - 1))" "${R9_ROLEARGS[@]}"; }
r9_purge() { # base n
  r9n <<<"for p in \$(seq $1 $(($1 + $2 - 1))); do conntrack -D -p udp -s $R9_NODEIP --orig-port-src \$p >/dev/null 2>&1; done; true" >/dev/null 2>&1 || true; }
r9_record() { python3 -I "$R9_ROLES" record "$R9_SETS" "$@" --version "$R9_VERSION"; }

r9_case() { # scenario mode base setup-fn change-fn
  local id=$1_$2 m=$2 base=$3 setupf=$4 changef=$5 n inj pre post ev0 ev1 teff stopped=0
  R9_E=(); R9_CLEAN=(); R9_SETUP_ERR=""; R9_NOTE=""
  R9_ROLEARGS=(--role "NodeAddr=$R9_NODEIP" --role "foreign=$R9_FOREIGN" --role "pod-A=$R9_A" --role "pod-B=$R9_B" --role "pod-C=$R9_C" --port port=5353)
  r9log "[$id] setup"
  "$setupf" "$id" || true
  if [ -z "$R9_SETUP_ERR" ]; then
    sleep 8   # whatever cleanup the setup's own EndpointSlice writes triggered has run before the entries exist
    n=${#R9_E[@]}; inj=$(r9_inject "$base")
    if [ "$m" = down ]; then r9_stop; stopped=1; fi
    pre=$(r9_capture "$base" "$n" | r9len); ev0=$(r9_ev)
    r9log "[$id] $inj/$n injected, $pre present; change ($m)"
    "$changef" "$id" || true
  fi
  if [ -n "$R9_SETUP_ERR" ]; then
    r9log "[$id] SETUP: $R9_SETUP_ERR"; r9_record "$id" --setup "$R9_SETUP_ERR"
    [ "$stopped" = 1 ] && r9_start
  else
    teff=$(date +%s)
    if [ "$m" = down ]; then r9_start; else r9_sync "$teff"; fi
    ev1=$(r9_ev); post=$(r9_capture "$base" "$n")
    r9_record "$id" --set "$post" --pre "$pre" --want "$n" --note "injected $inj; ${R9_NOTE:-}; proxy ${ev0:--} -> ${ev1:--}"
  fi
  r9_emit "$id"
  r9_purge "$base" "${n:-16}"
  local s; for s in "${R9_CLEAN[@]}"; do r9k delete svc "$s" -n "$R9_NS" --wait=false >/dev/null 2>&1 || true; done
  sleep 3
}

# --- setups (arg: id) ---
# r10 (coordinator 2026-12-14, audit2 on FC-07 r10): R10-1 a NONLOCAL ExternalIP Service whose port equals another
# Service's NodePort, both served by B; B is withdrawn from the ExternalIP Service only (the NodePort keeps it).
# R10-2 a selectorless NodePort Service whose only endpoint B arrives in two EndpointSlices with (ready, serving,
# terminating) = (false, true, true) and (false, false, false); a stale NodePort entry DNATed to C (never an endpoint).
r10s_shared_np() { local id=$1 X=${R10_X:-203.0.113.40} P=${R10_P:-31740}
  R9_KEY=r9-${id//_/-}; R9_KX=${R9_KEY}-x; local kn=${R9_KEY}-n
  r9_label "$R9_KX" on b; r9_label "$kn" on b
  r9ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: ${R9_KEY}x, namespace: $R9_NS}
spec: {externalIPs: [$X], selector: {$R9_KX: "on"}, ports: [{name: u, protocol: UDP, port: $P, targetPort: 5353}]}
---
apiVersion: v1
kind: Service
metadata: {name: ${R9_KEY}n, namespace: $R9_NS}
spec: {type: NodePort, selector: {$kn: "on"}, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $P}]}
EOF
  R9_CLEAN+=("${R9_KEY}x" "${R9_KEY}n"); R9_SVC=${R9_KEY}x
  r9_wait_eps "${R9_KEY}x" r9-b && r9_wait_eps "${R9_KEY}n" r9-b || { R9_SETUP_ERR="endpoints x '$(r9_eps "${R9_KEY}x")' n '$(r9_eps "${R9_KEY}n")' (want r9-b)"; return 1; }
  R9_E+=("$X $P $R9_B 5353" "$R9_NODEIP $P $R9_B 5353" "$R9_FOREIGN $P $R9_B 5353")
  # r13c: the local variant's ExternalIP IS the node address (already the NodeAddr role); naming it twice made r9_roles.py
  # exit ("value given two names") = an empty, unparsable role set on every side (r13 pair 49428430766, kind included)
  if [ "$X" = "$R9_NODEIP" ]; then R9_ROLEARGS+=(--port "nodePort=$P"); else R9_ROLEARGS+=(--role "ExternalIP=$X" --port "nodePort=$P"); fi; }
r10c_shared_np() { r9_label "$R9_KX" off b
  r9_wait_eps "$R9_SVC" "" || R9_SETUP_ERR="after withdrawing B from $R9_SVC: endpoints '$(r9_eps "$R9_SVC")'"
  R9_NOTE="B withdrawn from the ExternalIP Service; the NodePort Service on the same port number still selects B"; }
r10s_np_noserving() { local id=$1 P=31742 cip
  R9_KEY=r9-${id//_/-}; R9_SVC=$R9_KEY
  r9ka <<EOF
apiVersion: v1
kind: Service
metadata: {name: $R9_KEY, namespace: $R9_NS}
spec: {type: NodePort, ports: [{name: u, protocol: UDP, port: 5353, targetPort: 5353, nodePort: $P}]}
EOF
  R9_CLEAN+=("$R9_KEY")
  for _ in $(seq 1 30); do cip=$(r9_svcip "$R9_KEY"); [ -n "$cip" ] && break; sleep 1; done
  [ -n "$cip" ] || { R9_SETUP_ERR="$R9_KEY has no ClusterIP"; return 1; }
  R9_E+=("$R9_NODEIP $P $R9_C 5353" "$R9_NODEIP $P $R9_B 5353" "$cip 5353 $R9_C 5353")
  R9_ROLEARGS+=(--role "ClusterIP=$cip" --port "nodePort=$P"); }
r10c_np_noserving() { local n c
  for n in 1:false:true:true 2:false:false:false; do IFS=: read -r i rd sv tm <<<"$n"
    r9ka <<EOF
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $R9_SVC-$i, namespace: $R9_NS, labels: {kubernetes.io/service-name: $R9_SVC}}
addressType: IPv4
ports: [{name: u, protocol: UDP, port: 5353}]
endpoints: [{addresses: ["$R9_B"], conditions: {ready: $rd, serving: $sv, terminating: $tm}}]
EOF
  done
  c=$(r9k get endpointslices -n "$R9_NS" -l "kubernetes.io/service-name=$R9_SVC" -o 'jsonpath={.items[*].metadata.name}' 2>/dev/null | wc -w)
  [ "$c" = 2 ] || R9_SETUP_ERR="want 2 EndpointSlices for $R9_SVC, got $c"
  R9_NOTE="two EndpointSlices for B: (ready, serving, terminating) = (false, true, true) and (false, false, false); stale entries DNATed to C"; }
r9s_restart_none() {
  local u; u=$(r9_udp_slices)
  [ "${u%% *}" = 0 ] || { R9_SETUP_ERR="premise: UDP EndpointSlices present in the cluster: $u"; return 1; }
  r9_z "$1" 203.0.113.11; }
r9s_restart_slice() { r9_z "$1" 203.0.113.13 && r9_std "$1" 31711 203.0.113.12 a; }
r9s_svc_only() { r9_std "$1" 31712 203.0.113.14 a || return 1
  R9_E+=("203.0.113.15 5353 $R9_A 5353" "203.0.113.15 5353 $R9_B 5353"); R9_ROLEARGS+=(--role "ExternalIP2=203.0.113.15"); }
r9s_ep_removed_live() { r9_std "$1" 31713 203.0.113.16 a b; }
r9s_ep_removed_down() { r9_std "$1" 31714 203.0.113.17 a b; }
r9s_emptied_live() { r9_std "$1" 31715 203.0.113.18 a b; }
r9s_emptied_down() { r9_std "$1" 31716 203.0.113.19 a b; }
r9s_np_changed_live() { r9_std "$1" 31717 203.0.113.20 a; }
r9s_np_changed_down() { r9_std "$1" 31718 203.0.113.21 a; }

# --- changes (arg: id); each returns once the API shows the change ---
r9c_none() { local u; u=$(r9_udp_slices); R9_NOTE="no change; UDP EndpointSlices in the cluster: ${u:-?}"; }
r9c_svc_only() {
  local rv0 rv1; rv0=$(r9_slice_rv "$R9_SVC")
  r9k annotate svc "$R9_SVC" -n "$R9_NS" rkdp.example/r9=changed --overwrite >/dev/null
  r9k patch svc "$R9_SVC" -n "$R9_NS" --type=merge -p "{\"spec\":{\"externalIPs\":[\"$R9_EXT\",\"203.0.113.15\"]}}" >/dev/null
  sleep 5; rv1=$(r9_slice_rv "$R9_SVC")
  R9_NOTE="annotation + ExternalIP 203.0.113.15 added; EndpointSlice ${rv0:-none} -> ${rv1:-none}"
  [ "$rv0" = "$rv1" ] || R9_SETUP_ERR="premise: the Service-only change rewrote the EndpointSlice (${rv0:-none} -> ${rv1:-none})"; }
r9c_ep_removed() { r9_label "$R9_KEY" off b
  r9_wait_eps "$R9_SVC" r9-a || R9_SETUP_ERR="after removing B: endpoints '$(r9_eps "$R9_SVC")'"; R9_NOTE="B removed"; }
r9c_emptied() { r9k patch svc "$R9_SVC" -n "$R9_NS" --type=merge -p "{\"spec\":{\"selector\":{\"$R9_KEY\":\"none\"}}}" >/dev/null
  r9_wait_eps "$R9_SVC" "" || R9_SETUP_ERR="after emptying: endpoints '$(r9_eps "$R9_SVC")'"; R9_NOTE="selector matches nothing"; }
r9c_np_changed() { r9_label "$R9_KEY" on b
  r9_wait_eps "$R9_SVC" "r9-a r9-b" || { R9_SETUP_ERR="after adding B: endpoints '$(r9_eps "$R9_SVC")'"; return 1; }
  sleep 3; r9_label "$R9_KEY" off a
  r9_wait_eps "$R9_SVC" r9-b || R9_SETUP_ERR="after removing A: endpoints '$(r9_eps "$R9_SVC")'"; R9_NOTE="B added, then A removed"; }

r9_all() { # the scenario list (restart_no_udp_slice first: it needs a cluster without any UDP EndpointSlice)
  if ! r9_pods; then
    local id; for id in restart_no_udp_slice_down restart_udp_slice_down service_only_change_live endpoint_removed_live endpoint_removed_down \
      service_emptied_live service_emptied_down nodeport_backend_changed_live nodeport_backend_changed_down \
      r10_shared_np_extip_withdrawn_live r10_np_no_serving_entry_live r10_local_shared_np_extip_withdrawn_live; do
      r9_record "$id" --setup "backend pods r9-a/b/c not Running with IPs: $(r9k get pods -n "$R9_NS" -o wide 2>&1 | tail -n 3 | tr '\n' ' ')"; r9_emit "$id"; done
    return; fi
  r9log "backends A=$R9_A B=$R9_B C=$R9_C; measured node $R9_NODEIP; $R9_VERSION"
  r9_case restart_no_udp_slice down 42000 r9s_restart_none r9c_none
  r9_case restart_udp_slice down 42020 r9s_restart_slice r9c_none
  r9_case service_only_change live 42040 r9s_svc_only r9c_svc_only
  r9_case endpoint_removed live 42060 r9s_ep_removed_live r9c_ep_removed
  r9_case endpoint_removed down 42080 r9s_ep_removed_down r9c_ep_removed
  r9_case service_emptied live 42100 r9s_emptied_live r9c_emptied
  r9_case service_emptied down 42120 r9s_emptied_down r9c_emptied
  r9_case nodeport_backend_changed live 42140 r9s_np_changed_live r9c_np_changed
  r9_case nodeport_backend_changed down 42160 r9s_np_changed_down r9c_np_changed
  r9_case r10_shared_np_extip_withdrawn live 42180 r10s_shared_np r10c_shared_np
  r9_case r10_np_no_serving_entry live 42200 r10s_np_noserving r10c_np_noserving
  # r12: the same with the ExternalIP = the measured node's own address (local); kind decides the expected set
  R10_X=$R9_NODEIP R10_P=31744 r9_case r10_local_shared_np_extip_withdrawn live 42220 r10s_shared_np r10c_shared_np
  r9k delete namespace "$R9_NS" --wait=false >/dev/null 2>&1 || true
}
