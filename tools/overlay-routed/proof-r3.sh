#!/usr/bin/env bash
# Overlay r3 proof on the venue of setup.sh, run on the host as the driver user:
#   rkV  $NET.1.11  single-node `rustkube server` (its own Node rkv, workers join with a bootstrap token)
#   rkW  worker `rustkube agent` ($NET.2.11, another subnet: RK_OVR_LAYOUT=routed; $NET.1.12: onlink)
# MODE=routed (venue routed; the host drops every forwarded pod-range packet, so pod traffic between the
#   subnets only passes inside VXLAN): the server runs --pod-network-backend vxlan and the worker gets NO
#   backend / VNI / port flag. Checks: the worker took the cluster's vxlan / VNI 1 / port 8472 (r3 slices 1-2),
#   both directions of the overlay route, pod <-> pod across the subnets, `pods/proxy` and server host -> pod;
#   last, a second agent with an explicit --vxlan-vni 4242 refuses to start naming the cluster's VNI / port.
#   Graded: POD_TO_POD. Preconditions: SERVER_READY, SERVER_NODE_READY, WORKER_READY, POD_READY,
#   WORKER_HOST_TO_POD.
# MODE=onlink (venue onlink: one L2 segment): both run --pod-network-backend auto, and rkW already has a
#   K3s-Flannel-like vxlan device flannel.1 on VNI 1 / UDP 8472 (a true collision). The worker must refuse
#   to take it (no rk.vxlan, flannel.1 untouched), still write its default CNI config at the host-gw MTU
#   (F-197: no `mtu` key) and run pods that reach the server's pods over host-gw. Graded: WORKER_READY (a
#   withheld conflist keeps the kubelet's NetworkReady=false, so the Node never goes Ready: the pre-F-197
#   symptom). Preconditions: SERVER_READY, SERVER_NODE_READY, WORKER_JOINED (its Node exists),
#   WORKER_DEVICE_REFUSED.
# EXPECT=pass (default) needs every check PASS. EXPECT=fail is the negative control (a pre-r3 binary): it
# succeeds only when every precondition of the mode PASSES and the graded check FAILS, so a broken venue,
# image pull or pod never reads as a red control.
# Env: KIT (bin/rustkube + kubectl), RK_OVR_NET (as setup.sh), EXPECT, MODE.
# Output: $KIT/overlay-r3-report.txt ("CHECK <name> PASS|FAIL <detail>") and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_OVR_NET:-10.78}
EXPECT=${EXPECT:-pass}
MODE=${MODE:-routed}
case "$MODE" in
  routed) W=$NET.2.11; BACKEND=vxlan; WFLAGS=""; GRADE=POD_TO_POD
    PRE="SERVER_READY SERVER_NODE_READY WORKER_READY POD_READY WORKER_HOST_TO_POD" ;;
  onlink) W=$NET.1.12; BACKEND=auto; WFLAGS="--pod-network-backend auto"; GRADE=WORKER_READY
    PRE="SERVER_READY SERVER_NODE_READY WORKER_JOINED WORKER_DEVICE_REFUSED" ;;
  *) echo "bad MODE $MODE"; exit 2 ;;
esac
B=$KIT/bin/rustkube
REPORT=$KIT/overlay-r3-report.txt
IMG_AG=registry.k8s.io/e2e-test-images/agnhost:2.52
V=$NET.1.11
TOKEN="ovrrr3.$(openssl rand -hex 8)"   # id: exactly 6 [a-z0-9]
FAILS=0
# Hard bounds (the F-209 control once hung a kubectl call until the job timeout): 200 s per ssh command
# (the refusal step's agent runs up to 150 s), 60 s per kubectl call (`k wait` passes its own).
on() { local n=$1; shift; timeout 200 ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
k() { local t=60; [ "${1:-}" = wait ] && t=330; timeout "$t" "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=20s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
# Wall-clock bound: a slow call (a proxy dial timing out) must not stretch it (F-209 r7 ctl-tip: 60 s took 65 min).
waitfor() { local end=$((SECONDS + $1)); shift; while :; do "$@" >/dev/null 2>&1 && return 0; [ "$SECONDS" -ge "$end" ] && return 1; sleep 2; done; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  for M in rkV rkW; do
    on $M 'echo "== links"; ip -d link show; echo "== routes"; ip route show table all; echo "== rules"; ip rule; echo "== neigh"; ip neigh show; echo "== fdb"; bridge fdb show 2>/dev/null | grep -v permanent\ self\ master; echo "== cni"; sudo -n find / -xdev -path "*/cni/net.d/*" -name "*.conflist" -exec sh -c "echo {}; cat {}" \; 2>/dev/null' > "$KIT/logs/$M-net.txt" 2>&1
    for f in rk-server rk-agent rk-agent-4242 rk-rt; do
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" > "$KIT/logs/$M-$f.log"
    done
  done
  k get nodes -o wide > "$KIT/logs/k.txt" 2>&1; k get pods -A -o wide >> "$KIT/logs/k.txt" 2>&1
  k get events -A >> "$KIT/logs/k.txt" 2>&1
  local graded pre=0 c
  graded=$(grep -c "^CHECK $GRADE FAIL" "$REPORT")
  for c in $PRE; do grep -q "^CHECK $c PASS" "$REPORT" && pre=$((pre + 1)); done
  local want; want=$(wc -w <<<"$PRE")
  if [ "$EXPECT" = fail ]; then
    if [ "$graded" -ge 1 ] && [ "$pre" = "$want" ]; then echo "OVERLAY_R3_RESULT CONTROL_RED ($GRADE failed as required, all $want preconditions passed; mode=$MODE fails=$FAILS)" | tee -a "$REPORT"; exit 0; fi
    echo "OVERLAY_R3_RESULT CONTROL_NOT_RED (preconditions=$pre/$want, ${GRADE}_failed=$graded, mode=$MODE: the pre-fix binary passed, or the venue / pod never came up)" | tee -a "$REPORT"; exit 1
  fi
  if [ "$FAILS" = 0 ]; then echo "OVERLAY_R3_RESULT PASS" | tee -a "$REPORT"; exit 0; fi
  echo "OVERLAY_R3_RESULT FAIL fails=$FAILS" | tee -a "$REPORT"; exit 1
}

: > "$REPORT"
echo "OVERLAY_R3 bin_sha256=$(sha256sum "$B" | cut -c1-64) expect=$EXPECT mode=$MODE started=$(date -u +%FT%TZ)" | tee -a "$REPORT"
step "install the binary"
for M in rkV rkW; do sudo install -m 0755 "$B" "/var/lib/machines/$M/usr/local/bin/rustkube"; done
via_gw() { on rkW "ip route get $V" | grep -q " via "; }
if [ "$MODE" = routed ]; then
  pass_if NOT_ON_LINK "rkW -> $V: $(on rkW "ip route get $V" | head -1)" via_gw
else
  pass_if ON_LINK "rkW -> $V: $(on rkW "ip route get $V" | head -1)" eval '! via_gw'
fi

step "server rkV (--pod-network-backend $BACKEND, its own Node)"
R=/var/lib/machines/rkV
sudo install -d -m 0700 "$R/etc/rustkube"
printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens"
on rkV "sudo -n bash -c 'rm -rf /var/lib/rustkube; setsid -f /usr/local/bin/rustkube server --advertise-host $V --bootstrap-token-file /etc/rustkube/bootstrap-tokens --pod-network-backend $BACKEND > /var/log/rk-server.log 2>&1 < /dev/null'"
waitfor 120 sudo test -s "$R/var/lib/rustkube/admin.kubeconfig"
sudo cat "$R/var/lib/rustkube/admin.kubeconfig" > "$KIT/admin.kubeconfig"; chmod 0600 "$KIT/admin.kubeconfig"
readyz_ok() { [ "$(k get --raw /readyz 2>/dev/null)" = ok ]; }
waitfor 120 readyz_ok
pass_if SERVER_READY "readyz" readyz_ok
readyz_ok || { on rkV 'sudo -n tail -n 20 /var/log/rk-server.log'; finish; }
node_ready() { [ "$(k get node "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 240 node_ready rkv
pass_if SERVER_NODE_READY "rkv Ready" node_ready rkv
node_ready rkv || { on rkV 'sudo -n tail -n 20 /var/log/rk-server.log'; finish; }

step "worker rkW ($W)"
if [ "$MODE" = onlink ]; then
  # A K3s-Flannel-like device on the cluster's VNI and port: our rk.vxlan must not take it over.
  on rkW "sudo -n bash -c 'ip link add flannel.1 type vxlan id 1 dstport 8472 local $W dev host0 nolearning && ip link set flannel.1 up'"
fi
# The cluster CA, as the admin kubeconfig carries it.
k config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$KIT/ca.crt"
sudo install -m 0644 "$KIT/ca.crt" /var/lib/machines/rkW/etc/rustkube-ca.crt
on rkW "sudo -n bash -c 'rm -rf /var/lib/rustkube-agent /run/rustkube; mkdir -p /var/lib/rustkube-agent/kubelet/pods /var/lib/rustkube-agent/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-ovr-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-ovr-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
waitfor 30 on rkW 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: rkW rt.sock not up"
on rkW "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw $WFLAGS > /var/log/rk-agent.log 2>&1 < /dev/null'"
node_joined() { k get node rkw >/dev/null 2>&1; }
waitfor 180 node_joined
pass_if WORKER_JOINED "Node rkw registered" node_joined
if [ "$MODE" = onlink ]; then
  # Before Ready: a pre-F-197 binary never gets there with the device refused.
  refused() { ! on rkW 'ip link show rk.vxlan' >/dev/null 2>&1 && on rkW 'ip -d link show flannel.1' | grep -qE "vxlan id 1 .*dstport 8472 "; }
  sleep 15 # a few node-network passes
  pass_if WORKER_DEVICE_REFUSED "rkW: rk.vxlan $(on rkW 'ip link show rk.vxlan >/dev/null 2>&1 && echo present || echo absent'), flannel.1 [$(on rkW 'ip -d link show flannel.1' | grep -o 'vxlan id [0-9]* .*dstport [0-9]*' | head -1)]" refused
  echo "rkW device / conflist lines: $(on rkW 'sudo -n grep -m4 -E "flannel.1|default_config" /var/log/rk-agent.log' 2>/dev/null)"
fi
waitfor 240 node_ready rkw
pass_if WORKER_READY "rkw Ready (flags: ${WFLAGS:-none})" node_ready rkw
node_ready rkw || { on rkW 'sudo -n tail -n 20 /var/log/rk-agent.log'; finish; }
AGENT_NET=$(on rkW 'sudo -n grep -m1 -E "pod_network .*backend=" /var/log/rk-agent.log' 2>/dev/null)
echo "agent: $AGENT_NET"
CV=$(k get node rkv -o jsonpath='{.spec.podCIDR}'); CW=$(k get node rkw -o jsonpath='{.spec.podCIDR}')

step "overlay state ($MODE)"
if [ "$MODE" = routed ]; then
  took() { [[ "$AGENT_NET" == *"backend=vxlan vxlan_vni=1 vxlan_port=8472"* ]] && on rkW 'ip -d link show rk.vxlan' | grep -qE "vxlan id 1 .*dstport 8472 "; }
  pass_if WORKER_TOOK_CLUSTER_VXLAN "rkW agent: [$AGENT_NET] rk.vxlan: [$(on rkW 'ip -d link show rk.vxlan 2>&1' | grep -o 'vxlan id [0-9]* .*dstport [0-9]*' | head -1)]" took
  route() { on "$1" 'ip route show proto 82' | grep -q "^$2 via $3 dev rk.vxlan "; }
  waitfor 90 route rkV "$CW" "$W"
  pass_if SERVER_OVERLAY_ROUTE "rkV: $(on rkV 'ip route show proto 82' | tr '\n' ';')" route rkV "$CW" "$W"
  waitfor 90 route rkW "$CV" "$V"
  pass_if WORKER_OVERLAY_ROUTE "rkW: $(on rkW 'ip route show proto 82' | tr '\n' ';')" route rkW "$CV" "$V"
else
  took() { [[ "$AGENT_NET" == *"backend=auto vxlan_vni=1 vxlan_port=8472"* ]]; }
  pass_if WORKER_RUNS_AUTO "rkW agent: [$AGENT_NET]" took
  conf() { on rkW 'sudo -n sh -c "cat /var/lib/rustkube-agent/cni/net.d/*.conflist"' 2>/dev/null; }
  conf_default() { local c; c=$(conf); [ -n "$c" ] && ! grep -q '"mtu"' <<<"$c"; }
  waitfor 60 conf_default
  pass_if WORKER_CONFLIST_DEFAULT_MTU "rkW conflist: $(conf | tr -d ' \n' | head -c 300)" conf_default
fi

step "pods"
k run agn-w --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkw"}}' --command -- /agnhost netexec --http-port=8080
k run agn-v --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkv"}}' --command -- /agnhost netexec --http-port=8080
pods_ready() { k wait --for=condition=Ready pod/agn-w pod/agn-v --timeout=300s; }
pass_if POD_READY "agn-w Ready on rkw, agn-v Ready on rkv" pods_ready
grep -q '^CHECK POD_READY FAIL' "$REPORT" && { k describe pod agn-w | tail -n 20; finish; }
PW=$(k get pod agn-w -o jsonpath='{.status.podIP}'); PV=$(k get pod agn-v -o jsonpath='{.status.podIP}')
host_to_pod() { [ "$(on rkW "curl -sS -m 5 http://$PW:8080/hostname" 2>/dev/null)" = agn-w ]; }
waitfor 30 host_to_pod
pass_if WORKER_HOST_TO_POD "rkW -> $PW:8080/hostname" host_to_pod
grep -q '^CHECK WORKER_HOST_TO_POD FAIL' "$REPORT" && finish
LAST=""
# A one-shot pod on node $1 runs `agnhost connect $2`; its phase is the verdict.
pod_to() {
  local n="c-$1-$RANDOM" i ph=""
  k run "$n" --image=$IMG_AG --restart=Never --overrides="{\"spec\":{\"nodeName\":\"$1\"}}" --command -- /agnhost connect --timeout=5s "$2" >/dev/null 2>&1 || { LAST="$1 -> $2: create failed"; return 1; }
  for ((i = 0; i < 60; i++)); do
    ph=$(k get pod "$n" -o jsonpath='{.status.phase}' 2>/dev/null)
    [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break
    sleep 2
  done
  LAST="$1 -> $2: $ph"
  k delete pod "$n" --wait=false >/dev/null 2>&1
  [ "$ph" = Succeeded ]
}
P2P=""
pod_to_pod() { local a; pod_to rkw "$PV:8080"; a=$LAST; pod_to rkv "$PW:8080"; P2P="$a; $LAST"; [[ "$P2P" == *": Succeeded; "*": Succeeded" ]]; }
tries() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 3; done; return 1; }
tries 3 pod_to_pod
pass_if POD_TO_POD "agn pods across the nodes ($P2P)" eval '[[ "$P2P" == *": Succeeded; "*": Succeeded" ]]'
proxy_ok() { [ "$(k get --raw /api/v1/namespaces/default/pods/agn-w:8080/proxy/hostname 2>/dev/null)" = agn-w ]; }
waitfor 60 proxy_ok
pass_if APISERVER_POD_PROXY "pods/agn-w:8080/proxy/hostname -> $(k get --raw /api/v1/namespaces/default/pods/agn-w:8080/proxy/hostname 2>&1 | head -c 200)" proxy_ok
OUT=$(on rkV "curl -sS -m 5 http://$PW:8080/hostname" 2>&1)
pass_if SERVER_HOST_TO_POD "rkV -> $PW:8080/hostname: $OUT" [ "$OUT" = agn-w ]

if [ "$MODE" = routed ]; then
  step "an explicit --vxlan-vni 4242 refuses to start (r3 slice 2)"
  RES=$(on rkW "sudo -n bash -c 'rm -rf /var/lib/rk-agent-4242; timeout 150 /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw-4242 --data-dir /var/lib/rk-agent-4242 --vxlan-vni 4242 > /var/log/rk-agent-4242.log 2>&1 < /dev/null; echo rc=\$?'")
  MSG=$(on rkW 'sudo -n grep -m1 -F "differ from the control plane" /var/log/rk-agent-4242.log' 2>/dev/null)
  refused_4242() { [[ "$RES" == rc=* && "$RES" != rc=0 && "$RES" != rc=124 ]] && [[ "$MSG" == *"VXLAN VNI 1 / UDP port 8472"* ]]; }
  pass_if WORKER_VNI_MISMATCH_REFUSED "[$RES] ${MSG:0:400}" refused_4242
  on rkW "sudo -n pkill -f -- '--node-name rkw-4242'" >/dev/null 2>&1 || true
fi
finish
