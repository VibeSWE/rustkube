#!/usr/bin/env bash
# F-209 proof on the routed-subnets venue of setup.sh, run on the host as the driver user: an API server
# request to a pod on a worker in ANOTHER subnet (never on-link) over the VXLAN backend.
#   rkV  $NET.1.11  HA voter: `rustkube server --ha-cluster --disable-agent --pod-network-backend vxlan`
#                   (route-only, no Node), with a STRICT rp_filter (1) on all/default/host0
#   rkW  $NET.2.11  worker: `rustkube agent ... --pod-network-backend vxlan`
# The host drops every forwarded pod-range packet (setup.sh), so a pod's answer to the voter only arrives
# inside VXLAN, and the voter's strict rp_filter drops one that arrives on host0 with a pod source.
# MODE=match (default): both on VNI 1 / port 8472. Checks: the voter's device on its published address,
#   its overlay route to the worker's podCIDR, its VTEP record in default/kubernetes, the worker's
#   neighbour/FDB/reply entries for the voter (it has no Node), pod -> API, `pods/proxy` and voter-host -> pod.
#   Then (EXPECT=pass) the voter's overlay breaks at runtime (a non-vxlan link takes the device name): its
#   record is withdrawn, the worker removes the entries, reports an Event, and pod -> API still works; once
#   the link is gone the voter recreates the device, re-advertises, and `pods/proxy` works again.
# MODE=mismatch: the worker runs VNI 4242. The worker must install NO entries for the voter, report the
#   mismatch as an Event, and pod -> API (Service and voter address) must still work over the underlay.
# EXPECT=pass (default) needs every check PASS. EXPECT=fail is the negative control (a pre-fix binary). It
# succeeds only when every precondition PASSES (VOTER_READY, WORKER_READY, POD_READY, WORKER_HOST_TO_POD) and
# the graded check FAILS: APISERVER_POD_PROXY for match, POD_TO_API for mismatch. GRADE_OVERRIDE=<check>
# overrides it (GRADE_OVERRIDE=POD_TO_API in MODE=match: the control of slice 8, pod -> API with the
# entries present). So a broken venue, image pull or pod never reads as a red control.
# MODE=match also checks that a deny-all-egress NetworkPolicy still blocks pod -> API over the overlay
# (NETPOL_EGRESS_DENY: policy filters in the forward hook, before the masquerade chain's overlay accept).
# Both modes also approve rkw's kubelet-serving CSR exactly as tools/two-node-cluster does (subject + SANs
# checked by approve_serving_csr.py, UID/RV-bound /approval) and grade `kubectl logs` and `kubectl exec` on a
# pod on rkw: the API server -> kubelet :10250 stream path across the routed subnets (KUBECTL_LOGS/_EXEC).
# Env: KIT (bin/rustkube + kubectl), RK_OVR_NET (as setup.sh), EXPECT, MODE, GRADE_OVERRIDE.
# Output: $KIT/overlay-routed-report.txt ("CHECK <name> PASS|FAIL <detail>") and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_OVR_NET:-10.78}
EXPECT=${EXPECT:-pass}
MODE=${MODE:-match}
case "$MODE" in
  match) WVNI=1; GRADE=APISERVER_POD_PROXY ;;
  mismatch) WVNI=4242; GRADE=POD_TO_API ;;
  *) echo "bad MODE $MODE"; exit 2 ;;
esac
GRADE=${GRADE_OVERRIDE:-$GRADE}
B=$KIT/bin/rustkube
REPORT=$KIT/overlay-routed-report.txt
IMG_AG=registry.k8s.io/e2e-test-images/agnhost:2.52
V=$NET.1.11; W=$NET.2.11
TOKEN="ovrprf.$(openssl rand -hex 8)"   # id: exactly 6 [a-z0-9]
FAILS=0
on() { local n=$1; shift; ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
k() { "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=20s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
# Wall-clock bound: a slow call (a proxy dial timing out) must not stretch it (r7 ctl-tip: 60 s took 65 min).
waitfor() { local end=$((SECONDS + $1)); shift; while :; do "$@" >/dev/null 2>&1 && return 0; [ "$SECONDS" -ge "$end" ] && return 1; sleep 2; done; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  for M in rkV rkW; do
    on $M 'echo "== links"; ip -d link show; echo "== routes"; ip route show table all; echo "== rules"; ip rule; echo "== neigh"; ip neigh show; echo "== fdb"; bridge fdb show 2>/dev/null | grep -v permanent\ self\ master; sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.host0.rp_filter' > "$KIT/logs/$M-net.txt" 2>&1
    on $M 'sudo -n nft list ruleset; echo "== conntrack"; sudo -n conntrack -L 2>/dev/null | grep -E "dport=(443|6443) " | head -n 40' > "$KIT/logs/$M-nft.txt" 2>&1
    for f in rk-server rk-agent rk-rt; do
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" > "$KIT/logs/$M-$f.log"
    done
  done
  k get nodes -o wide > "$KIT/logs/k.txt" 2>&1; k get pods -A -o wide >> "$KIT/logs/k.txt" 2>&1
  local graded pre
  graded=$(grep -c "^CHECK $GRADE FAIL" "$REPORT")
  pre=$(grep -cE '^CHECK (VOTER_READY|WORKER_READY|POD_READY|WORKER_HOST_TO_POD) PASS' "$REPORT")
  if [ "$EXPECT" = fail ]; then
    if [ "$graded" -ge 1 ] && [ "$pre" = 4 ]; then echo "OVERLAY_ROUTED_RESULT CONTROL_RED ($GRADE failed as required, all 4 preconditions passed; mode=$MODE fails=$FAILS)" | tee -a "$REPORT"; exit 0; fi
    echo "OVERLAY_ROUTED_RESULT CONTROL_NOT_RED (preconditions=$pre/4, ${GRADE}_failed=$graded, mode=$MODE: the pre-fix binary passed, or the venue / pod never came up)" | tee -a "$REPORT"; exit 1
  fi
  if [ "$FAILS" = 0 ]; then echo "OVERLAY_ROUTED_RESULT PASS" | tee -a "$REPORT"; exit 0; fi
  echo "OVERLAY_ROUTED_RESULT FAIL fails=$FAILS" | tee -a "$REPORT"; exit 1
}

: > "$REPORT"
echo "OVERLAY_ROUTED bin_sha256=$(sha256sum "$B" | cut -c1-64) expect=$EXPECT mode=$MODE started=$(date -u +%FT%TZ)" | tee -a "$REPORT"
step "install the binary"
for M in rkV rkW; do sudo install -m 0755 "$B" "/var/lib/machines/$M/usr/local/bin/rustkube"; done
not_on_link() { on rkW "ip route get $V" | grep -q " via $NET.2.1 "; }
pass_if NOT_ON_LINK "rkW -> $V: $(on rkW "ip route get $V" | head -1)" not_on_link

step "voter rkV (strict rp_filter)"
on rkV "sudo -n sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1 net.ipv4.conf.host0.rp_filter=1"
pass_if VOTER_RP_FILTER_STRICT "host0=$(on rkV 'sysctl -n net.ipv4.conf.host0.rp_filter')" [ "$(on rkV 'sysctl -n net.ipv4.conf.host0.rp_filter')" = 1 ]
on rkV "sudo -n bash -c 'rm -rf /var/lib/rk-pki /var/lib/rustkube && /usr/local/bin/rustkube ha-pki --out /var/lib/rk-pki --voters 1 --san $V'" \
  || { check HA_PKI FAIL "ha-pki"; finish; }
R=/var/lib/machines/rkV
sudo install -d -m 0700 "$R/etc/rustkube"
printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
head -c 32 /dev/urandom | sudo tee "$R/etc/rustkube/kms.key" >/dev/null
sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens" "$R/etc/rustkube/kms.key"
on rkV "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube server --ha-cluster --disable-agent --node-id 1 --node-name cp-1 --initial-cluster 1=$V:2380 --bind-addr 0.0.0.0:6443 --advertise-host $V --data-dir /var/lib/rustkube --pki-dir /var/lib/rk-pki --kms-key-file /etc/rustkube/kms.key --bootstrap-token-file /etc/rustkube/bootstrap-tokens --pod-network-backend vxlan >> /var/log/rk-server.log 2>&1 < /dev/null'"
waitfor 120 sudo test -s "$R/var/lib/rustkube/admin.kubeconfig"
sudo cat "$R/var/lib/rustkube/admin.kubeconfig" > "$KIT/admin.kubeconfig"; chmod 0600 "$KIT/admin.kubeconfig"
readyz_ok() { [ "$(k get --raw /readyz 2>/dev/null)" = ok ]; }
waitfor 120 readyz_ok
pass_if VOTER_READY "readyz" readyz_ok
readyz_ok || { on rkV 'sudo -n tail -n 20 /var/log/rk-server.log'; finish; }
ep_is_v() { [ "$(k get endpoints kubernetes -o jsonpath='{.subsets[*].addresses[*].ip}' 2>/dev/null)" = "$V" ]; }
waitfor 60 ep_is_v
pass_if KUBE_EP_VOTER "default/kubernetes=[$(k get endpoints kubernetes -o jsonpath='{.subsets[*].addresses[*].ip}' 2>/dev/null)]" ep_is_v

step "worker rkW (another subnet)"
sudo install -m 0644 "$R/var/lib/rk-pki/ca.crt" /var/lib/machines/rkW/etc/rustkube-ca.crt
on rkW "sudo -n bash -c 'rm -rf /var/lib/rustkube-agent /run/rustkube; mkdir -p /var/lib/rustkube-agent/kubelet/pods /var/lib/rustkube-agent/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-ovr-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-ovr-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
waitfor 30 on rkW 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: rkW rt.sock not up"
on rkW "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw --pod-network-backend vxlan --vxlan-vni $WVNI > /var/log/rk-agent.log 2>&1 < /dev/null'"
nready() { [ "$(k get node rkw -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 240 nready
pass_if WORKER_READY "rkw Ready (vxlan, VNI $WVNI)" nready
nready || { on rkW 'sudo -n tail -n 20 /var/log/rk-agent.log'; finish; }

step "approve rkw's kubelet-serving CSR (SAN-checked, as tools/two-node-cluster)"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CSR_NAME=""
approve_csr() {
  local rc=0
  CSR_NAME=$(k get csr -o json | python3 "$HERE/approve_serving_csr.py" rkw "$W" "$KIT/csr-approval.json") || rc=$?
  [ "$rc" = 0 ] || return "$rc"
  k replace --raw "/apis/certificates.k8s.io/v1/certificatesigningrequests/$CSR_NAME/approval" -f "$KIT/csr-approval.json" >/dev/null
}
csr_issued() { [ -n "$(k get csr "$CSR_NAME" -o jsonpath='{.status.certificate}' 2>/dev/null)" ]; }
waitfor 120 approve_csr
waitfor 60 csr_issued
pass_if SERVING_CSR_APPROVED "rkw kubelet-serving CSR ${CSR_NAME:-<none pending>} (CN system:node:rkw, SANs rkw, $W) approved and issued" csr_issued
CW=$(k get node rkw -o jsonpath='{.spec.podCIDR}')
MACV=$(printf '0e:6b:%02x:%02x:%02x:%02x' ${V//./ })

step "overlay state ($MODE)"
voter_dev() { on rkV 'ip -d link show rk.vxlan' | grep -q "local $V "; }
waitfor 60 voter_dev
pass_if VOTER_VTEP "rkV rk.vxlan: $(on rkV 'ip -d link show rk.vxlan 2>&1' | grep -o 'vxlan id [0-9]* .*' | head -1)" voter_dev
voter_route() { on rkV 'ip route show proto 82' | grep -q "^$CW via $W dev rk.vxlan "; }
waitfor 60 voter_route
pass_if VOTER_OVERLAY_ROUTE "rkV: $(on rkV 'ip route show proto 82' | tr '\n' ';')" voter_route
vteps() { k get endpoints kubernetes -o jsonpath='{.metadata.annotations.rustkube\.io/vxlan-vteps}' 2>/dev/null; }
ep_vtep() { [[ ",$(vteps)," == *",$V=1:8472,"* ]]; }
waitfor 90 ep_vtep
pass_if KUBE_EP_VTEP "default/kubernetes rustkube.io/vxlan-vteps=[$(vteps)]" ep_vtep
worker_entries() {
  on rkW 'ip neigh show dev rk.vxlan' | grep -q "^$V lladdr $MACV " &&
    on rkW 'bridge fdb show dev rk.vxlan' | grep -q "^$MACV dst $V " &&
    on rkW 'ip route show table 82' | grep -q "^$V via $V dev rk.vxlan "
}
worker_entries_gone() {
  ! on rkW 'ip neigh show dev rk.vxlan' | grep -q "^$V " &&
    ! on rkW 'bridge fdb show dev rk.vxlan' | grep -q "^$MACV " &&
    ! on rkW 'ip route show table 82' | grep -q "^$V "
}
events() { k get events -A --field-selector involvedObject.name=rkw,reason=DefaultPodNetworkUnroutable -o jsonpath='{range .items[*]}{.message}{"\n"}{end}' 2>/dev/null; }
event_has() { events | grep -F "API server $V" | grep -qF "$1"; }
if [ "$MODE" = match ]; then
  waitfor 90 worker_entries
  pass_if WORKER_API_SERVER_ENTRIES "rkW neigh/fdb/table 82 for $V ($MACV): $(on rkW 'ip route show table 82' | tr '\n' ';')" worker_entries
else
  waitfor 90 event_has "on VNI 1 UDP port 8472, this node on VNI $WVNI port 8472"
  pass_if WORKER_MISMATCH_EVENT "$(events | grep -F "API server $V" | head -1)" event_has "on VNI 1 UDP port 8472, this node on VNI $WVNI port 8472"
  pass_if WORKER_NO_API_SERVER_ENTRIES "rkW table 82: [$(on rkW 'ip route show table 82' | tr '\n' ';')]" worker_entries_gone
fi

step "pods on the worker"
k run agn --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkw"}}' --command -- /agnhost netexec --http-port=8080
pass_if POD_READY "agn Ready on rkw" k wait --for=condition=Ready pod/agn --timeout=300s
PIP=$(k get pod agn -o jsonpath='{.status.podIP}')
host_to_pod() { [ "$(on rkW "curl -sS -m 5 http://$PIP:8080/hostname" 2>/dev/null)" = agn ]; }
waitfor 30 host_to_pod
pass_if WORKER_HOST_TO_POD "rkW -> $PIP:8080/hostname" host_to_pod
grep -qE '^CHECK (POD_READY|WORKER_HOST_TO_POD) FAIL' "$REPORT" && { k describe pod agn | tail -n 20; finish; }
# API server ($V) -> kubelet on rkW ($W:10250) across the routed subnets: logs and an exec stream.
LAST_LOGS=""; LAST_EXEC=""
# Captured first: `kubectl logs | grep -q` under pipefail reads a SIGPIPE'd kubectl as a failure.
logs_ok() { local out rc=0; out=$(k logs agn 2>&1) || rc=$?; LAST_LOGS="rc=$rc $(tail -n 1 <<<"$out" | head -c 160)"; [ "$rc" = 0 ] && [ -n "$out" ]; }
exec_ok() { local out rc=0; out=$(k exec agn -- /agnhost connect --timeout=5s 127.0.0.1:8080 2>&1) || rc=$?; LAST_EXEC="rc=$rc ${out:0:160}"; [ "$rc" = 0 ]; }
waitfor 90 logs_ok
pass_if KUBECTL_LOGS "kubectl logs agn (API server $V -> kubelet $W:10250): $LAST_LOGS" logs_ok
waitfor 60 exec_ok
pass_if KUBECTL_EXEC "kubectl exec agn -- /agnhost connect 127.0.0.1:8080 (API server $V -> kubelet $W:10250): $LAST_EXEC" exec_ok
SVC=$(k get svc kubernetes -o jsonpath='{.spec.clusterIP}')
# pod -> API without `kubectl exec` (that needs the API server -> kubelet stream path, which is not what
# is graded here): a one-shot pod on rkw runs `agnhost connect` and its phase is the verdict.
LAST_POD_TO=""
# POD_NS: the namespace of the one-shot pod (default).
pod_to() {
  local n="api-$1-$RANDOM" i ph="" ns=${POD_NS:-default}
  k -n "$ns" run "$n" --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkw"}}' --command -- /agnhost connect --timeout=5s "$2" >/dev/null 2>&1 || { LAST_POD_TO="$2: create failed"; return 1; }
  for ((i = 0; i < 60; i++)); do
    ph=$(k -n "$ns" get pod "$n" -o jsonpath='{.status.phase}' 2>/dev/null)
    [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break
    sleep 2
  done
  LAST_POD_TO="$2: $ph"
  k -n "$ns" delete pod "$n" --wait=false >/dev/null 2>&1
  [ "$ph" = Succeeded ]
}
# Both targets every time (the Service DNATs to the voter address; the address alone does not), each verdict
# in API_PHASES; API_OK=1 only when both pods Succeeded.
API_OK=0; API_PHASES=""
pod_to_api() {
  local a
  API_OK=0
  pod_to svc "$SVC:443"; a=$LAST_POD_TO
  pod_to ep "$V:6443"
  API_PHASES="$a; $LAST_POD_TO"
  [ "${a##*: }" = Succeeded ] && [ "${LAST_POD_TO##*: }" = Succeeded ] && API_OK=1
  [ "$API_OK" = 1 ]
}
tries() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 3; done; return 1; }
np_phases_failed() { [[ "$NP_PHASES" == *": Failed; "*": Failed" ]]; }
tries 3 pod_to_api
pass_if POD_TO_API "pods on rkw -> kubernetes Service $SVC:443 and $V:6443 ($API_PHASES; worker table 82: $(on rkW 'ip route show table 82' | tr '\n' ';'))" [ "$API_OK" = 1 ]
proxy_ok() { [ "$(k get --raw /api/v1/namespaces/default/pods/agn:8080/proxy/hostname 2>/dev/null)" = agn ]; }
if [ "$MODE" = mismatch ]; then finish; fi

step "API server -> pod on the worker"
waitfor 60 proxy_ok
pass_if APISERVER_POD_PROXY "pods/agn:8080/proxy/hostname -> $(k get --raw /api/v1/namespaces/default/pods/agn:8080/proxy/hostname 2>&1 | head -c 200) (pod $PIP)" proxy_ok
OUT=$(on rkV "curl -sS -m 5 http://$PIP:8080/clientip" 2>&1)
pass_if VOTER_HOST_TO_POD "rkV -> $PIP: $OUT (source must be $V)" [ "${OUT%%:*}" = "$V" ]
[ "$EXPECT" = fail ] && finish

step "a deny-all-egress NetworkPolicy still blocks pod -> API over the overlay"
k create namespace npd >/dev/null
k apply -f - >/dev/null <<'NP'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny-egress, namespace: npd}
spec: {podSelector: {}, policyTypes: [Egress]}
NP
waitfor 60 k -n npd get serviceaccount default
sleep 10 # the worker's policy sync
NP_PHASES=""
np_denied() {
  local a
  POD_NS=npd pod_to svc "$SVC:443"; a=$LAST_POD_TO
  POD_NS=npd pod_to ep "$V:6443"
  NP_PHASES="$a; $LAST_POD_TO"
  [ "${a##*: }" = Failed ] && [ "${LAST_POD_TO##*: }" = Failed ]
}
np_denied
pass_if NETPOL_EGRESS_DENY "pods in npd (deny-all egress) on rkw -> $SVC:443 and $V:6443 must fail: $NP_PHASES" np_phases_failed

step "withdrawal: the voter's overlay breaks at runtime"
break_dev() { on rkV "sudo -n bash -c 'ip link del rk.vxlan 2>/dev/null; ip link add rk.vxlan type dummy'"; }
waitfor 20 break_dev
dev_not_vxlan() { ! on rkV 'ip -d link show rk.vxlan' | grep -q 'vxlan id'; }
pass_if VOTER_DEVICE_TAKEN "rkV rk.vxlan: $(on rkV 'ip -d link show rk.vxlan' | tail -n 1 | head -c 120)" dev_not_vxlan
ep_no_vtep() { [[ ",$(vteps)," != *",$V="* ]]; }
waitfor 120 ep_no_vtep
pass_if KUBE_EP_VTEP_WITHDRAWN "rustkube.io/vxlan-vteps=[$(vteps)]" ep_no_vtep
waitfor 90 worker_entries_gone
pass_if WORKER_ENTRIES_REMOVED "rkW table 82: [$(on rkW 'ip route show table 82' | tr '\n' ';')]" worker_entries_gone
waitfor 60 event_has "advertises no VXLAN overlay"
pass_if WORKER_WITHDRAW_EVENT "$(events | grep -F "advertises no VXLAN" | head -1)" event_has "advertises no VXLAN overlay"
tries 3 pod_to_api
pass_if POD_TO_API_WITHDRAWN "pods on rkw -> $SVC:443 and $V:6443 over the underlay ($API_PHASES)" [ "$API_OK" = 1 ]

step "re-advertised: the device is back"
on rkV "sudo -n ip link del rk.vxlan"
waitfor 120 ep_vtep
pass_if KUBE_EP_VTEP_BACK "rustkube.io/vxlan-vteps=[$(vteps)]" ep_vtep
waitfor 90 worker_entries
pass_if WORKER_ENTRIES_BACK "rkW table 82: [$(on rkW 'ip route show table 82' | tr '\n' ';')]" worker_entries
waitfor 60 proxy_ok
pass_if APISERVER_POD_PROXY_BACK "pods/agn:8080/proxy/hostname" proxy_ok
tries 3 pod_to_api
pass_if POD_TO_API_BACK "pods on rkw -> $SVC:443 and $V:6443 over the overlay ($API_PHASES)" [ "$API_OK" = 1 ]
finish
