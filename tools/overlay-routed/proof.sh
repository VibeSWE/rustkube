#!/usr/bin/env bash
# F-209 proof on the routed-subnets venue of setup.sh, run on the host as the driver user: an API server
# request to a pod on a worker in ANOTHER subnet (never on-link) over the VXLAN backend.
#   rkV  $NET.1.11  HA voter: `rustkube server --ha-cluster --disable-agent --pod-network-backend vxlan`
#                   (route-only, no Node), with a STRICT rp_filter (1) on all/default/host0
#   rkW  $NET.2.11  worker: `rustkube agent ... --pod-network-backend vxlan`
# The host drops every forwarded pod-range packet (setup.sh), so a pod's answer to the voter only arrives
# inside VXLAN, and the voter's strict rp_filter drops one that arrives on host0 with a pod source.
# Checks: the voter's device on its published address, its overlay route to the worker's podCIDR, the
# worker's neighbour/FDB/reply entries for the voter (it has no Node), and `pods/proxy` + voter-host -> pod.
# EXPECT=pass (default) needs every check PASS; EXPECT=fail is the negative control (a pre-fix binary): the
# run succeeds only when the cluster came up (VOTER_READY and WORKER_READY PASS) and APISERVER_POD_PROXY
# FAILS, so a broken venue is never a red control.
# Env: KIT (bin/rustkube + kubectl), RK_OVR_NET (as setup.sh), EXPECT.
# Output: $KIT/overlay-routed-report.txt ("CHECK <name> PASS|FAIL <detail>") and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_OVR_NET:-10.78}
EXPECT=${EXPECT:-pass}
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
waitfor() { local t=$1 i; shift; for ((i = 0; i < t; i += 2)); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  for M in rkV rkW; do
    on $M 'echo "== links"; ip -d link show; echo "== routes"; ip route show table all; echo "== rules"; ip rule; echo "== neigh"; ip neigh show; echo "== fdb"; bridge fdb show 2>/dev/null | grep -v permanent\ self\ master; sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.host0.rp_filter' > "$KIT/logs/$M-net.txt" 2>&1
    for f in rk-server rk-agent rk-rt; do
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" > "$KIT/logs/$M-$f.log"
    done
  done
  k get nodes -o wide > "$KIT/logs/k.txt" 2>&1; k get pods -A -o wide >> "$KIT/logs/k.txt" 2>&1
  local proxy up
  proxy=$(grep -c '^CHECK APISERVER_POD_PROXY FAIL' "$REPORT")
  up=$(grep -cE '^CHECK (VOTER_READY|WORKER_READY) PASS' "$REPORT")
  if [ "$EXPECT" = fail ]; then
    if [ "$proxy" = 1 ] && [ "$up" = 2 ]; then echo "OVERLAY_ROUTED_RESULT CONTROL_RED (APISERVER_POD_PROXY failed as required; fails=$FAILS)" | tee -a "$REPORT"; exit 0; fi
    echo "OVERLAY_ROUTED_RESULT CONTROL_NOT_RED (up=$up/2, proxy_failed=$proxy: the pre-fix binary passed, or the venue never came up)" | tee -a "$REPORT"; exit 1
  fi
  if [ "$FAILS" = 0 ]; then echo "OVERLAY_ROUTED_RESULT PASS" | tee -a "$REPORT"; exit 0; fi
  echo "OVERLAY_ROUTED_RESULT FAIL fails=$FAILS" | tee -a "$REPORT"; exit 1
}

: > "$REPORT"
echo "OVERLAY_ROUTED bin_sha256=$(sha256sum "$B" | cut -c1-64) expect=$EXPECT started=$(date -u +%FT%TZ)" | tee -a "$REPORT"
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
on rkW "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw --pod-network-backend vxlan > /var/log/rk-agent.log 2>&1 < /dev/null'"
nready() { [ "$(k get node rkw -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 240 nready
pass_if WORKER_READY "rkw Ready (vxlan)" nready
nready || { on rkW 'sudo -n tail -n 20 /var/log/rk-agent.log'; finish; }
CW=$(k get node rkw -o jsonpath='{.spec.podCIDR}')
MACV=$(printf '0e:6b:%02x:%02x:%02x:%02x' ${V//./ })

step "overlay state"
voter_dev() { on rkV 'ip -d link show rk.vxlan' | grep -q "local $V "; }
waitfor 60 voter_dev
pass_if VOTER_VTEP "rkV rk.vxlan: $(on rkV 'ip -d link show rk.vxlan 2>&1' | grep -o 'vxlan id [0-9]* .*' | head -1)" voter_dev
voter_route() { on rkV 'ip route show proto 82' | grep -q "^$CW via $W dev rk.vxlan "; }
waitfor 60 voter_route
pass_if VOTER_OVERLAY_ROUTE "rkV: $(on rkV 'ip route show proto 82' | tr '\n' ';')" voter_route
worker_entries() {
  on rkW 'ip neigh show dev rk.vxlan' | grep -q "^$V lladdr $MACV " &&
    on rkW 'bridge fdb show dev rk.vxlan' | grep -q "^$MACV dst $V " &&
    on rkW 'ip route show table 82' | grep -q "^$V via $V dev rk.vxlan "
}
waitfor 90 worker_entries
pass_if WORKER_API_SERVER_ENTRIES "rkW neigh/fdb/table 82 for $V ($MACV): $(on rkW 'ip route show table 82' | tr '\n' ';')" worker_entries

step "API server -> pod on the worker"
k run agn --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkw"}}' --command -- /agnhost netexec --http-port=8080
k wait --for=condition=Ready pod/agn --timeout=300s
PIP=$(k get pod agn -o jsonpath='{.status.podIP}')
proxy_ok() { [ "$(k get --raw /api/v1/namespaces/default/pods/agn:8080/proxy/hostname 2>/dev/null)" = agn ]; }
waitfor 60 proxy_ok
pass_if APISERVER_POD_PROXY "pods/agn:8080/proxy/hostname -> $(k get --raw /api/v1/namespaces/default/pods/agn:8080/proxy/hostname 2>&1 | head -c 200) (pod $PIP)" proxy_ok
OUT=$(on rkV "curl -sS -m 5 http://$PIP:8080/clientip" 2>&1)
pass_if VOTER_HOST_TO_POD "rkV -> $PIP: $OUT (source must be $V)" [ "${OUT%%:*}" = "$V" ]
finish
