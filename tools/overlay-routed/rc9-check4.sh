#!/usr/bin/env bash
# rc9 Astra check 4 (joined-worker overlay identity cache across starts, F-239 + F-261 / RC9-03) as a
# release-binary fixture on the routed venue of setup.sh (rkV server $NET.1.11, rkW worker $NET.2.11; the
# host drops forwarded pod-range packets, so pod traffic between the nodes only passes inside VXLAN and a
# device on the wrong VNI / port breaks it). Run on the host as the driver user.
#   A  rc8 ($KIT/bin/rustkube-old): server --pod-network-backend vxlan (default VNI 1 / port 8472), worker
#      with no network flags joins and goes Ready. Its agent dir has no identity cache (an rc8 dir).
#   B  upgrade both to $KIT/bin/rustkube; the server now publishes vxlan / VNI 4242 / port 4790. The worker
#      (no flags) adopts it: device, cache file, pod <-> pod, fresh authenticated pod -> API GET.
#   C  break-glass edit drops the three overlay keys from kube-system/rustkube-node-config (what an older
#      server / an older HA voter's term writes, F-139 / F-227); worker restart (device deleted first): the
#      cached 4242 / 4790 is reused, cache unchanged, pod <-> pod and pod -> API pass.
#   D  RC9-03: publication vxlan / VNI 5000 / port 5555, worker pinned --vxlan-vni 4242: the start is refused
#      naming 5000 / 5555, and the cache still holds 4242 / 4790 (pre-F-261 it held 5000 / 5555).
#   E  keys absent again, worker still pinned: device 4242 / 4790 (the last ACCEPTED tuple), pod <-> pod and
#      pod -> API pass (pre-F-261: port 5555, overlay broken).
#   F  disposable copy of the agent dir with an interrupted replacement (a torn .pod-overlay-identity.rk-tmp
#      next to the intact file): a start on the copy reuses 4242 / 4790 and leaves the file intact.
# Every phase saves the joined Node, kube-system/rustkube-node-config and the cache file to $KIT/logs; the
# discovery of core nodes / configmaps is checked first (DISCOVERY).
# EXPECT=pass needs every check PASS. EXPECT=fail is the negative control (a pre-F-261 binary as the new
# one, e.g. rc9 3582f589): it succeeds only when every precondition passes and the graded D_CACHE_KEPT fails.
# Env: KIT (bin/rustkube-old, bin/rustkube, kubectl), RK_OVR_NET (as setup.sh), EXPECT.
# Output: $KIT/rc9-check4-report.txt ("CHECK <name> PASS|FAIL <detail>") and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_OVR_NET:-10.78}
EXPECT=${EXPECT:-pass}
GRADE=D_CACHE_KEPT
PRE="A_WORKER_READY B_WORKER_READY B_DEVICE B_CACHE_WRITTEN B_POD_TO_POD C_KEYS_ABSENT C_DEVICE C_POD_TO_API D_REFUSED"
OLD=$KIT/bin/rustkube-old
NEW=$KIT/bin/rustkube
REPORT=$KIT/rc9-check4-report.txt
IMG_AG=registry.k8s.io/e2e-test-images/agnhost:2.52
IMG_API=docker.io/library/alpine:3.21
V=$NET.1.11
W=$NET.2.11
AD=/var/lib/rustkube-agent
CACHE=$AD/pod-overlay-identity
TOKEN="rc9ck4.$(openssl rand -hex 8)"
FAILS=0
on() { local n=$1; shift; timeout 200 ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
k() { local t=60; [ "${1:-}" = wait ] && t=330; timeout "$t" "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=20s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
waitfor() { local end=$((SECONDS + $1)); shift; while :; do "$@" >/dev/null 2>&1 && return 0; [ "$SECONDS" -ge "$end" ] && return 1; sleep 2; done; }
mkdir -p "$KIT/logs"
finish() {
  step "collect logs"
  for M in rkV rkW; do
    on $M 'echo "== links"; ip -d link show; echo "== routes"; ip route show table all' > "$KIT/logs/$M-net.txt" 2>&1
    for f in $(sudo ls "/var/lib/machines/$M/var/log" 2>/dev/null | grep -E '^rk-.*\.log$'); do
      sudo cat "/var/lib/machines/$M/var/log/$f" > "$KIT/logs/$M-$f"
    done
  done
  k get nodes -o wide > "$KIT/logs/k.txt" 2>&1; k get pods -A -o wide >> "$KIT/logs/k.txt" 2>&1
  k get events -A >> "$KIT/logs/k.txt" 2>&1
  local graded pre=0 c want
  graded=$(grep -c "^CHECK $GRADE FAIL" "$REPORT")
  for c in $PRE; do grep -q "^CHECK $c PASS" "$REPORT" && pre=$((pre + 1)); done
  want=$(wc -w <<<"$PRE")
  if [ "$EXPECT" = fail ]; then
    if [ "$graded" -ge 1 ] && [ "$pre" = "$want" ]; then echo "RC9_CHECK4_RESULT CONTROL_RED ($GRADE failed as required, all $want preconditions passed; fails=$FAILS)" | tee -a "$REPORT"; exit 0; fi
    echo "RC9_CHECK4_RESULT CONTROL_NOT_RED (preconditions=$pre/$want, ${GRADE}_failed=$graded: the binary kept the accepted tuple, or the venue never came up)" | tee -a "$REPORT"; exit 1
  fi
  if [ "$FAILS" = 0 ]; then echo "RC9_CHECK4_RESULT PASS" | tee -a "$REPORT"; exit 0; fi
  echo "RC9_CHECK4_RESULT FAIL fails=$FAILS" | tee -a "$REPORT"; exit 1
}
# Every phase: the joined Node, the published object, the cache (as the API and the agent see them).
snapshot() {
  k get node rkw -o json > "$KIT/logs/$1-node-rkw.json" 2>&1
  k get configmap -n kube-system rustkube-node-config -o json > "$KIT/logs/$1-rustkube-node-config.json" 2>&1
  on rkW "sudo -n cat $CACHE" > "$KIT/logs/$1-pod-overlay-identity.txt" 2>&1
}
install_bin() { # $1: binary; a rename, so running processes keep theirs
  local M; for M in rkV rkW; do
    sudo install -m 0755 "$1" "/var/lib/machines/$M/usr/local/bin/rustkube.new"
    sudo mv -f "/var/lib/machines/$M/usr/local/bin/rustkube.new" "/var/lib/machines/$M/usr/local/bin/rustkube"
  done
}
start_server() { # $1: extra flags; the data dir persists across phases
  on rkV "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube server --advertise-host $V --bootstrap-token-file /etc/rustkube/bootstrap-tokens --pod-network-backend vxlan $1 >> /var/log/rk-server.log 2>&1 < /dev/null'"
}
running() { on "$1" "pgrep -f '^/usr/local/bin/rustkube $2 '" >/dev/null 2>&1; }
stopped() { ! running "$1" "$2"; }
stop() { # $1 node, $2 subcommand; TERM, then KILL after 90 s
  on "$1" "sudo -n pkill -TERM -f '^/usr/local/bin/rustkube $2 '" >/dev/null 2>&1
  waitfor 90 stopped "$1" "$2" || { echo "WARN: $1 $2 ignored TERM"; on "$1" "sudo -n pkill -KILL -f '^/usr/local/bin/rustkube $2 '"; waitfor 20 stopped "$1" "$2"; }
}
T0=""
start_agent() { # $1 log tag, $2 extra flags; the device is deleted first so the start must recreate it
  T0=$(date -u +%FT%TZ)
  on rkW "sudo -n bash -c 'ip link del rk.vxlan 2>/dev/null; setsid -f /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw $2 > /var/log/rk-agent-$1.log 2>&1 < /dev/null'"
}
readyz_ok() { [ "$(k get --raw /readyz 2>/dev/null)" = ok ]; }
node_ready() { [ "$(k get node "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
# rkw Ready from the agent started last: its kubelet posts status at start, so the Ready heartbeat is not older
# than T0 (a stopped agent leaves the previous Ready=True in place for the node-monitor grace period).
w_ready() { local s; s=$(k get node rkw -o jsonpath='{range .status.conditions[?(@.type=="Ready")]}{.status} {.lastHeartbeatTime}{end}' 2>/dev/null); [[ "$s" == "True "* ]] && ! [[ "${s#True }" < "$T0" ]]; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Best effort, so `kubectl logs` of rkw pods works: rkw's kubelet-serving CSR, SAN-checked as proof.sh does.
approve_csr() {
  local rc=0 n
  n=$(k get csr -o json | python3 "$HERE/approve_serving_csr.py" rkw "$W" "$KIT/csr-approval.json") || rc=$?
  [ "$rc" = 0 ] || return "$rc"
  k replace --raw "/apis/certificates.k8s.io/v1/certificatesigningrequests/$n/approval" -f "$KIT/csr-approval.json" >/dev/null && echo "approved $n"
}
w_up() { waitfor 300 w_ready; waitfor 60 approve_csr; }
dev() { local d; d=$(on rkW 'ip -d link show rk.vxlan 2>&1'); echo "$(grep -om1 'vxlan id [0-9]*' <<<"$d") $(grep -om1 'dstport [0-9]*' <<<"$d")"; }
dev_is() { waitfor 60 eval "dev | grep -qx 'vxlan id $1 dstport $2'"; }
cache() { on rkW "sudo -n cat $CACHE 2>/dev/null" | tr '\n' ' ' | sed 's/ $//'; }
cache_is() { [ "$(cache)" = "backend=vxlan vni=$1 port=$2" ]; }
set_keys() { # $1: JSON patch ops on /data (break-glass: the admin kubeconfig is system:masters)
  k patch configmap -n kube-system rustkube-node-config --type=json -p "$1"
}
LAST=""
pod_run() { # $1 node, $2 image, $3.. command; the phase of a one-shot pod is the verdict, its log in LAST
  local node=$1 img=$2 n="c-$1-$RANDOM" i ph=""; shift 2
  k run "$n" --image="$img" --restart=Never --overrides="{\"spec\":{\"nodeName\":\"$node\"}}" --command -- "$@" >/dev/null 2>&1 || { LAST="$node: create failed"; return 1; }
  for ((i = 0; i < 90; i++)); do
    ph=$(k get pod "$n" -o jsonpath='{.status.phase}' 2>/dev/null)
    [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break
    sleep 2
  done
  LAST="$node $ph: $(k logs "$n" 2>&1 | tail -n 3 | tr '\n' ' ' | head -c 300)"
  k delete pod "$n" --wait=false >/dev/null 2>&1
  [ "$ph" = Succeeded ]
}
tries() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 3; done; return 1; }
PV=""
pod_to_pod() { pod_run rkw "$IMG_AG" /agnhost connect --timeout=5s "$PV:8080"; }
API_SH='set -e; T=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token); wget -q -T 5 --no-check-certificate --header "Authorization: Bearer $T" -O - "https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/api" | grep -q "\"APIVersions\"" && echo POD_API_GET_OK'
pod_to_api() { pod_run rkw "$IMG_API" sh -c "$API_SH"; }
traffic() { # $1 phase: fresh pod <-> pod across the overlay and a fresh authenticated pod -> API GET from rkw
  tries 3 pod_to_pod; pass_if "$1_POD_TO_POD" "rkw pod -> agn-v $PV:8080 ($LAST)" eval "[[ \"\$LAST\" == 'rkw Succeeded:'* ]]"
  tries 3 pod_to_api; pass_if "$1_POD_TO_API" "rkw pod GET /api with its token ($LAST)" eval "[[ \"\$LAST\" == 'rkw Succeeded:'* ]]"
}

: > "$REPORT"
echo "RC9_CHECK4 old_sha256=$(sha256sum "$OLD" | cut -c1-64) new_sha256=$(sha256sum "$NEW" | cut -c1-64) expect=$EXPECT started=$(date -u +%FT%TZ)" | tee -a "$REPORT"
via_gw() { on rkW "ip route get $V" | grep -q " via "; }
pass_if VENUE_NOT_ON_LINK "rkW -> $V: $(on rkW "ip route get $V" | head -1)" via_gw

step "A: rc8 server + worker (VNI 1 / port 8472)"
install_bin "$OLD"
R=/var/lib/machines/rkV
sudo install -d -m 0700 "$R/etc/rustkube"
printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens"
on rkV 'sudo -n rm -rf /var/lib/rustkube'
start_server ""
waitfor 120 sudo test -s "$R/var/lib/rustkube/admin.kubeconfig"
sudo cat "$R/var/lib/rustkube/admin.kubeconfig" > "$KIT/admin.kubeconfig"; chmod 0600 "$KIT/admin.kubeconfig"
waitfor 120 readyz_ok
waitfor 240 node_ready rkv
pass_if A_SERVER_READY "readyz + rkv Ready" node_ready rkv
node_ready rkv || { on rkV 'sudo -n tail -n 20 /var/log/rk-server.log'; finish; }
disc() { k get --raw /api/v1 | python3 -c 'import json,sys; r={x["name"]: x["verbs"] for x in json.load(sys.stdin)["resources"]}; sys.exit(0 if "get" in r.get("nodes", []) and "get" in r.get("configmaps", []) else 1)'; }
pass_if DISCOVERY "/api/v1 serves nodes + configmaps with get" disc
k config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$KIT/ca.crt"
sudo install -m 0644 "$KIT/ca.crt" /var/lib/machines/rkW/etc/rustkube-ca.crt
on rkW "sudo -n bash -c 'rm -rf $AD /run/rustkube; mkdir -p $AD/kubelet/pods $AD/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-ovr-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-ovr-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root $AD/logs --volume-root $AD/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
waitfor 30 on rkW 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: rkW rt.sock not up"
start_agent a ""
w_up
no_cache() { ! on rkW "sudo -n test -e $CACHE"; }
pass_if A_WORKER_READY "rc8 rkw Ready, device [$(dev)], no cache file" eval 'w_ready && no_cache'
snapshot A
w_ready || { on rkW 'sudo -n tail -n 20 /var/log/rk-agent-a.log'; finish; }

step "B: upgrade both; the server publishes vxlan / 4242 / 4790"
stop rkW agent; stop rkV server
install_bin "$NEW"
on rkV 'sudo -n ip link del rk.vxlan 2>/dev/null' || true
start_server "--vxlan-vni 4242 --vxlan-port 4790"
waitfor 180 readyz_ok
published() { [ "$(k get configmap -n kube-system rustkube-node-config -o jsonpath='{.data.podNetworkBackend}/{.data.vxlanVNI}/{.data.vxlanPort}')" = "$1" ]; }
waitfor 60 published vxlan/4242/4790
pass_if B_PUBLISHED "rustkube-node-config overlay keys vxlan/4242/4790" published vxlan/4242/4790
start_agent b ""
w_up
pass_if B_WORKER_READY "rkw Ready on the new binary (heartbeat since $T0)" w_ready
dev_is 4242 4790; pass_if B_DEVICE "rk.vxlan [$(dev)]" dev_is 4242 4790
pass_if B_CACHE_WRITTEN "$CACHE [$(cache)]" cache_is 4242 4790
snapshot B
k run agn-v --image=$IMG_AG --restart=Never --overrides='{"spec":{"nodeName":"rkv"}}' --command -- /agnhost netexec --http-port=8080 >/dev/null
k wait --for=condition=Ready pod/agn-v --timeout=300s >/dev/null
PV=$(k get pod agn-v -o jsonpath='{.status.podIP}')
traffic B
grep -q '^CHECK B_POD_TO_POD FAIL' "$REPORT" && finish

step "C: a term that omits the overlay keys; worker restart"
stop rkW agent
set_keys '[{"op":"remove","path":"/data/podNetworkBackend"},{"op":"remove","path":"/data/vxlanVNI"},{"op":"remove","path":"/data/vxlanPort"}]' >/dev/null
keys_absent() { [ "$(k get configmap -n kube-system rustkube-node-config -o jsonpath='{.data.podNetworkBackend}{.data.vxlanVNI}{.data.vxlanPort}')" = "" ]; }
pass_if C_KEYS_ABSENT "break-glass removed podNetworkBackend / vxlanVNI / vxlanPort" keys_absent
start_agent c ""
w_up
reused() { on rkW 'sudo -n grep -m1 -F pod_overlay_identity_reused /var/log/rk-agent-c.log' | grep -q 'vxlan_vni=4242 vxlan_port=4790'; }
dev_is 4242 4790; pass_if C_DEVICE "rk.vxlan [$(dev)], reuse logged: $(on rkW 'sudo -n grep -c pod_overlay_identity_reused /var/log/rk-agent-c.log')" eval 'dev_is 4242 4790 && reused'
pass_if C_CACHE_UNCHANGED "$CACHE [$(cache)]" cache_is 4242 4790
snapshot C
traffic C

step "D (RC9-03): pinned --vxlan-vni 4242 against a published vxlan / 5000 / 5555"
stop rkW agent
set_keys '[{"op":"add","path":"/data/podNetworkBackend","value":"vxlan"},{"op":"add","path":"/data/vxlanVNI","value":"5000"},{"op":"add","path":"/data/vxlanPort","value":"5555"}]' >/dev/null
RES=$(on rkW "sudo -n bash -c 'ip link del rk.vxlan 2>/dev/null; timeout 150 /usr/local/bin/rustkube agent --server https://$V:6443 --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkw --vxlan-vni 4242 > /var/log/rk-agent-d.log 2>&1 < /dev/null; echo rc=\$?'")
MSG=$(on rkW 'sudo -n grep -m1 -F "differ from the control plane" /var/log/rk-agent-d.log' 2>/dev/null)
refused() { [[ "$RES" == rc=* && "$RES" != rc=0 && "$RES" != rc=124 ]] && [[ "$MSG" == *"VXLAN VNI 5000 / UDP port 5555"* ]]; }
pass_if D_REFUSED "[$RES] ${MSG:0:300}" refused
stop rkW agent
pass_if D_CACHE_KEPT "after the refused start: $CACHE [$(cache)] (the last accepted: vxlan / 4242 / 4790)" cache_is 4242 4790
snapshot D

step "E: keys absent again, still pinned --vxlan-vni 4242"
set_keys '[{"op":"remove","path":"/data/podNetworkBackend"},{"op":"remove","path":"/data/vxlanVNI"},{"op":"remove","path":"/data/vxlanPort"}]' >/dev/null
pass_if E_KEYS_ABSENT "break-glass removed the overlay keys" keys_absent
start_agent e "--vxlan-vni 4242"
w_up
dev_is 4242 4790; pass_if E_DEVICE "rk.vxlan [$(dev)] (the last accepted: 4242 / 4790)" dev_is 4242 4790
pass_if E_CACHE_UNCHANGED "$CACHE [$(cache)]" cache_is 4242 4790
snapshot E
traffic E

step "F: interrupted replacement on a disposable copy of the agent dir"
stop rkW agent
k delete pod agn-v --wait=false >/dev/null 2>&1
CP=/var/lib/rk-agent-copy
on rkW "sudo -n bash -c 'rm -rf $CP; cp -ax $AD $CP; printf \"backend=vxlan\nvni=50\" > $CP/.pod-overlay-identity.rk-tmp'"
start_agent f "--data-dir $CP"
w_up
f_reused() { on rkW 'sudo -n grep -m1 -F pod_overlay_identity_reused /var/log/rk-agent-f.log' | grep -q 'vxlan_vni=4242 vxlan_port=4790'; }
dev_is 4242 4790; pass_if F_DEVICE "copy: rk.vxlan [$(dev)], reuse logged" eval 'dev_is 4242 4790 && f_reused'
f_kept() { [ "$(on rkW "sudo -n cat $CP/pod-overlay-identity" | tr '\n' ' ')" = "backend=vxlan vni=4242 port=4790 " ]; }
pass_if F_FILE_INTACT "copy: pod-overlay-identity [$(on rkW "sudo -n cat $CP/pod-overlay-identity" | tr '\n' ' ')]" f_kept
on rkW "sudo -n ls -la $CP" > "$KIT/logs/F-copy-ls.txt" 2>&1
stop rkW agent
finish
