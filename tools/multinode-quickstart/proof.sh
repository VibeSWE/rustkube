#!/usr/bin/env bash
# Multi-node quick-start proof (F-104 + F-148 gate): the README path with NO pod-network wiring flags on
# the workers, on the nspawn nodes of setup-nodes.sh, run on the host as the driver user.
#   rkA/rkB/rkC  .11-.13  HA voters: `rustkube server --ha-cluster --disable-agent` (route-only)
#   rkD/rkE      .14-.15  workers:   `rustkube agent --server/--ca-cert/--bootstrap-token` ONLY: no --pod-cidr,
#                                    --cni-conf-dir, --node-ip, --cluster-dns or --cluster-domain (node IPAM, the
#                                    worker default conflist, host-gw routes, the published node config and the
#                                    node IP toward the server). WORKER_FLAGS="..." adds flags for a controls run
#                                    (the report records them).
#   rkF          .16      single-node `rustkube server` (egress masquerade, F-109 runtime inode/comm)
# Checks: IPAM, worker default CNI, host-gw routes (workers + route-only voters), HA CoreDNS incl. re-create
# after delete, pod DNS, cross-node Service +/- with source IP preserved, voter -> pod, actionable error for
# an off-segment peer, worker + single-node egress, F-109; with an agent that takes several --server URLs
# (F153=auto|on|off, default auto: the agent's --help; RC_MODE=1 forces on), rkD joins with all three voters
# and must stay Ready and keep reporting pod status while its first --server voter is stopped (F-153, 5 more
# checks; F-168: cp-1 sampled down for the whole window, rkD's API connections only to cp-2/cp-3, and only
# log lines written after the stop count). An agent without several --server URLs fails all 5 when forced.
# RK_F168_TEST_RESTART_PRIMARY=1 (negative self-test only) restarts cp-1 20 s into the window.
# F-153b: default/kubernetes lists every live voter, drops a cleanly stopped one and lists it again on
# rejoin; with F-153, rkE (seeded with voter 2 only) learns voters 1 and 3 and follows cp-1's stop/rejoin
# (1 check always, 5 more with F-153, all 5 FAIL when forced without the agent).
# Env: KIT (required: bin/rustkube [+ bin/SHA256SUMS] and kubectl), RK_NSPAWN_NET (bridge /24, first three
# octets; as setup-nodes.sh), RC_SHA / RC_BIN_SHA256 (recorded; the hash is enforced when set), RC_ID /
# RC_MANIFEST_SHA256 / HARNESS_SHA (recorded: an RC-binary run, see the workflow's rc_manifest input).
# Output: $KIT/f104-proof-report.txt ("CHECK <name> PASS|FAIL <detail>", last line F104_PROOF_RESULT) and
# $KIT/logs/; exit 0 only when every check passed.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_NSPAWN_NET:-10.77.0}
B=$KIT/bin/rustkube
REPORT=$KIT/f104-proof-report.txt
IMG_BB=registry.k8s.io/e2e-test-images/busybox:1.36.1-1
IMG_AG=registry.k8s.io/e2e-test-images/agnhost:2.52
V1=$NET.11; V2=$NET.12; V3=$NET.13; WD=$NET.14; WE=$NET.15; SN=$NET.16
TOKEN="f104pf.$(openssl rand -hex 8)"
# Every CHECK line a complete run emits: a run that ends early or skips a check is never a PASS.
EXPECTED_CHECKS=45
FAILS=0
on() { local n=$1; shift; ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
API=""   # a voter IP to talk to instead of the kubeconfig's (set while a voter is stopped)
k() { "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=20s ${API:+--server "https://$API:6443"} "$@"; }
ks() { "$KIT/kubectl" --kubeconfig "$KIT/sn.kubeconfig" --request-timeout=20s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
waitfor() { local t=$1 i; shift; for ((i = 0; i < t; i += 2)); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  local total
  total=$(grep -c '^CHECK ' "$REPORT")
  echo "CHECKS total=$total expected=$EXPECTED_CHECKS" | tee -a "$REPORT"
  [ "$total" = "$EXPECTED_CHECKS" ] || FAILS=$((FAILS + 1))
  if [ "$FAILS" != 0 ]; then
    { k get nodes -o wide; k get csr; k get pods -A -o wide; k -n kube-system get deploy,lease
      for M in rkD rkE; do echo "== $M"; on $M 'sudo -n ss -ltnp; ip route; sudo -n nft list tables'; done
    } > "$KIT/logs/diagnostics.txt" 2>&1
  fi
  for M in rkA rkB rkC rkD rkE rkF; do
    for f in rk-server rk-agent rk-rt; do
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" > "$KIT/logs/$M-$f.log"
    done
  done
  if [ "$FAILS" = 0 ]; then echo "F104_PROOF_RESULT PASS fails=0 checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"; else echo "F104_PROOF_RESULT FAIL fails=$FAILS checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"; fi
  exit $((FAILS > 0))
}

: > "$REPORT"
F153=${F153:-auto}
F153_AGENT=no; "$B" agent --help 2>/dev/null | grep -q -- '--server <URL>\[,<URL>' && F153_AGENT=yes
if [ "${RC_MODE:-0}" = 1 ]; then
  F153=on   # F-168: release qualification never skips the failover checks
elif [ "$F153" = auto ]; then
  F153=$([ $F153_AGENT = yes ] && echo on || echo off)
fi
# F-153 on: F-168's 5 failover checks + F-153b's 5 (learned voters, Endpoints drop/restore, learned down/up).
[ "$F153" = on ] && EXPECTED_CHECKS=$((EXPECTED_CHECKS + 10))
step "binary"
SHA=$(sha256sum "$B" | cut -d' ' -f1)
# The toolchain that produced THESE bytes (.comment), next to what the workflow says it used.
RUSTC_EMBEDDED=$(readelf -p .comment "$B" 2>/dev/null | grep -o 'rustc version [^)]*)' | sort -u | head -n 1)
RUN_URL=${RUN_URL:-${GITHUB_SERVER_URL:+$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID}}
echo "F104_PROOF rc_sha=${RC_SHA:-unset} rc_id=${RC_ID:-none} rc_manifest_sha256=${RC_MANIFEST_SHA256:-none} harness_sha=${HARNESS_SHA:-unset} bin_sha256=$SHA started=$(date -u +%FT%TZ) venue=nspawn-6node-${RK_VENUE:-local} worker_flags='${WORKER_FLAGS:-}' f153=$F153 f153_agent=$F153_AGENT rc_mode=${RC_MODE:-0} test_restart_primary=${RK_F168_TEST_RESTART_PRIMARY:-0}" | tee -a "$REPORT"
echo "RUSTC=${RUSTC:-unset} RUSTC_EMBEDDED='${RUSTC_EMBEDDED:-none}' RUN_URL=${RUN_URL:-local}" | tee -a "$REPORT"
if [ -n "${RC_BIN_SHA256:-}" ]; then
  pass_if BIN_HASH "expected=$RC_BIN_SHA256" [ "$SHA" = "$RC_BIN_SHA256" ]
elif [ -f "$KIT/bin/SHA256SUMS" ]; then
  pass_if BIN_HASH "SHA256SUMS" grep -q "^$SHA  rustkube\$" "$KIT/bin/SHA256SUMS"
else
  check BIN_HASH FAIL "no RC_BIN_SHA256 and no SHA256SUMS"
fi
[ -x "$KIT/kubectl" ] || { check KUBECTL FAIL "missing $KIT/kubectl"; finish; }
echo "kubectl $("$KIT/kubectl" version --client 2>/dev/null | head -1)" | tee -a "$REPORT"

step "install the single binary (no alias symlinks: the server must self-exec its runtime, F-109)"
mkdir -p "$KIT/logs"
for M in rkA rkB rkC rkD rkE rkF; do
  sudo install -m 0755 "$B" "/var/lib/machines/$M/usr/local/bin/rustkube"
  echo "$(sudo sha256sum "/var/lib/machines/$M/usr/local/bin/rustkube" | cut -c1-64)  $M:/usr/local/bin/rustkube"
done > "$KIT/logs/SHA256SUMS"
cat "$KIT/logs/SHA256SUMS"
installed_match() { [ "$(cut -c1-64 "$KIT/logs/SHA256SUMS" | sort -u)" = "$SHA" ]; }
pass_if INSTALLED_BYTES "all 6 nodes run sha256 $SHA (logs/SHA256SUMS)" installed_match
for M in rkD rkE rkF; do
  pass_if "CNI_PLUGINS_$M" "distro containernetworking-plugins" on $M 'test -x /usr/lib/cni/ptp && test -x /usr/lib/cni/host-local && test -x /usr/lib/cni/portmap'
  on $M 'sudo -n ls /etc/cni/net.d 2>/dev/null | grep -q . && echo "WARN: /etc/cni/net.d not empty" || true'
done

step "HA PKI + three voters (rkA, rkB, rkC)"
on rkA "sudo -n bash -c 'rm -rf /var/lib/rk-pki && /usr/local/bin/rustkube ha-pki --out /var/lib/rk-pki --voters 1,2,3 --san $V1 --san $V2 --san $V3'" \
  || { check HA_PKI FAIL "ha-pki"; finish; }
KMS=$(mktemp); head -c 32 /dev/urandom > "$KMS"
for M in rkA rkB rkC; do
  R=/var/lib/machines/$M
  [ $M = rkA ] || { sudo rm -rf "$R/var/lib/rk-pki"; sudo cp -a /var/lib/machines/rkA/var/lib/rk-pki "$R/var/lib/rk-pki"; }
  sudo install -d -m 0700 "$R/etc/rustkube"
  printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
  sudo install -m 0600 "$KMS" "$R/etc/rustkube/kms.key"
  sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens"
done
rm -f "$KMS"
IC="1=$V1:2380,2=$V2:2380,3=$V3:2380"
VOTERS=(rkA rkB rkC)
# start_voter <id 1..3> [fresh]: fresh wipes the data dir (first start only).
start_voter() {
  local id=$1 M=${VOTERS[$(($1 - 1))]} ip=$NET.$((10 + $1)) wipe=""
  [ "${2:-}" = fresh ] && wipe="rm -rf /var/lib/rustkube; "
  on $M "sudo -n bash -c '${wipe}setsid -f /usr/local/bin/rustkube server --ha-cluster --disable-agent --node-id $id --node-name cp-$id --initial-cluster $IC --bind-addr 0.0.0.0:6443 --advertise-host $ip --data-dir /var/lib/rustkube --pki-dir /var/lib/rk-pki --kms-key-file /etc/rustkube/kms.key --bootstrap-token-file /etc/rustkube/bootstrap-tokens >> /var/log/rk-server.log 2>&1 < /dev/null'"
}
for id in 1 2 3; do start_voter $id fresh; done
waitfor 120 sudo test -s /var/lib/machines/rkA/var/lib/rustkube/admin.kubeconfig
sudo cat /var/lib/machines/rkA/var/lib/rustkube/admin.kubeconfig > "$KIT/admin.kubeconfig"; chmod 0600 "$KIT/admin.kubeconfig"
readyz_ok() { [ "$("$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --server "https://$1:6443" --request-timeout=5s get --raw /readyz 2>/dev/null)" = ok ]; }
ready=0
for ip in $V1 $V2 $V3; do
  waitfor 120 readyz_ok $ip && ready=$((ready + 1))
done
pass_if HA_VOTERS_READY "readyz ok on $ready/3 voters" [ $ready = 3 ]
[ $ready = 3 ] || { on rkA 'sudo -n tail -n 30 /var/log/rk-server.log'; finish; }

# F-153b: default/kubernetes (Endpoints AND EndpointSlice) lists every live voter.
ep_ips() { k get endpoints kubernetes -o jsonpath='{.subsets[*].addresses[*].ip}' 2>/dev/null | tr ' ' '\n' | sort | xargs; }
slice_ips() { k get endpointslice kubernetes -o jsonpath='{.endpoints[*].addresses[*]}' 2>/dev/null | tr ' ' '\n' | sort | xargs; }
ep_is() { local want; want=$(printf '%s\n' "$@" | sort | xargs); [ "$(ep_ips)" = "$want" ] && [ "$(slice_ips)" = "$want" ]; }
waitfor 30 ep_is $V1 $V2 $V3
pass_if KUBE_EP_ALL_VOTERS "endpoints=[$(ep_ips)] slice=[$(slice_ips)]" ep_is $V1 $V2 $V3
# rkE's agent log lines `api-lb <event> target=<voter>:6443 source=learned` (counted, so a stale line never passes).
rke_lb() { local n; n=$(on rkE "sudo -n grep -c 'api-lb event=$1 target=$2:6443' /var/log/rk-agent.log || true" 2>/dev/null | tail -n 1); echo "${n:-0}"; }

step "workers rkD (via voter 1; F153=on: then voters 2, 3) and rkE (via voter 2): runtime + agent with NO pod/CNI wiring flags"
start_worker() {
  local M=$1 name=$2 ip=$3 via=$4
  sudo install -m 0644 /var/lib/machines/rkA/var/lib/rk-pki/ca.crt "/var/lib/machines/$M/etc/rustkube-ca.crt"
  on $M "sudo -n bash -c 'rm -rf /var/lib/rustkube-agent /run/rustkube; mkdir -p /var/lib/rustkube-agent/kubelet/pods /var/lib/rustkube-agent/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-f104-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-f104-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
  waitfor 30 on $M 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: $M rt.sock not up"
  on $M "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server $via --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name $name ${WORKER_FLAGS:-} > /var/log/rk-agent.log 2>&1 < /dev/null'"
}
RKD_SERVERS=https://$V1:6443
[ "$F153" = on ] && [ $F153_AGENT = yes ] && RKD_SERVERS="$RKD_SERVERS,https://$V2:6443,https://$V3:6443"
start_worker rkD rkd $WD "$RKD_SERVERS"
start_worker rkE rke $WE https://$V2:6443
nready() { [ "$(k get node "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 180 nready rkd; waitfor 60 nready rke
if [ "$F153" = on ] && [ $F153_AGENT = no ]; then
  check AGENT_LEARNED_VOTERS FAIL "the agent takes one --server only: no discovery (F-153 missing)"
elif [ "$F153" = on ]; then
  # F-153b: rkE is seeded with voter 2 only and must discover voters 1 and 3 from default/kubernetes.
  learned_others() { [ "$(rke_lb endpoint_learned $V1)" -ge 1 ] && [ "$(rke_lb endpoint_learned $V3)" -ge 1 ]; }
  waitfor 90 learned_others
  pass_if AGENT_LEARNED_VOTERS "rkE (seed $V2) learned $V1: $(rke_lb endpoint_learned $V1), $V3: $(rke_lb endpoint_learned $V3)" learned_others
fi
k get nodes -o wide
both_ready() { nready rkd && nready rke; }
pass_if NODES_READY "rkd+rke Ready" both_ready

# The kubelet endpoint (logs/exec/port-forward) serves only after its kubelet-serving CSR is approved by
# an admin (never auto-approved, as upstream). Approve exactly each worker's own request: signer
# kubelet-serving, requester system:node:<node>, CN system:node:<node>, SANs = DNS <node> + IP <InternalIP>.
approve_serving() {
  local node=$1 ip=$2 name pem txt
  name=$(k get csr -o jsonpath="{range .items[?(@.spec.signerName==\"kubernetes.io/kubelet-serving\")]}{.metadata.name} {.spec.username}{\"\\n\"}{end}" |
    awk -v u="system:node:$node" '$2 == u {print $1}' | tail -n 1)
  [ -n "$name" ] || return 1
  pem=$(k get csr "$name" -o jsonpath='{.spec.request}' | base64 -d)
  txt=$(openssl req -noout -text <<<"$pem" 2>/dev/null) || return 1
  grep -Eq "Subject: (O *= *system:nodes, CN *= *system:node:$node|CN *= *system:node:$node, O *= *system:nodes)\$" <<<"$txt" || return 1
  grep -Eq "DNS:$node, IP Address:$ip\$|IP Address:$ip, DNS:$node\$" <<<"$txt" || return 1
  k certificate approve "$name" >/dev/null && echo "$name"
}
for n in rkd rke; do
  want=$WD; [ $n = rke ] && want=$WE
  waitfor 60 approve_serving $n $want
  issued() { [ -n "$(k get csr -o jsonpath="{range .items[?(@.spec.username==\"system:node:$1\")]}{.spec.signerName}={.status.certificate}{\"\\n\"}{end}" | grep '^kubernetes.io/kubelet-serving=.' )" ]; }
  waitfor 60 issued $n
  pass_if "SERVING_CSR_$n" "kubelet-serving CSR of $n (CN, SANs DNS:$n + IP:$want) approved and issued" issued $n
done
NC=$(k -n kube-system get cm rustkube-node-config -o jsonpath='{.data}' 2>/dev/null)
node_config_ok() { grep -q '"clusterDNS":"10.96.0.10"' <<<"$NC" && grep -q '"clusterDomain":"cluster.local"' <<<"$NC"; }
pass_if NODE_CONFIG_PUBLISHED "kube-system/rustkube-node-config $NC" node_config_ok
for n in rkd rke; do
  want=$WD; [ $n = rke ] && want=$WE
  got=$(k get node $n -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
  pass_if "WORKER_INTERNAL_IP_$n" "InternalIP=$got (want $want)" [ "$got" = "$want" ]
done
CD=$(k get node rkd -o jsonpath='{.spec.podCIDR}'); CE=$(k get node rke -o jsonpath='{.spec.podCIDR}')
ipam_ok() { [[ $CD =~ ^10\.244\.[0-9]+\.0/24$ && $CE =~ ^10\.244\.[0-9]+\.0/24$ && $CD != "$CE" ]]; }
pass_if NODE_IPAM "rkd=$CD rke=$CE" ipam_ok
for M in rkD rkE; do
  c=$CD; [ $M = rkE ] && c=$CE
  waitfor 60 on $M 'sudo -n test -s /var/lib/rustkube-agent/cni/net.d/10-rustkube.conflist'
  pass_if "WORKER_DEFAULT_CNI_$M" "conflist subnet $c" on $M "sudo -n grep -q '\"${c}\"' /var/lib/rustkube-agent/cni/net.d/10-rustkube.conflist"
done

step "host-gw routes (proto 82) on workers and route-only voters"
sleep 5
rt_has() { on "$1" "ip route show proto 82" | grep -q "^$2 via $3 "; }
waitfor 45 rt_has rkD "$CE" $WE; waitfor 45 rt_has rkE "$CD" $WD
workers_routed() { rt_has rkD "$CE" $WE && rt_has rkE "$CD" $WD; }
pass_if ROUTES_WORKERS "rkD: $CE via $WE; rkE: $CD via $WD" workers_routed
for M in rkA rkB rkC; do
  waitfor 45 rt_has $M "$CE" $WE
  voter_routed() { rt_has "$1" "$CD" $WD && rt_has "$1" "$CE" $WE; }
  pass_if "ROUTES_VOTER_$M" "$(on $M 'ip route show proto 82' | tr '\n' ';')" voter_routed $M
done

step "HA CoreDNS (F-104a)"
dns_ready() { [ "$(k -n kube-system get deploy coredns -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" -ge 1 ] 2>/dev/null; }
waitfor 300 dns_ready
pass_if COREDNS_READY "kcm lease holder=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)" dns_ready
DNSIP=$(k -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
pass_if KUBE_DNS_SVC "clusterIP=$DNSIP" [ "$DNSIP" = 10.96.0.10 ]
k -n kube-system get deploy,svc,pods -o wide

step "pods: backend on rke, clients on rkd and rke"
run_on() { local name=$1 node=$2 img=$3; shift 3; k run "$name" --image="$img" --restart=Never --labels="app=$name" --overrides="{\"spec\":{\"nodeName\":\"$node\"}}" --command -- "$@"; }
run_on f104-be rke $IMG_AG /agnhost netexec --http-port=8080
run_on cl-d rkd $IMG_BB sleep 7200
run_on cl-e rke $IMG_BB sleep 7200
k expose pod f104-be --name f104 --port 8080 --target-port 8080
k create service clusterip f104-none --tcp=8080:8080   # selector app=f104-none matches no pod
for p in f104-be cl-d cl-e; do k wait --for=condition=Ready "pod/$p" --timeout=240s; done
k get pods -o wide
BEIP=$(k get pod f104-be -o jsonpath='{.status.podIP}'); CLD=$(k get pod cl-d -o jsonpath='{.status.podIP}')
SVCIP=$(k get svc f104 -o jsonpath='{.spec.clusterIP}')
echo "be=$BEIP cl-d=$CLD svc=$SVCIP"

step "pod DNS (both workers)"
pod_dns() {
  k exec "$1" -- nslookup kubernetes.default.svc.cluster.local >/dev/null &&
    k exec "$1" -- nslookup f104.default.svc.cluster.local | grep -q "$SVCIP" &&
    k exec "$1" -- nslookup dl.k8s.io >/dev/null
}
waitfor 60 pod_dns cl-d
for p in cl-d cl-e; do
  pass_if "POD_DNS_$p" "kubernetes.default + f104 + external" pod_dns $p
  RC=$(k exec "$p" -- cat /etc/resolv.conf 2>/dev/null | tr '\n' ';')
  resolv_ok() { grep -q 'nameserver 10.96.0.10;' <<<"$RC" && grep -q 'search .*svc.cluster.local' <<<"$RC"; }
  pass_if "POD_RESOLV_$p" "$RC" resolv_ok
done

step "cross-node Service (positive) + source IP"
OUT=$(k exec cl-d -- wget -qO- -T 5 "http://f104.default.svc.cluster.local:8080/clientip" 2>&1)
is_hostport() { [[ $1 =~ ^[0-9.]+:[0-9]+$ ]]; }
pass_if SVC_CROSS_NODE "rkd -> svc f104 -> pod on rke: $OUT" is_hostport "$OUT"
pass_if SRC_IP_PRESERVED "backend saw ${OUT%%:*}, client pod is $CLD" [ "${OUT%%:*}" = "$CLD" ]
OUT=$(k exec cl-d -- wget -qO- -T 5 "http://$BEIP:8080/clientip" 2>&1)
pass_if POD_TO_POD_CROSS_NODE "rkd -> $BEIP: $OUT" [ "${OUT%%:*}" = "$CLD" ]

step "cross-node Service (negative)"
svc_fails() { ! k exec cl-d -- wget -qO- -T "$2" "http://$1:8080/clientip" >/dev/null 2>&1; }
pass_if SVC_NO_ENDPOINTS_REFUSED "svc f104-none (no endpoints) must fail" svc_fails f104-none.default.svc.cluster.local 5
svc_ok() { k exec cl-d -- wget -qO- -T 3 "http://$SVCIP:8080/clientip" >/dev/null 2>&1; }
# The node-network resync (30 s) can restore the route mid-check: retry when it already did.
neg=INCONCLUSIVE
for attempt in 1 2 3; do
  waitfor 45 rt_has rkD "$CE" $WE
  on rkD "sudo -n ip route del $CE proto 82"
  if svc_fails "$SVCIP" 4; then neg=FAILED_AS_EXPECTED; break; fi
  rt_has rkD "$CE" $WE || { neg=STILL_REACHABLE; break; }
done
pass_if ROUTE_REMOVED_FAILS "rkD route to $CE deleted: svc must fail ($neg, attempt $attempt)" [ $neg = FAILED_AS_EXPECTED ]
t0=$(date +%s); waitfor 60 svc_ok; t1=$(date +%s)
restored() { rt_has rkD "$CE" $WE && svc_ok; }
pass_if ROUTE_RESTORED "route back + svc ok after $((t1 - t0))s (resync 30s)" restored

step "voter -> worker pod (route-only voters)"
for M in rkA rkC; do
  OUT=$(on $M "curl -sS -m 5 http://$BEIP:8080/clientip" 2>&1)
  pass_if "VOTER_TO_POD_$M" "$OUT" is_hostport "$OUT"
done

step "egress from a worker pod"
OUT=$(k exec cl-d -- wget -S -O /dev/null -T 8 http://dl.k8s.io/ 2>&1 | grep -m1 'HTTP/')
pass_if EGRESS_WORKER "${OUT:-no HTTP response}" [ -n "$OUT" ]

step "off-segment peer: actionable error, no route"
k apply -f - <<'EOF'
apiVersion: v1
kind: Node
metadata:
  name: far
EOF
k patch node far --subresource=status --type=merge -p '{"status":{"addresses":[{"type":"InternalIP","address":"203.0.113.9"}]}}'
far_cidr() { [ -n "$(k get node far -o jsonpath='{.spec.podCIDR}' 2>/dev/null)" ]; }
waitfor 30 far_cidr
CF=$(k get node far -o jsonpath='{.spec.podCIDR}')
logged() { on "$1" "sudo -n grep -q 'cannot route peer node far' $2"; }
waitfor 45 logged rkD /var/log/rk-agent.log
pass_if UNROUTABLE_PEER_ERROR_WORKER "podCIDR=$CF: $(on rkD "sudo -n grep -m1 -o 'cannot route peer node far[^\"]*' /var/log/rk-agent.log" | head -c 300)" logged rkD /var/log/rk-agent.log
pass_if UNROUTABLE_PEER_ERROR_VOTER "rkA server log" logged rkA /var/log/rk-server.log
no_far_route() { local M; for M in rkA rkD rkE; do on $M 'ip route show proto 82' | grep -q 203.0.113.9 && return 1; done; return 0; }
pass_if UNROUTABLE_PEER_NO_ROUTE "no proto-82 route via 203.0.113.9" no_far_route
k delete node far --wait=false

step "CoreDNS re-created at the next controller-manager term after delete (F-104a): stop the lease holder"
k -n kube-system delete deploy coredns --wait=true
H0=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)
HID=$(sed -nE 's/^node-([123])-.*/\1/p' <<<"$H0")
if [ -n "$HID" ]; then
  HM=${VOTERS[$((HID - 1))]}
  API=$NET.$((11 + HID % 3))   # a surviving voter
  on $HM 'sudo -n pkill -TERM -f "^/usr/local/bin/rustkube server --ha-cluster"'
  new_holder() { local h; h=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null); [ -n "$h" ] && [ "$h" != "$H0" ]; }
  waitfor 120 new_holder
  H1=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)
  # Bring the stopped voter back at once: a worker joined through it (one --server, no failover yet)
  # cannot report its pods until it returns, and the re-created CoreDNS may land there.
  start_voter "$HID"
  readyz_back() { readyz_ok "$NET.$((10 + HID))"; }
  waitfor 120 readyz_back
  pass_if VOTER_RESTARTED "cp-$HID rejoined (readyz)" readyz_back
  API=""
  waitfor 240 dns_ready
  pass_if COREDNS_RECREATED "holder $H0 stopped -> $H1 re-created it" dns_ready
else
  check COREDNS_RECREATED FAIL "no controller-manager lease holder ($H0)"
fi
waitfor 60 k exec cl-d -- nslookup f104.default.svc.cluster.local
pass_if POD_DNS_AFTER_RECREATE "cl-d" k exec cl-d -- nslookup f104.default.svc.cluster.local

F153B_STOP_CHECKS="KUBE_EP_DROPS_STOPPED AGENT_LEARNED_DOWN KUBE_EP_RESTORED AGENT_LEARNED_UP"
FAILOVER_CHECKS="AGENT_FAILOVER_READY AGENT_FAILOVER_POD_STATUS AGENT_FAILOVER_LOGGED AGENT_FAILOVER_PRIMARY_DOWN AGENT_FAILOVER_ALT_VOTER"
if [ "$F153" = on ] && [ $F153_AGENT = no ]; then
  for c in $FAILOVER_CHECKS $F153B_STOP_CHECKS; do check "$c" FAIL "the agent takes one --server only: no failover (F-153 missing)"; done
elif [ "$F153" = on ]; then
  step "F-153/F-168: stop rkd's first --server voter (cp-1); rkd fails over to cp-2/cp-3"
  API=$V2
  # F-266: cp-1 may have just rejoined (the CoreDNS re-create stop above): until rkd's api-lb has re-probed it
  # (every 5 s), its last state for cp-1 is still down, the stop below is no transition and nothing is logged.
  # Wait (bounded) until rkd's latest api-lb event for cp-1 is endpoint_up, so the stop is a real up -> down.
  rkd_v1_last() { on rkD "sudo -n grep -oE 'component=api-lb event=endpoint_(up|down) target=$V1:6443' /var/log/rk-agent.log | tail -n 1" 2>/dev/null; }
  rkd_v1_up() { case "$(rkd_v1_last)" in *endpoint_up*) return 0 ;; *) return 1 ;; esac; }
  V1_UP_BEFORE=yes; waitfor 60 rkd_v1_up || V1_UP_BEFORE=no
  echo "rkd api-lb before the stop: ${V1_UP_BEFORE} ($(rkd_v1_last))"
  DOWN0=$(rke_lb endpoint_down $V1); UP0=$(rke_lb endpoint_up $V1)
  LOG_OFF=$(on rkD 'sudo -n stat -c %s /var/log/rk-agent.log' 2>/dev/null || echo 0)
  T0=$(date -u +%s)
  on rkA 'sudo -n pkill -TERM -f "^/usr/local/bin/rustkube server --ha-cluster"'
  KNOB=""
  if [ "${RK_F168_TEST_RESTART_PRIMARY:-0}" = 1 ]; then ( sleep 20; start_voter 1 ) & KNOB=$!; fi
  # Every ~5 s until the last failover check (from T0+5 s: the killed voter's sockets tear down first):
  # cp-1's server process and :6443, and the peers of rkD's established connections to an API port.
  # (The first sample waits in the background so the F-153b Endpoints check below runs from T0.)
  SAMPLES="$KIT/logs/f168-window.txt"; : > "$SAMPLES"
  ( sleep 5
    while :; do
      proc=$(on rkA 'pgrep -f "^/usr/local/bin/rustkube server --ha-cluster" >/dev/null && echo up || echo down' 2>/dev/null)
      tcp=$(timeout 3 bash -c "exec 3<>/dev/tcp/$V1/6443" 2>/dev/null && echo open || echo closed)
      peers=$(on rkD "ss -Htn state established '( dport = :6443 )'" 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' ')
      echo "$(date -u +%s) proc=${proc:-unknown} tcp=$tcp peers=$peers" >> "$SAMPLES"
      sleep 5
    done ) &
  SAMPLER=$!
  # F-153b: a cleanly stopped voter removes its lease at once (well inside the 15 s TTL).
  waitfor 12 ep_is $V2 $V3
  pass_if KUBE_EP_DROPS_STOPPED "$(($(date -u +%s) - T0))s after stop: endpoints=[$(ep_ips)] slice=[$(slice_ips)]" ep_is $V2 $V3
  # Past the node-monitor grace period: a worker that lost its only API server is NotReady by then
  # (T0+75 s, whatever the Endpoints check took).
  REST=$((T0 + 75 - $(date -u +%s))); [ "$REST" -gt 0 ] && sleep "$REST"
  renewed_after_stop() {
    local rt; rt=$(k -n kube-node-lease get lease rkd -o jsonpath='{.spec.renewTime}' 2>/dev/null) || return 1
    [ -n "$rt" ] && [ "$(date -u -d "$rt" +%s)" -gt $((T0 + 30)) ]
  }
  failover_ready() { nready rkd && renewed_after_stop; }
  pass_if AGENT_FAILOVER_READY "rkd Ready, lease renewTime $(k -n kube-node-lease get lease rkd -o jsonpath='{.spec.renewTime}' 2>/dev/null) (cp-1 stopped $(date -u -d @$T0 +%T))" failover_ready
  run_on f153-p rkd $IMG_BB sleep 600
  pod_reported() { [ "$(k get pod f153-p -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ] && [ -n "$(k get pod f153-p -o jsonpath='{.status.podIP}' 2>/dev/null)" ]; }
  waitfor 120 pod_reported
  pass_if AGENT_FAILOVER_POD_STATUS "pod on rkd created after the stop: $(k get pod f153-p -o jsonpath='{.status.phase} {.status.podIP}' 2>/dev/null)" pod_reported
  # Only lines written after the stop (byte offset at T0): a historical endpoint_down never counts.
  lb_logged() { on rkD "sudo -n tail -c +$((LOG_OFF + 1)) /var/log/rk-agent.log | grep -q 'endpoint_down.*$V1:6443'"; }
  if [ "$V1_UP_BEFORE" = yes ]; then
    pass_if AGENT_FAILOVER_LOGGED "rkd agent, after byte $LOG_OFF: endpoint_down for $V1:6443" lb_logged
  else
    check AGENT_FAILOVER_LOGGED FAIL "precondition: rkd's api-lb never re-verified $V1:6443 up within 60 s before the stop (last: $(rkd_v1_last))"
  fi
  kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null
  NS=$(wc -l < "$SAMPLES")
  primary_down() { [ "$NS" -ge 10 ] && ! grep -qvE ' proc=down tcp=closed ' "$SAMPLES"; }
  pass_if AGENT_FAILOVER_PRIMARY_DOWN "$NS samples over $(($(date -u +%s) - T0))s; up: $(grep -cvE ' proc=down tcp=closed ' "$SAMPLES")" primary_down
  alt_voter() {
    ! grep -qF -e "=$V1:6443" -e " $V1:6443" "$SAMPLES" \
      && awk -v t=$((T0 + 30)) '$1 > t' "$SAMPLES" | grep -qE "[= ]($V2|$V3):6443"
  }
  pass_if AGENT_FAILOVER_ALT_VOTER "rkD peers: $(grep -oE '[0-9.]+:6443' "$SAMPLES" | sort | uniq -c | tr '\n' ' ')" alt_voter
  # rkE's count was taken before the stop (DOWN0), so a historical line never counts either.
  learned_down() { [ "$(rke_lb endpoint_down $V1)" -gt "$DOWN0" ]; }
  pass_if AGENT_LEARNED_DOWN "rkE marked learned $V1 down after the stop ($DOWN0 -> $(rke_lb endpoint_down $V1))" learned_down
  k delete pod f153-p --wait=false
  [ -n "$KNOB" ] && wait "$KNOB" 2>/dev/null
  v1_back() { readyz_ok "$V1"; }
  v1_back || start_voter 1
  waitfor 120 v1_back || echo "WARN: cp-1 not back"
  waitfor 30 ep_is $V1 $V2 $V3
  pass_if KUBE_EP_RESTORED "after cp-1 restart: endpoints=[$(ep_ips)] slice=[$(slice_ips)]" ep_is $V1 $V2 $V3
  learned_up() { [ "$(rke_lb endpoint_up $V1)" -gt "$UP0" ]; }
  waitfor 30 learned_up
  pass_if AGENT_LEARNED_UP "rkE dials learned $V1 again after the rejoin ($UP0 -> $(rke_lb endpoint_up $V1))" learned_up
  API=""
fi

step "single-node server on rkF: egress + F-109"
on rkF "sudo -n bash -c 'rm -rf /var/lib/rustkube; setsid -f /usr/local/bin/rustkube server --pod-cidr 10.245.0.0/16 --advertise-host $SN > /var/log/rk-server.log 2>&1 < /dev/null'"
waitfor 120 sudo test -s /var/lib/machines/rkF/var/lib/rustkube/admin.kubeconfig
sudo cat /var/lib/machines/rkF/var/lib/rustkube/admin.kubeconfig > "$KIT/sn.kubeconfig"; chmod 0600 "$KIT/sn.kubeconfig"
snready() { [ "$(ks get node rkf -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 180 snready
pass_if SN_NODE_READY "rkf" snready
ks run sn-cl --image=$IMG_BB --restart=Never --command -- sleep 3600
ks wait --for=condition=Ready pod/sn-cl --timeout=240s
waitfor 120 ks exec sn-cl -- nslookup kubernetes.default.svc.cluster.local
pass_if SN_POD_DNS "sn-cl" ks exec sn-cl -- nslookup kubernetes.default.svc.cluster.local
OUT=$(ks exec sn-cl -- wget -S -O /dev/null -T 8 http://dl.k8s.io/ 2>&1 | grep -m1 'HTTP/')
pass_if SN_EGRESS "${OUT:-no HTTP response}" [ -n "$OUT" ]
F109=$(on rkF 'sp=$(pgrep -o -f "^/usr/local/bin/rustkube server"); rt=$(pgrep -o -x rustkube-rt); an=$(pgrep -o -x rustkube-anchor)
  for p in $sp $rt $an; do echo "pid=$p comm=$(cat /proc/$p/comm) inode=$(sudo -n stat -Lc %i /proc/$p/exe) exe=$(sudo -n readlink /proc/$p/exe)"; done; echo "installed_inode=$(stat -c %i /usr/local/bin/rustkube)"')
echo "$F109" | tee -a "$REPORT"
f109_ok() {
  [ "$(grep -c '^pid=' <<<"$F109")" = 3 ] || return 1
  grep -q 'comm=rustkube-rt ' <<<"$F109" && grep -q 'comm=rustkube-anchor ' <<<"$F109" || return 1
  [ "$(grep '^pid=' <<<"$F109" | sed -E 's/.* inode=([0-9]+) .*/\1/' | sort -u | wc -l)" = 1 ]
}
pass_if F109_RUNTIME_INODE "server, rustkube-rt and rustkube-anchor run the same inode" f109_ok

finish
