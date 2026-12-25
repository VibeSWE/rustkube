#!/usr/bin/env bash
# `--lb-mode=l2` release-binary proof on three nspawn nodes of tools/multinode-quickstart/setup-nodes.sh
# (RK_NSPAWN_NODES="rkA rkB rkC"), run on the host as the driver user. The host sits on the nodes' bridge
# (br-rk, $NET.1), so it is the LAN client: it resolves the Service address by ARP like any machine there.
#   rkA  $NET.11  `rustkube server --lb-mode=l2`, labelled exclude-from-external-load-balancers
#   rkB  $NET.12  worker `rustkube agent`
#   rkC  $NET.13  worker `rustkube agent`
# Checks: a LoadBalancer Service gets the first pool address with the finalizer and one announcing worker;
# the host reaches it over HTTP and its neighbour entry carries the announcer's MAC; killing that worker's
# agent moves the address to the other worker within the failover timeout (+ slack) and HTTP works again;
# a foreign-class Service carrying a forged status + announcement is never answered (in or out of the
# pool); deleting the Service releases the address (no ARP answer) and a new Service gets it again; then
# scenario.sh (allocation semantics, diffed against MetalLB by lb-proof.yml).
# Env: KIT (bin/rustkube [+ bin/SHA256SUMS], kubectl), RK_NSPAWN_NET.
# Output: $KIT/lb-report.txt ("CHECK <name> PASS|FAIL <detail>", last line LB_PROOF_RESULT),
# $KIT/scenario-rustkube.txt and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_NSPAWN_NET:-10.77.0}
B=$KIT/bin/rustkube
REPORT=$KIT/lb-report.txt
IMG=registry.k8s.io/e2e-test-images/agnhost:2.53
V=$NET.11
API=https://$V:6443
VIP=$NET.240
FOREIGN_IN=$NET.242
FOREIGN_OUT=$NET.99
TIMEOUT_S=6
TOKEN="lbprof.$(openssl rand -hex 8)"
EXPECTED_CHECKS=15
FAILS=0
on() { local n=$1; shift; timeout 200 ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
k() { timeout 120 "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=60s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
waitfor() { local end=$((SECONDS + $1)); shift; while :; do "$@" >/dev/null 2>&1 && return 0; [ "$SECONDS" -ge "$end" ] && return 1; sleep 1; done; }
# arp_answered <ip>: some node answers ARP for <ip> on the bridge (prints the MAC).
arp_answered() { sudo arping -c 2 -w 3 -I br-rk "$1" 2>/dev/null | grep -oiE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -n 1 | grep .; }
node_mac() { on "$1" "cat /sys/class/net/host0/address"; }
http_ok() { curl -sS --max-time 3 "http://$VIP/hostname" >/dev/null; }
lb_ip() { k get svc "$1" -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null; }
announcer() { k get svc "$1" -o jsonpath='{.metadata.annotations.lb\.rustkube\.io/announced-by}' 2>/dev/null | sed 's/.*=//'; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  for M in rkA rkB rkC; do
    for f in rk-server rk-agent rk-rt; do
      # shellcheck disable=SC2024 # sudo reads the root-owned file; the copy is ours on purpose
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" > "$KIT/logs/$M-$f.log"
    done
  done
  { k get nodes -o wide; k get svc -A -o wide; k get pods -A -o wide; k get events -A; } > "$KIT/logs/k.txt" 2>&1
  local total
  total=$(grep -c '^CHECK ' "$REPORT")
  echo "CHECKS total=$total expected=$EXPECTED_CHECKS" | tee -a "$REPORT"
  [ "$total" = "$EXPECTED_CHECKS" ] || FAILS=$((FAILS + 1))
  if [ "$FAILS" = 0 ]; then echo "LB_PROOF_RESULT PASS checks=$total" | tee -a "$REPORT"; exit 0; fi
  echo "LB_PROOF_RESULT FAIL fails=$FAILS checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"; exit 1
}

: > "$REPORT"
SHA=$(sha256sum "$B" | cut -c1-64)
echo "LB_PROOF bin_sha256=$SHA started=$(date -u +%FT%TZ) run=${RUN_URL:-local}" | tee -a "$REPORT"
for M in rkA rkB rkC; do sudo install -m 0755 "$B" "/var/lib/machines/$M/usr/local/bin/rustkube"; done

step "server rkA"
R=/var/lib/machines/rkA
sudo install -d -m 0700 "$R/etc/rustkube"
printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens"
on rkA "sudo -n bash -c 'rm -rf /var/lib/rustkube; setsid -f /usr/local/bin/rustkube server --advertise-host $V --bootstrap-token-file /etc/rustkube/bootstrap-tokens --lb-mode l2 --lb-pool $NET.240-$NET.241 --lb-pool diff=$NET.250-$NET.252 --lb-failover-timeout ${TIMEOUT_S}s > /var/log/rk-server.log 2>&1 < /dev/null'"
waitfor 120 sudo test -s "$R/var/lib/rustkube/admin.kubeconfig"
# shellcheck disable=SC2024 # sudo reads the root-owned file; the copy is ours on purpose
( umask 077; sudo cat "$R/var/lib/rustkube/admin.kubeconfig" > "$KIT/admin.kubeconfig" )
readyz_ok() { [ "$(k get --raw /readyz 2>/dev/null)" = ok ]; }
waitfor 120 readyz_ok
pass_if SERVER_READY "readyz" readyz_ok
readyz_ok || { on rkA 'sudo -n tail -n 30 /var/log/rk-server.log'; finish; }
k label node rka node.kubernetes.io/exclude-from-external-load-balancers=true --overwrite >/dev/null
k config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$KIT/ca.crt"

step "workers rkB rkC"
for M in rkB rkC; do
  n=$(echo "$M" | tr '[:upper:]' '[:lower:]')
  sudo install -m 0644 "$KIT/ca.crt" "/var/lib/machines/$M/etc/rustkube-ca.crt"
  on "$M" "sudo -n bash -c 'rm -rf /var/lib/rustkube-agent /run/rustkube; mkdir -p /var/lib/rustkube-agent/kubelet/pods /var/lib/rustkube-agent/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-lb-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-lb-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
  waitfor 30 on "$M" 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: $M rt.sock not up"
  on "$M" "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server $API --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name $n --lb-interface host0 > /var/log/rk-agent.log 2>&1 < /dev/null'"
done
nodes_ready() { [ "$(k get nodes -o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{" "}{end}' 2>/dev/null)" = "True True True " ]; }
waitfor 300 nodes_ready
pass_if NODES_READY "3 Ready" nodes_ready
nodes_ready || finish

step "echo pods on both workers + LoadBalancer Service"
for n in rkb rkc; do
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: echo-$n, namespace: default, labels: {app: echo}}
spec:
  nodeName: $n
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: $IMG, args: [netexec, --http-port=8080]}]
YAML
done
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: web, namespace: default}
spec:
  type: LoadBalancer
  selector: {app: echo}
  ports: [{port: 80, targetPort: 8080}]
YAML
waitfor 120 eval '[ "$(lb_ip web)" = "$VIP" ] && [ -n "$(announcer web)" ]'
FIN=$(k get svc web -o jsonpath='{.metadata.finalizers}')
pass_if LB_ASSIGNED "ip=$(lb_ip web) finalizers=$FIN" eval '[ "$(lb_ip web)" = "$VIP" ] && grep -q lb.rustkube.io/release <<<"$FIN" && grep -q service.kubernetes.io/load-balancer-cleanup <<<"$FIN"'
A1=$(announcer web)
pass_if ANNOUNCER_IS_WORKER "announcer=$A1 (rka excluded)" eval '[ "$A1" = rkb ] || [ "$A1" = rkc ]'
k wait --for=condition=Ready pod/echo-rkb pod/echo-rkc --timeout=180s >/dev/null 2>&1
waitfor 60 http_ok
pass_if HTTP_VIP "curl http://$VIP/hostname -> $(curl -sS --max-time 3 "http://$VIP/hostname" 2>/dev/null)" http_ok
M1=$(echo "$A1" | sed 's/b$/B/; s/c$/C/')
MAC1=$(node_mac "$M1" 2>/dev/null)
GOT=$(arp_answered "$VIP")
pass_if ARP_FROM_ANNOUNCER "arp=$GOT announcer_mac=$MAC1" eval '[ -n "$GOT" ] && [ "${GOT,,}" = "${MAC1,,}" ]'

step "failover: kill $A1's agent"
on "$M1" "sudo -n pkill -9 -f 'rustkube agent'" || true
T0=$SECONDS
moved() { local a; a=$(announcer web); [ -n "$a" ] && [ "$a" != "$A1" ]; }
waitfor $((TIMEOUT_S + 20)) moved
DT=$((SECONDS - T0))
A2=$(announcer web)
pass_if FAILOVER_ANNOUNCER "from=$A1 to=$A2 after=${DT}s (timeout ${TIMEOUT_S}s)" moved
waitfor 20 http_ok
pass_if FAILOVER_HTTP "http ok $((SECONDS - T0))s after the kill" http_ok
M2=$(echo "$A2" | sed 's/b$/B/; s/c$/C/')
MAC2=$(node_mac "$M2" 2>/dev/null)
GOT2=$(arp_answered "$VIP")
pass_if FAILOVER_ARP "arp=$GOT2 new_announcer_mac=$MAC2" eval '[ -n "$GOT2" ] && [ "${GOT2,,}" = "${MAC2,,}" ]'
pass_if ADDRESS_KEPT "ip=$(lb_ip web)" eval '[ "$(lb_ip web)" = "$VIP" ]'

step "negative: forged status on a foreign-class Service is never answered"
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata:
  name: forged
  namespace: default
  annotations: {lb.rustkube.io/announced-by: "$FOREIGN_IN=$A2,$FOREIGN_OUT=$A2"}
spec:
  type: LoadBalancer
  loadBalancerClass: example.com/other
  selector: {app: echo}
  ports: [{port: 80, targetPort: 8080}]
YAML
k patch svc forged --subresource=status --type=merge \
  -p "{\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"$FOREIGN_IN\"},{\"ip\":\"$FOREIGN_OUT\"}]}}}" >/dev/null
sleep 4
IN_ANS=$(arp_answered "$FOREIGN_IN"); OUT_ANS=$(arp_answered "$FOREIGN_OUT")
pass_if FORGED_NOT_ANSWERED "in_pool=${IN_ANS:-none} out_of_pool=${OUT_ANS:-none}" eval '[ -z "$IN_ANS" ] && [ -z "$OUT_ANS" ]'
k delete svc forged --wait=false >/dev/null 2>&1

step "release + reuse"
k delete svc web --wait=true --timeout=60s >/dev/null
gone() { ! k get svc web >/dev/null 2>&1; }
pass_if RELEASED "service gone (finalizer removed)" gone
sleep 3
REL=$(arp_answered "$VIP")
pass_if NOT_ANSWERED_AFTER_RELEASE "arp=${REL:-none}" eval '[ -z "$REL" ]'
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: web2, namespace: default}
spec:
  type: LoadBalancer
  selector: {app: echo}
  ports: [{port: 80, targetPort: 8080}]
YAML
waitfor 60 eval '[ "$(lb_ip web2)" = "$VIP" ]'
pass_if REUSED "web2 ip=$(lb_ip web2)" eval '[ "$(lb_ip web2)" = "$VIP" ]'

step "allocation scenario (diffed against MetalLB)"
POOL_BASE=$NET.250 bash "$(dirname "$0")/scenario.sh" "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" | tee "$KIT/scenario-rustkube.txt"
pass_if SCENARIO_RAN "$(grep -c '^RESULT' "$KIT/scenario-rustkube.txt") results" eval '[ "$(grep -c "^RESULT" "$KIT/scenario-rustkube.txt")" -ge 9 ]'
finish
