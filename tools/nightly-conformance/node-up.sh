#!/usr/bin/env bash
# Root. Bring the single-node conformance cluster up: open host forwarding, start the
# server, wait node Ready, deploy stock CoreDNS (v1.13.1) and wait for it.
# Run by run-one.sh on the venue node; Env is inherited from run-one.sh (see start-rk.sh).
set -uo pipefail
C=/var/tmp/rk-conf-nightly
for t in iptables ip6tables; do $t -P INPUT ACCEPT; $t -P FORWARD ACCEPT; done
bash "$C/start-rk.sh" || { echo NODE_UP_SERVER_FAILED; exit 1; }
K="$C/upstream/bin/kubectl --kubeconfig $C/admin.kubeconfig"
for i in $(seq 1 60); do
  [ "$($K get node rk-conf-node -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ] && break
  sleep 1
done
$K apply -f "$C/coredns.json" >/dev/null
r=""
for i in $(seq 1 90); do
  r=$($K get pods -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[*].status.containerStatuses[*].ready}' 2>/dev/null || true)
  [ "$r" = true ] && break
  sleep 2
done
$K get nodes -o wide
$K get pods -A -o wide
[ "$r" = true ] && echo NODE_UP_OK || { echo NODE_UP_COREDNS_NOT_READY; exit 1; }
