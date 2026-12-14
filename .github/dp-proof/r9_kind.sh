#!/usr/bin/env bash
# r9_kind.sh <out-dir>: the r9 EMPIRICAL oracle leg (dp-proof, RC16FC-07 r9). Runs the r9_oracle.sh scenarios on
# upstream Kubernetes v1.37.3 (two-node kind: control plane = backend node, worker = measured node; kube-proxy in
# iptables mode) and writes <out>/r9-sets.jsonl (the role sets the RustKube cases are compared with) plus INFO-only
# `CASE r9kind_<id>_info` lines in <out>/cases.txt. Needs docker (GitHub-hosted ubuntu runner, not root); never a
# homelab. Always exits 0 once it has written its cases: a broken venue becomes setup records, so every RustKube r9
# case then FAILs with the reason instead of passing silently.
# Pins: kind v0.33.0 by sha256 (its default base image is digest-pinned inside that binary); the node image is BUILT
# here from the v1.37.3 kubernetes-server-linux-amd64.tar.gz verified by sha256 (no prebuilt kindest/node image exists
# for this exact patch release; tools/e2e-extended/run-upstream-kind.sh builds it the same way, from the release);
# kubectl v1.37.3 by sha256; busybox by digest. The server version, the kube-proxy image and its proxy mode are
# checked after the cluster is up and written into every record (the RustKube verdict refuses a non-v1.37.3 oracle).
set -Eeuo pipefail
O=$1
mkdir -p "$O"; : >"$O/cases.txt"
O=$(cd "$O" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
K8S=v1.37.3
KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KUBECTL_SHA256=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
SERVER_TGZ_SHA256=929d626044d729a248891c3138a6d75246e744be04b526cefa2efb019bdde8db
NAME=rkr9; CP=$NAME-control-plane; WNODE=$NAME-worker; IMG=rk-r9/kind-node:$K8S
W=$(mktemp -d); KC=$W/kubeconfig
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/kind.log"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
cleanup() {
  set +e
  [ -s "$KC" ] && "$W/bin/kubectl" --kubeconfig "$KC" -n kube-system logs -l k8s-app=kube-proxy --tail=400 --prefix >"$O/kube-proxy.log" 2>&1
  [ -x "$W/bin/kind" ] && "$W/bin/kind" delete cluster --name "$NAME" >/dev/null 2>&1
  rm -rf "${W:?}"
}
trap cleanup EXIT

R9_OUT=$O; R9_BNODE=$CP; R9_IMG="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
R9_VERSION="kind setup incomplete"; R9_NODEIP=0.0.0.0
r9k() { "$W/bin/kubectl" --kubeconfig "$KC" --request-timeout=20s "$@"; }
r9ka() { r9k apply -f - >/dev/null; }
r9n() { docker exec -i "$WNODE" bash -s; }
r9_emit() { # kind leg: INFO only, never counted
  python3 -I -c 'import json, sys
r = {}
for l in open(sys.argv[1]):
    try: x = json.loads(l)
    except ValueError: continue
    if x.get("id") == sys.argv[2]: r = x
if r.get("setup"): print("SETUP " + r["setup"])
else: print("survivors=[%s] present-before-change %s/%s (%s); note: %s" % (", ".join(r.get("set") or []), r.get("pre"), r.get("want"), r.get("version"), r.get("note")))' "$R9_SETS" "$1" \
    | sed "s/^/CASE r9kind_$1_info INFO /" | tee -a "$O/cases.txt"; }
kp_metrics() { docker exec "$WNODE" curl -s -m 3 http://127.0.0.1:10249/metrics 2>/dev/null || true; }
kp_val() { # metric-name (IPv4 series) <metrics-text -> value or -
  awk -v m="$1" 'index($1, m "{") == 1 && index($1, "IPv4") {v = $2} END {print (v == "" ? "-" : v)}'; }
r9_ev() { local t; t=$(kp_metrics)
  echo "last_sync=$(kp_val kubeproxy_sync_proxy_rules_last_timestamp_seconds <<<"$t") reconciles=$(kp_val kubeproxy_conntrack_reconciler_sync_duration_seconds_count <<<"$t") deleted=$(kp_val kubeproxy_conntrack_reconciler_deleted_entries_total <<<"$t")"; }
synced_after() { # epoch -> 0 once kube-proxy's last sync timestamp is later than it
  local v; v=$(kp_metrics | kp_val kubeproxy_sync_proxy_rules_last_timestamp_seconds)
  [ "$v" != - ] && awk -v a="$v" -v b="$1" 'BEGIN {exit !(a + 0 > b + 0)}'; }
kp_pod() { r9k -n kube-system get pods -l k8s-app=kube-proxy --field-selector "spec.nodeName=$WNODE" -o 'jsonpath={.items[*].metadata.name}' 2>/dev/null; }
r9_stop() {
  r9k -n kube-system patch ds kube-proxy --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"rkr9.example/proxy-off":"true"}}}}}' >/dev/null
  for _ in $(seq 1 120); do [ -z "$(kp_pod)" ] && break; sleep 1; done
  [ -z "$(kp_pod)" ] || log "WARN kube-proxy still on $WNODE after the stop"; }
r9_start() {
  local t; t=$(date +%s)
  r9k -n kube-system patch ds kube-proxy --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"rkr9.example/proxy-off":null}}}}}' >/dev/null
  for _ in $(seq 1 120); do [ -n "$(kp_pod)" ] && [ "$(r9k -n kube-system get pod "$(kp_pod)" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
  for _ in $(seq 1 90); do synced_after "$t" && break; sleep 1; done
  synced_after "$t" || log "WARN no kube-proxy sync seen within 90 s of the start"
  sleep 8; }
r9_sync() { # TEFF = when the API showed the change; the triggered sync may already have run while we polled (<= 1 s
  # poll + minSyncPeriod 1 s), so any sync after TEFF-3 counts. The cleanup is idempotent and nothing else changes,
  # so the extra settle (>= TEFF+10 s, >= 3 s after the sync) only makes sure it has finished.
  for _ in $(seq 1 60); do synced_after $(($1 - 3)) && break; sleep 0.5; done
  synced_after $(($1 - 3)) || log "WARN no kube-proxy sync after $1-3 within 30 s"
  local w=$(($1 + 10 - $(date +%s))); [ "$w" -gt 3 ] || w=3; sleep "$w"; }
# shellcheck source=.github/dp-proof/r9_oracle.sh
. "$HERE/r9_oracle.sh"
IDS="restart_no_udp_slice_down restart_udp_slice_down service_only_change_live endpoint_removed_live endpoint_removed_down service_emptied_live service_emptied_down nodeport_backend_changed_live nodeport_backend_changed_down r10_shared_np_extip_withdrawn_live r10_np_no_serving_entry_live r10_local_shared_np_extip_withdrawn_live"
setup_failed() { local id; log "SETUP FAILED: $*"; for id in $IDS; do r9_record "$id" --setup "kind oracle venue: $*"; r9_emit "$id"; done; exit 0; }

log "[0] pinned downloads"
mkdir -p "$W/bin"
fetch() { curl -fsSL --retry 3 -o "$3" "$1" && echo "$2  $3" | sha256sum -c --quiet -; }
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64" "$KIND_SHA256" "$W/bin/kind" || setup_failed "kind $KIND_VER download/sha256"
fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$W/bin/kubectl" || setup_failed "kubectl download/sha256"
fetch "https://dl.k8s.io/$K8S/kubernetes-server-linux-amd64.tar.gz" "$SERVER_TGZ_SHA256" "$W/kubernetes-server-linux-amd64.tar.gz" || setup_failed "server tarball download/sha256"
chmod 0755 "$W/bin/kind" "$W/bin/kubectl"
log "[1] node image from the pinned $K8S server tarball; two-node cluster, kube-proxy iptables"
IMGSRC="node image built from the sha256-pinned $K8S server tarball"
if ! "$W/bin/kind" build node-image --type file "$W/kubernetes-server-linux-amd64.tar.gz" --image "$IMG" >"$O/kind-node-image.log" 2>&1; then
  # fallback (the way tools/e2e-extended/run-upstream-kind.sh builds it): kind fetches the same release itself; the
  # version checks below still hold the oracle to $K8S, but say that the bytes were not pinned here
  tail -30 "$O/kind-node-image.log"; IMGSRC="node image built by kind --type release $K8S (tarball NOT byte-pinned: --type file failed)"
  "$W/bin/kind" build node-image --type release "$K8S" --image "$IMG" >>"$O/kind-node-image.log" 2>&1 \
    || { tail -30 "$O/kind-node-image.log"; setup_failed "kind build node-image (see kind-node-image.log)"; }
fi
cat >"$W/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {kubeProxyMode: iptables}
nodes: [{role: control-plane}, {role: worker}]
EOF
"$W/bin/kind" create cluster --name "$NAME" --image "$IMG" --config "$W/kind.yaml" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 \
  || { tail -30 "$O/kind-create.log"; setup_failed "kind create (see kind-create.log)"; }
r9k wait --for=condition=Ready nodes --all --timeout=180s >/dev/null || setup_failed "nodes not Ready"
r9k taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null 2>&1 || true
# venue alignment with the RustKube two-node cluster (started with --no-coredns): no cluster DNS Service, so the only
# UDP Services and EndpointSlices are the scenarios' own
r9k -n kube-system delete svc kube-dns --wait=true >/dev/null 2>&1 || true
for _ in $(seq 1 60); do [ "$(r9_udp_slices | cut -d' ' -f1)" = 0 ] && break; sleep 1; done
SV=$(r9k version -o json 2>/dev/null | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])' 2>/dev/null || echo "?")
KPI=$(r9k -n kube-system get ds kube-proxy -o 'jsonpath={.spec.template.spec.containers[0].image}' 2>/dev/null || echo "?")
KPM=$(r9k -n kube-system get cm kube-proxy -o 'jsonpath={.data.config\.conf}' 2>/dev/null | awk '$1 == "mode:" {print $2}' | tr -d '"' || true)
KPL=$(r9k -n kube-system logs -l k8s-app=kube-proxy --tail=200 2>/dev/null | grep -m1 -oE 'Using iptables Proxier|Using nftables Proxier|Using ipvs Proxier' || true)
R9_NODEIP=$(r9k get node "$WNODE" -o 'jsonpath={.status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null || true)
R9_VERSION="$SV kube-proxy ${KPI##*/} mode=${KPM:-?} (${KPL:-no proxier log line}); $IMGSRC"
note "kind oracle: $R9_VERSION; measured node $WNODE $R9_NODEIP; kind $KIND_VER; kube-dns Service deleted (RustKube venue runs --no-coredns)"
[ "$SV" = "$K8S" ] || setup_failed "server version $SV, want $K8S"
[ "${KPI##*:}" = "$K8S" ] || setup_failed "kube-proxy image $KPI, want tag $K8S"
case "${KPM:-iptables}" in iptables|"") ;; *) setup_failed "kube-proxy mode $KPM, want iptables" ;; esac
[ "$KPL" != "Using nftables Proxier" ] && [ "$KPL" != "Using ipvs Proxier" ] || setup_failed "kube-proxy log: $KPL"
[ -n "$R9_NODEIP" ] || setup_failed "no InternalIP for $WNODE"
docker exec "$WNODE" sh -c 'command -v conntrack >/dev/null || { apt-get update -qq && apt-get install -y -qq conntrack; } >/dev/null 2>&1; command -v conntrack' >>"$O/kind.log" 2>&1 \
  || setup_failed "no conntrack tool in $WNODE"
[ "$(r9_ev | grep -c 'last_sync=-')" = 0 ] || log "WARN kube-proxy metrics not readable on $WNODE:10249 (sync waits fall back to fixed settles)"

log "[2] r9 scenarios on $K8S"
r9_all || true
log "cases written: $(grep -c '^CASE ' "$O/cases.txt" || true)"
exit 0
