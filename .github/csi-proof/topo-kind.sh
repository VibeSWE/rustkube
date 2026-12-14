#!/usr/bin/env bash
# topo-kind.sh <out-dir>: the upstream v1.37.3 reference (single-node kind, the UNMODIFIED csi-driver-host-path) for the
# F-321 r6 values RustKube reports in values.txt: an admin-removed topology label after a 90 s wait (periodic), after a
# kubelet restart + 90 s, and after the plugin pod re-registers. Reported only; the verdict compares POS with these.
set -euo pipefail
O=$1; mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/kind.log"; }
val() { echo "VAL $1 $2" | tee -a "$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkcsi-kind; KC=$R/kubeconfig; rm -rf "$R"; mkdir -p "$R"
HP_TAG=v1.19.0; HP_COMMIT=6fab18ae4fc4f486193b618114eeb817d9929242; SNAP_TAG=v8.7.0
SNAP_CRDS="volumesnapshotclasses:75e6565aac2c0f2949ed13ea884bbaa388cb7be576b558b709cf1168e011828d
volumesnapshotcontents:895a3c1e73b60f06a0deb566dd123d01bdf1b2efc5d5ff5231ff8bbcf42dafc7
volumesnapshots:b032116e987fb1d7d93cec7d942833adeb9d95c9bdc7e00c10b280c2fe4a6c33"
TK=topology.hostpath.csi/node; DRV=hostpath.csi.k8s.io; N=rkcsi-control-plane
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
log "[0] kind node image $KV"
kind build node-image --type release "$KV" --image "rk-csi/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
kind create cluster --name rkcsi --image "rk-csi/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
export KUBECONFIG=$KC
while IFS=: read -r crd sum; do
  f=$R/$crd.yaml; curl -fsSL --retry 3 -o "$f" "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/$SNAP_TAG/client/config/crd/snapshot.storage.k8s.io_$crd.yaml" || die "crd $crd"
  echo "$sum  $f" | sha256sum -c --quiet - || die "crd $crd sha"; kc apply -f "$f" >/dev/null || die "crd $crd apply"
done <<< "$SNAP_CRDS"
H=$R/hp; git clone --quiet --depth 1 --branch "$HP_TAG" https://github.com/kubernetes-csi/csi-driver-host-path "$H" || die clone
[ "$(git -C "$H" rev-parse HEAD)" = "$HP_COMMIT" ] || die "tag moved"
"$H/deploy/kubernetes-latest/deploy.sh" >"$O/deploy.log" 2>&1 || { tail -40 "$O/deploy.log"; die "deploy.sh"; }
listed() { kc get csinode "$N" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | grep -cw "$DRV" || true; }
plugin_up() { [ "$(kc get pod -n default csi-hostpathplugin-0 -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ] && [ "$(listed)" -ge 1 ]; }
lbl() { kc get node "$N" -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}' 2>/dev/null || true; }
pres() { [ -n "$1" ] && echo present || echo absent; }
until_true 300 plugin_up || die "hostpath driver never registered"
for _ in $(seq 1 60); do [ -n "$(lbl)" ] && break; sleep 1; done
log "[1] registered: label '$(lbl)', nodeid $(kc get node "$N" -o jsonpath='{.metadata.annotations.csi\.volume\.kubernetes\.io/nodeid}')"
val label_after_registration "$(pres "$(lbl)")"
# r8/r9 reference values: CSINode/nodeid after registration, a late nodeid write and a changed label value after 30 s
nid() { kc get node "$N" -o jsonpath='{.metadata.annotations.csi\.volume\.kubernetes\.io/nodeid}' 2>/dev/null || true; }
nid_for() { nid | python3 -I -c 'import json,sys
s=sys.stdin.read().strip()
try: print(json.loads(s).get(sys.argv[1], "") if s else "")
except ValueError: print("UNPARSABLE")' "$1"; }
val csinode_entry_after_registration "$([ "$(listed)" -ge 1 ] && echo present || echo absent)"
val nodeid_entry_after_registration "$(pres "$(nid_for "$DRV")")"
LATE=rkf-late.csi.example.com
python3 -I - "$(nid)" "$LATE" >"$R/late-nid.json" <<'PYL'
import json, sys
s = sys.argv[1].strip(); d = json.loads(s) if s else {}
d[sys.argv[2]] = "late-1"
print(json.dumps({"metadata": {"annotations": {"csi.volume.kubernetes.io/nodeid": json.dumps(d, separators=(",", ":"))}}}))
PYL
kc patch node "$N" --type=merge --patch-file "$R/late-nid.json" >/dev/null 2>&1 || log "late nodeid patch refused"
sleep 30; val r8_late_nodeid_after_30s "$(pres "$(nid_for "$LATE")")"
kc label node "$N" --overwrite "$TK=rk-changed" >/dev/null 2>&1 || true
sleep 30; [ "$(lbl)" = "$N" ] && val r8_changed_label_after_30s restored || val r8_changed_label_after_30s changed
kc label node "$N" --overwrite "$TK=$N" >/dev/null 2>&1 || true
kc label node "$N" "$TK-" >/dev/null 2>&1 || true; sleep 90; La=$(lbl); val a2_2_after_periodic_90s "$(pres "$La")"
docker exec "$N" systemctl restart kubelet || die "kubelet restart"
sleep 10; until_true 240 plugin_up || true; sleep 90; Lr=$(lbl); val a2_2_after_restart_90s "$(pres "$Lr")"
kc label node "$N" "$TK-" >/dev/null 2>&1 || true; sleep 30; Lp=$(lbl)
kc delete pod -n default csi-hostpathplugin-0 --wait=false >/dev/null 2>&1 || true
sleep 5; until_true 240 plugin_up || true
for _ in $(seq 1 120); do [ -n "$(lbl)" ] && break; sleep 1; done; Lb=$(lbl); val a2_2_after_reregistration "$(pres "$Lb")"
echo "CASE kind_a2_2_reference INFO periodic 90 s '$La', kubelet restart + 90 s '$Lr', removed again 30 s '$Lp', plugin re-registered '$Lb'" | tee -a "$O/cases.txt"
# deregistration reference: delete the plugin StatefulSet, then CSINode / nodeid / label
kc delete statefulset -n default csi-hostpathplugin --wait=false >/dev/null 2>&1 || true
until_true 120 sh -c "! kubectl --kubeconfig $KC get pod -n default csi-hostpathplugin-0" || true
for _ in $(seq 1 120); do [ "$(listed)" -eq 0 ] && [ -z "$(nid_for "$DRV")" ] && break; sleep 1; done
val after_deregister_csinode_entry "$([ "$(listed)" -ge 1 ] && echo present || echo absent)"
val after_deregister_nodeid_entry "$(pres "$(nid_for "$DRV")")"
val after_deregister_label "$(pres "$(lbl)")"
kc get node "$N" -o yaml >"$O/node.yaml" 2>&1 || true
docker exec "$N" journalctl -u kubelet --no-pager 2>/dev/null | grep -i 'csi\|topolog' | tail -200 >"$O/kubelet-csi.log" || true
exit 0
