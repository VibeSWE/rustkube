#!/usr/bin/env bash
# csi-j-kind.sh <out-dir>: the upstream v1.37.3 reference (single-node kind, the UNMODIFIED csi-driver-host-path) for the
# csi-bridge r7 RC16FC-05-J / 05-J-repair cases: what a restarted container sees after its CSI publish target lost its bind
# mount, and after the target was replaced by a symlink. INFO only (RustKube is held to the stricter J rule).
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
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
SC=$(kc get storageclass -o 'jsonpath={.items[?(@.provisioner=="hostpath.csi.k8s.io")].metadata.name}' | awk '{print $1}')
if [ -z "$SC" ]; then kc apply -f - >/dev/null <<YAML
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
YAML
SC=rk-hp; fi
kc apply -f - >/dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: rk-jr, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: $SC, resources: {requests: {storage: 16Mi}}}
---
apiVersion: v1
kind: Pod
metadata: {name: jr-1, namespace: default}
spec:
  restartPolicy: Always
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "if [ -f /data/j.txt ]; then echo \$(date +%s) SEEN-\$(cat /data/j.txt); else echo \$(date +%s) FRESH; echo J-ORIG >/data/j.txt; fi; sleep 25; exit 1"]
    volumeMounts: [{name: v, mountPath: /data}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-jr}}]
YAML
until_true 240 sh -c "[ \"\$(kubectl --kubeconfig $KC get pod jr-1 -o jsonpath='{.status.phase}')\" = Running ]" || die "jr-1 not Running"
jr_starts() { { kc logs jr-1 --previous 2>/dev/null; kc logs jr-1 2>/dev/null; } | grep -E '^[0-9]+ (SEEN-|FRESH)' || true; }
jr_after() { jr_starts | awk -v t="$1" '$1 > t {print $2; exit}'; }
jr_wait_after() { for _ in $(seq 1 "$2"); do [ -n "$(jr_after "$1")" ] && return 0; sleep 2; done; return 1; }
U=$(kc get pod jr-1 -o jsonpath='{.metadata.uid}'); PV=$(kc get pvc rk-jr -o jsonpath='{.spec.volumeName}')
TGT=/var/lib/kubelet/pods/$U/volumes/kubernetes.io~csi/$PV/mount
sleep 3; T1=$(date +%s); docker exec "$N" sh -c "umount '$TGT' || umount -l '$TGT'" >>"$O/kind.log" 2>&1 || true
jr_wait_after "$T1" 170 || true; l1=$(jr_after "$T1")
val j_lost_target_next_start "${l1:-held}"
T2=$(date +%s); docker exec "$N" sh -c "mkdir -p /tmp/jr-evil && echo EVIL >/tmp/jr-evil/j.txt; umount '$TGT' 2>/dev/null || umount -l '$TGT' 2>/dev/null; rmdir '$TGT'; ln -s /tmp/jr-evil '$TGT'" >>"$O/kind.log" 2>&1 || true
jr_wait_after "$T2" 170 || true; l2=$(jr_after "$T2")
val j_replaced_target_next_start "${l2:-held}"
# r9 P1-1b reference (upstream): pod released after its own unpublish, volumesInUse until NodeUnstage, shared volume
p1b_drvlog() { kc logs -n default csi-hostpathplugin-0 -c hostpath 2>/dev/null || true; }
p1b_out() { echo "CASE kind_$1 INFO reference $2: ${*:3}" | tee -a "$O/cases.txt"; }
P1B_NODE=$N; P1B_SC=$SC; P1B_BUSY=$BUSY
# shellcheck source=p1b.sh
. "$(cd "$(dirname "$0")" && pwd)/p1b.sh"; p1b_run || true
echo "CASE kind_j_reference INFO lost bind -> next start '${l1:-held}'; symlinked target -> next start '${l2:-held}' (starts: $(jr_starts | tr '\n' ' '))" | tee -a "$O/cases.txt"
exit 0
