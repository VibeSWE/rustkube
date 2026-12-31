#!/usr/bin/env bash
# install-csi-hostpath.sh - the baseline driver of .github/workflows/storage-e2e.yml: deploys the
# upstream reference CSI driver (kubernetes-csi/csi-driver-host-path, pinned tag + commit) on the
# upstream kind cluster with the driver's own deploy script, applies the WaitForFirstConsumer class of
# hostpath-baseline.storageclass.yaml and writes the e2e testdriver file: hostpath-baseline.testdriver.yaml
# plus `ClientNodeName:` set to the node of the single csi-hostpathplugin replica (as the driver's own
# CI does). The VolumeSnapshot CRDs are installed (sha256-pinned) for the snapshotter sidecar.
# Snapshot profiles also install the controller.
#
# Usage: install-csi-hostpath.sh --testdriver-out <file> [--plan-dir <directory>]
# Needs KUBECONFIG and kubectl on PATH (tools/e2e-extended/run-upstream-kind.sh --setup-cmd gives both),
# git and curl. Exit 0 ready, 2 usage, 4 setup failure.
set -euo pipefail
HP_TAG=v1.19.0
HP_COMMIT=6fab18ae4fc4f486193b618114eeb817d9929242
SNAP_TAG=v8.7.0
SNAP_CRDS="volumesnapshotclasses:75e6565aac2c0f2949ed13ea884bbaa388cb7be576b558b709cf1168e011828d
volumesnapshotcontents:895a3c1e73b60f06a0deb566dd123d01bdf1b2efc5d5ff5231ff8bbcf42dafc7
volumesnapshots:b032116e987fb1d7d93cec7d942833adeb9d95c9bdc7e00c10b280c2fe4a6c33"
OUT=""
PLAN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --plan-dir) PLAN=$2; shift 2 ;;
    --testdriver-out) OUT=$2; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { echo "need --testdriver-out <file> [--plan-dir <directory>]"; exit 2; }
[ -n "${KUBECONFIG:-}" ] || { echo "KUBECONFIG is not set"; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
say() { echo "[$(date +%FT%T)] $*"; }
die() { echo "install-csi-hostpath: $*"; exit 4; }

profile=filesystem
template=$HERE/hostpath-baseline.testdriver.yaml
if [[ -n $PLAN ]]; then
  profile=$(cat "$PLAN/profile")
  template=$PLAN/hostpath.yaml
fi
say "csi-driver-host-path $HP_TAG ($profile)"
git clone --quiet --depth 1 --branch "$HP_TAG" https://github.com/kubernetes-csi/csi-driver-host-path "$W/hp" \
  || die "clone failed"
got=$(git -C "$W/hp" rev-parse HEAD)
[ "$got" = "$HP_COMMIT" ] || die "tag $HP_TAG is $got, pinned $HP_COMMIT"

if [[ $profile == snapshot || $profile == block ]]; then
  bash "$HERE/../e2e-extended/install-snapshots.sh"
else
  while IFS=: read -r crd sum; do
    f="$W/$crd.yaml"
    curl -fsSL --retry 3 -o "$f" \
      "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/$SNAP_TAG/client/config/crd/snapshot.storage.k8s.io_$crd.yaml" \
      || die "download of the $crd CRD failed"
    echo "$sum  $f" | sha256sum -c --quiet - || die "sha256 mismatch for the $crd CRD"
    kubectl apply -f "$f" >/dev/null || die "apply of the $crd CRD failed"
  done <<< "$SNAP_CRDS"
fi

# deploy.sh waits (up to ~5 min) for the plugin StatefulSet and prints its pods' logs on failure.
"$W/hp/deploy/kubernetes-latest/deploy.sh" > "$W/deploy.log" 2>&1 || { tail -60 "$W/deploy.log"; die "deploy.sh failed"; }
kubectl apply -f "$HERE/hostpath-baseline.storageclass.yaml" >/dev/null || die "storage class apply failed"
case $profile in
  snapshot|block)
    kubectl apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: csi-hostpath-snapshots
provisioner: hostpath.csi.k8s.io
volumeBindingMode: Immediate
allowVolumeExpansion: true
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotClass
metadata:
  name: csi-hostpath-snapshots
driver: hostpath.csi.k8s.io
deletionPolicy: Delete
EOF
    ;;
  modify)
    kubectl patch statefulset csi-hostpathplugin --type=json -p='[
      {"op":"test","path":"/spec/template/spec/containers/0/name","value":"hostpath"},
      {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--enable-controller-modify-volume=true"}]'
    kubectl rollout status statefulset/csi-hostpathplugin --timeout=300s
    sed -e 's/local-csi-private/csi-hostpath-private/' -e 's/local\.csi\.rustkube\.io/hostpath.csi.k8s.io/' \
      "$HERE/local-csi-vac.yaml" | kubectl apply -f -
    ;;
  filesystem|performance) ;;
  *) die "unknown profile $profile" ;;
esac
node=$(kubectl get pods/csi-hostpathplugin-0 -o jsonpath='{.spec.nodeName}')
[ -n "$node" ] || die "csi-hostpathplugin-0 has no node"
kubectl wait --for=jsonpath='{.spec.drivers[0].name}'=hostpath.csi.k8s.io "csinode/$node" --timeout=120s >/dev/null \
  || die "CSINode $node never listed hostpath.csi.k8s.io"
mkdir -p "$(dirname "$OUT")"
{ cat "$template"; echo "ClientNodeName: $node"; } > "$OUT"
say "hostpath.csi.k8s.io ready on $node; testdriver $OUT"
