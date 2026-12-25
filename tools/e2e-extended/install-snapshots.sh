#!/usr/bin/env bash
# install-snapshots.sh - installs the volume snapshot add-on that the upstream
# [Feature:VolumeSnapshotDataSource] and [Feature:VolumeGroupSnapshotDataSource] specs need: the CRDs and
# the snapshot-controller StatefulSet exactly as Kubernetes v1.38.0 ships them in
# cluster/addons/volumesnapshots (sha256-pinned). The snapshot-controller is a separate component on every
# distribution, so .github/workflows/e2e-extended.yml installs the same files on both sides.
#
# Usage: install-snapshots.sh
# KUBECTL is the kubectl command prefix (default: kubectl); manifests go to it on stdin, so it may be a
# wrapper that runs kubectl on another host. Exit 0 ready, 2 usage, 4 setup failure.
set -euo pipefail
[ $# = 0 ] || { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
read -r -a KUBECTL_CMD <<< "${KUBECTL:-kubectl}"
BASE=https://raw.githubusercontent.com/kubernetes/kubernetes/v1.38.0/cluster/addons/volumesnapshots
CRDS="crd/snapshot.storage.k8s.io_volumesnapshotclasses.yaml:272becddb2dfb408c7cddf0fd3a834e9cb4226043971e49b394a20be59a5179f
crd/snapshot.storage.k8s.io_volumesnapshotcontents.yaml:e4fb911de7ea498a6ff4783a6b1f624c74fb349c28567c51fdeb18e9bb4ef94f
crd/snapshot.storage.k8s.io_volumesnapshots.yaml:2c9230a5e227bee808959093bfc8d1f557effa28ba7ceecd8c0ed881f1e1cb42
crd/groupsnapshot.storage.k8s.io_volumegroupsnapshotclasses.yaml:b8315ddd210f0ca277074e7c17fdcea9fc3fdbe9428e3f2798486f50f5222b7c
crd/groupsnapshot.storage.k8s.io_volumegroupsnapshotcontents.yaml:27b9678a63da5feea207235234d9b677573709c148834ec36d32f523fdac283f
crd/groupsnapshot.storage.k8s.io_volumegroupsnapshots.yaml:4b6b8f5c31716ceeedc570b926812a9e45142c0ea9b5dd4141ab6654e1346a47"
CONTROLLER="volume-snapshot-controller/rbac-volume-snapshot-controller.yaml:d5a87c558951d1da9b55dedcb7717ad3f606255f21435929015da4bcfe5b9cfb
volume-snapshot-controller/volume-snapshot-controller-deployment.yaml:9240311b86746f77ec587895a5816365a7f0b7fe5caf7debc118668a3b9a62e4"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
say() { echo "[$(date +%FT%T)] $*"; }
die() { echo "install-snapshots: $*"; exit 4; }
k() { "${KUBECTL_CMD[@]}" "$@"; }
apply() { # <path>:<sha256> lines
  local path sum f
  while IFS=: read -r path sum; do
    f=$W/${path##*/}
    curl -fsSL --retry 8 --retry-all-errors --connect-timeout 20 -o "$f" "$BASE/$path" || die "download of $path failed"
    echo "$sum  $f" | sha256sum -c --quiet - || die "sha256 mismatch for $path"
    k apply -f - < "$f" || die "apply of $path failed"
  done <<< "$1"
}
apply "$CRDS"
k wait --for=condition=Established --timeout=120s \
  crd/volumesnapshotclasses.snapshot.storage.k8s.io crd/volumesnapshotcontents.snapshot.storage.k8s.io \
  crd/volumesnapshots.snapshot.storage.k8s.io crd/volumegroupsnapshotclasses.groupsnapshot.storage.k8s.io \
  crd/volumegroupsnapshotcontents.groupsnapshot.storage.k8s.io crd/volumegroupsnapshots.groupsnapshot.storage.k8s.io \
  < /dev/null || die "a snapshot CRD was never Established"
apply "$CONTROLLER"
k rollout status -n kube-system statefulset/volume-snapshot-controller --timeout=300s < /dev/null || {
  k describe pods -n kube-system -l app=volume-snapshot-controller < /dev/null || true
  k logs -n kube-system volume-snapshot-controller-0 --tail=50 < /dev/null || true
  die "volume-snapshot-controller never became ready"
}
say "volume snapshot add-on ready"
