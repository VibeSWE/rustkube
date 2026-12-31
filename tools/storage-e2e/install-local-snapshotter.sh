#!/usr/bin/env bash
# Disposable cluster only. First install the upstream snapshot controller via
# tools/e2e-extended/install-snapshots.sh. On the source node create a private
# root-owned /run/rk-snapshotter (0700) and start RustKube with
# RK_LOCAL_CSI_SNAPSHOT_SOCKET=/run/rk-snapshotter/csi.sock.
# Keep source and restore on that node. A node-local snapshot cannot migrate.
set -euo pipefail
read -r -a cmd <<< "${KUBECTL:-kubectl}"
k() { "${cmd[@]}" "$@"; }
node=${1:?supply the snapshotter node name}
[[ $node =~ ^[a-z0-9][a-z0-9.-]*$ ]]
k get node "$node" >/dev/null
f=$(mktemp)
trap 'rm -f "$f"' EXIT
curl -fsSL --retry 4 -o "$f" https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.7.0/deploy/kubernetes/csi-snapshotter/rbac-csi-snapshotter.yaml
echo "de67f66412f17fab9868494f657fed4319d4c13777b921045afc04100bdc9c98  $f" | sha256sum -c --quiet -
k apply -n default -f - <"$f"
k apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: local-csi-snapshots
provisioner: local.csi.rustkube.io
volumeBindingMode: Immediate
allowVolumeExpansion: true
allowedTopologies:
- matchLabelExpressions:
  - key: kubernetes.io/hostname
    values: ["$node"]
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotClass
metadata:
  name: local-csi-snapshots
driver: local.csi.rustkube.io
deletionPolicy: Delete
---
apiVersion: v1
kind: Pod
metadata:
  name: local-csi-snapshotter
  namespace: default
spec:
  nodeName: $node
  serviceAccountName: csi-snapshotter
  containers:
  - name: snapshotter
    image: registry.k8s.io/sig-storage/csi-snapshotter:v8.7.0
    args: ["--csi-address=/csi/csi.sock", "--timeout=120s", "--v=3"]
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
    volumeMounts:
    - name: socket
      mountPath: /csi
      readOnly: true
  volumes:
  - name: socket
    hostPath:
      path: /run/rk-snapshotter
      type: Directory
EOF
k wait --timeout=180s --for=condition=Ready pod/local-csi-snapshotter -n default
