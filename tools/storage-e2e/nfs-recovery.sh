#!/usr/bin/env bash
# Run after install-nfs.py in an isolated two-node nspawn lab only. Exercise
# agent restart and controller replacement with a live dynamic RWX claim.
set -euo pipefail
read -ra cmd <<< "${KUBECTL:?run under RK_2N_SETUP_CMD}"
k() { "${cmd[@]}" "$@"; }
wk=$(k get nodes -o name | sed -n 's|^node/\(rk2n-[a-z0-9]*-wk\)$|\1|p')
[[ $wk =~ ^rk2n-[a-z0-9]+-wk$ ]]
unit=${wk%-wk}-agent-agent.service
ssh rkB sudo systemctl is-active "$unit"
ns=rk-recovery-$(cat /proc/sys/kernel/random/uuid)
k create namespace "$ns"
trap 'k delete namespace "$ns" --timeout=120s' EXIT
k create -f - <<MANIFEST
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: share, namespace: $ns}
spec:
  accessModes: [ReadWriteMany]
  storageClassName: rk-nfs
  resources: {requests: {storage: 16Mi}}
---
apiVersion: v1
kind: Pod
metadata: {name: writer, namespace: $ns}
spec:
  nodeSelector: {kubernetes.io/hostname: $wk}
  containers:
  - name: writer
    image: registry.k8s.io/e2e-test-images/busybox:1.38.0-1
    command: [sh, -ec, "exec tail -f /dev/null"]
    volumeMounts: [{name: data, mountPath: /data}]
  volumes:
  - name: data
    persistentVolumeClaim: {claimName: share}
MANIFEST
k -n "$ns" wait --for=condition=Ready pod/writer --timeout=180s
pv=$(k -n "$ns" get pvc share -o jsonpath='{.spec.volumeName}')
[[ $pv == pvc-* ]]
k -n "$ns" exec writer -- sh -ec "echo '$ns' >/data/token && sync"
controller() { k -n kube-system get pod -l app=csi-nfs-controller -o name; }
old=$(controller)
[[ $old =~ ^pod/csi-nfs-controller-[a-z0-9]+-[a-z0-9]+$ ]]
k -n kube-system delete "$old" --timeout=90s
k -n kube-system rollout status deployment/csi-nfs-controller --timeout=180s
new=$(controller)
[[ -n $new && $new != "$old" ]]
ssh rkB sudo systemctl restart "$unit"
k wait --for=condition=Ready "node/$wk" --timeout=120s
k -n "$ns" delete pod writer --timeout=120s
k create -f - <<MANIFEST
apiVersion: v1
kind: Pod
metadata: {name: reader, namespace: $ns}
spec:
  nodeSelector: {kubernetes.io/hostname: ${wk%-wk}-cp}
  restartPolicy: Never
  containers:
  - name: reader
    image: registry.k8s.io/e2e-test-images/busybox:1.38.0-1
    command: [sh, -ec, "grep -Fx '$ns' /data/token"]
    volumeMounts: [{name: data, mountPath: /data, readOnly: true}]
  volumes:
  - name: data
    persistentVolumeClaim: {claimName: share, readOnly: true}
MANIFEST
k -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/reader --timeout=120s
k -n "$ns" delete pod reader --timeout=90s
k -n "$ns" delete pvc share --timeout=90s
k wait --for=delete "pv/$pv" --timeout=120s
echo 'Verified dynamic RWX recovery and reclamation'
