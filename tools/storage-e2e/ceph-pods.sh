#!/usr/bin/env bash
# Create two concurrent clients of the lab's shared ReadWriteMany claim.
set -euo pipefail
read -ra cmd <<< "${KUBECTL:?supply the two-node cluster kubectl wrapper}"
k() { "${cmd[@]}" "$@"; }
cp=$(k get nodes -o name | sed -n 's|^node/\(rk2n-[a-z0-9]*-cp\)$|\1|p')
[[ $cp =~ ^rk2n-[a-z0-9]+-cp$ ]]
wk=${cp%-cp}-wk
nodes=("$cp" "$wk")
if [[ ${RK_SECOND_WORKER:-0} == 1 ]]; then nodes+=("${wk}2"); fi
k get node "${nodes[@]}" >/dev/null
hosts=(rkA rkB)
if [[ ${RK_SECOND_WORKER:-0} == 1 ]]; then hosts+=(rkC); fi
for host in "${hosts[@]}"; do
    ssh "$host" 'test "$(findmnt -n -o FSTYPE --mountpoint /mnt/rkshare)" = ceph && sudo test -d /mnt/rkshare/data'
done
k create namespace rk-replica
python3 -I "$(dirname "$0")/replicated-volume.py" --namespace rk-replica --name rkshare --size-mib 256 "${nodes[@]}" | k create -f -
for node in "$cp" "$wk"; do
    k create -f - <<MANIFEST
apiVersion: v1
kind: Pod
metadata: {name: client-${node##*-}, namespace: rk-replica}
spec:
  nodeSelector: {kubernetes.io/hostname: $node}
  terminationGracePeriodSeconds: 1
  containers:
  - name: client
    image: registry.k8s.io/e2e-test-images/busybox:1.38.0-1
    command: [sh, -ec, 'exec httpd -f -p 8080 -h /share']
    volumeMounts: [{name: shared, mountPath: /share}]
  volumes:
  - name: shared
    persistentVolumeClaim: {claimName: rkshare}
MANIFEST
done
k -n rk-replica wait --for=condition=Ready pod/client-cp pod/client-wk --timeout=120s
