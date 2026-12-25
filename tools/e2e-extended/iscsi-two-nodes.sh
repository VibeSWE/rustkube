#!/usr/bin/env bash
# iscsi-two-nodes.sh - a RustKube node must not log in to a single-node iSCSI volume that another node may
# still use, and must once that node is done. The other node is only an API object, and the target does not
# exist: the login attempt itself is what is checked. Not a spec of upstream's suite, so there is no baseline.
#
# Usage: iscsi-two-nodes.sh <kubectl> <kubeconfig> (a one-node cluster). Exit 0 if every check is ok, 1 if not.
set -euo pipefail
k() { "$KUBECTL" --kubeconfig "$KC" "$@"; }
KUBECTL=$1 KC=$2
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
NAME=kubernetes.io/iscsi/127.0.0.1:3260:iqn.2003-01.io.k8s:two:0
NODE=$(k get nodes -o jsonpath='{.items[0].metadata.name}')
FAIL=0
list() { k get node "$1" -o jsonpath="{.status.$2}"; }
check() { # what expected(yes|no) text
  local got=no; [[ "$3" == *"$NAME"* ]] && got=yes
  if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: want $2, got: $3"; FAIL=1; fi
}
logged() { # what expected(yes|no) text file
  local got=no; if grep -qi "$3" "$4"; then got=yes; fi
  if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1"; FAIL=1; fi
}
until_has() { # node field yes|no
  local v; for _ in $(seq 60); do
    v=$(list "$1" "$2"); if [[ "$v" == *"$NAME"* ]]; then [ "$3" = yes ] && return 0; else [ "$3" = no ] && return 0; fi
    sleep 0.5
  done
}
k apply -f - <<Y
apiVersion: v1
kind: Node
metadata: {name: other}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: two}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  claimRef: {namespace: default, name: two}
  iscsi: {targetPortal: "127.0.0.1:3260", iqn: "iqn.2003-01.io.k8s:two", lun: 0}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: two, namespace: default}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  volumeName: two
  resources: {requests: {storage: 1Gi}}
Y
k patch node other --subresource=status --type=merge -p \
  "{\"status\":{\"volumesInUse\":[\"$NAME\"],\"volumesAttached\":[{\"name\":\"$NAME\",\"devicePath\":\"\"}]}}"
k wait pvc/two --for=jsonpath='{.status.phase}'=Bound --timeout=60s
k apply -f - <<Y
apiVersion: v1
kind: Pod
metadata: {name: two, namespace: default}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 0
  containers:
  - {name: c, image: registry.k8s.io/pause:3.10, volumeMounts: [{name: v, mountPath: /v}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: two}}]
Y
until_has "$NODE" volumesInUse yes
check "this node reports it in use" yes "$(list "$NODE" volumesInUse)"
sleep 30
check "this node does not get it" no "$(list "$NODE" volumesAttached)"
check "the other node keeps it" yes "$(list other volumesAttached)"
k get events --field-selector involvedObject.name=two -o custom-columns=R:.reason,M:.message | tee "$W/ev1"
logged "the event says why" yes 'another node may still use' "$W/ev1"
logged "no login while the other node has it" no 'iscsiadm exited' "$W/ev1"
k patch node other --subresource=status --type=merge -p '{"status":{"volumesInUse":null}}'
until_has "$NODE" volumesAttached yes
check "it moves once the other node is done" yes "$(list "$NODE" volumesAttached)"
check "the other node lost it" no "$(list other volumesAttached)"
for _ in $(seq 60); do
  k get events --field-selector involvedObject.name=two -o custom-columns=R:.reason,M:.message > "$W/ev2"
  grep -qi 'iscsiadm exited' "$W/ev2" && break; sleep 1
done
cat "$W/ev2"
logged "now it logs in (and finds no target)" yes 'iscsiadm exited' "$W/ev2"
k delete pod two --wait --timeout=60s
until_has "$NODE" volumesInUse no; until_has "$NODE" volumesAttached no
check "nothing in use after the pod" no "$(list "$NODE" volumesInUse)"
check "nothing attached after the pod" no "$(list "$NODE" volumesAttached)"
k delete pvc/two pv/two node/other --wait=false
exit "$FAIL"
