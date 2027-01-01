#!/usr/bin/env bash
# Disposable two-node nspawn lab only. Export /srv/rk-csi as the NFSv4 root
# on the bridge. Reattach one image through independent NFS clients. The
# test harness fences the writer by deleting its pod and detaching before
# opening on the peer. This tests a planned handoff, not crash fencing.
set -euo pipefail
server=${1:?supply the lab NFSv4 server IPv4 address}
[[ $server =~ ^[0-9.]+$ ]]
read -ra cmd <<< "${KUBECTL:?run under RK_2N_SETUP_CMD}"
k() { "${cmd[@]}" "$@"; }
cp=$(k get nodes -o name | sed -n 's|^node/\(rk2n-[a-z0-9]*-cp\)$|\1|p')
[[ $cp =~ ^rk2n-[a-z0-9]+-cp$ ]]
wk=${cp%-cp}-wk
k get node "$wk" >/dev/null
id=rk-block-$(cat /proc/sys/kernel/random/uuid)
dir=/srv/rk-csi/$id
sudo mkdir -m 700 "$dir"
sudo truncate -s 16M "$dir/image"
sudo chown 65534:65534 "$dir/image" "$dir"
active=
detach() {
    [[ -n "$active" ]] || return 0
    ssh "$active" sudo bash -se -- "$id" <<'NODE'
root=/run/$1
dev=$(cat "$root/device")
test "$(losetup -j "$root/share/image" -n -O NAME)" = "$dev"
test "$(stat -c %r "$dev")" = "$(stat -c %r "/dev/$1")"
rm "/dev/$1"
losetup -d "$dev"
umount "$root/share"
rm "$root/device"
rmdir "$root/share" "$root"
NODE
    active=
}
cleanup() {
    k delete namespace "$id" --ignore-not-found --timeout=120s || return 1
    detach || return 1
    k delete pv "$id" --ignore-not-found --timeout=60s || return 1
    sudo rm "$dir/image"
    sudo rmdir "$dir"
}
trap cleanup EXIT
k create -f - <<MANIFEST
apiVersion: v1
kind: Namespace
metadata:
  name: $id
---
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $id
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  volumeMode: Block
  persistentVolumeReclaimPolicy: Retain
  local: {path: /dev/$id}
  nodeAffinity:
    required:
      nodeSelectorTerms:
      - matchExpressions:
        - {key: kubernetes.io/hostname, operator: In, values: [$cp, $wk]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: disk, namespace: $id}
spec:
  storageClassName: ""
  volumeName: $id
  volumeMode: Block
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 16Mi}}
MANIFEST
for host in rkA rkB; do
    ssh "$host" sudo bash -se -- "$id" "$server" <<'NODE'
root=/run/$1
mkdir -m 700 "$root"
mkdir "$root/share"
mount -t nfs -o vers=4.1,retry=0 "$2:/$1" "$root/share"
dev=$(losetup --find --show "$root/share/image")
echo "$dev" >"$root/device"
mknod -m 600 "/dev/$1" b 7 "${dev#/dev/loop}"
NODE
    active=$host
    node=$cp
    action="printf '%s' '$id' | dd of=/dev/testdisk conv=fsync"
    if [[ $host = rkB ]]; then
        node=$wk
        action="test \"\$(dd if=/dev/testdisk bs=1 count=${#id})\" = '$id'"
    fi
    k create -f - <<MANIFEST
apiVersion: v1
kind: Pod
metadata: {name: probe, namespace: $id}
spec:
  nodeName: $node
  restartPolicy: Never
  containers:
  - name: probe
    image: registry.k8s.io/e2e-test-images/busybox:1.38.0-1
    command: [sh, -ec]
    args:
    - |
      test -b /dev/testdisk
      $action
    volumeDevices: [{name: data, devicePath: /dev/testdisk}]
  volumes:
  - name: data
    persistentVolumeClaim: {claimName: disk}
MANIFEST
    k -n "$id" wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe --timeout=120s || {
        k -n "$id" describe pod probe
        k -n "$id" logs probe
        exit 1
    }
    k -n "$id" delete pod probe --wait=true
    detach
done
echo "Verified raw block data from $cp on $wk"
