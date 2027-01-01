#!/usr/bin/env bash
# Two-node disposable nspawn lab. Bind the remote disk's pool directory
# at /srv/rk-netpool on both nodes and expose the same loop devices.
# Run setup via RK_2N_SETUP_CMD, then clean after cluster teardown.
set -euo pipefail
pool=/mnt/rk-lab-data/pool
state=${RK_POOL_STATE:?path for the allocation receipt}
[[ $(hostname) == rkextlab && $(findmnt -no LABEL -T "$pool") == rk-lab-data ]]
case ${1:-} in
clean)
    read -r id dev < "$state"
    [[ $id =~ ^rk-net-[0-9a-f-]{36}$ && $dev =~ ^/dev/loop[0-9]+$ ]]
    [[ $(sudo losetup -lnO BACK-FILE "$dev") == "$pool/$id/block" ]]
    sudo losetup -d "$dev"
    sudo rm -rf -- "$pool/$id"
    rm "$state"
    exit 0 ;;
setup|serve) ;;
*) echo "expected setup, serve or clean" >&2; exit 2 ;;
esac
read -ra kubectl <<< "${KUBECTL:?run via RK_2N_SETUP_CMD}"
k() { "${kubectl[@]}" "$@"; }
if [[ $1 == setup ]]; then
    [[ -p $state.ready ]]
    k create -f - <<MANIFEST
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-netpool}
provisioner: netpool.rustkube.io
volumeBindingMode: Immediate
MANIFEST
    printf '%s\n' "$KUBECTL" > "$state.ready"
    exit 0
fi
cp=$(k get nodes -o name | sed -n 's|^node/\(rk2n-[a-z0-9]*-cp\)$|\1|p')
[[ $cp =~ ^rk2n-[a-z0-9]+-cp$ ]]
wk=${cp%-cp}-wk
k get node "$wk" >/dev/null
id=rk-net-$(cat /proc/sys/kernel/random/uuid)
dir=$pool/$id
set -C
: > "$state"
sudo mkdir "$dir"
sudo mkdir -m777 "$dir/fs"
sudo truncate -s 1G "$dir/block"
dev=$(sudo losetup --find --show "$dir/block")
printf '%s %s\n' "$id" "$dev" >> "$state"
for host in rkA rkB; do
    # shellcheck disable=SC2029  # locally allocated device and UUID
    ssh "$host" "test -b $dev && test -d /srv/rk-netpool/$id/fs"
done
declare -A seen
while read -r ns claim uid class mode; do
    [[ $class =~ ^multivolume-[a-z0-9]+-e2e-sc[a-z0-9]+$ ]] || continue
    [[ $ns =~ ^multivolume-[a-z0-9]+$ && $claim =~ ^[a-z0-9.-]+$ && $uid =~ ^[a-f0-9-]+$ ]]
    [[ $mode == Block || $mode == Filesystem ]] || exit 1
    [[ -z ${seen[$mode]:-} ]] || continue
    [[ $(k get sc "$class" -o jsonpath='{.provisioner}') == netpool.rustkube.io ]] || continue
    path=$dev
    if [[ $mode == Filesystem ]]; then path=/srv/rk-netpool/$id/fs; fi
    k create -f - <<MANIFEST
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $id-${mode,,}
  annotations: {pv.kubernetes.io/provisioned-by: netpool.rustkube.io}
spec:
  storageClassName: $class
  claimRef: {namespace: $ns, name: $claim, uid: $uid}
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  volumeMode: $mode
  persistentVolumeReclaimPolicy: Delete
  local: {path: $path}
  nodeAffinity:
    required:
      nodeSelectorTerms:
      - matchExpressions:
        - {key: kubernetes.io/hostname, operator: In, values: [$cp, $wk]}
MANIFEST
    seen[$mode]=$uid
    if (( ${#seen[@]} == 2 )); then break; fi
done < <(k get pvc -A --watch --no-headers -o 'custom-columns=NS:.metadata.namespace,NAME:.metadata.name,UID:.metadata.uid,CLASS:.spec.storageClassName,MODE:.spec.volumeMode')
(( ${#seen[@]} == 2 ))
for mode in block filesystem; do
    (
        name=$id-$mode
        k wait --for=jsonpath='{.status.phase}'=Released "pv/$name" --timeout=300s
        k delete pv "$name" --timeout=60s
    ) &
    seen[$mode]=$!
done
wait "${seen[block]}"
wait "${seen[filesystem]}"
