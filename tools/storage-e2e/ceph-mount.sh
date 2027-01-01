#!/usr/bin/env bash
# Mount only the rkshare subvolume on both disposable lab nodes. The PV
# references its data/ child, which does not exist under an unmounted root.
set -euo pipefail
[[ $(hostname) == rkextlab ]]
rejoin=
restore=0
if [[ $# == 1 && $1 == --restore ]]; then
    # A whole-lab restart retains credentials on every node, including rkA.
    restore=1
elif (( $# )); then
    [[ $# == 2 && $1 == --rejoin && ( $2 == rkB || $2 == rkC ) ]] || exit 2
    rejoin=$2
fi
path=$(sudo ceph fs subvolume getpath rkfs rkshare)
[[ $path =~ ^/volumes/_nogroup/rkshare/[a-f0-9-]+$ ]]
mons=$(sudo ceph mon dump -f json | python3 -c '
import json,sys
print(",".join(a["addr"] for m in json.load(sys.stdin)["mons"] for a in m["public_addrs"]["addrvec"] if a["type"]=="v2"))')
[[ $mons =~ ^[0-9.:,]+$ ]]
hosts=(rkA rkB)
if [[ ${RK_SECOND_WORKER:-0} == 1 ]]; then hosts+=(rkC); fi
if [[ -n $rejoin ]]; then hosts=("$rejoin"); fi
for host in "${hosts[@]}"; do
    client=rkshare${host,,}
    # A rebooted worker keeps its own credentials. Avoid monitor writes and
    # leave the surviving clients alone while the cluster is recovering.
    if [[ -z $rejoin && $restore == 0 ]]; then
        ssh "$host" 'test -x /sbin/mount.ceph && sudo mkdir -p /etc/ceph' || {
            echo "$host needs ceph-common and a writable /etc/ceph" >&2
            exit 1
        }
        sudo ceph fs authorize rkfs "client.$client" "$path" rw >/dev/null
        sudo ceph auth get-key "client.$client" | ssh "$host" 'sudo sh -ec "umask 077; cat > /etc/ceph/rkshare.secret"'
    fi
    ssh "$host" sudo bash -se -- "$client" "$mons" "$path" <<'NODE'
set -eu
root=/mnt/rkshare
mkdir -p "$root"
if ! mountpoint -q "$root"; then
    test -s /etc/ceph/rkshare.secret
    test -z "$(ls -A "$root")"
    mount -t ceph "$2:$3" "$root" -o "name=$1,secretfile=/etc/ceph/rkshare.secret,mds_namespace=rkfs,ms_mode=secure,nosuid,nodev"
fi
test "$(findmnt -no FSTYPE --mountpoint "$root")" = ceph
[[ $(findmnt -no SOURCE --mountpoint "$root") == "$2:$3" ]]
findmnt -no SOURCE,FSTYPE --mountpoint "$root"
NODE
done
if [[ -z $rejoin && $restore == 0 ]]; then ssh rkA sudo mkdir -m 0750 -p /mnt/rkshare/data; fi
for host in "${hosts[@]}"; do ssh "$host" sudo test -d /mnt/rkshare/data; done
