#!/usr/bin/env bash
# Disposable rkextlab VM only. Requires ceph-{mon,mgr,osd,mds}, three
# additional rk-local ext4 disks, inotify-tools and the two-node harness
# bridge. Both clients need ceph-common. Run each stage once, in order,
# waiting for quorum, then three up/in OSDs, then HEALTH_OK before volume.
# After a lab reboot use resume alone, wait for HEALTH_OK, then run
# ceph-mount.sh as the lab operator and ceph-pods.sh with KUBECTL set.
# Run python3 -I ceph-failover.py mon osd mds on this same disposable VM.
# Never format a device. Each OSD gets a new file on its own disk.
# RK_CEPH_LAB_ALLOCATION=initialized writes 5 GiB per new OSD up front
# to avoid first-write allocation during recovery. Resume never refills it.
set -euo pipefail
umask 077
[[ $(hostname) == rkextlab && $EUID == 0 ]]
base=/var/lib/rk-replica-lab
net=$(ip -4 -o addr show br-rk | awk '{print $4}' | grep '\.1/24$' | cut -d. -f1-3)
[[ $net =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
daemon() {
    local name=$1 id=$2
    shift 2
    local unit=rk-$name-$id.service
    if [[ $(systemctl show -p FragmentPath --value "$unit") == "/run/systemd/transient/$unit" ]]; then
        systemctl start "$unit"
        return
    fi
    systemd-run --quiet --unit="rk-$name-$id" --property=TimeoutStopSec=30 \
        "/usr/bin/ceph-$name" -f -i "$id" "$@"
}
start_osd() {
    # Match the isolated peers. A synthetic mClock capacity benchmark on
    # each restart competes with peering and client fsyncs on the same disk.
    # This changes neither the pool replica policy nor BlueStore flushing.
    local id=$1
    shift
    daemon osd "$id" --osd-mclock-skip-benchmark=true "$@" --crush-location "root=default host=store$id"
}
monitors() {
    [[ ! -e /etc/ceph/ceph.conf && ! -e /etc/ceph/ceph.client.admin.keyring ]]
    modprobe ceph
    mkdir -p "$base"
    cd "$base"
    fsid=$(cat /proc/sys/kernel/random/uuid)
    cat >/etc/ceph/ceph.conf <<CONF
[global]
fsid = $fsid
mon initial members = a,b,c
mon host = $net.2,$net.3,$net.4
public network = $net.0/24
auth cluster required = cephx
auth service required = cephx
auth client required = cephx
osd pool default size = 3
osd pool default min size = 2
osd memory target = 805306368
osd pool default pg autoscale mode = off
mon allow pool delete = false
[mon]
mon osd down out interval = 600
CONF
    ceph-authtool --create-keyring mon.keyring --gen-key -n mon. --cap mon 'allow *'
    admin=/etc/ceph/ceph.client.admin.keyring
    ceph-authtool --create-keyring "$admin" --gen-key -n client.admin \
        --cap mon 'allow *' --cap mgr 'allow *' --cap osd 'allow *' --cap mds 'allow *'
    ceph-authtool mon.keyring --import-keyring "$admin"
    monmaptool --create --fsid "$fsid" --add a "$net.2" --add b "$net.3" --add c "$net.4" monmap
    n=1
    for m in a b c; do
        ip addr add "$net.$((++n))/32" dev br-rk
        mkdir "/var/lib/ceph/mon/ceph-$m"
        ceph-mon --mkfs -i "$m" --monmap monmap --keyring mon.keyring
        daemon mon "$m"
    done
    timeout 60 ceph mon enable-msgr2
    ceph config set mon auth_allow_insecure_global_id_reclaim false
    ceph osd set-require-min-compat-client nautilus
    timeout 60 ceph quorum_status -f json | python3 -c 'import json,sys;print(json.load(sys.stdin)["quorum_names"])'
}
mount_osd() {
    local i=$1 disk root=/var/lib/ceph/osd/ceph-$1
    disk=$(lsblk -dnpo NAME,SERIAL|awk -v s="rk-local-$((i+3))" '$2==s{print $1}')
    [[ -b $disk && $(blkid -s TYPE -o value "$disk") == ext4 ]]
    if mountpoint -q "$root"; then
        [[ $(findmnt -no SOURCE --mountpoint "$root") == "$disk" ]] || exit 1
        return
    fi
    ! findmnt -rn -S "$disk" || exit 1
    mount "$disk" "$root"
}
# Only for the isolated lab. Cap holders that miss a revoke are fenced
# before another writer proceeds. Unflushed writes may be lost on eviction.
fencing() {
    [[ $(ceph fs ls -f json | python3 -c 'import sys,json; print([f["name"] for f in json.load(sys.stdin)] == ["rkfs"])') == True ]]
    for id in a b; do
        [[ $(ceph config get "mds.$id" mds_session_blocklist_on_evict) == true ]]
    done
    ceph config set mds mds_cap_revoke_eviction_timeout 12
}
attach_raw() {
    local i=$1 root=$2 device=/dev/disk/by-id/virtio-rk-data-$(( $1 + 3 ))
    [[ -b $device && $(blockdev --getsize64 "$device") == 5368709120 ]]
    if [[ -L $root/block ]]; then
        [[ $(readlink "$root/block") == "$device" ]]
        return
    fi
    # First activation only, before starting any daemons. A stale or
    # swapped export must never replace the mounted OSD's original data.
    [[ -f $root/block && $(stat -c %s "$root/block") == 5368709120 ]]
    ! systemctl is-active --quiet "rk-osd-$i.service" || exit 1
    ! findmnt -rn -S "$(readlink -f "$device")" || exit 1
    cmp "$root/block" "$device"
    ln -s "$device" "$root/block.new"
    mv -T "$root/block.new" "$root/block"
    sync -f "$root"
}
startup_quorum() {
    # quorum_status waits for an election. Give cold monitors the same
    # deadline as recovery, then validate membership before configuring MDS.
    timeout 180 ceph quorum_status -f json | python3 -c 'import json,sys
members = json.load(sys.stdin)["quorum_names"]
if not (isinstance(members, list) and 2 <= len(set(members)) == len(members) and set(members) <= {"a","b","c"}):
    sys.exit("expected a majority of the lab monitors")'
}
# Restore transient lab units without issuing mkfs or creating new identities.
resume() {
    local -a disks=(0 1 2) mons=(a b c)
    if [[ ${1:-} == split ]]; then
        # Only the remote guest may open the third replica or bind mon.c.
        disks=(0 1)
        mons=(a b)
        ping -c1 -W3 "$net.4" >/dev/null
    fi
    local fsid m n=1 i root
    fsid=$(ceph-conf --lookup fsid)
    [[ $fsid =~ ^[0-9a-f-]{36}$ ]]
    modprobe ceph
    for i in "${disks[@]}"; do
        root=/var/lib/ceph/osd/ceph-$i
        mount_osd "$i"
        [[ $(cat "$root/ceph_fsid") == "$fsid" && $(cat "$root/whoami") == "$i" ]]
        if [[ ${1:-} == raw ]]; then
            attach_raw "$i" "$root"
        else
            [[ ! -L $root/block && ! -b /dev/disk/by-id/virtio-rk-data-$((i+3)) ]]
        fi
    done
    for m in "${mons[@]}"; do
        ip addr replace "$net.$((++n))/32" dev br-rk
        daemon mon "$m"
    done
    startup_quorum
    fencing
    for i in "${disks[@]}"; do
        # Keep the original CRUSH class when an offline SSD image is
        # reattached via virtio-blk, which reports a rotating device.
        start_osd "$i" --osd-class-update-on-start=false
    done
    for m in a b; do
        daemon mgr "$m"
        if [[ ${1:-} != split || $m == a ]]; then daemon mds "$m"; fi
    done
}
create_block() {
    local path=$1 mib=$2
    case ${RK_CEPH_LAB_ALLOCATION:-sparse} in
        sparse) dd if=/dev/zero of="$path" bs=1M count=0 seek="$mib" conv=excl status=none ;;
        initialized) dd if=/dev/zero of="$path" bs=1M count="$mib" conv=excl,fsync status=none ;;
        *) echo "expected sparse or initialized allocation" >&2; return 2 ;;
    esac
}
storage() {
    [[ ${RK_CEPH_LAB_ALLOCATION:-sparse} =~ ^(sparse|initialized)$ ]] || exit 2
    for i in 0 1 2; do
        root=/var/lib/ceph/osd/ceph-$i
        mkdir "$root"
        mount_osd "$i"
        [[ -z $(find "$root" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit) ]]
        uuid=$(cat /proc/sys/kernel/random/uuid)
        [[ $(ceph osd create "$uuid") == "$i" ]]
        ceph auth get-or-create "osd.$i" mon 'allow profile osd' mgr 'allow profile osd' osd 'allow *' -o "$root/keyring"
        create_block "$root/block" 5120
        ceph-osd --mkfs -i "$i" --osd-uuid "$uuid"
        start_osd "$i"
    done
    for m in a b; do
        dir=/var/lib/ceph/mgr/ceph-$m
        mkdir "$dir"
        ceph auth get-or-create "mgr.$m" mon 'allow profile mgr' osd 'allow *' mds 'allow *' -o "$dir/keyring"
        daemon mgr "$m"
    done
}
filesystem() {
    ceph osd stat -f json | python3 -c '
import json,sys
d=json.load(sys.stdin)
if d["num_up_osds"]!=3 or d["num_in_osds"]!=3: sys.exit("three healthy lab OSDs required")'
    ceph osd tree
    ceph osd pool create rkmeta 8
    ceph osd pool create rkdata 16
    ceph fs new rkfs rkmeta rkdata
    ceph fs set rkfs standby_count_wanted 1
    fencing
    for m in a b; do
        dir=/var/lib/ceph/mds/ceph-$m
        mkdir "$dir"
        ceph auth get-or-create "mds.$m" mon 'allow profile mds' mgr 'allow profile mds' osd 'allow rwx' mds 'allow' -o "$dir/keyring"
        daemon mds "$m"
    done
    ceph -s
}
case ${1:-} in
    resume) resume ;;
    resume-raw) resume raw ;;
    split) resume split ;;
    three)
        # Only clients and managers live on the coordinator. Never open an OSD here.
        modprobe ceph
        timeout 60 ceph quorum_status -f json | python3 -c 'import json,sys
if set(json.load(sys.stdin)["quorum_names"]) != {"a","b","c"}: sys.exit("three peer monitors required")'
        fencing
        # Allow two survivors to promote an MDS inside the client deadline.
        ceph config set mon mds_beacon_mon_down_grace 20
        ceph config set mds mds_reconnect_timeout 25
        for m in a b; do daemon mgr "$m"; done ;;
    fencing) fencing ;;
    monitors) monitors ;;
    storage) storage ;;
    filesystem) filesystem ;;
    volume) ceph fs subvolume create rkfs rkshare --size 268435456 --mode 0750 ;;
    *) echo 'Run stages in order: monitors, storage, filesystem, volume' >&2;exit 2 ;;
esac
