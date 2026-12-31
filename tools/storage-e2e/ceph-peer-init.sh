#!/bin/busybox sh
# PID 1 in the isolated peer.
set -eu
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
read -r id mon mds </etc/peer-role
hostname "rkpeer$id"
ln -s /run /var/run
net=$(cat /etc/peer-net)
ip link set lo up
ip link set eth0 up
ip addr add "$net.$((id+2))/24" dev eth0
# Use the lab clock before joining monitor quorum (RTC has second precision).
# A delayed packet or descheduled vCPU can exceed the monitor skew limit.
# Keep the offset from the shortest exchange, then apply it to the current
# guest time. A legacy clock returns a single timestamp without a count.
sample=0
count=1
while [ "$sample" -lt "$count" ]; do
    before=$(/usr/bin/date +%s.%N)
    reply=$(nc -w 5 "$net.1" $((47775+id)))
    after=$(/usr/bin/date +%s.%N)
    if [ "$sample" = 0 ] && [ "${reply#* }" != "$reply" ]; then
        count=${reply#* }
        case "$count" in [1-9]) ;; *) exit 1 ;; esac
    fi
    printf '%s %s %s\n' "$before" "${reply%% *}" "$after" >>/run/clock
    sample=$((sample+1))
done
offset=$(awk '
    NF != 3 || $2 !~ /^[0-9]+[.][0-9]+$/ || $3 < $1 { exit 1 }
    NR == 1 || $3 - $1 < best { best = $3 - $1; offset = $2 - ($1 + $3)/2 }
    END { printf "%.9f", offset }
' /run/clock)
stamp=$(awk -v now="$(/usr/bin/date +%s.%N)" -v offset="$offset" 'BEGIN { printf "%.9f", now + offset }')
/usr/bin/date -s "@$stamp"
osd_dir=/var/lib/ceph/osd/ceph-$id
mount -t ext4 /dev/vda "$osd_dir"
mount -t ext4 /dev/vdb /var/lib/ceph/mon
test "$(cat "$osd_dir/whoami")" = "$id"
test -s "/var/lib/ceph/mon/ceph-$mon/keyring"
block=$osd_dir/block
if [ -b /dev/vdc ]; then
    test "$(cat /sys/block/vdc/serial)" = "rk-data-$id"
    test "$(blockdev --getsize64 /dev/vdc)" = 5368709120
    # The BlueStore label starts with a magic line and the OSD UUID.
    test "$(head -n 2 /dev/vdc)" = "$(printf 'bluestore block device\n%s' "$(cat "$osd_dir/fsid")")"
    if [ -L "$block" ]; then
        test "$(readlink "$block")" = /dev/vdc
    else
        # No daemon has opened the image yet. Prove the export is exact
        # before atomically replacing the file on the disposable copy.
        test -f "$block"
        cmp "$block" /dev/vdc
        ln -s /dev/vdc "$block.new"
        mv -T "$block.new" "$block"
        sync -f "$osd_dir"
    fi
else
    # A peer that has switched to raw storage cannot fall back.
    test ! -L "$block" && test -f "$block" || exit 1
fi
ceph-mon -f -i "$mon" &
# Restore the original OSD class even when the guest transport reports HDD.
ceph-osd --osd-mclock-skip-benchmark=true --osd-class-update-on-start=false \
    -f -i "$id" --crush-location "root=default host=store$id" &
if [ "$mds" != none ]; then ceph-mds -f -i "$mds" & fi
wait
