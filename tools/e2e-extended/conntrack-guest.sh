#!/usr/bin/env bash
# Prepare a private, disposable rkextlab overlay with the local kernel for
# the upstream CLOSE_WAIT test. Run in a new directory, then add these
# options to the lab QEMU command (including any additional storage disks):
#   -kernel kernel -initrd ramfs -append 'rw console=ttyS0' \
#   -drive file=disk.qcow2,format=qcow2,if=none,id=labroot \
#   -device virtio-blk-pci,drive=labroot,serial=rk-conntrack-root
# Booting installs the matching modules inside the overlay only.
set -euo pipefail
umask 077
[[ $# == 1 && -f $1 && -O . && $(stat -c %a .) == 700 ]] || exit 2
for file in kernel ramfs disk.qcow2; do [[ ! -e $file && ! -L $file ]] || exit 2; done
modules=/usr/lib/modules/$(uname -r)
config=$(zcat /proc/config.gz)
for flag in NF_CONNTRACK_PROCFS VIRTIO_BLK VIRTIO_PCI EXT4_FS DEVTMPFS; do
    grep -qx "CONFIG_$flag=y" <<<"$config" || { echo "missing built-in $flag" >&2; exit 1; }
done
stage=$(mktemp -d .conntrack.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage"/{bin,dev,etc,proc,sys,root,run,mods}
cp /usr/lib/initcpio/busybox /usr/bin/{mount,switch_root} "$stage/bin/"
ldd "$stage"/bin/* | awk '$3~/^\//{print $3} $1~/^\//{print $1}' |
    sort -u | xargs cp -L --parents -t "$stage"
cp -a "$modules"/{kernel,modules.*} "$stage/mods/"
cat >"$stage/init" <<'INIT'
#!/bin/busybox sh
set -eu
/bin/mount -t devtmpfs devtmpfs /dev
/bin/mount -t proc proc /proc
/bin/mount -t sysfs sysfs /sys
/bin/mount -t tmpfs tmpfs /run
disk=
for entry in /sys/block/vd*; do
    [ -r "$entry/serial" ] || continue
    [ "$(/bin/busybox cat "$entry/serial")" = rk-conntrack-root ] || continue
    [ -z "$disk" ] || exit 1
    disk=/dev/${entry##*/}1
done
[ -b "$disk" ]
/bin/mount -t ext4 "$disk" /root
[ "$(/bin/busybox cat /root/etc/hostname)" = rkextlab ]
dest=/root/usr/lib/modules/$(/bin/busybox uname -r)
/bin/busybox mkdir -p "$dest"
/bin/busybox cp -a /mods/. "$dest/"
exec /bin/switch_root /root /sbin/init
INIT
chmod 755 "$stage/init"
(cd "$stage"; find . -print0 | cpio -0 -o -H newc) >ramfs
cp "$modules/vmlinuz" kernel
qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$1")" disk.qcow2
