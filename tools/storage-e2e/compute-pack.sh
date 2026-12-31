#!/usr/bin/env bash
# Inside a disposable rkextlab overlay, export a stopped nspawn root as
# a standalone KVM disk. Keep the host keys private and use SSH for transfer.
# Attach five extra virtio NICs on the driver (ceph-peer-links.sh for
# storage and loopback listeners 47993..47994 for compute) to br-rk by MAC.
# Reserve rkA for the control plane,
# and use eth0 on all nodes with run.sh up --iface eth0 --server-host rkA
# --agent-host rkB --extra-agent-host rkC. Stage the matching harness
# binaries and mount.ceph dependencies on each node before cluster startup.
set -euo pipefail
umask 077
[[ $(hostname) == rkextlab && $EUID == 0 && $# == 1 ]]
case $1 in rkB|rkC) ;; *) exit 2 ;; esac
root=/var/lib/machines/$1
[[ -d $root && ! -e $1.raw && ! -L $1.raw ]]
[[ $(systemctl show "systemd-nspawn@$1.service" -p ActiveState --value) == inactive ]]
if machinectl show "$1" >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$root/etc/hostname") == "$1" ]]
# Keep the temporary root off the shared disk when the driver has room.
# Publish the image on its destination filesystem in one rename even when
# TMPDIR is a different filesystem. A partial image must never be booted.
if [[ -z ${TMPDIR:-} && $(df -B1 --output=avail /dev/shm | tail -1) -gt 3221225472 ]]; then
    export TMPDIR=/dev/shm
fi
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
output=$(mktemp -d .rk-compute.XXXXXXXX)
trap 'rm -rf -- "$stage" "$output"' EXIT
cp -a "$root" "$stage/root"
mkdir -p "$stage/root/usr/lib/modules" "$stage/root/etc/ceph"
cp -a "/lib/modules/$(uname -r)" "$stage/root/usr/lib/modules/"
network=$stage/root/etc/systemd/network/10-host0.network
grep -qx Name=host0 "$network"
sed -i 's/^Name=host0$/Name=eth0/' "$network"
echo 'net.ipv4.ip_forward = 1' >"$stage/root/etc/sysctl.d/90-rk.conf"
cp "/boot/vmlinuz-$(uname -r)" "$stage/kernel"
cp "/boot/initrd.img-$(uname -r)" "$stage/initrd"
for file in kernel initrd; do
    if [[ -e $file ]]; then cmp "$stage/$file" "$file"; else cp "$stage/$file" .; fi
done
mkfs.ext4 -q -F -d "$stage/root" "$output/$1.raw" 5G
mv -Tn "$output/$1.raw" "$1.raw"
[[ ! -e $output/$1.raw ]]
