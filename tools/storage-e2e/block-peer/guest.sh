#!/usr/bin/env bash
set -euo pipefail
epoch=${1:?epoch}
floor=${2:?minimum sequence}
[[ $floor =~ ^[0-9]+$ && $epoch =~ ^[0-9a-f]{32}$ && -S $epoch.nbd ]]
exec "${QEMU:-qemu-system-x86_64}" -name "rk-block-$epoch" -nodefaults \
    -display none -accel kvm -cpu host -m 512 -smp 1 -no-reboot \
    -kernel kernel -initrd initrd -append "console=ttyS0 quiet panic=1 rkepoch=$epoch rkfloor=$floor" \
    -serial stdio -qmp "unix:$epoch.qmp,server=on,wait=off" \
    -drive "file=nbd+unix:///?socket=$PWD/$epoch.nbd,format=raw,if=virtio,cache=none,rerror=stop,werror=stop"
