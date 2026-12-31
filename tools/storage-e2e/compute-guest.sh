#!/usr/bin/env bash
# Run inside a private staging directory on each physical compute machine.
# Supply a matching Ubuntu kernel, initrd and a standalone ext4 root copied
# from the stopped lab node. Use eth0 in 10-host0.network and include the
# matching /usr/lib/modules. Connect each NIC to its own forwarded lab port.
# The live SSH job owns the VM. Only this directory's QMP socket can stop it.
set -euo pipefail
umask 077
case "${1:-}" in
    rkB) port=47993; suffix=12 ;;
    rkC) port=47994; suffix=13 ;;
    *) exit 2 ;;
esac
[[ $(stat -c %u .) == "$UID" && $(stat -c %a .) == 700 ]]
for file in "$1.raw" kernel initrd; do [[ -f $file && -s $file && ! -L $file ]]; done
[[ ! -e $1.pid ]]
# A compute-only worker can run separately from the memory-heavy OSD.
# Accept MiB only, so the override cannot add QEMU memory options.
memory=${RK_COMPUTE_MEMORY_MIB:-1536}
[[ $memory =~ ^[1-9][0-9]{2,3}$ ]] && (( memory >= 768 && memory <= 4096 )) || exit 2
exec "${QEMU:-qemu-system-x86_64}" -name "rk-compute-$1" -nodefaults -display none \
    -accel kvm -cpu host -m "$memory" -smp 2 -kernel kernel -initrd initrd \
    -append 'root=/dev/vda rw console=ttyS0 panic=1 net.ifnames=0' \
    -serial stdio -no-reboot -pidfile "$1.pid" -qmp "unix:$1.sock,server=on,wait=off" \
    -drive "file=$1.raw,format=raw,if=virtio,cache=none,aio=native" \
    -netdev "socket,id=lan,connect=127.0.0.1:$port" \
    -device "virtio-net-pci,netdev=lan,romfile=,mac=52:54:00:de:bc:$suffix" \
    -device virtio-rng-pci
