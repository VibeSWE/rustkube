#!/usr/bin/env bash
# On the driver, from a fresh private staging directory:
#   bash ceph-peer-links.sh qemu-system-x86_64 <driver options>
# To supply a private writable qcow2 boot overlay instead of explicit
# -drive/-device arguments, set RK_DRIVER_OVERLAY=disk.qcow2. This keeps
# driver disk operations off the main thread serving all three peer links.
# Keep the management NIC in its existing PCI slot. Attach the added NICs
# to br-rk by MAC inside rkextlab, independent of compute link order.
# Use PEER_SOCKET=$PWD/l0.sock for a local peer. To forward to peer 1:
#   RK_DRIVER_SOCKET=$PWD/l1.sock bash physical-tunnel.sh 1 user@host \
#     'cd private-dir && exec env PEER_ID=1 PEER_PORT=47991 bash ceph-peer-run.sh'
# For Unix sockets on the remote end too, see physical-tunnel.sh.
set -euo pipefail
umask 077
[[ $# -gt 0 && $(stat -c %u .) == "$UID" && $(stat -c %a .) == 700 ]] || exit 2
links=()
if [[ -v RK_DRIVER_OVERLAY ]]; then
    [[ $RK_DRIVER_OVERLAY =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.qcow2$ &&
       -f $RK_DRIVER_OVERLAY && -O $RK_DRIVER_OVERLAY && ! -L $RK_DRIVER_OVERLAY ]] || exit 2
    links+=(-object "iothread,id=driverio"
            -drive "file=$RK_DRIVER_OVERLAY,if=none,id=osdisk,format=qcow2,cache=writeback"
            -device "virtio-blk-pci,drive=osdisk,iothread=driverio,bootindex=1")
fi
for i in 0 1 2; do
    path=$PWD/l$i.sock
    [[ $path =~ ^/[a-zA-Z0-9_./-]+$ && ${#path} -lt 108 && ! -e $path && ! -L $path ]] || exit 2
    links+=(-netdev "stream,id=l$i,server=on,addr.type=unix,addr.path=$path"
            -device "virtio-net-pci,netdev=l$i,mac=52:54:00:de:da:0$i,romfile=")
done
exec "$@" "${links[@]}"
