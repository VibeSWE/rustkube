#!/usr/bin/env bash
# Run on the peer host inside a private staging directory. The primary
# disposable VM needs an extra virtio NIC on br-rk with a QEMU stream
# backend (see ceph-peer-links.sh). Forward that socket with SSH and
# run ceph-peer-clock.py on the primary VM before starting this process.
#
# For three storage machines, attach three such NICs to br-rk, one per
# peer. Use a separate PEER_SOCKET or PEER_PORT for each. For each ID:
#   0 = mon.a, osd.0 (rk-local-3), mds.a
#   1 = mon.b, osd.1 (rk-local-4), mds.b
#   2 = mon.c, osd.2 (rk-local-5)
# Run ceph-peer-disks.sh --raw OSD_COPY MON_COPY inside a new private directory.
# Retain all three images together for every restart.
# MON_COPY needs the matching ceph-{a,b,c} directory at its ext4 root.
# Supply peer.gz from ceph-peer-pack.sh ID. Before each boot, start
# ceph-peer-clock.py ID --samples 7 on the primary (omit --samples with
# legacy peer images), then launch this script with PEER_ID set to ID.
# For disk timing, pass -qmp unix:peer.sock,server=on,wait=off. Run
# ceph-peer-latency.py begin on each peer before the client workload
# and ceph-peer-latency.py end afterwards, from that same directory.
# After quorum forms, run ceph-lab.sh three on the coordinator instead of
# split or resume. Wait for HEALTH_OK and full replication before each fault.
# Reboot only the failed peer, reusing its own images.
#
# Original split mode (PEER_ID unset), using independent writable copies:
#   local5.raw = rk-local-5 (osd.2)
#   mon.raw = ext4 image with ceph-c/ at its root (mkfs.ext4 -d on a new file)
#   peer.gz = ceph-peer-pack.sh output, kernel = matching lab vmlinuz
# Protect these as credentials. Never run the single-host resume stage
# concurrently. Start ceph-lab.sh split on the primary, and reuse the same
# peer disks on rejoin. The majority side owns mon.a/b, osd.0/1 and mds.a.
set -euo pipefail
umask 077
# In three-peer mode use PEER_ID=0,1,2 with distinct forwarded ports.
# Prefer a private Unix stream at both ends. On the driver attach one
# -netdev stream,id=l0,server=on,addr.type=unix,addr.path=/private/peer0.sock
# per peer. PEER_SOCKET names the local or SSH-forwarded end on this host.
# A single vCPU avoids guest lock-holder preemption on busy lab machines.
cpus=${PEER_CPUS:-3}
[[ $cpus =~ ^[123]$ ]] || exit 2
# For ARM hosts use an uncompressed ARM64 Image (Ubuntu 4 KiB pages)
# and matching ARM64 peer.gz. On macOS use QEMU with Hypervisor.framework.
# The x86 driver image cannot supply the guest executables for this peer.
machine=(-accel kvm)
aio=native
socket_limit=108
case $(uname -s)/$(uname -m) in
    Linux/x86_64) emulator=qemu-system-x86_64 console=ttyS0 ;;
    Linux/aarch64|Darwin/arm64)
        emulator=qemu-system-aarch64 console=ttyAMA0
        if [[ $(uname -s) == Darwin ]]; then
            machine=(-accel hvf)
            aio=threads
            socket_limit=104
        fi
        machine+=(-machine "virt,gic-version=3") ;;
    *) echo "unsupported Ceph peer architecture" >&2; exit 2 ;;
esac
id=${PEER_ID:-2}
[[ $id =~ ^[012]$ ]]
if [[ ${PEER_SOCKET+x} ]]; then
    [[ ! ${PEER_PORT+x} && $PEER_SOCKET =~ ^/[a-zA-Z0-9_./-]+$ && ${#PEER_SOCKET} -lt $socket_limit ]] || exit 2
    [[ -S $PEER_SOCKET && -O $PEER_SOCKET && ! -L $PEER_SOCKET ]] || exit 2
    network="stream,id=lan,server=off,addr.type=unix,addr.path=$PEER_SOCKET"
else
    network="socket,id=lan,connect=127.0.0.1:${PEER_PORT:-47892}"
fi
# Write through by default to avoid long queues of guest flushes on the
# shared lab disks. The comparison mode still honors every guest flush.
cache=${PEER_CACHE:-directsync}
[[ $cache == none || $cache == directsync ]] || exit 2
disk=osd.raw
if [[ -z ${PEER_ID:-} ]]; then disk=local5.raw; fi
for f in "$disk" mon.raw kernel peer.gz; do [[ -s $f && -f $f ]]; done
data=()
if [[ -e data.raw || -L data.raw ]]; then
    [[ -n ${PEER_ID:-} && -f data.raw && ! -L data.raw && $(wc -c <data.raw) -eq 5368709120 ]] || exit 2
    data=(-object "iothread,id=blue"
          -drive "file=data.raw,format=raw,if=none,id=blue,cache=$cache,aio=$aio"
          -device "virtio-blk-pci,drive=blue,iothread=blue,serial=rk-data-$id")
fi
exec "${QEMU:-$emulator}" "$@" -name rkpeer -nodefaults -display none "${machine[@]}" \
    -cpu host -m "${PEER_MEMORY_MIB:-2400}" -smp "$cpus" -kernel kernel -initrd peer.gz \
    -append "console=$console panic=1 quiet net.ifnames=0" -serial stdio -no-reboot \
    -pidfile peer.pid -object iothread,id=data -object iothread,id=monitor \
    -drive file="$disk",format=raw,if=none,id=osd,cache="$cache",aio="$aio" \
    -device "virtio-blk-pci,drive=osd,iothread=data,serial=rk-osd-$id" \
    -drive file=mon.raw,format=raw,if=none,id=mon,cache="$cache",aio="$aio" \
    -device "virtio-blk-pci,drive=mon,iothread=monitor,serial=rk-mon-$id" \
    "${data[@]}" -netdev "$network" \
    -device "virtio-net-pci,netdev=lan,romfile=,mac=52:54:00:de:ad:0$id"
