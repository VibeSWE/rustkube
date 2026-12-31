#!/usr/bin/env bash
# Run from the host with the lab's loopback socket listeners. Use a
# separate SSH connection per guest to isolate bulk transfers and Ceph.
# Limit TCP segments on this connection only. Large segments can suffer
# sustained retransmissions on the lab's changing overlay network paths.
# SSH sees a pipe when using ProxyCommand. Set TCP_NODELAY on socat's
# actual socket so small Ceph messages don't wait for the previous ACK.
# For Ceph, set RK_DRIVER_SOCKET to the driver's private QEMU stream socket
# and optionally RK_PEER_SOCKET to a fresh path in the remote staging directory.
# Pass that same remote path as PEER_SOCKET to ceph-peer-run.sh. Leave it
# unset for sshd implementations that create root-only forwarded sockets.
set -euo pipefail
[[ $# == 3 && $2 =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$ ]] || exit 2
case $1 in
    rkB) port=47993 ;;
    rkC) port=47994 ;;
    0|1|2) port=4799$1 ;;
    *) exit 2 ;;
esac
# A driver's listeners can use a free range outside its ephemeral ports
# without changing any guest or the remote loopback port.
driver_port=${RK_DRIVER_PORT:-$port}
[[ $driver_port =~ ^[1-9][0-9]{3,4}$ ]] && (( driver_port >= 1024 && driver_port <= 65535 )) || exit 2
forward="127.0.0.1:$port:127.0.0.1:$driver_port"
if [[ -v RK_DRIVER_SOCKET || -v RK_PEER_SOCKET ]]; then
    [[ $1 =~ ^[012]$ && ! -v RK_DRIVER_PORT ]] || exit 2
    [[ ${RK_DRIVER_SOCKET:-} =~ ^/[a-zA-Z0-9_./-]+$ && ${#RK_DRIVER_SOCKET} -lt 108 ]] || exit 2
    [[ -S $RK_DRIVER_SOCKET && -O $RK_DRIVER_SOCKET && ! -L $RK_DRIVER_SOCKET ]] || exit 2
    if [[ -v RK_PEER_SOCKET ]]; then
        [[ $RK_PEER_SOCKET =~ ^/[a-zA-Z0-9_./-]+$ && ${#RK_PEER_SOCKET} -lt 108 ]] || exit 2
        forward="$RK_PEER_SOCKET:$RK_DRIVER_SOCKET"
    else
        forward="127.0.0.1:$port:$RK_DRIVER_SOCKET"
    fi
fi
exec ssh -T -oControlPath=none -oExitOnForwardFailure=yes \
    -oServerAliveInterval=30 -oServerAliveCountMax=20 \
    -o'ProxyCommand=socat STDIO TCP4:%h:%p,maxseg=900,nodelay' \
    -R "$forward" "$2" "$3"
