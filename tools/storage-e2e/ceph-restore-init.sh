#!/bin/busybox sh
# /init in a network-free recovery guest. The digest list comes from the
# writer independently of the untrusted transport copy of the archive.
set -eu
/bin/busybox --install -s /bin
export PATH=/bin
trap 'echo RESTORE_FAILED; reboot -f' EXIT
mount -t proc proc /proc
case " $(cat /proc/cmdline) " in
    *" rk.restore=write "*) mode=write ;;
    *" rk.restore=read "*) mode=read ;;
    *) mode=memory ;;
esac
if [ "$mode" != memory ]; then
    mount -t devtmpfs devtmpfs /dev
    opts=rw
    if [ "$mode" = read ]; then opts=ro,noload; fi
    mount -t ext4 -o "$opts" /dev/vda /recovered
fi
cd /recovered
if [ "$mode" = read ]; then
    sha256sum -c /files.sha256
    test "$(cat promoted)" = "recovery guest"
    echo RESTORE_PERSISTED
    trap - EXIT
    reboot -f
fi
sha256sum -c /archive.sha256
tar xf /volume.tar
sha256sum -c /files.sha256
echo "recovery guest" > promoted
sync
test "$(cat promoted)" = "recovery guest"
if [ "$mode" = write ]; then
    cd /
    umount /recovered
    echo RESTORE_COMMITTED
fi
echo RESTORE_VERIFIED
trap - EXIT
reboot -f
