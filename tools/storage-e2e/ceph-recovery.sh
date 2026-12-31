#!/usr/bin/env bash
# Offline recovery drill. On the source, create a quiescent synthetic dataset
# and export it through the other client. Transfer the resulting initramfs to
# the recovery host before stopping the source. Run "verify" there with no NIC.
# Supply a trusted Linux kernel and static busybox with tar and sha256sum.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
case ${1:-} in
    export|export-mounted)
        [[ $(hostname) == rkextlab ]]
        root=/share
        if [[ $1 == export-mounted ]]; then
            # Recovery must also work while the Kubernetes API is offline.
            root=/mnt/rkshare/data
            for node in rkA rkB; do
                ssh "$node" 'findmnt -n -t ceph --mountpoint /mnt/rkshare >/dev/null && sudo test -d /mnt/rkshare/data'
            done
            client() {
                local host=rkA
                [[ $1 == cp ]] || host=rkB
                shift
                ssh "$host" "sudo $(printf '%q ' "$@")"
            }
        else
            client() {
                local pod=client-$1
                shift
                "${KUBECTL:?}" -n rk-replica exec "$pod" -- "$@"
            }
        fi
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        mkdir "$work"/{dev,proc,bin,recovered}
        install -m755 "${BUSYBOX:-/bin/busybox}" "$work/bin/busybox"
        install -m755 "$here/ceph-restore-init.sh" "$work/init"
        path=$root/dr-$(cat /proc/sys/kernel/random/uuid)
        client cp sh -ec '
            mkdir "$1"; cd "$1"
            dd if=/dev/urandom of=payload bs=65536 count=64 conv=fsync 2>/dev/null
            echo epoch-1 > epoch; sync; sha256sum epoch payload
        ' writer "$path" > "$work/files.sha256"
        [[ $(wc -l < "$work/files.sha256") == 2 ]]
        client wk tar -C "$path" -cf - epoch payload > "$work/volume.tar"
        cd "$work"
        tar xf volume.tar -C recovered
        (cd recovered && sha256sum -c ../files.sha256 >&2)
        rm recovered/{epoch,payload}
        sha256sum volume.tar | sed 's|  volume.tar|  /volume.tar|' > archive.sha256
        echo "Retained source dataset $path" >&2
        find . -print0 | cpio -o -0 --owner=0:0 -H newc
        ;;
    verify-durable)
        # Never format a caller-supplied device. Reboot with a read-only
        # disk so neither extraction nor journal replay can mask data loss.
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        truncate -s 64M "$work/restore.raw"
        mkfs.ext4 -q -F "$work/restore.raw"
        for mode in write read; do
            ro=off
            marker=RESTORE_COMMITTED
            if [[ $mode == read ]]; then
                ro=on
                marker=RESTORE_PERSISTED
            fi
            timeout 45 "${QEMU:-qemu-system-x86_64}" "${@:4}" -nodefaults -nic none \
                -display none -accel kvm -cpu host -m 384 -kernel "${2:?kernel}" \
                -initrd "${3:?initramfs}" -append "console=ttyS0 panic=1 quiet rk.restore=$mode" \
                -drive "file=$work/restore.raw,format=raw,if=virtio,readonly=$ro" \
                -serial stdio -no-reboot | tr -d '\r' | tee "$work/$mode.log"
            grep -qx "$marker" "$work/$mode.log"
        done
        ;;
    verify)
        log=$(mktemp)
        trap 'rm -f -- "$log"' EXIT
        timeout 35 "${QEMU:-qemu-system-x86_64}" "${@:4}" -nodefaults -nic none \
            -display none -accel kvm -cpu host -m 384 -kernel "${2:?kernel}" \
            -initrd "${3:?initramfs}" -append 'console=ttyS0 panic=1 quiet' \
            -serial stdio -no-reboot | tr -d '\r' | tee "$log"
        grep -qx RESTORE_VERIFIED "$log"
        ;;
    *) echo 'export|export-mounted > recovery.img | verify|verify-durable KERNEL recovery.img [QEMU options]' >&2; exit 2 ;;
esac
