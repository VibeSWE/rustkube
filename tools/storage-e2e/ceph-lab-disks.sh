#!/usr/bin/env bash
# Run from a private lab directory with an independent guest root.
#   bash ceph-lab-disks.sh prepare /path/to/offline/images
#   bash ceph-lab-disks.sh run qemu-system-x86_64 <guest options...>
# For independent BlueStore devices use prepare-raw instead of prepare,
# then ceph-lab.sh resume-raw inside the disposable guest.
# RK_CEPH_LAB_ALLOCATION=initialized materializes all three data images
# during prepare-raw (15 GiB) so recovery doesn't pay for first writes.
# Keep the source images offline and immutable. The disposable copies use
# native direct I/O and independent queues, with guest flushes enabled.
set -euo pipefail
umask 077
case ${1:-} in
    prepare|prepare-raw)
        [[ $# == 2 && -d $2 && ! -e raw && ! -L raw ]]
        conv=sparse,fsync
        case ${RK_CEPH_LAB_ALLOCATION:-sparse} in
            sparse) ;;
            initialized) [[ $1 == prepare-raw ]]; conv=fsync ;;
            *) echo "expected sparse or initialized allocation" >&2; exit 2 ;;
        esac
        for i in 3 4 5; do [[ -s $2/local$i.raw && -f $2/local$i.raw ]]; done
        stage=$(mktemp -d .rk-disks.XXXXXXXX)
        trap 'rm -rf -- "$stage"' EXIT
        for i in 3 4 5; do
            disk=$stage/$i.raw
            : >"$disk"
            # NOCOW disables host data checksums for these scratch copies.
            if [[ $(stat -f -c %T .) == btrfs ]]; then chattr +C "$disk"; fi
            cp --sparse=always --reflink=never -- "$2/local$i.raw" "$disk"
            sync "$disk"
            if [[ $1 == prepare-raw ]]; then
                data=$stage/data$i.raw
                : >"$data"
                if [[ $(stat -f -c %T .) == btrfs ]]; then chattr +C "$data"; fi
                # debugfs opens the private copy read-only. Its exit code
                # alone does not guarantee the file was found or complete.
                debugfs -R 'cat /block' "$disk" |
                    dd bs=1M iflag=fullblock conv="$conv" status=none of="$data"
                [[ $(stat -c %s "$data") == 5368709120 ]]
            fi
        done
        if [[ $1 == prepare-raw ]]; then touch "$stage/dedicated"; fi
        mv -Tn -- "$stage" raw
        [[ ! -d $stage ]]
        trap - EXIT
        ;;
    run)
        shift
        [[ $# -gt 0 && -d raw && ! -L raw ]]
        # With three OSDs on one backing filesystem, use write-through to
        # avoid bursts of competing flushes. RK_CEPH_LAB_CACHE=none restores
        # guest writeback with explicit flushes for controlled comparisons.
        # Apply the same policy to the actual BlueStore data queues as
        # to the metadata disks when the block files have been exported.
        cache=${RK_CEPH_LAB_CACHE:-directsync}
        [[ $cache == none || $cache == directsync ]] || exit 2
        for i in 3 4 5; do
            [[ -f raw/$i.raw && -s raw/$i.raw && ! -L raw/$i.raw ]]
            set -- "$@" -object "iothread,id=io$i" \
                -drive "file=raw/$i.raw,if=none,id=sc$i,format=raw,cache=$cache,aio=native" \
                -device "virtio-blk-pci,drive=sc$i,iothread=io$i,serial=rk-local-$i"
            if [[ -f raw/dedicated ]]; then
                data=raw/data$i.raw
                [[ -f $data && ! -L $data && $(stat -c %s "$data") == 5368709120 ]]
                set -- "$@" -object "iothread,id=dataio$i" \
                    -drive "file=$data,if=none,id=raw$i,format=raw,cache=$cache,aio=native" \
                    -device "virtio-blk-pci,drive=raw$i,iothread=dataio$i,serial=rk-data-$i"
            fi
        done
        exec "$@"
        ;;
    *) exit 2 ;;
esac
