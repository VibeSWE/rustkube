#!/usr/bin/env bash
# Prepare *new* peer image files before copying offline lab disks. Host
# Btrfs CoW would otherwise amplify the guest and BlueStore journals.
# Keep QEMU cache flushes enabled. NOCOW also disables Btrfs data checksums
# for these disposable copies, so keep the original images untouched.
set -euo pipefail
umask 077
# --raw exports the 5 GiB lab BlueStore file for a dedicated virtio queue.
# Use only with a peer.gz built from the matching ceph-peer-init.sh.
raw=0
if [[ ${1:-} == --raw ]]; then raw=1; shift; fi
# RK_CEPH_LAB_ALLOCATION=initialized writes all 5 GiB up front. Sparse mode saves
# staging space at the cost of allocation work during guest fsync.
conv=fsync
if (( raw )); then
    case ${RK_CEPH_LAB_ALLOCATION:-sparse} in
        initialized) ;;
        sparse) conv=sparse,fsync ;;
        *) echo "expected sparse or initialized allocation" >&2; exit 2 ;;
    esac
fi
[[ $# == 2 && -f $1 && -f $2 ]]
for name in osd.raw mon.raw data.raw; do
    [[ ! -e $name && ! -L $name && ! -e $name.partial && ! -L $name.partial ]]
done
for name in osd.raw mon.raw; do
    src=$1
    shift
    target=$name.partial
    (set -C; : >"$target")
    fs=$(stat -f -c %T .)
    if [[ $fs == btrfs ]]; then chattr +C "$target"; fi
    # Write through holes during staging. Merely reserving unwritten
    # extents still forces a metadata conversion on the first guest fsync.
    # A full copy also surfaces ENOSPC before the peer can be booted.
    # Bound dirty pages on shared machines. The lab's disk images are
    # block aligned. Keep the buffered path for tmpfs and short fixtures.
    if (( raw )) && [[ $name == osd.raw ]]; then
        # Only metadata remains here after first activation.
        cp --reflink=never --sparse=always -- "$src" "$target"
        sync "$target"
        (set -C; : > data.raw.partial)
        if [[ $fs == btrfs ]]; then chattr +C data.raw.partial; fi
        output=()
        if [[ $conv == fsync && $fs =~ ^(btrfs|ext2/ext3|xfs)$ ]]; then
            output=(oflag=direct)
        fi
        debugfs -R 'cat /block' "$target" |
            dd bs=1M iflag=fullblock "${output[@]}" conv="$conv" status=none of=data.raw.partial
        [[ $(stat -c %s data.raw.partial) == 5368709120 ]]
        mv -T data.raw.partial data.raw
    elif [[ $fs =~ ^(btrfs|ext2/ext3|xfs)$ ]] && (( $(stat -Lc %s -- "$src") % 4096 == 0 )); then
        dd if="$src" of="$target" bs=1M iflag=fullblock,nocache oflag=direct \
            conv=fdatasync status=none
    else
        cp --reflink=never --sparse=never -- "$src" "$target"
        sync "$target"
    fi
    [[ $(stat -Lc %s -- "$src") == "$(stat -c %s "$target")" ]]
    mv -T -- "$target" "$name"
done
