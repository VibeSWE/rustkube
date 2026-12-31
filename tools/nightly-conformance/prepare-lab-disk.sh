#!/usr/bin/env bash
# Create a private Linux guest data disk. Attach as raw virtio-blk with
# cache=none,aio=native on its own iothread. Keep guest flushes enabled.
set -euo pipefail
umask 077
out=${1:?new disk pathname required}
mib=${2:-12288}
label=${3:-rk-lab-data}
[[ $label == rk-lab-data || $label == rk-control ]] || exit 2
[[ $mib =~ ^[1-9][0-9]*$ && ! -e $out && ! -L $out ]]
tmp=$(mktemp -- "$out.partial.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
if [[ $(stat -f -c %T "$tmp") == btrfs ]]; then chattr +C "$tmp"; fi
# Reserve and initialize all extents before timing. A sparse image or an
# unwritten fallocate extent forces host metadata updates on guest writes.
dd if=/dev/zero of="$tmp" bs=1M count="$mib" oflag=direct conv=fsync status=none
# Discard would punch the holes right back into the host image.
mkfs.ext4 -q -F -L "$label" -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$tmp"
sync "$tmp"
ln -T -- "$tmp" "$out"
