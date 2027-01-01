#!/usr/bin/env bash
# Run only inside a newly created kind or nspawn node. The upstream LocalSSD
# cleanup empties the first directory here, so never reuse an existing tree.
set -euo pipefail
[[ $# == 1 && $1 == --disposable-node && ( -f /.dockerenv || -f /run/systemd/container ) ]] || exit 2
base=/mnt/disks/by-uuid/google-local-ssds-scsi-fs
mkdir -p /mnt/disks/by-uuid
mkdir "$base"
image=$(mktemp /var/tmp/rk-volume.XXXXXXXX)
# mount -o loop requests autoclear. Unlink the backing file now so the
# node's mount namespace teardown releases both it and the loop device.
trap 'rm -f -- "$image"' EXIT
truncate -s 2G "$image"
uuid=$(cat /proc/sys/kernel/random/uuid)
mkfs.ext4 -q -U "$uuid" "$image"
mkdir "$base/$uuid"
mount -o loop "$image" "$base/$uuid"
mountpoint -q "$base/$uuid"
echo "Emulated localSSD layout on disposable loop-backed ext4: $uuid"
