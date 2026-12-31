#!/usr/bin/env bash
# Run in a private directory on the storage host. From the compute host:
# ssh -o ExitOnForwardFailure=yes -L /private/local.sock:/private/disk.sock HOST \
#   'cd /private && bash serve-lab-disk.sh data.raw'
# Attach once to the disposable guest via QEMU using
# file=nbd+unix:///?socket=/private/local.sock,format=raw,cache=none,discard=ignore
# and virtio-blk serial=rk-lab-data. The exporter exits at disconnect.
set -euo pipefail
umask 077
image=${1:?image created by prepare-lab-disk.sh}
[[ -f $image && ! -L $image && -O $image && -O . && $(stat -c %a .) == 700 ]]
[[ $(blkid -p -s LABEL -o value "$image") == rk-lab-data ]]
[[ ! -e disk.sock && ! -L disk.sock ]]
exec qemu-nbd --format=raw --cache=none --aio=native --discard=ignore \
    --shared=1 --socket="$PWD/disk.sock" -- "$(realpath "$image")"
