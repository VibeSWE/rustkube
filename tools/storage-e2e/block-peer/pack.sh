#!/usr/bin/env bash
# Build in a private directory. Kernel needs built-in virtio-pci, virtio-blk,
# devtmpfs, ext4 and serial console support. Copy kernel, initrd, stream.py and guest.sh
# to separate 0700 directories on two KVM hosts.
set -euo pipefail
umask 077
src=$(dirname "$(realpath "$0")")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp"/{proc,dev,data}
gcc -static -Os -Wall -Wextra -Werror "$src/init.c" -o "$tmp/init"
(cd "$tmp"; find . -print0 | cpio -o -0 -H newc | gzip -1) > initrd
cp "$src/guest.sh" "$src/stream.py" .
