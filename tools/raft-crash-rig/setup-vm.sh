#!/usr/bin/env bash
# One-time setup of a DISPOSABLE gboat VM for the rk-raft-store crash rig
# (crates/rk-raft-store/src/ha/durability/crash_rig.rs): strace, xfs/ext4 tools,
# dmsetup + the dm-log-writes target, xfstests' replay-log, cargo-nextest.
#
#   sudo RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 tools/raft-crash-rig/setup-vm.sh
#
# Refuses to run on the homelab (ajs-mini-pc-*, rk-test-node*, any K3s host).
set -euo pipefail

die() { echo "raft-crash-rig setup: REFUSED: $*" >&2; exit 2; }
[[ "${RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM:-}" == 1 ]] ||
  die "set RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 (disposable VMs only)"
host=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)
case "${host,,}" in
  ajs-mini-pc-* | rk-test-node*) die "hostname '$host' is a homelab host" ;;
esac
[[ ! -e /var/lib/rancher/k3s ]] || die "/var/lib/rancher/k3s exists (K3s host)"
[[ $(id -u) == 0 ]] || die "run as root (sudo)"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq strace xfsprogs e2fsprogs dmsetup util-linux kmod git gcc make \
  coreutils >/dev/null
# Ubuntu ships dm-log-writes in linux-modules-extra; Debian in the base image.
apt-get install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null 2>&1 || true
modprobe dm-log-writes || true
if ! dmsetup targets | grep -q log-writes; then
  echo "raft-crash-rig setup: WARNING: no dm-log-writes target; the power-loss test will SKIP" >&2
fi

if ! command -v replay-log >/dev/null; then
  src=$(mktemp -d)
  git clone -q --depth 1 https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git "$src/xfstests"
  lw="$src/xfstests/src/log-writes"
  if ! gcc -O2 -I"$lw" -o /usr/local/bin/replay-log "$lw/replay-log.c" "$lw/log-writes.c"; then
    echo "raft-crash-rig setup: standalone replay-log build failed; building xfstests" >&2
    apt-get install -y -qq autoconf automake libtool pkg-config uuid-dev xfslibs-dev \
      libattr1-dev libacl1-dev libaio-dev libgdbm-dev >/dev/null
    make -C "$src/xfstests" -j"$(nproc)" >/dev/null
    install -m 0755 "$lw/replay-log" /usr/local/bin/replay-log
  fi
  rm -rf "$src"
fi
command -v replay-log >/dev/null || die "replay-log did not install"

if [[ -n "${RK_CRASH_RIG_TEST_BIN:-}" ]]; then
  echo "raft-crash-rig setup: OK (prebuilt test binary, $(command -v replay-log))"
  exit 0
fi
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || die "cargo not in PATH (install a Rust toolchain for root first)"
cargo nextest --version >/dev/null 2>&1 || cargo install --locked cargo-nextest

echo "raft-crash-rig setup: OK ($(strace -V | head -1), $(command -v replay-log))"
