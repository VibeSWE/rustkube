#!/usr/bin/env bash
# Runs the three `#[ignore = "gboat crash harness"]` tests of
# crates/rk-raft-store/src/ha/durability.rs (rig: durability/crash_rig.rs) on a
# fresh ext4 and a fresh xfs loop filesystem, then prints a summary.
#
#   sudo RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 tools/raft-crash-rig/setup-vm.sh   # once
#   sudo RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 tools/raft-crash-rig/run.sh [kill9|power|soak]...
#
# Env: RK_CRASH_RIG_FILESYSTEMS ("ext4 xfs"), RK_CRASH_RIG_WORK (/var/tmp/rk-crash-rig),
# RK_CRASH_RIG_IMAGE_MB (4096), and every RK_CRASH_RIG_* knob of crash_rig.rs
# (SOAK_SECS 600, MODES, STRIDE, MAX_N, MAX_POINTS, SYNC, SEED, STRACE, ...).
# DESTRUCTIVE (loop devices, dm targets, SIGKILLs as root): disposable VMs only.
# Exit: 0 all passed (or skipped), 1 a test failed, 2 refused.
set -euo pipefail

die() { echo "raft-crash-rig: REFUSED: $*" >&2; exit 2; }
[[ "${RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM:-}" == 1 ]] ||
  die "set RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 (disposable VMs only)"
host=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)
case "${host,,}" in
  ajs-mini-pc-* | rk-test-node*) die "hostname '$host' is a homelab host" ;;
esac
[[ ! -e /var/lib/rancher/k3s ]] || die "/var/lib/rancher/k3s exists (K3s host)"
[[ $(id -u) == 0 ]] || die "run as root (sudo): loop devices, dm-log-writes, mount"

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || die "cargo not in PATH"

prefix=ha::durability::tests
declare -A tests=(
  [kill9]=kill9_at_every_durable_syscall_of_a_real_replica_loses_no_vote_and_no_acked_write
  [power]=power_loss_at_every_flush_prefix_loses_no_vote_and_no_acked_write
  [soak]=three_voter_kill9_soak_with_post_ack_wal_loss_never_loses_a_committed_write
)
pick=("$@")
((${#pick[@]})) || pick=(kill9 power soak)
for t in "${pick[@]}"; do
  [[ -n "${tests[$t]:-}" ]] || die "unknown test '$t' (kill9|power|soak)"
done

work=${RK_CRASH_RIG_WORK:-/var/tmp/rk-crash-rig}
mb=${RK_CRASH_RIG_IMAGE_MB:-4096}
mkdir -p "$work"
mounted=""
cleanup() {
  [[ -z "$mounted" ]] || umount -l "$mounted" 2>/dev/null || true
  for d in $(dmsetup ls 2>/dev/null | awk '/^rkcr-lw-/{print $1}'); do
    dmsetup remove -f "$d" 2>/dev/null || true
  done
}
trap cleanup EXIT

echo "== build (cargo nextest list)"
cargo nextest list -p rk-raft-store --lib --run-ignored only -E "test(/^${prefix}::/)" >/dev/null

summary=()
rc=0
for fs in ${RK_CRASH_RIG_FILESYSTEMS:-ext4 xfs}; do
  img="$work/fs-$fs.img"
  mnt="$work/mnt-$fs"
  umount -l "$mnt" 2>/dev/null || true
  rm -f "$img"
  truncate -s "${mb}M" "$img"
  case "$fs" in
    ext4) mkfs.ext4 -q -F "$img" ;;
    xfs) mkfs.xfs -q -f "$img" ;;
    *) die "unsupported filesystem '$fs' (ext4|xfs)" ;;
  esac
  mkdir -p "$mnt"
  mount -o loop "$img" "$mnt"
  mounted=$mnt
  for t in "${pick[@]}"; do
    name=${tests[$t]}
    log="$work/$fs-$t.log"
    echo "== $fs / $t (log: $log)"
    start=$SECONDS
    set +e
    RK_CRASH_RIG_DIR="$mnt/rig" RK_CRASH_RIG_FS="$fs" \
      cargo nextest run -p rk-raft-store --lib --run-ignored only --no-capture \
      -E "test(=${prefix}::${name})" 2>&1 | tee "$log"
    st=${PIPESTATUS[0]}
    set -e
    secs=$((SECONDS - start))
    if ((st != 0)); then
      verdict=FAIL
      rc=1
    elif grep -qE "unset: SKIPPED|test SKIPPED" "$log"; then
      verdict="SKIP: $(grep -m1 -oE "(unset|test) SKIPPED.*" "$log")"
    else
      verdict=PASS
    fi
    detail=$(grep -E "^crash rig[^:]*:" "$log" | grep -vE "failed closed|SKIPPED" | tail -1 || true)
    summary+=("$(printf '%-5s %-6s %6ss  %s  %s' "$fs" "$t" "$secs" "$verdict" "$detail")")
  done
  umount "$mnt"
  mounted=""
  rm -f "$img"
done

echo
echo "== raft crash rig summary (host $host, kernel $(uname -r))"
printf '%s\n' "${summary[@]}"
exit "$rc"
