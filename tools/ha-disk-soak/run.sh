#!/usr/bin/env bash
# Disk-backed write soak for three isolated HA voters. See soak.py --help.
#
#   tools/ha-disk-soak/run.sh --self-test
#   tools/ha-disk-soak/run.sh --work-dir DIR [--profile preflight|sustain] [--bin-dir DIR]
#
# Without --bin-dir (or RK_HA_DISK_SOAK_BIN_DIR) builds the release binary first with
# tools/lib/build-rk.sh. --work-dir must be a new directory on the disk under test.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

have_bin_dir=0
for arg in "$@"; do
    case "$arg" in
        --self-test) exec python3 -B -m unittest -v "$script_dir/test_unit.py" ;;
        --help|-h) exec python3 -B "$script_dir/soak.py" --help ;;
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
    esac
done

if [[ $have_bin_dir -eq 0 && -z "${RK_HA_DISK_SOAK_BIN_DIR:-}" ]]; then
    RK_HA_DISK_SOAK_BIN_DIR=$("$repo_root/tools/lib/build-rk.sh" --default-profile release --repo-root "$repo_root")
    export RK_HA_DISK_SOAK_BIN_DIR
fi

exec python3 -B "$script_dir/soak.py" "$@"
