#!/usr/bin/env bash
# Isolated end-to-end disaster recovery rehearsal for 3 RustKube HA voters + K3s rollback.
#
# Usage:
#   tools/ha-dr-rehearsal/run.sh --self-test
#   tools/ha-dr-rehearsal/run.sh [--bin-dir <dir>] [--k3s-bin <path>]
#                                [--require-k3s | --allow-without-k3s]
#                                [--k3s-secrets-mode identity|aescbc|secretbox]
#                                [--work-dir <dir>] [--report-out <json>]
#                                [--keep-work] [--timeout-scale <float>]
#
# Safety:
#   - Live K3s steps are REFUSED unless --k3s-bin is given AND DISPOSABLE_K3S_VM=1
#     is set explicitly (disposable test VM or isolated CI runner only).
#   - Without --k3s-bin, runs the full unprivileged 3-voter HA DR rehearsal plus
#     export-snapshot/verify-export and offline bbolt inspection, marking
#     `k3s_rollback_mode: "export-precheck-only"` and `counts_for_full_proof: false`
#     (exits 3 by default; pass --allow-without-k3s to exit 0 for partial runs).
#   - Without --bin-dir (or RK_HA_DR_BIN_DIR), builds rustkube via
#     tools/lib/build-rk.sh (Forge-first, default profile gate) unless --self-test.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

is_self_test=0
have_bin_dir=0
report_out=""
argv=("$@")
for ((i = 0; i < ${#argv[@]}; i++)); do
    case "${argv[i]}" in
        --self-test) is_self_test=1 ;;
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
        --report-out) report_out="${argv[i + 1]:-}" ;;
        --report-out=*) report_out="${argv[i]#--report-out=}" ;;
    esac
done

if [[ $is_self_test -eq 1 ]]; then
    exec python3 -B -m unittest -v "$script_dir/test_unit.py"
fi

# Atomically replace any pre-existing --report-out with a provisional FAIL verdict
# so a stale passing report can never survive an interrupted build or run.
write_fail_report() {
    local stage=$1 detail=$2 dir base tmp
    [[ -n "$report_out" ]] || return 0
    dir=$(dirname -- "$report_out")
    base=$(basename -- "$report_out")
    if mkdir -p -- "$dir" \
        && tmp=$(mktemp -- "$dir/.$base.run-sh.XXXXXXXX.tmp") \
        && chmod 0600 -- "$tmp" \
        && printf '%s\n' '{' '  "schema": "rk-ha-dr-rehearsal/1",' \
            '  "gate": "ha-dr-rehearsal",' '  "outcome": "fail",' \
            '  "all_executed_passed": false,' '  "counts_for_full_proof": false,' \
            "  \"k3s_rollback_mode\": \"$stage\"," '  "k3s_boot_executed": false,' \
            "  \"error\": \"$detail\"" '}' >"$tmp" \
        && sync -- "$tmp" \
        && mv -fT -- "$tmp" "$report_out"; then
        sync -- "$dir" 2>/dev/null || true
        return 0
    fi
    [[ -n "${tmp:-}" ]] && rm -f -- "$tmp" 2>/dev/null || true
    rm -f -- "$report_out" 2>/dev/null || true
    echo "[ha-dr-rehearsal] FAIL: cannot write provisional --report-out $report_out" >&2
    return 1
}

write_fail_report "building" "run in progress (provisional verdict)" || exit 1

if [[ $have_bin_dir -eq 0 && -z "${RK_HA_DR_BIN_DIR:-}" ]]; then
    if ! bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root"); then
        write_fail_report "build-failed" "tools/lib/build-rk.sh failed" || true
        echo "[ha-dr-rehearsal] FAIL: build failed" >&2
        exit 1
    fi
    export RK_HA_DR_BIN_DIR="$bin_dir"
fi

exec python3 -B "$script_dir/rehearse.py" "$@"
