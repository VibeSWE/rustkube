#!/usr/bin/env bash
# Phase-2 test-gate `test-ha-chaos` (docs/build-graph/graph.yaml): three real
# release `rustkube-server-single server --ha-voter` processes on localhost under
# leader SIGKILL, 2 s SIGSTOP / WAL stalls, a leader SIGSTOP held for the
# Raft-derived re-election budget (2 * election_max + 1 s = 5 s at the default
# --raft-tick-ms 100), a leader-isolating partition, and kube-scheduler /
# kube-controller-manager Lease fencing (RV-guarded acquire / renew / takeover plus
# fenced controller writes) across all of them. The defaults are gate-eligible.
#
# Usage:
#   tools/ha-chaos/run.sh [--bin-dir <dir>] [--report-out <json>] [--scenarios a,b]
#                         [--diagnostic]
#
# Only a report with `"counts_for_gate": true` (every required scenario, graph
# exit-criteria settings, real-server evidence, clean teardown) is a gate PASS;
# a passing partial / loosened run exits 3 unless --diagnostic is given.
#
# Without --bin-dir (or RK_HA_CHAOS_BIN_DIR) the release binary is built first:
#   cargo build --release --locked -p rustkube-server-single --bin rustkube-server-single
#
# Before ANY build / preflight step, an existing --report-out is replaced by a
# provisional FAIL report; when that replacement fails (e.g. ENOSPC) the old file is
# removed (fail closed) and the run stops, so a stale gate-pass can never survive.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

have_bin_dir=0
report_out=""
argv=("$@")
for ((i = 0; i < ${#argv[@]}; i++)); do
    case "${argv[i]}" in
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
        --report-out) report_out="${argv[i + 1]:-}" ;;
        --report-out=*) report_out="${argv[i]#--report-out=}" ;;
    esac
done

# Atomically replaces $report_out with a FAIL report (stage, detail); on any failure
# removes it instead and returns 1.
write_fail_report() {
    local stage=$1 detail=$2 dir base tmp
    [[ -n "$report_out" ]] || return 0
    dir=$(dirname -- "$report_out")
    base=$(basename -- "$report_out")
    if mkdir -p -- "$dir" \
        && tmp=$(mktemp -- "$dir/.$base.run-sh.XXXXXXXX.tmp") \
        && printf '%s\n' '{' '  "gate": "test-ha-chaos",' "  \"status\": \"$stage\"," \
            '  "verdict": "fail",' '  "passed": false,' '  "counts_for_gate": false,' \
            '  "gate_exclusions": ["run did not complete"],' "  \"error\": \"$detail\"" \
            '}' >"$tmp" \
        && sync -- "$tmp" \
        && mv -fT -- "$tmp" "$report_out"; then
        sync -- "$dir" 2>/dev/null || true
        return 0
    fi
    [[ -n "${tmp:-}" ]] && { rm -f -- "$tmp" 2>/dev/null || true; }
    rm -f -- "$report_out" 2>/dev/null || true
    if [[ -e "$report_out" || -L "$report_out" ]]; then
        echo "[test-ha-chaos] FAIL: cannot replace or remove stale --report-out $report_out" >&2
    else
        echo "[test-ha-chaos] FAIL: cannot write --report-out $report_out; stale report removed" >&2
    fi
    return 1
}

if ! write_fail_report "building" "run in progress (provisional verdict, run.sh)"; then
    exit 1
fi

if [[ $have_bin_dir -eq 0 && -z "${RK_HA_CHAOS_BIN_DIR:-}" ]]; then
    if ! (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single \
        --bin rustkube-server-single); then
        write_fail_report "build-failed" "release build of rustkube-server-single failed" || true
        echo "[test-ha-chaos] FAIL: release build failed" >&2
        exit 1
    fi
    target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
    export RK_HA_CHAOS_BIN_DIR="$target_dir/release"
fi

exec python3 "$script_dir/test_ha_chaos.py" "$@"
