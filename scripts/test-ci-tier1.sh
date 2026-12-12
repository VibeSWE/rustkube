#!/usr/bin/env bash
# Exercise the isolated shard without a Rust toolchain or a wall-clock delay.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/cargo" <<'CARGO'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$*" in
  'test --locked -p rk-dst --no-run') exit "${BUILD_RC:-0}" ;;
  'test --locked -p rk-dst') exit "${RUN_RC:-0}" ;;
  *) exit 99 ;;
esac
CARGO
chmod +x "$tmp/cargo"
check_shard() {
    local expected=$1 rc=0
    shift
    : > "$tmp/calls"
    : > "$tmp/summary"
    env PATH="$tmp:$PATH" CALLS="$tmp/calls" GITHUB_STEP_SUMMARY="$tmp/summary" \
        CI_TIER1_PART=test-rk-dst CI_TIER1_MAX_SECS=900 CI_ENFORCE_BUDGET=1 \
        BUILD_RC=0 RUN_RC=0 "$@" bash "$here/ci-tier1.sh" > "$tmp/log" 2>&1 || rc=$?
    if (( rc != expected )); then cat "$tmp/log" >&2; exit 1; fi
    if (( rc != 0 )) && grep -q 'ALL CHECKS PASSED' "$tmp/log"; then exit 1; fi
}
check_shard 0
grep -q 'compile rk-dst tests passed' "$tmp/summary"
grep -q 'tests and doctests passed' "$tmp/summary"
check_shard 15 BUILD_RC=15
[[ $(wc -l < "$tmp/calls") == 1 ]]
grep -q 'compile rk-dst tests failed (exit 15)' "$tmp/summary"
check_shard 101 RUN_RC=101
grep -q 'doctests failed (exit 101)' "$tmp/summary"
check_shard 1 CI_TIER1_MAX_SECS=0
grep -q 'ERROR: .*checks passed but took' "$tmp/log"
check_shard 0 CI_TIER1_MAX_SECS=0 CI_ENFORCE_BUDGET=0
grep -q 'WARNING: .*checks passed but took' "$tmp/log"
