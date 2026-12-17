#!/usr/bin/env bash
# Exercise the isolated shard without a Rust toolchain or a wall-clock delay.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The gate changes to its own repository root and prunes stale binaries
# before test-rest. Fake Cargo/Forge cannot rebuild the caller's runtime helpers.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
git init -q "$tmp/checkout"
bins="$tmp/checkout/target/debug"
mkdir -p "$tmp/checkout/scripts" "$bins" \
    "$tmp/checkout/crates/rk-demo/src" "$tmp/checkout/crates/rk-dst/src"
cp "$here/ci-tier1.sh" "$here/tier1-shard.py" "$tmp/checkout/scripts/"
mkdir -p "$tmp/checkout/crates/rustkube-server-single/src" "$tmp/checkout/crates/rustkube-rt/src" \
    "$tmp/checkout/crates/rk-alpha/src" "$tmp/checkout/crates/rk-beta/src"
printf '[package]\nname = "rk-demo"\n' > "$tmp/checkout/crates/rk-demo/Cargo.toml"
printf '/// ```\n/// ```\n' > "$tmp/checkout/crates/rk-demo/src/lib.rs"
printf '[package]\nname = "rk-dst"\n' > "$tmp/checkout/crates/rk-dst/Cargo.toml"
printf '/// ```\n/// ```\n' > "$tmp/checkout/crates/rk-dst/src/lib.rs"
printf '[package]\nname = "rustkube-server-single"\n' > "$tmp/checkout/crates/rustkube-server-single/Cargo.toml"
printf '/// ```\n/// ```\n' > "$tmp/checkout/crates/rustkube-server-single/src/lib.rs"
printf '[package]\nname = "rustkube-rt"\n' > "$tmp/checkout/crates/rustkube-rt/Cargo.toml"
printf 'pub fn rt() {}\n' > "$tmp/checkout/crates/rustkube-rt/src/lib.rs"
printf '[package]\nname = "rk-alpha"\n' > "$tmp/checkout/crates/rk-alpha/Cargo.toml"
printf 'pub fn a() {}\n' > "$tmp/checkout/crates/rk-alpha/src/lib.rs"
printf '[package]\nname = "rk-beta"\n' > "$tmp/checkout/crates/rk-beta/Cargo.toml"
printf 'pub fn b() {}\n' > "$tmp/checkout/crates/rk-beta/src/lib.rs"
cat > "$tmp/cargo" <<'CARGO'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$*" in
  'metadata '*)
    python3 - "$PWD" <<'PY'
import json, os, sys
root = sys.argv[1]
pkgs = []
for name in ("rk-demo", "rk-dst", "rustkube-server-single", "rustkube-rt", "rk-alpha", "rk-beta"):
    pkgs.append({"name": name, "manifest_path": os.path.join(root, "crates", name, "Cargo.toml")})
print(json.dumps({"packages": pkgs}))
PY
    exit 0 ;;
  '--version') exit 0 ;;
  *) exit 99 ;;
esac
CARGO
chmod +x "$tmp/cargo"
cat > "$tmp/forge" <<'FORGE'
#!/usr/bin/env bash
[[ -z ${EXPECT_NO_CARGO_INCREMENTAL:-} || -z ${CARGO_INCREMENTAL+x} ]] || exit 98
echo "forge $*" >> "$CALLS"
case "$*" in
  'test --fast --locked -p rk-dst --no-run') exit "${BUILD_RC:-0}" ;;
  'test --fast --locked -p rk-dst'|'test --fast --locked -p rk-dst -j '*) exit "${RUN_RC:-0}" ;;
  'test --fast --locked -p '*) exit "${RUN_RC:-0}" ;;
  'test --doc --locked '*) exit "${DOC_RC:-0}" ;;
  'build --locked -p rustkube-anchor -p rustkube-rt --bins') exit "${BUILD_RC:-0}" ;;
  'build --locked --workspace '*--bins) exit "${BUILD_RC:-0}" ;;
  'test --fast --locked --workspace '*) exit "${RUN_RC:-0}" ;;
  'run --locked --package xtask -- ci-fast '*) exit 0 ;;
  'run --locked --package xtask -- harness-check '*) exit 0 ;;
  'clippy --locked --workspace '*) exit 0 ;;
  'clippy --locked -p rustkube-server-single --features console '*) exit 0 ;;
  *) exit 99 ;;
esac
FORGE
chmod +x "$tmp/forge"
# Hermetic PATH so a host-installed cargo-nextest does not leak into fallback tests.
for cmd in bash dirname git date grep sed uname rm mktemp mkdir awk python3; do
    ln -sf "$(command -v "$cmd")" "$tmp/$cmd"
done
check_shard() {
    local expected=$1 rc=0
    shift
    : > "$tmp/calls"
    : > "$tmp/summary"
    env PATH="$tmp" CALLS="$tmp/calls" GITHUB_STEP_SUMMARY="$tmp/summary" \
        CI_TIER1_PART=test-rk-dst CI_TIER1_MAX_SECS=900 CI_ENFORCE_BUDGET=1 \
        CI_CHECK_FMT=0 CI_BASE_REF= CI_CONFORMANCE_REPORT= \
        BUILD_RC=0 RUN_RC=0 "$@" bash "$tmp/checkout/scripts/ci-tier1.sh" > "$tmp/log" 2>&1 || rc=$?
    if (( rc != expected )); then cat "$tmp/log" >&2; exit 1; fi
    if (( rc != 0 )) && grep -q 'ALL CHECKS PASSED' "$tmp/log"; then exit 1; fi
}
check_shard 0
grep -q 'compile rk-dst tests passed' "$tmp/summary"
grep -q 'run rk-dst tests (forge test --fast) passed' "$tmp/summary"
grep -q 'run rk-dst doctests passed' "$tmp/summary"
grep -q -- 'forge test --fast --locked -p rk-dst --no-run' "$tmp/calls"
grep -q -- 'forge test --fast --locked -p rk-dst -j 2' "$tmp/calls"
grep -q -- 'forge test --doc --locked -p rk-dst' "$tmp/calls"
check_shard 0 RUST_TEST_THREADS=1
grep -q -- 'forge test --fast --locked -p rk-dst -j 1' "$tmp/calls"
mkdir -p "$tmp/cargo-home"
printf '[build]\nrustc-wrapper = "sccache"\n' > "$tmp/cargo-home/config.toml"
(unset CARGO_INCREMENTAL; check_shard 0 CARGO_HOME="$tmp/cargo-home" EXPECT_NO_CARGO_INCREMENTAL=1)
check_shard 15 BUILD_RC=15
[[ $(wc -l < "$tmp/calls") == 1 ]]
grep -q 'compile rk-dst tests failed (exit 15)' "$tmp/summary"
check_shard 101 RUN_RC=101
grep -q 'failed (exit 101)' "$tmp/summary"
check_shard 1 CI_TIER1_MAX_SECS=0
grep -q 'ERROR: .*checks passed but took' "$tmp/log"
check_shard 0 CI_TIER1_MAX_SECS=0 CI_ENFORCE_BUDGET=0
grep -q 'WARNING: .*checks passed but took' "$tmp/log"

# test-rest must exclude isolated packages from BOTH --bins and test execution,
# and record step timings in GITHUB_STEP_SUMMARY.
touch "$bins/rustkube-anchor" "$bins/rustkube-launch"
check_shard 0 CI_TIER1_PART=test-rest
for bin in rustkube-anchor rustkube-launch; do
    [[ ! -e "$bins/$bin" ]] || { echo "expected stale $bin to be pruned" >&2; exit 1; }
done
grep -q -- 'forge build --locked --workspace .*--exclude rustkube-server-single .*--bins' "$tmp/calls"
grep -q -- 'forge build --locked --workspace .*--exclude rk-dst .*--bins' "$tmp/calls"
grep -q -- 'forge test --fast --locked --workspace .*--exclude rustkube-server-single' "$tmp/calls"
! grep -q -- 'forge test --doc --locked .* -p rk-dst' "$tmp/calls"
grep -q 'workspace binaries (.*--bins) passed' "$tmp/summary"
grep -q 'workspace tests (forge test --fast) passed' "$tmp/summary"
grep -q 'workspace doctests (.*crates) passed' "$tmp/summary"

# lint part uses Forge by default for xtask ci-fast, clippy, and parallel harness-check.
check_shard 0 CI_TIER1_PART=lint
grep -q -- 'forge run --locked --package xtask -- ci-fast --ledger conformance/ledger.toml' "$tmp/calls"
grep -q -- 'forge clippy --locked --workspace ' "$tmp/calls"
grep -q -- 'forge clippy --locked -p rustkube-server-single --features console ' "$tmp/calls"
grep -q -- 'forge run --locked --package xtask -- harness-check --part lint' "$tmp/calls"

# 4-way sharded test runs:
# - Shard 0 runs rustkube-server-single (:include via --filter) without doctesting it
# - Shard 1 runs rustkube-server-single (:exclude via -- --skip) and doctests it once
# - Only the shard containing rustkube-rt pre-builds `-p rustkube-anchor -p rustkube-rt --bins`
# - No sharded run compiles `--workspace --bins`
rt_bin_builds=0
server_doctests=0
for s in 0 1 2 3; do
    check_shard 0 CI_TIER1_PART=test CI_TIER1_SHARD="$s" CI_TIER1_SHARDS=4
    ! grep -q -- 'build --locked --workspace .*--bins' "$tmp/calls"
    if grep -q -- 'forge build --locked -p rustkube-anchor -p rustkube-rt --bins' "$tmp/calls"; then
        rt_bin_builds=$((rt_bin_builds + 1))
    fi
    if grep -q -- 'forge test --doc --locked .*-p rustkube-server-single' "$tmp/calls"; then
        server_doctests=$((server_doctests + 1))
    fi
    if (( s == 0 )); then
        grep -q -- 'forge test --fast --locked -p rustkube-server-single --filter csi_bridge:: --filter ha_server:: --filter terminating_readiness:: --filter rest_controllers::' "$tmp/calls"
        ! grep -q -- 'forge test --doc --locked .*-p rustkube-server-single' "$tmp/calls"
    elif (( s == 1 )); then
        grep -q -- 'forge test --fast --locked -p rustkube-server-single -- --skip csi_bridge:: --skip ha_server:: --skip terminating_readiness:: --skip rest_controllers::' "$tmp/calls"
        grep -q -- 'forge test --doc --locked .*-p rustkube-server-single' "$tmp/calls"
    fi
done
[[ "$rt_bin_builds" -eq 1 ]] || { echo "expected exactly 1 shard to build runtime fixture bins, got $rt_bin_builds" >&2; exit 1; }
[[ "$server_doctests" -eq 1 ]] || { echo "expected exactly 1 shard to doctest rustkube-server-single, got $server_doctests" >&2; exit 1; }

# A new checkout makes every input look newer than the cache. Restore only
# identical files, including fixtures with spaces, and leave symlinks alone.
git init -q "$tmp/inputs-checkout"
cd "$tmp/inputs-checkout"
mkdir crates
printf 'old\n' > crates/lib.rs
cp crates/lib.rs "crates/embedded fixture"
cp crates/lib.rs crates/mode
ln -s ../outside crates/link
touch -d @1000000000 crates/lib.rs "crates/embedded fixture" crates/mode outside
git add crates
python3 -IB "$here/ci-cargo-inputs.py" "$tmp/inputs"
printf 'new\n' > crates/lib.rs
chmod +x crates/mode
printf 'old\n' > crates/added.rs
git add crates
touch -d @1100000000 crates/lib.rs "crates/embedded fixture" crates/mode crates/added.rs outside
python3 -IB "$here/ci-cargo-inputs.py" "$tmp/inputs"
[[ $(stat -c %Y "crates/embedded fixture") == 1000000000 ]]
for file in crates/lib.rs crates/mode crates/added.rs outside; do
    [[ $(stat -c %Y "$file") == 1100000000 ]]
done
git diff --exit-code
