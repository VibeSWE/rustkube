#!/usr/bin/env bash
# RustKube Tier-1 PR gate. CI sets the per-shard budget with CI_TIER1_MAX_SECS.
#
# Runs:
#   1. Optional rustfmt check (`CI_CHECK_FMT=1`)
#   2. Single-process xtask Tier-1 guardrails (`cargo --locked xtask ci-fast`:
#      doc-lint, dep-lint, perf-lint, apigen --check, ledger-check,
#      regen-surface --check, migration-ledger)
#   3. Optional conformance report ratchet gate (`CI_CONFORMANCE_REPORT=<path>`)
#   4. Strict workspace clippy (`cargo clippy --locked --workspace --exclude <quarantined/spikes> --all-targets -- -D warnings`)
#   5. Workspace unit, property, guardrail, and scoped doc tests (Forge for build/test,
#      scoped `forge test --doc`; see https://github.com/0xtlt/forge)
#   6. Python & shell harness checks (baseline-harness unittest, record-golden/verify-crate syntax)
#   7. Binary size budget check (<= 48 MiB full server, <= 25 MiB agent; user decision 2026-12-08)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/.." && pwd))
cd "$repo_root"

# CI_TIER1_PART splits the gate across runners (ci.yml matrix).
#   lint     fmt, xtask, conformance ratchet, clippy, lightweight tools, size budget
#   test     workspace binaries + unit/integration/doc tests
#   test-rest and test-<package> split that work across hosted runners
#   harness  slower offline Python and shell suites, starting with sonobuoy
#   all      every check in the historical order (default for local runs)
tier1_part=${CI_TIER1_PART:-all}
isolated_test_pkgs=(rk-apiserver rk-dst rustkube-server-single)
case "$tier1_part" in
    all|lint|test|harness|test-rest) ;;
    test-*)
        if [[ " ${isolated_test_pkgs[*]} " != *" ${tier1_part#test-} "* ]]; then
            echo "ERROR: unknown test shard '$tier1_part'" >&2
            exit 2
        fi ;;
    *) echo "ERROR: unknown CI_TIER1_PART '$tier1_part'" >&2; exit 2 ;;
esac
want() { [[ "$tier1_part" == all || "$tier1_part" == "$1" ]]; }
max_secs=${CI_TIER1_MAX_SECS:-90}
if ! [[ "$max_secs" =~ ^[0-9]+$ ]]; then
    echo "ERROR: CI_TIER1_MAX_SECS must be a non-negative integer (got '$max_secs')" >&2
    exit 1
fi
gate_start=$(date +%s)
echo "==> [tier1] part=$tier1_part dev_tool=cargo"

configure_fast_linker() {
    # Use clang + mold (or lld) for fast dev/test linking on Linux x86_64,
    # including under root / non-default $HOME where ~/.cargo/config.toml is absent.
    if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
        return 0
    fi
    if [[ -n "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" ]]; then
        return 0
    fi
    if [[ "${RUSTFLAGS:-}" == *"-fuse-ld="* || "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" == *"-fuse-ld="* ]]; then
        return 0
    fi
    local cargo_cfg="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ -z "${RUSTFLAGS:-}" && -r "$cargo_cfg" ]] \
        && grep -Eq '^[^#]*linker[[:space:]]*=' "$cargo_cfg" 2>/dev/null \
        && grep -Eq '^[^#]*-fuse-ld=' "$cargo_cfg" 2>/dev/null; then
        return 0
    fi
    if ! command -v clang >/dev/null 2>&1; then
        return 0
    fi
    local ld_name=""
    if command -v mold >/dev/null 2>&1; then
        ld_name="mold"
    elif command -v ld.lld >/dev/null 2>&1 || command -v lld >/dev/null 2>&1; then
        ld_name="lld"
    else
        return 0
    fi
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=clang
    export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-fuse-ld=${ld_name}"
}

cargo_incremental_env=()
configure_incremental_inner_loop() {
    # Ephemeral single-VM inner loops benefit more from Cargo incremental
    # compilation than a local-only sccache wrapper (which disables incremental).
    # Scope CARGO_INCREMENTAL=1 to plain Cargo steps so Forge keeps cold-target
    # store lookups and v0.2.2 incremental session packs active.
    local cargo_cfg="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ "${RUSTC_WRAPPER:-}" == *sccache* || "${CARGO_BUILD_RUSTC_WRAPPER:-}" == *sccache* ]] \
        || { [[ -r "$cargo_cfg" ]] && grep -Eq '^[^#]*rustc-wrapper[[:space:]]*=.*sccache' "$cargo_cfg" 2>/dev/null; }; then
        export RUSTC_WRAPPER=""
        export CARGO_BUILD_RUSTC_WRAPPER=""
        if [[ -z "${CARGO_INCREMENTAL+x}" ]]; then
            cargo_incremental_env=(CARGO_INCREMENTAL=1)
        fi
    fi
}

configure_fast_linker
configure_incremental_inner_loop

# Plain cargo (xtask, ratchet, clippy) and Forge must not share target/ (Forge
# docs, issue #1202): each would invalidate the other's units. The CI matrix
# runs lint and test on separate runners, so only a combined local run needs a
# sibling target dir; the split parts keep the cache-friendly normal one.
cargo_target_dir="${CARGO_TARGET_DIR:-target}"
if [[ "$tier1_part" == "all" ]]; then
    cargo_target_dir="${cargo_target_dir}-cargo"
fi

require_forge() {
    if ! command -v forge >/dev/null 2>&1; then
        echo "ERROR: forge not found: run scripts/install-forge.sh and add ~/.forge/bin to PATH" >&2
        exit 1
    fi
}

run_step() {
    local label=$1
    shift
    local step_start step_end elapsed rc=0 result=passed
    step_start=$(date +%s)
    echo "==> [tier1] $label"
    "$@" || rc=$?
    step_end=$(date +%s)
    elapsed=$((step_end - step_start))
    if (( rc != 0 )); then result="failed (exit $rc)"; fi
    echo "    [tier1] $label $result (${elapsed}s)"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" && ( "$tier1_part" == test || "$tier1_part" == test-* ) ]]; then
        echo "- $label $result in ${elapsed}s" >> "$GITHUB_STEP_SUMMARY"
    fi
    return "$rc"
}

if want lint && [[ "${CI_CHECK_FMT:-0}" == "1" ]]; then
    run_step "rustfmt check" cargo fmt --all -- --check
fi

if want lint; then
ci_fast_args=(--locked xtask ci-fast --ledger conformance/ledger.toml)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    ci_fast_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "xtask ci-fast (doc-lint + dep-lint + perf-lint + apigen --check + ledger-check + regen-surface --check + migration-ledger)" env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo "${ci_fast_args[@]}"

if [[ -n "${CI_CONFORMANCE_REPORT:-}" ]]; then
    ratchet_args=(--locked xtask conformance-ratchet verify --ledger conformance/ledger.toml --report "$CI_CONFORMANCE_REPORT")
    if [[ "${CI_CONFORMANCE_SCOPED:-0}" == "1" ]]; then
        ratchet_args+=(--scoped)
    fi
    run_step "conformance ratchet report verification" env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo "${ratchet_args[@]}"
fi
fi

workspace_exclude_pkgs=(
    rk-etcd-shim
    rk-raft-spike
    rk-apigen-spike
    rk-runtime-spike
    rk-wal-spike
    rk-proxy-spike
)
workspace_excludes=()
for pkg in "${workspace_exclude_pkgs[@]}"; do
    workspace_excludes+=(--exclude "$pkg")
done

# Optional package shards for the test part (CI matrix): the shard's packages
# replace --workspace for test/doctest selection. The workspace bins build
# stays whole: integration tests spawn binaries from other packages
# (rustkube-rt -> rustkube-launch / rustkube-anchor).
shard_pkgs=()
shard_pkg_flags=()
if [[ -n "${CI_TIER1_SHARD:-}" ]]; then
    shard_count=${CI_TIER1_SHARDS:-1}
    if ! [[ "$shard_count" =~ ^[1-9][0-9]*$ && "$CI_TIER1_SHARD" =~ ^[0-9]+$ ]] \
        || (( CI_TIER1_SHARD >= shard_count )); then
        echo "ERROR: CI_TIER1_SHARD=$CI_TIER1_SHARD must be in 0..$((shard_count - 1)) (CI_TIER1_SHARDS=$shard_count)" >&2
        exit 2
    fi
    metadata=$(mktemp)
    cargo metadata --locked --format-version 1 --no-deps > "$metadata"
    read -r -a shard_pkgs < <(python3 scripts/tier1-shard.py --metadata "$metadata" \
        --shard "$CI_TIER1_SHARD" --shards "$shard_count" --exclude "${workspace_exclude_pkgs[@]}")
    rm -f "$metadata"
    (( ${#shard_pkgs[@]} > 0 )) || { echo "ERROR: shard $CI_TIER1_SHARD/$shard_count is empty" >&2; exit 2; }
    for pkg in "${shard_pkgs[@]}"; do
        shard_pkg_flags+=(-p "$pkg")
    done
    echo "==> [tier1] test shard $((CI_TIER1_SHARD + 1))/$shard_count: ${#shard_pkgs[@]} packages"
fi

discover_doctest_pkg_flags() {
    # Dynamically find non-excluded workspace library crates containing doc-test
    # code fences (`/// ``` ` or `//! ``` `) so `cargo test --doc` skips empty
    # crates (and generated `rk-api-*` crates with no doctests) while picking up
    # any newly added doctest automatically.
    doctest_pkg_flags=()
    local manifest crate_dir pkg excluded skip
    for manifest in crates/*/Cargo.toml; do
        [[ -f "$manifest" ]] || continue
        crate_dir=$(dirname "$manifest")
        pkg=$(awk '
            /^[[:space:]]*\[/ { in_pkg = ($0 ~ /^[[:space:]]*\[package\][[:space:]]*(#.*)?$/); next }
            in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
                val = $0
                sub(/^[[:space:]]*name[[:space:]]*=[[:space:]]*/, "", val)
                sub(/[[:space:]]*(#.*)?$/, "", val)
                gsub(/^["'\'']|["'\'']$/, "", val)
                print val
                exit
            }
        ' "$manifest")
        [[ -n "$pkg" ]] || continue
        skip=0
        for excluded in "${workspace_exclude_pkgs[@]}"; do
            if [[ "$pkg" == "$excluded" ]]; then
                skip=1
                break
            fi
        done
        (( skip == 0 )) || continue
        # `cargo test --doc -p <pkg>` errors if the package has no library target.
        if [[ ! -f "$crate_dir/src/lib.rs" ]] && ! grep -Eq '^[[:space:]]*\[lib\]([[:space:]]*(#.*)?)?$' "$manifest"; then
            continue
        fi
        if [[ -d "$crate_dir/src" ]] && grep -Erq --include='*.rs' '^[[:space:]]*//[/!].*```' "$crate_dir/src"; then
            doctest_pkg_flags+=(-p "$pkg")
        fi
    done
}


if want lint; then
    run_step "clippy (--locked --workspace --all-targets -D warnings)" env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo clippy --locked --workspace "${workspace_excludes[@]}" --all-targets -- -D warnings
    run_step "clippy (--locked -p rustkube-server-single --features console --all-targets -D warnings)" env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo clippy --locked -p rustkube-server-single --features console --all-targets -- -D warnings
fi
if [[ "$tier1_part" == test-* && "$tier1_part" != test-rest ]]; then
    # Time the build separately. Both phases still count towards the same
    # budget. Forge builds and runs the package's tests bounded by RUST_TEST_THREADS.
    pkg=${tier1_part#test-}
    require_forge
    run_step "compile $pkg tests" forge test --fast --locked -p "$pkg" --no-run
    run_step "run $pkg tests (forge test --fast)" forge test --fast --locked -p "$pkg" -j "${RUST_TEST_THREADS:-2}"
    run_step "run $pkg doctests" forge test --doc --locked -p "$pkg"
elif want test || [[ "$tier1_part" == test-rest ]]; then
if [[ "$tier1_part" == test-rest ]]; then
    # Exclude isolated packages from both --bins and tests: no test-rest suite
    # invokes isolated binaries (rustkube-server-single, rk-linearizability).
    workspace_exclude_pkgs+=("${isolated_test_pkgs[@]}")
    for pkg in "${isolated_test_pkgs[@]}"; do
        workspace_excludes+=(--exclude "$pkg")
    done
fi
# Prune stale snapshot binaries and rebuild workspace bins (e.g. rustkube-anchor, rustkube-launch)
# before running integration tests so warm snapshots never leak pre-rename binaries.
rm -f target/debug/rustkube-anchor target/debug/rustkube-launch
require_forge
run_step "workspace binaries (--locked --workspace --bins)" forge build --locked --workspace "${workspace_excludes[@]}" --bins
if (( ${#shard_pkg_flags[@]} > 0 )); then
    test_selection=("${shard_pkg_flags[@]}")
else
    test_selection=(--workspace "${workspace_excludes[@]}")
fi
run_step "workspace tests (forge test --fast)" forge test --fast --locked "${test_selection[@]}"
discover_doctest_pkg_flags
if (( ${#shard_pkgs[@]} > 0 )); then
    # Keep only the doctest packages of this shard (pairs of -p <pkg>).
    sharded_doctest_flags=()
    for ((i = 0; i < ${#doctest_pkg_flags[@]}; i += 2)); do
        pkg=${doctest_pkg_flags[i + 1]}
        if [[ " ${shard_pkgs[*]} " == *" $pkg "* ]]; then
            sharded_doctest_flags+=("${doctest_pkg_flags[i]}" "$pkg")
        fi
    done
    doctest_pkg_flags=("${sharded_doctest_flags[@]}")
fi
if (( ${#doctest_pkg_flags[@]} > 0 )); then
    run_step "workspace doctests ($(( ${#doctest_pkg_flags[@]} / 2 )) crates)" forge test --doc --locked "${doctest_pkg_flags[@]}"
else
    echo "==> [tier1] workspace doctests (no library crates with doc fences; skipped)"
fi
fi # want test

if want lint || want harness; then
py_cache_dir=$(mktemp -d)
trap 'rm -rf "$py_cache_dir"' EXIT
fi
if want lint; then
run_step "baseline-harness unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/baseline-harness/test_measure.py
run_step "quickstart-gate unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/quickstart-gate/test_unit.py
run_step "e2e-extended unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/e2e-extended/test_unit.py
run_step "e2e-extended run-upstream-kind.sh syntax check" bash -n tools/e2e-extended/run-upstream-kind.sh
run_step "e2e-node unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/e2e-node/test_unit.py
run_step "F-300 device-plugin fixture offline tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/f300-device-plugin-e2e/test_unit.py
run_step "mutants ratchet unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/mutants/test_unit.py
run_step "build-rk helper unit tests (fake cargo)" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/lib/test_build_rk.py
run_step "build-rk.sh syntax check" bash -n tools/lib/build-rk.sh
run_step "record-golden.py syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile scripts/record-golden.py
run_step "record-golden.sh syntax check" bash -n scripts/record-golden.sh
run_step "kubectl-discovery syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-discovery/test_discovery.py
run_step "kubectl-discovery run.sh syntax check" bash -n tools/kubectl-discovery/run.sh
run_step "kubectl-crud syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-crud/test_crud.py
run_step "kubectl-crud run.sh syntax check" bash -n tools/kubectl-crud/run.sh
run_step "kubectl-patch-edit syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-patch-edit/test_patch_edit.py
run_step "kubectl-patch-edit run.sh syntax check" bash -n tools/kubectl-patch-edit/run.sh
run_step "kubectl-watch syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-watch/test_watch.py
run_step "kubectl-watch run.sh syntax check" bash -n tools/kubectl-watch/run.sh
run_step "kubectl-apply-client syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-apply-client/test_apply_client.py
run_step "kubectl-apply-client run.sh syntax check" bash -n tools/kubectl-apply-client/run.sh
run_step "kubectl-apply-ssa syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-apply-ssa/test_apply_ssa.py
run_step "kubectl-apply-ssa run.sh syntax check" bash -n tools/kubectl-apply-ssa/run.sh
run_step "kubectl-auth syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-auth/test_auth.py
run_step "kubectl-auth run.sh syntax check" bash -n tools/kubectl-auth/run.sh
run_step "kubectl-table-and-negotiation syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-table-and-negotiation/test_table_negotiation.py
run_step "kubectl-table-and-negotiation run.sh syntax check" bash -n tools/kubectl-table-and-negotiation/run.sh
run_step "kubectl-logs syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-logs/test_logs.py
run_step "kubectl-logs run.sh syntax check" bash -n tools/kubectl-logs/run.sh
run_step "kubectl-krew-plugins syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-krew-plugins/test_krew_plugins.py
run_step "kubectl-krew-plugins run.sh syntax check" bash -n tools/kubectl-krew-plugins/run.sh
run_step "kubectl-krew-plugins pins.json check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -c 'import json; json.load(open("tools/kubectl-krew-plugins/pins.json"))'
run_step "kubectl-krew-plugins self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/kubectl-krew-plugins/test_krew_plugins.py --self-test
run_step "kubectl-krew-plugins self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/kubectl-krew-plugins/test_krew_plugins.py --self-test
run_step "kubectl-port-forward-proxy syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-port-forward-proxy/test_port_forward_proxy.py
run_step "kubectl-port-forward-proxy run.sh syntax check" bash -n tools/kubectl-port-forward-proxy/run.sh
run_step "kubectl-rollout-scale-events syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-rollout-scale-events/test_rollout_scale_events.py
run_step "kubectl-rollout-scale-events run.sh syntax check" bash -n tools/kubectl-rollout-scale-events/run.sh
run_step "kubectl-exec-attach-cp syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-exec-attach-cp/test_exec_attach_cp.py
run_step "kubectl-exec-attach-cp run.sh syntax check" bash -n tools/kubectl-exec-attach-cp/run.sh
run_step "kubectl-core-green unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-core-green/test_core_green.py
run_step "kubectl-core-green unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-core-green/test_core_green.py
run_step "kubectl-core-green run_core_green.py syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-core-green/run_core_green.py
run_step "kubectl-core-green run.sh syntax check" bash -n tools/kubectl-core-green/run.sh
run_step "kubectl-crd syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-crd/test_crd.py
run_step "kubectl-crd run.sh syntax check" bash -n tools/kubectl-crd/run.sh
run_step "kubectl-top syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-top/test_top.py

run_step "kubectl-drain-cordon syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-drain-cordon/test_kubectl_drain_cordon.py tools/kubectl-drain-cordon/test_unit.py
run_step "kubectl-drain-cordon unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-drain-cordon/test_unit.py
run_step "kubectl-drain-cordon unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-drain-cordon/test_unit.py
run_step "kubectl-top run.sh syntax check" bash -n tools/kubectl-top/run.sh
run_step "kubectl-top release stage syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-top/test_release_server.py tools/kubectl-top/test_release_unit.py
run_step "kubectl-top release unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-top/test_release_unit.py
run_step "kubectl-top release unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-top/test_release_unit.py
run_step "kubectl-top release unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-top/test_release_unit.py
run_step "kubectl-debug syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubectl-debug/test_kubectl_debug.py tools/kubectl-debug/test_unit.py
run_step "kubectl-debug run.sh syntax check" bash -n tools/kubectl-debug/run.sh
run_step "kubectl-debug unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-debug/test_unit.py
run_step "kubectl-debug unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubectl-debug/test_unit.py
run_step "served-surface unit tests (fixture + comparison)" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/served-surface/test_unit.py
run_step "served-surface syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/served-surface/test_served_surface.py tools/served-surface/record_upstream.py
run_step "served-surface run.sh syntax check" bash -n tools/served-surface/run.sh
run_step "controllers-workloads self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/controllers-workloads/test_controllers_workloads.py --self-test
run_step "controllers-workloads self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/controllers-workloads/test_controllers_workloads.py --self-test
run_step "controllers-workloads run.sh syntax check" bash -n tools/controllers-workloads/run.sh
run_step "metrics-server-apiservice run.sh syntax check" bash -n tools/metrics-server-apiservice/run.sh
run_step "metrics-server-apiservice syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/metrics-server-apiservice/test_metrics_server_apiservice.py tools/metrics-server-apiservice/test_unit.py tools/metrics-server-apiservice/mutation_check.py
run_step "metrics-server-apiservice unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -v -s tools/metrics-server-apiservice -p test_unit.py
run_step "metrics-server-apiservice unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -v -s tools/metrics-server-apiservice -p test_unit.py
run_step "metrics-server-apiservice mutation check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/metrics-server-apiservice/mutation_check.py
run_step "admission-psa-quota self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" tools/admission-psa-quota/run.sh --self-test
run_step "admission-psa-quota self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" tools/admission-psa-quota/run.sh --self-test
run_step "admission-psa-quota run.sh syntax check" bash -n tools/admission-psa-quota/run.sh
run_step "dra-device-taints self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" tools/dra-device-taints/run.sh --self-test
run_step "dra-device-taints self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" tools/dra-device-taints/run.sh --self-test
run_step "dra-device-taints run.sh syntax check" bash -n tools/dra-device-taints/run.sh
run_step "first-pod-single-node run.sh syntax check" bash -n tools/first-pod-single-node/run.sh
run_step "first-pod-single-node oci_registry.py syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/first-pod-single-node/oci_registry.py
run_step "single-node-crash-recovery run.sh syntax check" bash -n tools/single-node-crash-recovery/run.sh
run_step "single-node-crash-recovery syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/single-node-crash-recovery/harness.py tools/single-node-crash-recovery/node_agent.py tools/single-node-crash-recovery/test_harness.py
run_step "single-node-crash-recovery unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/single-node-crash-recovery/test_harness.py
run_step "coredns-stock run.sh syntax check" bash -n tools/coredns-stock/run.sh
run_step "coredns-stock syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/coredns-stock/test_coredns_stock.py tools/coredns-stock/test_unit.py
run_step "coredns-stock unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/coredns-stock/test_unit.py
run_step "coredns-stock unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/coredns-stock/test_unit.py
run_step "helm-chart-installs run.sh syntax check" bash -n tools/helm-chart-installs/run.sh
run_step "helm-chart-installs syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/helm-chart-installs/test_helm_chart_installs.py tools/helm-chart-installs/test_unit.py
run_step "helm-chart-installs unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/helm-chart-installs/test_unit.py
run_step "helm-chart-installs unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/helm-chart-installs/test_unit.py
run_step "kube-state-metrics run.sh syntax check" bash -n tools/kube-state-metrics/run.sh
run_step "kube-state-metrics syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kube-state-metrics/test_kube_state_metrics.py tools/kube-state-metrics/test_unit.py
run_step "kube-state-metrics unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/kube-state-metrics -p 'test_unit.py' -v
run_step "kube-state-metrics unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/kube-state-metrics -p 'test_unit.py' -v
run_step "apiserver-aggregation run.sh syntax check" bash -n tools/apiserver-aggregation/run.sh
run_step "apiserver-aggregation syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/apiserver-aggregation/test_apiserver_aggregation.py
run_step "apiserver-aggregation self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-aggregation/test_apiserver_aggregation.py --self-test
run_step "apiserver-aggregation self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-aggregation/test_apiserver_aggregation.py --self-test
run_step "apiserver-aggregation self-test (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-aggregation/test_apiserver_aggregation.py --self-test
fi # want lint

if want harness; then
run_step "operator docs and links" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/dashboard/test_render_docs.py
run_step "dashboard collector and bench publisher tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest tools/dashboard/test_collect.py tools/dashboard/test_fetch_bench_report.py
run_step "snapshot recovery syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/quickstart-gate/recovery.py
run_step "isolated CI phase and budget tests" bash scripts/test-ci-tier1.sh
run_step "load-test unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/load-test -p test_load_test.py
run_step "forge-pgo syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/forge-pgo/forge_pgo.py tools/forge-pgo/test_unit.py
run_step "forge-pgo unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/forge-pgo -p test_unit.py
run_step "bench-cargo-vs-forge syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/bench-cargo-vs-forge/bench.py tools/bench-cargo-vs-forge/report.py tools/bench-cargo-vs-forge/test_unit.py
run_step "bench-cargo-vs-forge unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/bench-cargo-vs-forge -p test_unit.py
run_step "Colab job routing and result tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/colab-offload -p test_unit.py
run_step "ClusterLoader2 unit tests" python3 -IB tools/clusterloader2/test_unit.py
for script in tools/clusterloader2/*.sh; do
    run_step "$script syntax check" bash -n "$script"
done
run_step "sonobuoy-quick run.sh syntax check" bash -n tools/sonobuoy-quick/run.sh
run_step "conformance candidate build syntax" bash -n tools/certify/build.sh
run_step "conformance release snapshot syntax" bash -n tools/certify/freeze.sh
run_step "serial conformance runner syntax" bash -n tools/certify/certify-2n.sh
run_step "serial conformance evidence and release gates" python3 -IB tools/certify/test_unit.py
run_step "serial conformance evidence under -OO" python3 -IBOO tools/certify/test_unit.py
run_step "sonobuoy-quick syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/sonobuoy-quick/test_sonobuoy_quick.py tools/sonobuoy-quick/test_unit.py
run_step "seaweedfs-csi run.sh syntax check" bash -n tools/seaweedfs-csi/run.sh
run_step "seaweedfs-csi syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/seaweedfs-csi/test_seaweedfs_csi.py tools/seaweedfs-csi/test_unit.py
# Sonobuoy and SeaweedFS spend most of their time waiting for private
# subprocesses. Overlap their four independent suites with the shorter
# checks. Keep logs in launch order and collect every exit code.
harness_pids=()
start_suite() {
    local label=$1 mode=$2 dir=$3
    local index=${#harness_pids[@]}
    run_step "$label (PYTHONOPTIMIZE=$mode)" env PYTHONOPTIMIZE="$mode" \
        PYTHONPYCACHEPREFIX="$py_cache_dir/cache-$index" \
        python3 -m unittest discover -v -s "$dir" -p test_unit.py \
        > "$py_cache_dir/suite-$index.log" 2>&1 &
    harness_pids+=("$!")
}
finish_suites() {
    local i rc=0
    for i in "${!harness_pids[@]}"; do
        wait "${harness_pids[$i]}" || rc=$?
        cat "$py_cache_dir/suite-$i.log"
    done
    harness_pids=()
    return "$rc"
}
# Also reap workers if a foreground check exits early.
trap 'finish_suites || true; rm -rf "$py_cache_dir"' EXIT
start_suite "sonobuoy-quick unit tests" 0 tools/sonobuoy-quick
start_suite "sonobuoy-quick unit tests" 1 tools/sonobuoy-quick
start_suite "seaweedfs-csi unit + mutation tests" 0 tools/seaweedfs-csi
start_suite "seaweedfs-csi unit + mutation tests" 2 tools/seaweedfs-csi
run_step "ha-chaos run.sh syntax check" bash -n tools/ha-chaos/run.sh
run_step "ha-chaos syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/ha-chaos/test_ha_chaos.py tools/ha-chaos/test_unit.py
run_step "ha-chaos unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/ha-chaos/test_unit.py
run_step "ha-chaos unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/ha-chaos/test_unit.py
run_step "server-ha run.sh syntax check" bash -n tools/server-ha/run.sh
run_step "server-ha syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/server-ha/test_server_ha.py
run_step "server-ha self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/server-ha/test_server_ha.py --self-test
run_step "server-ha self-test (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/server-ha/test_server_ha.py --self-test
run_step "csi-local run.sh syntax check" bash -n tools/csi-local/run.sh
run_step "csi-local syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/csi-local/test_csi_local.py tools/csi-local/test_unit.py
run_step "csi-local unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/csi-local/test_unit.py
run_step "csi-local unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/csi-local/test_unit.py
run_step "csi-local unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/csi-local/test_unit.py
run_step "kubelet-advanced run.sh syntax check" bash -n tools/kubelet-advanced/run.sh
run_step "kubelet-advanced syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/kubelet-advanced/test_kubelet_advanced.py tools/kubelet-advanced/test_unit.py
run_step "kubelet-advanced unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubelet-advanced/test_unit.py
run_step "kubelet-advanced unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/kubelet-advanced/test_unit.py
run_step "import-snapshot self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" tools/import-snapshot/run.sh --self-test
run_step "upgrade-rollback-format run.sh syntax check" bash -n tools/upgrade-rollback-format/run.sh
run_step "upgrade-rollback-format syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/upgrade-rollback-format/test_upgrade_rollback.py tools/upgrade-rollback-format/format_inspect.py tools/upgrade-rollback-format/test_unit.py
run_step "upgrade-rollback-format unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py
run_step "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py
run_step "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py

# rk-apf release gate (`tools/apf`): syntax + offline self-test (normal and PYTHONOPTIMIZE=1).
run_step "apf gate syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/apf/test_apf.py
run_step "apf gate run.sh syntax check" bash -n tools/apf/run.sh
run_step "apf gate self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apf/test_apf.py --self-test
run_step "apf gate self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apf/test_apf.py --self-test
run_step "k3s-corpus-roundtrip run.sh syntax check" bash -n tools/k3s-corpus-roundtrip/run.sh
run_step "k3s-crd-corpus-offline run.sh syntax check" bash -n tools/k3s-crd-corpus-offline/run.sh
run_step "etcd-robustness-k8s run.sh syntax check" bash -n tools/etcd-robustness-k8s/run.sh
run_step "controller-runtime-operator run.sh syntax check" bash -n tools/controller-runtime-operator/run.sh
run_step "etcd-robustness-k8s JSON manifest check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -c 'import json; json.load(open("tools/etcd-robustness-k8s/versions.json")); json.load(open("tools/etcd-robustness-k8s/failpoints_manifest.json"))'
run_step "apiserver-node-proxy run.sh syntax check" bash -n tools/apiserver-node-proxy/run.sh
run_step "apiserver-node-proxy self-test" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test
run_step "apiserver-node-proxy self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test
run_step "apiserver-node-proxy self-test (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test
run_step "verify-crate.sh syntax check" bash -n scripts/verify-crate.sh
run_step "development and release tool routing" bash scripts/test-dev.sh
run_step "development toolchain setup" bash scripts/test-dev-setup.sh
run_step "release-artifact-qualify run.sh syntax check" bash -n tools/release-artifact-qualify/run.sh
run_step "release-artifact-qualify syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile tools/release-artifact-qualify/qualify_artifact.py tools/release-artifact-qualify/test_unit.py tools/release-artifact-qualify/fake_server_single.py tools/release-artifact-qualify/mutation_check.py
run_step "release-artifact-qualify unit tests" env RK_QUALIFY_SKIP_MUTATION=1 PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest discover -s tools/release-artifact-qualify -p test_unit.py -v

finish_suites
fi # want harness

if want lint; then
# Binary size budget check (ADR-016 / ADR-020): active once Phase 1+ release
# binaries are built or CI_CHECK_BINARY_SIZE=1 is passed.
if [[ "${CI_CHECK_BINARY_SIZE:-0}" == "1" || -f target/release/rustkube-server-single || -f target/release/rustkube ]]; then
    checked_any=0
    full_bin="${RUSTKUBE_FULL_BIN:-target/release/rustkube-server-single}"
    full_limit=$((48 * 1024 * 1024))
    if [[ -f "$full_bin" ]]; then
        checked_any=1
        actual_size=$(wc -c < "$full_bin")
        echo "==> [tier1] binary size budget: $full_bin = ${actual_size} bytes (limit ${full_limit})"
        if (( actual_size > full_limit )); then
            echo "ERROR: $full_bin exceeds 48 MiB Tier-1 size budget (${actual_size} > ${full_limit})" >&2
            exit 1
        fi
    fi

    agent_bin="${RUSTKUBE_AGENT_BIN:-target/release/rustkube}"
    agent_limit=$((25 * 1024 * 1024))
    if [[ -f "$agent_bin" ]]; then
        checked_any=1
        actual_size=$(wc -c < "$agent_bin")
        echo "==> [tier1] binary size budget: $agent_bin = ${actual_size} bytes (limit ${agent_limit})"
        if (( actual_size > agent_limit )); then
            echo "ERROR: $agent_bin exceeds 25 MiB Tier-1 agent size budget (${actual_size} > ${agent_limit})" >&2
            exit 1
        fi
    fi

    if [[ "${CI_CHECK_BINARY_SIZE:-0}" == "1" && "$checked_any" == "0" ]]; then
        echo "ERROR: CI_CHECK_BINARY_SIZE=1 was requested, but neither $full_bin nor $agent_bin exists" >&2
        exit 1
    fi
fi

fi # want lint

gate_end=$(date +%s)
total_elapsed=$((gate_end - gate_start))
if (( total_elapsed >= max_secs )); then
    message="Tier-1 $tier1_part checks passed but took ${total_elapsed}s (budget <${max_secs}s) dev_tool=cargo"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        echo "- $message" >> "$GITHUB_STEP_SUMMARY"
    fi
    if [[ "${CI_ENFORCE_BUDGET:-0}" == "1" ]]; then
        echo "ERROR: $message" >&2
        exit 1
    fi
    echo "WARNING: $message" >&2
else
    echo "==> [tier1] ALL CHECKS PASSED in ${total_elapsed}s (budget: <${max_secs}s) dev_tool=cargo"
fi
