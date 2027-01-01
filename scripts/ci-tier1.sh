#!/usr/bin/env bash
# RustKube Tier-1 PR gate. CI sets the per-shard budget with CI_TIER1_MAX_SECS.
#
# Runs Forge exclusively (manual Cargo fallback only via RUSTKUBE_DEV_TOOL=cargo):
#   1. Optional rustfmt check (`CI_CHECK_FMT=1`)
#   2. Single-process parallel xtask Tier-1 guardrails (`xtask ci-fast`:
#      doc-lint, dep-lint, perf-lint, apigen --check, ledger-check,
#      regen-surface --check, migration-ledger)
#   3. Optional conformance report ratchet gate (`CI_CONFORMANCE_REPORT=<path>`)
#   4. Strict workspace clippy (`forge clippy --locked --workspace --exclude <quarantined/spikes> --all-targets -- -D warnings`)
#   5. Workspace unit, property, guardrail, and scoped doc tests (`forge build --bins`,
#      `forge test --fast`, scoped `forge test --doc`; see https://github.com/0xtlt/forge)
#   6. Parallel Python & shell harness checks (native Rust `xtask harness-check`
#      when Forge/Rust is available, or bounded multi-core bash pool when Rust-free)
#   7. Binary size budget check (<= 48 MiB full server, <= 25 MiB agent; user decision 2026-12-08)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/.." && pwd))
cd "$repo_root"

# CI_TIER1_PART splits the gate across runners (ci.yml matrix).
#   lint     fmt, xtask, conformance ratchet, clippy, lightweight tools, size budget
#   test     workspace binaries + unit/integration/doc tests
#   test-rest and test-<package> split that work across hosted runners
#   harness  slower offline Python and shell suites, run in parallel
#   all      every check in the local/sandbox pre-commit gate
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

tier1_tool=${RUSTKUBE_DEV_TOOL:-forge}
case "$tier1_tool" in
    forge|cargo) ;;
    *) echo "ERROR: RUSTKUBE_DEV_TOOL must be forge or cargo (got '$tier1_tool')" >&2; exit 2 ;;
esac

gate_start=$(date +%s)
echo "==> [tier1] part=$tier1_part dev_tool=$tier1_tool"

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
    # store lookups and v0.2.3 incremental session packs active.
    local cargo_cfg="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ "${RUSTC_WRAPPER:-}" == *sccache* || "${CARGO_BUILD_RUSTC_WRAPPER:-}" == *sccache* ]] \
        || { [[ -r "$cargo_cfg" ]] && grep -Eq '^[^#]*rustc-wrapper[[:space:]]*=.*sccache' "$cargo_cfg" 2>/dev/null; }; then
        export RUSTC_WRAPPER=""
        export CARGO_BUILD_RUSTC_WRAPPER=""
        if [[ "$tier1_tool" == "cargo" && -z "${CARGO_INCREMENTAL+x}" ]]; then
            cargo_incremental_env=(CARGO_INCREMENTAL=1)
        fi
    fi
}

configure_fast_linker
configure_incremental_inner_loop

# Forge is the default builder for all Tier-1 checks (xtask, clippy, build, test,
# doctest) so every step shares one target dir and the Forge build store.
# When explicitly forced onto Cargo (`RUSTKUBE_DEV_TOOL=cargo`), keep a sibling
# target dir on combined runs so Cargo never invalidates Forge units.
cargo_target_dir="${CARGO_TARGET_DIR:-target}"
if [[ "$tier1_tool" == "cargo" && "$tier1_part" == "all" ]]; then
    cargo_target_dir="${cargo_target_dir}-cargo"
fi

# Resolve the Forge driver: prefer `forge` on PATH (CI runners & hermetic tests),
# otherwise fall back to `./dev` (which locates the pinned Forge v0.2.3 cache).
forge_cmd=()
resolve_forge_cmd() {
    if (( ${#forge_cmd[@]} > 0 )); then
        return 0
    fi
    if command -v forge >/dev/null 2>&1; then
        forge_cmd=(forge)
    elif [[ -x "$repo_root/dev" ]]; then
        forge_cmd=("$repo_root/dev")
    else
        echo "ERROR: forge not found: run ./dev setup or scripts/install-forge.sh and add ~/.forge/bin to PATH" >&2
        exit 1
    fi
}

run_rust_tool() {
    if [[ "$tier1_tool" == "forge" ]]; then
        resolve_forge_cmd
        "${forge_cmd[@]}" "$@"
    else
        env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo "$@"
    fi
}

run_xtask() {
    if [[ "$tier1_tool" == "forge" ]]; then
        resolve_forge_cmd
        "${forge_cmd[@]}" run --locked --package xtask -- "$@"
    else
        env "${cargo_incremental_env[@]}" CARGO_TARGET_DIR="$cargo_target_dir" cargo --locked xtask "$@"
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
    if [[ -x "$repo_root/dev" ]]; then
        run_step "rustfmt check" "$repo_root/dev" fmt --all -- --check
    else
        run_step "rustfmt check" cargo fmt --all -- --check
    fi
fi

if want lint; then
ci_fast_args=(ci-fast --ledger conformance/ledger.toml)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    ci_fast_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "xtask ci-fast (parallel 7-gate lint: doc/dep/perf/apigen/ledger/surface/migrations)" run_xtask "${ci_fast_args[@]}"

if [[ -n "${CI_CONFORMANCE_REPORT:-}" ]]; then
    ratchet_args=(conformance-ratchet verify --ledger conformance/ledger.toml --report "$CI_CONFORMANCE_REPORT")
    if [[ "${CI_CONFORMANCE_SCOPED:-0}" == "1" ]]; then
        ratchet_args+=(--scoped)
    fi
    run_step "conformance ratchet report verification" run_xtask "${ratchet_args[@]}"
fi
fi # want lint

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
# replace --workspace for test/doctest selection. Sharded runs only pre-build
# cross-package runtime fixture binaries (`rustkube-anchor`, `rustkube-rt`)
# when the shard tests `rustkube-rt`, instead of building every workspace bin
# redundantly on every shard.
shard_pkgs=()
shard_pkg_flags=()
shard_doctest_pkgs=()
server_single_split=""
# Exact De Morgan split of rustkube-server-single (~703s vs ~730s CPU):
# `:include` passes `--filter` for these 4 prefixes; `:exclude` passes `-- --skip`
# for the exact same 4 prefixes so every existing and future test runs once.
server_single_split_filters=(
    csi_bridge::
    ha_server::
    terminating_readiness::
    rest_controllers::
)
if [[ -n "${CI_TIER1_SHARD:-}" ]]; then
    shard_count=${CI_TIER1_SHARDS:-1}
    if ! [[ "$shard_count" =~ ^[1-9][0-9]*$ && "$CI_TIER1_SHARD" =~ ^[0-9]+$ ]] \
        || (( CI_TIER1_SHARD >= shard_count )); then
        echo "ERROR: CI_TIER1_SHARD=$CI_TIER1_SHARD must be in 0..$((shard_count - 1)) (CI_TIER1_SHARDS=$shard_count)" >&2
        exit 2
    fi
    metadata=$(mktemp)
    cargo metadata --locked --format-version 1 --no-deps > "$metadata"
    shard_py_args=(--metadata "$metadata" --shard "$CI_TIER1_SHARD" --shards "$shard_count" --exclude "${workspace_exclude_pkgs[@]}")
    if (( shard_count >= 4 )); then
        shard_py_args+=(--split-server-single)
    fi
    read -r -a raw_shard_pkgs < <(python3 scripts/tier1-shard.py "${shard_py_args[@]}")
    rm -f "$metadata"
    (( ${#raw_shard_pkgs[@]} > 0 )) || { echo "ERROR: shard $CI_TIER1_SHARD/$shard_count is empty" >&2; exit 2; }
    for tok in "${raw_shard_pkgs[@]}"; do
        case "$tok" in
            rustkube-server-single:include)
                server_single_split=include
                ;;
            rustkube-server-single:exclude)
                server_single_split=exclude
                shard_doctest_pkgs+=(rustkube-server-single)
                ;;
            *)
                shard_pkgs+=("$tok")
                shard_pkg_flags+=(-p "$tok")
                shard_doctest_pkgs+=("$tok")
                ;;
        esac
    done
    echo "==> [tier1] test shard $((CI_TIER1_SHARD + 1))/$shard_count: ${#shard_pkgs[@]} packages${server_single_split:+ + rustkube-server-single:${server_single_split}}"
fi

discover_doctest_pkg_flags() {
    # Dynamically find non-excluded workspace library crates containing doc-test
    # code fences (`/// ``` ` or `//! ``` `) so `forge test --doc` skips empty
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
        # `test --doc -p <pkg>` errors if the package has no library target.
        if [[ ! -f "$crate_dir/src/lib.rs" ]] && ! grep -Eq '^[[:space:]]*\[lib\]([[:space:]]*(#.*)?)?$' "$manifest"; then
            continue
        fi
        if [[ -d "$crate_dir/src" ]] && grep -Erq --include='*.rs' '^[[:space:]]*//[/!].*```' "$crate_dir/src"; then
            doctest_pkg_flags+=(-p "$pkg")
        fi
    done
}

if want lint; then
    run_step "clippy (--locked --workspace --all-targets -D warnings)" \
        run_rust_tool clippy --locked --workspace "${workspace_excludes[@]}" --all-targets -- -D warnings
    run_step "clippy (--locked -p rustkube-server-single --features console --all-targets -D warnings)" \
        run_rust_tool clippy --locked -p rustkube-server-single --features console --all-targets -- -D warnings
fi

if [[ "$tier1_part" == test-* && "$tier1_part" != test-rest ]]; then
    # Time the build separately. Both phases still count towards the same
    # budget. Forge builds and runs the package's tests bounded by RUST_TEST_THREADS.
    pkg=${tier1_part#test-}
    resolve_forge_cmd
    run_step "compile $pkg tests" "${forge_cmd[@]}" test --fast --locked -p "$pkg" --no-run
    run_step "run $pkg tests (forge test --fast)" "${forge_cmd[@]}" test --fast --locked -p "$pkg" -j "${RUST_TEST_THREADS:-2}"
    run_step "run $pkg doctests" "${forge_cmd[@]}" test --doc --locked -p "$pkg"
elif want test || [[ "$tier1_part" == test-rest ]]; then
    if [[ "$tier1_part" == test-rest ]]; then
        # Exclude isolated packages from both --bins and tests: no test-rest suite
        # invokes isolated binaries (rustkube-server-single, rk-linearizability).
        workspace_exclude_pkgs+=("${isolated_test_pkgs[@]}")
        for pkg in "${isolated_test_pkgs[@]}"; do
            workspace_excludes+=(--exclude "$pkg")
        done
    fi
    # Prune stale snapshot binaries before building runtime helpers so warm
    # snapshots never leak pre-rename binaries. Also ensure CARGO_TARGET_TMPDIR
    # exists when warm `target/debug` caches are restored without `target/tmp`.
    rm -f target/debug/rustkube-anchor target/debug/rustkube-launch \
          target/forge/debug/rustkube-anchor target/forge/debug/rustkube-launch
    mkdir -p "${cargo_target_dir}/tmp" target/forge/tmp
    resolve_forge_cmd
    if [[ -n "${CI_TIER1_SHARD:-}" ]]; then
        # Sharded CI: each package's own CARGO_BIN_EXE_* binaries are built
        # automatically by `forge test --fast -p <pkg>`. Only `rustkube-rt`
        # integration tests look for sibling `rustkube-anchor` / `rustkube-launch`.
        if [[ " ${shard_pkgs[*]} " == *" rustkube-rt "* ]]; then
            run_step "runtime fixture binaries (-p rustkube-anchor -p rustkube-rt --bins)" \
                "${forge_cmd[@]}" build --locked -p rustkube-anchor -p rustkube-rt --bins
        fi
    else
        run_step "workspace binaries (--locked --workspace --bins)" "${forge_cmd[@]}" build --locked --workspace "${workspace_excludes[@]}" --bins
    fi
    if [[ -n "$server_single_split" ]]; then
        split_args=()
        if [[ "$server_single_split" == "include" ]]; then
            for f in "${server_single_split_filters[@]}"; do
                split_args+=(--filter "$f")
            done
        else
            split_args+=(--)
            for f in "${server_single_split_filters[@]}"; do
                split_args+=(--skip "$f")
            done
        fi
        run_step "rustkube-server-single tests (${server_single_split} half)" \
            "${forge_cmd[@]}" test --fast --locked -p rustkube-server-single "${split_args[@]}"
    fi
    if (( ${#shard_pkg_flags[@]} > 0 )); then
        run_step "workspace tests (forge test --fast)" "${forge_cmd[@]}" test --fast --locked "${shard_pkg_flags[@]}"
    elif [[ -z "$server_single_split" ]]; then
        run_step "workspace tests (forge test --fast)" "${forge_cmd[@]}" test --fast --locked --workspace "${workspace_excludes[@]}"
    fi
    discover_doctest_pkg_flags
    if [[ -n "${CI_TIER1_SHARD:-}" ]]; then
        # Keep only the doctest packages of this shard (pairs of -p <pkg>).
        sharded_doctest_flags=()
        for ((i = 0; i < ${#doctest_pkg_flags[@]}; i += 2)); do
            pkg=${doctest_pkg_flags[i + 1]}
            if [[ " ${shard_doctest_pkgs[*]} " == *" $pkg "* ]]; then
                sharded_doctest_flags+=("${doctest_pkg_flags[i]}" "$pkg")
            fi
        done
        doctest_pkg_flags=("${sharded_doctest_flags[@]}")
    fi
    if (( ${#doctest_pkg_flags[@]} > 0 )); then
        run_step "workspace doctests ($(( ${#doctest_pkg_flags[@]} / 2 )) crates)" "${forge_cmd[@]}" test --doc --locked "${doctest_pkg_flags[@]}"
    else
        echo "==> [tier1] workspace doctests (no library crates with doc fences; skipped)"
    fi
fi # want test

# Parallel Python/shell/JSON harness execution:
# - When Rust/Forge is available (lint, all, or local harness), use the compiled
#   multi-threaded Rust runner (`xtask harness-check`) for native JSON parsing,
#   single batched py_compile, and LPT multi-core scheduling.
# - When running Rust-free (GitHub Actions `CI_TIER1_PART=harness`), use a
#   bounded multi-core parallel bash pool with batched py_compile.
run_parallel_harness_shell_fallback() {
    local py_cache_dir max_jobs
    py_cache_dir=$(mktemp -d)
    max_jobs=${CI_HARNESS_JOBS:-$(nproc 2>/dev/null || echo 4)}
    if (( max_jobs > 16 )); then max_jobs=16; fi
    if (( max_jobs < 1 )); then max_jobs=1; fi

    local -a job_pids=() job_labels=() job_logs=()
    local job_seq=0

    cleanup_fallback() {
        local pid
        for pid in "${job_pids[@]}"; do
            kill "$pid" 2>/dev/null || true
        done
        rm -rf "$py_cache_dir"
    }
    trap cleanup_fallback EXIT

    # Wait until fewer than max_jobs background workers are running.
    wait_slot() {
        while (( $(jobs -pr | wc -l) >= max_jobs )); do
            wait -n 2>/dev/null || true
        done
    }

    spawn_job() {
        local label=$1
        shift
        wait_slot
        local idx=$job_seq
        job_seq=$((job_seq + 1))
        local log="$py_cache_dir/job-${idx}.log"
        local pcache="$py_cache_dir/pyc-${idx}"
        job_labels+=("$label")
        job_logs+=("$log")
        (
            local s e d rc=0
            s=$(date +%s)
            env PYTHONPYCACHEPREFIX="$pcache" "$@" > "$log" 2>&1 || rc=$?
            e=$(date +%s)
            d=$((e - s))
            if (( rc != 0 )); then
                printf 'FAIL [harness] %s (exit %d, %ds)\n' "$label" "$rc" "$d" >> "$log"
            fi
            exit "$rc"
        ) &
        job_pids+=("$!")
    }

    # Schedule longest suites first (LPT) to minimize wall-clock tail.
    spawn_job "release-artifact-qualify unit tests" env RK_QUALIFY_SKIP_MUTATION=1 python3 -m unittest discover -s tools/release-artifact-qualify -p test_unit.py -v
    spawn_job "sonobuoy-quick unit tests (PYTHONOPTIMIZE=0)" env PYTHONOPTIMIZE=0 python3 -m unittest discover -v -s tools/sonobuoy-quick -p test_unit.py
    spawn_job "sonobuoy-quick unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 -m unittest discover -v -s tools/sonobuoy-quick -p test_unit.py
    spawn_job "seaweedfs-csi unit + mutation tests (PYTHONOPTIMIZE=0)" env PYTHONOPTIMIZE=0 python3 -m unittest discover -v -s tools/seaweedfs-csi -p test_unit.py
    spawn_job "seaweedfs-csi unit + mutation tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 -m unittest discover -v -s tools/seaweedfs-csi -p test_unit.py

    spawn_job "raft evidence publisher unit tests" python3 -m unittest discover -s tools/raft-evidence -p test_unit.py

    # Single batched py_compile (1 interpreter startup instead of 26).
    spawn_job "harness python syntax batch (26 files)" python3 -m py_compile \
        tools/quickstart-gate/recovery.py \
        tools/forge-pgo/forge_pgo.py tools/forge-pgo/test_unit.py \
        tools/idle-layout/trace_idle.py tools/idle-layout/test_trace_idle.py \
        tools/bench-cargo-vs-forge/bench.py tools/bench-cargo-vs-forge/report.py tools/bench-cargo-vs-forge/test_unit.py \
        tools/sonobuoy-quick/test_sonobuoy_quick.py tools/sonobuoy-quick/test_unit.py \
        tools/seaweedfs-csi/test_seaweedfs_csi.py tools/seaweedfs-csi/test_unit.py \
        tools/ha-chaos/test_ha_chaos.py tools/ha-chaos/test_unit.py \
        tools/ha-disk-soak/guard.py tools/ha-disk-soak/soak.py tools/ha-disk-soak/test_unit.py \
        tools/server-ha/test_server_ha.py \
        tools/csi-local/test_csi_local.py tools/csi-local/test_unit.py \
        tools/kubelet-advanced/test_kubelet_advanced.py tools/kubelet-advanced/test_unit.py \
        tools/upgrade-rollback-format/test_upgrade_rollback.py tools/upgrade-rollback-format/format_inspect.py tools/upgrade-rollback-format/test_unit.py \
        tools/apf/test_apf.py \
        tools/apiserver-node-proxy/test_apiserver_node_proxy.py \
        tools/release-artifact-qualify/qualify_artifact.py tools/release-artifact-qualify/test_unit.py tools/release-artifact-qualify/fake_server_single.py tools/release-artifact-qualify/mutation_check.py

    spawn_job "harness JSON manifest check" python3 -c 'import json; json.load(open("tools/etcd-robustness-k8s/versions.json")); json.load(open("tools/etcd-robustness-k8s/failpoints_manifest.json"))'

    # Batch all bash -n checks into one fast subshell.
    spawn_job "harness bash syntax batch" bash -c '
        set -euo pipefail
        for s in \
            tools/clusterloader2/*.sh \
            tools/sonobuoy-quick/run.sh \
            tools/certify/build.sh \
            tools/certify/freeze.sh \
            tools/certify/certify-2n.sh \
            tools/seaweedfs-csi/run.sh \
            tools/ha-chaos/run.sh \
            tools/ha-disk-soak/run.sh \
            tools/server-ha/run.sh \
            tools/csi-local/run.sh \
            tools/kubelet-advanced/run.sh \
            tools/upgrade-rollback-format/run.sh \
            tools/apf/run.sh \
            tools/k3s-corpus-roundtrip/run.sh \
            tools/k3s-crd-corpus-offline/run.sh \
            tools/etcd-robustness-k8s/run.sh \
            tools/controller-runtime-operator/run.sh \
            tools/apiserver-node-proxy/run.sh \
            scripts/verify-crate.sh \
            tools/release-artifact-qualify/run.sh; do
            bash -n "$s"
        done
    '

    spawn_job "isolated CI phase and budget tests" bash scripts/test-ci-tier1.sh
    spawn_job "development and release tool routing" bash scripts/test-dev.sh
    spawn_job "development toolchain setup" bash scripts/test-dev-setup.sh
    spawn_job "operator docs and links" python3 -m unittest tools/dashboard/test_render_docs.py
    spawn_job "dashboard collector and bench publisher tests" python3 -m unittest tools/dashboard/test_collect.py tools/dashboard/test_fetch_bench_report.py
    spawn_job "load-test unit tests" python3 -m unittest discover -s tools/load-test -p test_load_test.py
    spawn_job "ha-disk-soak unit tests" python3 -m unittest -v tools/ha-disk-soak/test_unit.py
    spawn_job "ha-disk-soak unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 -m unittest -v tools/ha-disk-soak/test_unit.py
    spawn_job "forge-pgo unit tests" python3 -m unittest discover -s tools/forge-pgo -p test_unit.py
    spawn_job "idle-layout unit tests" python3 -m unittest discover -s tools/idle-layout -p test_trace_idle.py
    spawn_job "bench-cargo-vs-forge unit tests" python3 -m unittest discover -s tools/bench-cargo-vs-forge -p test_unit.py
    spawn_job "Colab job routing and result tests" python3 -m unittest discover -s tools/colab-offload -p test_unit.py
    spawn_job "ClusterLoader2 unit tests" python3 -IB tools/clusterloader2/test_unit.py
    spawn_job "serial conformance evidence and release gates" python3 -IB tools/certify/test_unit.py
    spawn_job "serial conformance evidence under -OO" python3 -IBOO tools/certify/test_unit.py
    spawn_job "ha-chaos unit tests" python3 -m unittest -v tools/ha-chaos/test_unit.py
    spawn_job "ha-chaos unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 -m unittest -v tools/ha-chaos/test_unit.py
    spawn_job "server-ha self-test" python3 tools/server-ha/test_server_ha.py --self-test
    spawn_job "server-ha self-test (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 tools/server-ha/test_server_ha.py --self-test
    spawn_job "csi-local unit tests" python3 -m unittest -v tools/csi-local/test_unit.py
    spawn_job "csi-local unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 -m unittest -v tools/csi-local/test_unit.py
    spawn_job "csi-local unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 -m unittest -v tools/csi-local/test_unit.py
    spawn_job "kubelet-advanced unit tests" python3 -m unittest -v tools/kubelet-advanced/test_unit.py
    spawn_job "kubelet-advanced unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 -m unittest -v tools/kubelet-advanced/test_unit.py
    spawn_job "import-snapshot self-test" tools/import-snapshot/run.sh --self-test
    spawn_job "upgrade-rollback-format unit tests" python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py
    spawn_job "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py
    spawn_job "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 -m unittest -v tools/upgrade-rollback-format/test_unit.py
    spawn_job "apf gate self-test" python3 tools/apf/test_apf.py --self-test
    spawn_job "apf gate self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 tools/apf/test_apf.py --self-test
    spawn_job "apiserver-node-proxy self-test" python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test
    spawn_job "apiserver-node-proxy self-test (PYTHONOPTIMIZE=1)" env PYTHONOPTIMIZE=1 python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test
    spawn_job "apiserver-node-proxy self-test (PYTHONOPTIMIZE=2)" env PYTHONOPTIMIZE=2 python3 tools/apiserver-node-proxy/test_apiserver_node_proxy.py --self-test

    local i rc=0 any_fail=0 failed_count=0
    for i in "${!job_pids[@]}"; do
        rc=0
        wait "${job_pids[$i]}" || rc=$?
        if (( rc != 0 )); then
            any_fail=1
            failed_count=$((failed_count + 1))
            cat "${job_logs[$i]}" >&2
        fi
    done
    rm -rf "$py_cache_dir"
    trap - EXIT
    if (( any_fail != 0 )); then
        echo "ERROR: ${failed_count}/${#job_pids[@]} parallel harness suite(s) failed" >&2
        return 1
    fi
    echo "    [tier1] parallel harness pool OK: ${#job_pids[@]}/${#job_pids[@]} suites passed (${max_jobs} workers)"
}

if [[ "$tier1_part" == "all" ]]; then
    run_step "parallel harness-check (lint + harness via Rust xtask)" run_xtask harness-check --part all
elif want lint; then
    run_step "parallel harness-check (lint via Rust xtask)" run_xtask harness-check --part lint
elif want harness; then
    if [[ "${CI_TIER1_NO_RUST_HARNESS:-0}" != "1" ]] \
        && { command -v forge >/dev/null 2>&1 || { [[ -x "$repo_root/dev" ]] && "$repo_root/dev" --print-dev-tool >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; }; }; then
        run_step "parallel harness-check (harness via Rust xtask)" run_xtask harness-check --part harness
    else
        run_step "parallel harness pool (Rust-free multi-core fallback)" run_parallel_harness_shell_fallback
    fi
fi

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
    message="Tier-1 $tier1_part checks passed but took ${total_elapsed}s (budget <${max_secs}s) dev_tool=$tier1_tool"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        echo "- $message" >> "$GITHUB_STEP_SUMMARY"
    fi
    if [[ "${CI_ENFORCE_BUDGET:-0}" == "1" ]]; then
        echo "ERROR: $message" >&2
        exit 1
    fi
    echo "WARNING: $message" >&2
else
    echo "==> [tier1] ALL CHECKS PASSED in ${total_elapsed}s (budget: <${max_secs}s) dev_tool=$tier1_tool"
fi
