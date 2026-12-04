#!/usr/bin/env bash
# RustKube Tier-1 PR Fast Gate (Track 10 §3 — target budget < 90s).
#
# Runs:
#   1. Optional rustfmt check (`CI_CHECK_FMT=1`)
#   2. Strict no-markdown guardrail (`cargo --locked xtask doc-lint`)
#   3. 4-tier DAG, hot-vs-cold bounds & ADR-020 dependency guardrails (`cargo --locked xtask dep-lint`)
#   4. Hot-path performance guardrails (`cargo --locked xtask perf-lint`)
#   5. Generated API code staleness gate (`cargo --locked xtask apigen --check`, < 2s)
#   6. Conformance ratchet ledger check (`cargo --locked xtask ledger-check`)
#   7. Optional conformance report ratchet gate (`CI_CONFORMANCE_REPORT=<path>`)
#   8. Strict workspace clippy (`cargo clippy --locked --workspace --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike --all-targets -- -D warnings`)
#   9. Workspace unit, property, and guardrail integration tests (`cargo test --locked --workspace --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike`)
#  10. Python & shell harness checks (baseline-harness unittest, record-golden syntax)
#  11. Binary size budget check (ADR-016 / ADR-020: <= 16 MiB full, <= 8 MiB agent)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/.." && pwd))
cd "$repo_root"

max_secs=${CI_TIER1_MAX_SECS:-90}
if ! [[ "$max_secs" =~ ^[0-9]+$ ]]; then
    echo "ERROR: CI_TIER1_MAX_SECS must be a non-negative integer (got '$max_secs')" >&2
    exit 1
fi
gate_start=$(date +%s)

run_step() {
    local label=$1
    shift
    local step_start step_end elapsed
    step_start=$(date +%s)
    echo "==> [tier1] $label"
    "$@"
    step_end=$(date +%s)
    elapsed=$((step_end - step_start))
    echo "    [tier1] $label passed (${elapsed}s)"
}

if [[ "${CI_CHECK_FMT:-0}" == "1" ]]; then
    run_step "rustfmt check" cargo fmt --all -- --check
fi

doc_lint_args=(--locked xtask doc-lint)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    doc_lint_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "doc-lint (strict no-markdown guardrail)" cargo "${doc_lint_args[@]}"
run_step "dep-lint (4-tier DAG + hot-cold bounds + ADR-020)" cargo --locked xtask dep-lint
run_step "perf-lint (hot-path performance guardrails)" cargo --locked xtask perf-lint
run_step "apigen --check (generated API code is fresh)" cargo --locked xtask apigen --check

ledger_args=(--locked xtask ledger-check --ledger conformance/ledger.toml)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    ledger_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "conformance ratchet ledger-check" cargo "${ledger_args[@]}"

if [[ -n "${CI_CONFORMANCE_REPORT:-}" ]]; then
    ratchet_args=(--locked xtask conformance-ratchet verify --ledger conformance/ledger.toml --report "$CI_CONFORMANCE_REPORT")
    if [[ "${CI_CONFORMANCE_SCOPED:-0}" == "1" ]]; then
        ratchet_args+=(--scoped)
    fi
    run_step "conformance ratchet report verification" cargo "${ratchet_args[@]}"
fi

run_step "clippy (--locked --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike --all-targets -D warnings)" cargo clippy --locked --workspace --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike --all-targets -- -D warnings
run_step "workspace tests (--locked --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike)" cargo test --locked --workspace --exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike

py_cache_dir=$(mktemp -d)
trap 'rm -rf "$py_cache_dir"' EXIT
run_step "baseline-harness unit tests" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m unittest -v tools/baseline-harness/test_measure.py
run_step "record-golden.py syntax check" env PYTHONPYCACHEPREFIX="$py_cache_dir" python3 -m py_compile scripts/record-golden.py
run_step "record-golden.sh syntax check" bash -n scripts/record-golden.sh

# Binary size budget check (ADR-016 / ADR-020): active once Phase 1+ release
# binaries are built or CI_CHECK_BINARY_SIZE=1 is passed.
if [[ "${CI_CHECK_BINARY_SIZE:-0}" == "1" || -f target/release/rustkube ]]; then
    checked_any=0
    full_bin="${RUSTKUBE_FULL_BIN:-target/release/rustkube}"
    full_limit=$((16 * 1024 * 1024))
    if [[ -f "$full_bin" ]]; then
        checked_any=1
        actual_size=$(wc -c < "$full_bin")
        echo "==> [tier1] binary size budget: $full_bin = ${actual_size} bytes (limit ${full_limit})"
        if (( actual_size > full_limit )); then
            echo "ERROR: $full_bin exceeds 16 MiB Tier-1 size budget (${actual_size} > ${full_limit})" >&2
            exit 1
        fi
    fi

    agent_bin="${RUSTKUBE_AGENT_BIN:-target/release/rustkube-agent}"
    agent_limit=$((8 * 1024 * 1024))
    if [[ -f "$agent_bin" ]]; then
        checked_any=1
        actual_size=$(wc -c < "$agent_bin")
        echo "==> [tier1] binary size budget: $agent_bin = ${actual_size} bytes (limit ${agent_limit})"
        if (( actual_size > agent_limit )); then
            echo "ERROR: $agent_bin exceeds 8 MiB Tier-1 agent size budget (${actual_size} > ${agent_limit})" >&2
            exit 1
        fi
    fi

    if [[ "${CI_CHECK_BINARY_SIZE:-0}" == "1" && "$checked_any" == "0" ]]; then
        echo "ERROR: CI_CHECK_BINARY_SIZE=1 was requested, but neither $full_bin nor $agent_bin exists" >&2
        exit 1
    fi
fi

gate_end=$(date +%s)
total_elapsed=$((gate_end - gate_start))
echo "==> [tier1] ALL CHECKS PASSED in ${total_elapsed}s (budget: <${max_secs}s)"

if (( total_elapsed >= max_secs )); then
    echo "WARNING: Tier-1 PR gate took ${total_elapsed}s (>= ${max_secs}s target budget)" >&2
    if [[ "${CI_ENFORCE_BUDGET:-0}" == "1" ]]; then
        exit 1
    fi
fi
