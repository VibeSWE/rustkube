#!/usr/bin/env bash
# Independent Rust kubectl (`kctl`) Tier-1 PR gate (Forge-first everywhere).
#
# Runs:
#   1. Optional rustfmt check (`CI_CHECK_FMT=1`)
#   2. Single-process kctl-xtask guardrails (`./dev xtask ci-fast`: doc-lint, dep-lint, perf-lint)
#   3. Strict workspace clippy (`./dev clippy --locked --workspace --all-targets -- -D warnings`)
#   4. Workspace unit, alloc, integration, and doc tests (`./dev test --fast`, `./dev test --doc`)
#   5. Optional binary size budget check (`CI_CHECK_SIZE=1`, <= 12 MiB stripped)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
kctl_root=$(cd "$script_dir/.." && pwd)
cd "$kctl_root"

dev_tool=$("$kctl_root/dev" --print-dev-tool)
echo "==> [kctl tier1] dev_tool=$dev_tool"

if [[ "${CI_CHECK_FMT:-0}" == "1" ]]; then
    echo "==> [kctl tier1] cargo fmt --all -- --check"
    "$kctl_root/dev" fmt --all -- --check
fi

echo "==> [kctl tier1] ./dev xtask ci-fast"
"$kctl_root/dev" xtask ci-fast

echo "==> [kctl tier1] ./dev clippy --locked --workspace --all-targets -- -D warnings"
"$kctl_root/dev" clippy --locked --workspace --all-targets -- -D warnings

if [[ "$dev_tool" == "forge" ]]; then
    echo "==> [kctl tier1] ./dev test --fast --locked --workspace"
    "$kctl_root/dev" test --fast --locked --workspace
else
    echo "==> [kctl tier1] ./dev test --locked --workspace"
    "$kctl_root/dev" test --locked --workspace
fi

echo "==> [kctl tier1] ./dev test --doc --locked --workspace"
"$kctl_root/dev" test --doc --locked --workspace

if [[ "${CI_CHECK_SIZE:-0}" == "1" ]]; then
    echo "==> [kctl tier1] release binary size budget (<= 12 MiB)"
    "$kctl_root/dev" release
    bin_path="${CARGO_TARGET_DIR:-$kctl_root/target/forge}/release/kctl"
    if [[ "$dev_tool" == "cargo" ]]; then
        bin_path="${CARGO_TARGET_DIR:-$kctl_root/target}/release/kctl"
    fi
    size_bytes=$(wc -c < "$bin_path")
    max_bytes=$((12 * 1024 * 1024))
    echo "    kctl binary size: $size_bytes bytes (budget: $max_bytes bytes)"
    if (( size_bytes > max_bytes )); then
        echo "ERROR: kctl release binary exceeds 12 MiB budget" >&2
        exit 1
    fi
fi

echo "==> [kctl tier1] PASS"
