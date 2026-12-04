#!/usr/bin/env bash
# Fast scoped inner-loop verification for a single RustKube workspace crate.
#
# Usage:
#   ./scripts/verify-crate.sh <pkg> [--msrv]
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: scripts/verify-crate.sh <pkg> [--msrv]

Runs fast scoped inner-loop checks for a single workspace package:
  1. cargo fmt --all -- --check
  2. cargo --locked xtask ci-fast
  3. cargo clippy --locked -p <pkg> --no-deps --all-targets -- -D warnings
  4. cargo nextest run --locked -p <pkg> + cargo test --doc --locked -p <pkg>
     (falls back to `cargo test --locked -p <pkg>` if cargo-nextest is absent)
  5. [--msrv] rustup run 1.85.0 cargo check --locked -p <pkg> --all-targets

Options:
  --msrv      Also verify MSRV 1.85.0 compilation for <pkg> (--all-targets)
  -h, --help  Show this help
EOF
}

pkg=""
check_msrv=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --msrv)
            check_msrv=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "ERROR: unknown option '$1'" >&2
            usage
            exit 1
            ;;
        *)
            if [[ -z "$pkg" ]]; then
                pkg="$1"
                shift
            else
                echo "ERROR: unexpected argument '$1'" >&2
                usage
                exit 1
            fi
            ;;
    esac
done

if [[ -z "$pkg" ]]; then
    echo "ERROR: missing required <pkg> argument" >&2
    usage
    exit 1
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/.." && pwd))
cd "$repo_root"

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

configure_incremental_inner_loop() {
    # Ephemeral single-VM inner loops benefit more from Cargo incremental
    # compilation than a local-only sccache wrapper (which disables incremental).
    local cargo_cfg="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ "${RUSTC_WRAPPER:-}" == *sccache* || "${CARGO_BUILD_RUSTC_WRAPPER:-}" == *sccache* ]] \
        || { [[ -r "$cargo_cfg" ]] && grep -Eq '^[^#]*rustc-wrapper[[:space:]]*=.*sccache' "$cargo_cfg" 2>/dev/null; }; then
        export RUSTC_WRAPPER=""
        export CARGO_BUILD_RUSTC_WRAPPER=""
        export CARGO_INCREMENTAL=1
    fi
}

configure_fast_linker
configure_incremental_inner_loop

total_start=$(date +%s)

run_step() {
    local label=$1
    shift
    local step_start step_end elapsed
    step_start=$(date +%s)
    echo "==> [verify-crate:${pkg}] $label"
    "$@"
    step_end=$(date +%s)
    elapsed=$((step_end - step_start))
    echo "    [verify-crate:${pkg}] $label passed (${elapsed}s)"
}

run_step "rustfmt check" cargo fmt --all -- --check

ci_fast_args=(--locked xtask ci-fast --ledger conformance/ledger.toml)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    ci_fast_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "xtask ci-fast" cargo "${ci_fast_args[@]}"

run_step "clippy (-p ${pkg} --no-deps --all-targets -D warnings)" \
    cargo clippy --locked -p "$pkg" --no-deps --all-targets -- -D warnings

if command -v cargo-nextest >/dev/null 2>&1 || cargo nextest --version >/dev/null 2>&1; then
    run_step "nextest (-p ${pkg})" cargo nextest run --locked -p "$pkg"
    run_step "doctests (-p ${pkg})" cargo test --doc --locked -p "$pkg"
else
    run_step "cargo test (-p ${pkg})" cargo test --locked -p "$pkg"
fi

if [[ "$check_msrv" == "1" ]]; then
    if command -v rustup >/dev/null 2>&1; then
        run_step "MSRV 1.85.0 check (-p ${pkg} --all-targets)" \
            rustup run 1.85.0 cargo check --locked -p "$pkg" --all-targets
    else
        run_step "MSRV 1.85.0 check (-p ${pkg} --all-targets)" \
            cargo +1.85.0 check --locked -p "$pkg" --all-targets
    fi
fi

total_end=$(date +%s)
total_elapsed=$((total_end - total_start))
echo "==> [verify-crate:${pkg}] ALL CHECKS PASSED in ${total_elapsed}s"
