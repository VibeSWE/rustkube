#!/usr/bin/env bash
# Fast scoped inner-loop verification for one or more RustKube workspace crates.
#
# Usage:
#   ./scripts/verify-crate.sh <pkg1> [<pkg2> ...] [--msrv]
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: scripts/verify-crate.sh <pkg1> [<pkg2> ...] [--msrv]

Runs fast scoped inner-loop checks for one or more workspace packages (paying
rustfmt and xtask ci-fast only once):
  1. cargo fmt -p <pkg1> [-p <pkg2> ...] -- --check (full `--all` stays in ci-tier1.sh)
  2. ./dev xtask ci-fast
  3. ./dev clippy --locked -p <pkg1> [-p <pkg2> ...] --no-deps --all-targets -- -D warnings
  4. ./dev nextest run --locked -p <pkg1> ... + ./dev test --doc --locked -p <pkg1> ...
     (falls back to `./dev test --fast` on Forge or `./dev test` on Cargo if nextest is unavailable)
  5. [--msrv] rustup run 1.87.0 cargo check --locked -p <pkg1> ... --all-targets

./dev uses Forge and stops if it cannot run. On a fresh host or VM, run
`./dev setup` once (`./dev setup --msrv` for --msrv). Set RUSTKUBE_DEV_TOOL=cargo
to use Cargo/LLVM throughout instead.

Options:
  --msrv      Also verify MSRV 1.87.0 compilation for the packages (--all-targets)
  -h, --help  Show this help
EOF
}

pkgs=()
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
            pkgs+=("$1")
            shift
            ;;
    esac
done

if [[ ${#pkgs[@]} -eq 0 ]]; then
    echo "ERROR: missing required <pkg> argument" >&2
    usage
    exit 1
fi

pkg_label=$(IFS=,; echo "${pkgs[*]}")
pkg_flags=()
for p in "${pkgs[@]}"; do
    pkg_flags+=(-p "$p")
done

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
    # On Forge, leave CARGO_INCREMENTAL unset so Forge v0.2.2 keeps cold-target
    # store lookups and bounded solid-zstd incremental session packs active.
    local cargo_cfg="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ "${RUSTC_WRAPPER:-}" == *sccache* || "${CARGO_BUILD_RUSTC_WRAPPER:-}" == *sccache* ]] \
        || { [[ -r "$cargo_cfg" ]] && grep -Eq '^[^#]*rustc-wrapper[[:space:]]*=.*sccache' "$cargo_cfg" 2>/dev/null; }; then
        export RUSTC_WRAPPER=""
        export CARGO_BUILD_RUSTC_WRAPPER=""
        if [[ "$test_tool" != "forge" ]]; then
            export CARGO_INCREMENTAL=1
        fi
    fi
}

# Fail before the slow steps when the MSRV toolchain is missing; never auto-install it here.
if [[ "$check_msrv" == "1" ]] && rustup --version >/dev/null 2>&1 \
    && ! RUSTUP_AUTO_INSTALL=0 rustup which --toolchain 1.87.0 cargo >/dev/null 2>&1; then
    echo "ERROR: Rust 1.87.0 is not installed. Run ./dev setup --msrv (or rustup toolchain install 1.87.0)." >&2
    exit 1
fi

test_tool=$(./dev --print-dev-tool)
configure_fast_linker
configure_incremental_inner_loop

total_start=$(date +%s)

run_step() {
    local label=$1
    shift
    local step_start step_end elapsed
    step_start=$(date +%s)
    echo "==> [verify-crate:${pkg_label}] $label"
    "$@"
    step_end=$(date +%s)
    elapsed=$((step_end - step_start))
    echo "    [verify-crate:${pkg_label}] $label passed (${elapsed}s)"
}

echo "==> [verify-crate:${pkg_label}] test builder dev_tool=$test_tool"
run_step "rustfmt check (${pkg_flags[*]})" ./dev fmt "${pkg_flags[@]}" -- --check

ci_fast_args=(xtask ci-fast --ledger conformance/ledger.toml)
if [[ -n "${CI_BASE_REF:-}" ]]; then
    ci_fast_args+=(--base-ref "$CI_BASE_REF")
fi
run_step "xtask ci-fast" ./dev "${ci_fast_args[@]}"

run_step "clippy (${pkg_flags[*]} --no-deps --all-targets -D warnings)" \
    ./dev clippy --locked "${pkg_flags[@]}" --no-deps --all-targets -- -D warnings

if command -v cargo-nextest >/dev/null 2>&1 || [[ -x "${CARGO_HOME:-$HOME/.cargo}/bin/cargo-nextest" ]] \
    || RUSTUP_AUTO_INSTALL=0 cargo nextest --version >/dev/null 2>&1; then
    run_step "nextest (${pkg_flags[*]})" ./dev nextest run --locked "${pkg_flags[@]}"
    run_step "doctests (${pkg_flags[*]})" ./dev test --doc --locked "${pkg_flags[@]}"
elif [[ "$test_tool" == "forge" ]]; then
    run_step "forge test --fast (${pkg_flags[*]})" ./dev test --fast --locked "${pkg_flags[@]}"
    run_step "doctests (${pkg_flags[*]})" ./dev test --doc --locked "${pkg_flags[@]}"
else
    run_step "test (${pkg_flags[*]})" ./dev test --locked "${pkg_flags[@]}"
fi

if [[ "$check_msrv" == "1" ]]; then
    if rustup --version >/dev/null 2>&1; then
        run_step "MSRV 1.87.0 check (${pkg_flags[*]} --all-targets)" \
            rustup run 1.87.0 cargo check --locked "${pkg_flags[@]}" --all-targets
    else
        run_step "MSRV 1.87.0 check (${pkg_flags[*]} --all-targets)" \
            ./dev +1.87.0 check --locked "${pkg_flags[@]}" --all-targets
    fi
fi

total_end=$(date +%s)
total_elapsed=$((total_end - total_start))
echo "==> [verify-crate:${pkg_label}] ALL CHECKS PASSED in ${total_elapsed}s dev_tool=$test_tool"
