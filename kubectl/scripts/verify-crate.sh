#!/usr/bin/env bash
# Fast scoped inner-loop verification for one or more `kubectl/` workspace crates (Forge-first).
#
# Usage:
#   ./scripts/verify-crate.sh <pkg1> [<pkg2> ...] [--msrv]
set -euo pipefail

pkgs=()
check_msrv=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --msrv) check_msrv=1; shift ;;
        -h|--help)
            echo "Usage: kubectl/scripts/verify-crate.sh <pkg1> [<pkg2> ...] [--msrv]" >&2
            exit 0 ;;
        -*) echo "ERROR: unknown option '$1'" >&2; exit 1 ;;
        *) pkgs+=("$1"); shift ;;
    esac
done
if [[ ${#pkgs[@]} -eq 0 ]]; then
    echo "ERROR: missing required <pkg> argument" >&2
    exit 1
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
kctl_root=$(cd "$script_dir/.." && pwd)
cd "$kctl_root"

pkg_flags=()
for p in "${pkgs[@]}"; do
    pkg_flags+=(-p "$p")
done

dev_tool=$("$kctl_root/dev" --print-dev-tool)
echo "==> [kctl verify] pkgs=${pkgs[*]} dev_tool=$dev_tool"

"$kctl_root/dev" fmt "${pkg_flags[@]}" -- --check
"$kctl_root/dev" xtask ci-fast
"$kctl_root/dev" clippy --locked "${pkg_flags[@]}" --no-deps --all-targets -- -D warnings

if [[ "$dev_tool" == "forge" ]]; then
    "$kctl_root/dev" test --fast --locked "${pkg_flags[@]}"
else
    "$kctl_root/dev" test --locked "${pkg_flags[@]}"
fi
"$kctl_root/dev" test --doc --locked "${pkg_flags[@]}"

if (( check_msrv == 1 )); then
    rustup run 1.87.0 cargo check --locked "${pkg_flags[@]}" --all-targets
fi

echo "==> [kctl verify] PASS (${pkgs[*]})"
