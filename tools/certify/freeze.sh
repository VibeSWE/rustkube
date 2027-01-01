#!/usr/bin/env bash
# Snapshot the exact packaged amd64 release while the build toolchain is available.
# Run at the source checkout root. Neither this nor either cluster builds binaries.
set -euo pipefail
manifest=${1:?RC manifest}
package=${2:?package directory}
version=${3:?product version}
out=${4:?new candidate directory}
sha=$(git rev-parse HEAD)
id=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["rc_id"])' "$manifest")
[[ "$id" =~ ^[a-z0-9._-]+-x86_64-unknown-linux-gnu$ ]] || { echo "Expected a Linux amd64 GNU package" >&2; exit 2; }
# A substitution inside echo masks the exit status of a failed tool shim.
rustc_version=$(rustc -V)
cargo_version=$(cargo -V)
[[ $rustc_version == "rustc "?* && $cargo_version == "cargo "?* ]] || {
    echo "Missing Rust toolchain version information" >&2
    exit 1
}
mkdir "$out"
cp "$manifest" "$out/manifest.json"
cp "$package"/{package.json,SHA256SUMS} "$package/rustkube-$id".{tar.gz,cdx.json} "$out/"
git show "$sha:conformance/ledger.toml" > "$out/ledger.toml"
use_lld=${RUSTKUBE_USE_LLD:-1}
use_relr=${RUSTKUBE_USE_RELR:-0}
build_std=${RUSTKUBE_BUILD_STD:-0}
# The function order list this build used (scripts/build-release.sh). Repeating the build
# needs the same list, so it ships in the candidate. The command names it by file name.
idle_layout=${RUSTKUBE_IDLE_LAYOUT:-1}
idle_order=${CARGO_TARGET_DIR:-target}/idle-layout/x86_64-unknown-linux-gnu.order
if [[ -s "$idle_order" ]]; then
    idle_layout=x86_64-unknown-linux-gnu.order
    cp "$idle_order" "$out/$idle_layout"
fi
if [[ -n "${RUSTKUBE_UNWIND_TABLES:-}" ]]; then
    unwind_tables=$RUSTKUBE_UNWIND_TABLES
elif [[ "$build_std" == "1" ]]; then
    unwind_tables=0
else
    unwind_tables=1
fi
{
    echo "commit=$sha"
    echo "profile=release"
    echo "product_version=$version"
    if [[ -n "${5:-}" ]]; then echo "release_tag=$5"; fi
    echo "tarball_sha256=$(sha256sum "$out/rustkube-$id.tar.gz" | cut -d' ' -f1)"
    echo "rustc=$rustc_version"
    echo "cargo=$cargo_version"
    if [[ -s "$idle_order" ]]; then echo "idle_layout_sha256=$(sha256sum "$out/$idle_layout" | cut -d' ' -f1)"; fi
    echo "command=CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu RUSTKUBE_TARGET_CPU=portable RUSTKUBE_USE_LLD=$use_lld RUSTKUBE_USE_RELR=$use_relr RUSTKUBE_BUILD_STD=$build_std RUSTKUBE_UNWIND_TABLES=$unwind_tables RUSTKUBE_IDLE_LAYOUT=$idle_layout scripts/build-release.sh --bin rustkube --bin rk-shadow-mirror"
} > "$out/BUILDINFO.txt"
