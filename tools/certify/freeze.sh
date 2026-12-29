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
mkdir "$out"
cp "$manifest" "$out/manifest.json"
cp "$package"/{package.json,SHA256SUMS} "$package/rustkube-$id".{tar.gz,cdx.json} "$out/"
git show "$sha:conformance/ledger.toml" > "$out/ledger.toml"
use_lld=${RUSTKUBE_USE_LLD:-1}
use_relr=${RUSTKUBE_USE_RELR:-0}
build_std=${RUSTKUBE_BUILD_STD:-0}
symbol_order=${RUSTKUBE_SYMBOL_ORDER:-}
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
    echo "rustc=$(rustc -V)"
    echo "cargo=$(cargo -V)"
    if [[ "$symbol_order" == auto ]]; then
        echo "symbol_order_sha256=$(sha256sum "${CARGO_TARGET_DIR:-target}/idle-order.txt" | cut -d' ' -f1)"
    fi
    echo "command=CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu RUSTKUBE_TARGET_CPU=portable RUSTKUBE_USE_LLD=$use_lld RUSTKUBE_USE_RELR=$use_relr RUSTKUBE_BUILD_STD=$build_std RUSTKUBE_UNWIND_TABLES=$unwind_tables RUSTKUBE_SYMBOL_ORDER=$symbol_order scripts/build-release.sh --bin rustkube --bin rk-shadow-mirror"
} > "$out/BUILDINFO.txt"
