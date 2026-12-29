#!/usr/bin/env bash
# Freeze the portable Linux/amd64 candidate once. See .github/workflows/release.yml.
# Usage: build.sh <clean source checkout> <branch name or refs/tags/...> <new output directory>
set -euo pipefail
tools=$(cd "$(dirname "$0")/.." && pwd)
src=$(realpath "${1:?source checkout}")
requested=${2:?candidate ref}
ref=${requested#refs/heads/}
out=$(realpath -m "${3:?output directory}")
cd "$src"
sha=$(git rev-parse HEAD)
if [[ "$ref" == main ]]; then
    echo 'Choose a release tag or a non-main candidate branch (RC policy 18).' >&2
    exit 2
fi
source_ref=$ref
if [[ "$ref" != refs/tags/* ]]; then source_ref=refs/heads/$ref; fi
git check-ref-format "$source_ref"
[[ "$(git rev-parse --verify "$source_ref^{commit}")" == "$sha" ]] || {
    echo "The candidate ref must point to the checked-out commit" >&2
    exit 2
}
[[ -z "$(git status --porcelain)" ]] || { echo "Candidate source must be clean" >&2; exit 2; }
export CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu RUSTKUBE_TARGET_CPU=portable
export RUSTKUBE_USE_LLD=${RUSTKUBE_USE_LLD:-1} RUSTKUBE_USE_RELR=${RUSTKUBE_USE_RELR:-0}
if [[ "$RUSTKUBE_USE_LLD" == "1" ]] && ! command -v ld.lld >/dev/null 2>&1; then
    echo "RUSTKUBE_USE_LLD=1 requires ld.lld in PATH (install lld or pass RUSTKUBE_USE_LLD=0)" >&2
    exit 2
fi
# The published build groups the idle server's functions, so candidates do too. It needs lld.
if [[ "$RUSTKUBE_USE_LLD" == "1" ]]; then
    export RUSTKUBE_SYMBOL_ORDER=${RUSTKUBE_SYMBOL_ORDER-auto}
fi
export RELEASE_PROFILE=release CARGO_INCREMENTAL=0
unset RUSTKUBE_PGO_USE RUSTKUBE_PGO_GENERATE RUSTKUBE_BUILD_STD RUSTKUBE_UNWIND_TABLES CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS
version=$(python3 -I -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
if [[ "$ref" == refs/tags/* ]]; then
    tag=${ref#refs/tags/}
    [[ "$tag" == "v$version" || "$tag" == "v$version"-* ]] || { echo "Tag must match v$version" >&2; exit 2; }
    version=${tag#v}
    id="${tag,,}-$CARGO_BUILD_TARGET"
else
    version="$version+${sha:0:12}"
    id="proof-${sha:0:12}-$CARGO_BUILD_TARGET"
fi
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
scripts/build-release.sh --bin rustkube --bin rk-shadow-mirror
"$tools/release-candidate/run.sh" cut --rc-id "$id" --commit "$sha" --branch "$ref" --repo "$src" \
    --from-bin-dir "${CARGO_TARGET_DIR:-target}/$CARGO_BUILD_TARGET/release" --copy-bins --out-dir "$stage"
"$tools/release-artifact-qualify/run.sh" --package-rc package --rc "$stage/$id/manifest.json" --repo "$src" --out-dir "$stage/package"
"$tools/certify/freeze.sh" "$stage/$id/manifest.json" "$stage/package" "$version" "$out"
