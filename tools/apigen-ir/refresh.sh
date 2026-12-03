#!/usr/bin/env bash
# Regenerates (or, with --check, verifies) the checked-in apigen schema IR.
#
#   tools/apigen-ir/refresh.sh [--check]
#
# Environment:
#   K8S_TAG      Kubernetes release tag (default: v1.37.3). Must match
#                ^v[0-9]+\.[0-9]+\.[0-9]+$ and the k8s.io/api +
#                k8s.io/apimachinery versions pinned in go.mod (v1.X.Y <-> v0.X.Y);
#                checked before anything is downloaded or removed.
#   OPENAPI_DIR  Use already-downloaded api/openapi-spec/v3 files instead of
#                fetching them from raw.githubusercontent.com.
#
# The 11 upstream OpenAPI v3 documents are verified against the SHA-256 pins in
# apigen/ir/$K8S_TAG/index.json when that index exists (a new release prints
# fresh digests instead). The extractor runs with GOFLAGS=-mod=readonly, so the
# Go module graph is exactly go.mod/go.sum. After a refresh, run
# `cargo xtask apigen` and commit IR and generated code together.
set -euo pipefail

check=0
case "${1:-}" in
    "") ;;
    --check) check=1 ;;
    *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
tag=${K8S_TAG:-v1.37.3}

# K8S_TAG becomes a path component (and `rm -rf` target) below: accept only a
# plain release tag, never `../..` or an absolute path.
if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "ERROR: K8S_TAG must match ^v[0-9]+\\.[0-9]+\\.[0-9]+\$ (got '$tag')" >&2
    exit 2
fi

# The tag must be the release the pinned Go modules belong to: Kubernetes
# v1.X.Y ships k8s.io/api and k8s.io/apimachinery v0.X.Y.
mod_version() {
    awk -v m="$1" '
        $1 == "require" { $1 = ""; $0 = $0 }
        $1 == m { print $2; exit }
    ' "$here/go.mod"
}
api_v=$(mod_version k8s.io/api)
machinery_v=$(mod_version k8s.io/apimachinery)
if [[ -z "$api_v" || -z "$machinery_v" ]]; then
    echo "ERROR: go.mod does not pin both k8s.io/api and k8s.io/apimachinery" >&2
    exit 2
fi
if [[ "$api_v" != "$machinery_v" ]]; then
    echo "ERROR: go.mod pins k8s.io/api $api_v but k8s.io/apimachinery $machinery_v" >&2
    exit 2
fi
if [[ "$tag" != v1.* || "v0.${tag#v1.}" != "$api_v" ]]; then
    echo "ERROR: K8S_TAG $tag does not match go.mod k8s.io/api $api_v (want v1.X.Y <-> v0.X.Y)" >&2
    exit 2
fi

ir_dir="$repo_root/apigen/ir/$tag"

files=(
    api__v1_openapi.json
    apis__apps__v1_openapi.json
    apis__authentication.k8s.io__v1_openapi.json
    apis__authorization.k8s.io__v1_openapi.json
    apis__autoscaling__v1_openapi.json
    apis__coordination.k8s.io__v1_openapi.json
    apis__discovery.k8s.io__v1_openapi.json
    apis__events.k8s.io__v1_openapi.json
    apis__networking.k8s.io__v1_openapi.json
    apis__policy__v1_openapi.json
    apis__rbac.authorization.k8s.io__v1_openapi.json
)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

oa_dir=${OPENAPI_DIR:-}
if [[ -z "$oa_dir" ]]; then
    oa_dir="$work/openapi"
    mkdir -p "$oa_dir"
    base="https://raw.githubusercontent.com/kubernetes/kubernetes/$tag/api/openapi-spec/v3"
    for f in "${files[@]}"; do
        curl -fsSL --retry 3 -o "$oa_dir/$f" "$base/$f"
    done
fi

# Pinned digests: `"file": "<name>",` followed by `"sha256": "<hex>"`.
pinned() {
    awk -v want="$1" '
        /"file":/   { gsub(/[",]/, "", $2); file = $2 }
        /"sha256":/ { gsub(/[",]/, "", $2); if (file == want) { print $2; exit } }
    ' "$ir_dir/index.json"
}

for f in "${files[@]}"; do
    actual=$(sha256sum "$oa_dir/$f" | cut -d' ' -f1)
    want=""
    if [[ -f "$ir_dir/index.json" ]]; then
        want=$(pinned "$f")
    fi
    if [[ -n "$want" ]]; then
        if [[ "$actual" != "$want" ]]; then
            echo "ERROR: $f sha256 $actual does not match pin $want" >&2
            exit 1
        fi
    elif (( check )); then
        echo "ERROR: $f has no sha256 pin in apigen/ir/$tag/index.json (run $0 first)" >&2
        exit 1
    else
        # A new release or a newly added group: the extractor records the
        # digest in the rewritten index.json, which pins it from now on.
        echo "new pin: $f $actual"
    fi
done

out="$work/ir"
(cd "$here" && GOFLAGS=-mod=readonly go run . extract --out "$out" --openapi-dir "$oa_dir")

if (( check )); then
    if diff -r "$ir_dir" "$out"; then
        echo "apigen IR $tag: zero diff against checked-in IR"
    else
        echo "ERROR: extracted IR differs from apigen/ir/$tag (run $0 and commit)" >&2
        exit 1
    fi
else
    rm -rf "$ir_dir"
    mkdir -p "$ir_dir"
    cp "$out"/*.json "$ir_dir/"
    echo "apigen IR $tag written to apigen/ir/$tag; now run: cargo xtask apigen"
fi
