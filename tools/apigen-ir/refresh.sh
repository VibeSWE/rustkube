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
# apigen/, apigen/ir/ and apigen/ir/$K8S_TAG must be real directories (never
# symlinks) physically inside the repository; this is checked before anything
# is read, downloaded, removed or written.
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
apiext_v=$(mod_version k8s.io/apiextensions-apiserver)
agg_v=$(mod_version k8s.io/kube-aggregator)
if [[ -z "$api_v" || -z "$machinery_v" || -z "$apiext_v" || -z "$agg_v" ]]; then
    echo "ERROR: go.mod must pin k8s.io/api, k8s.io/apimachinery, k8s.io/apiextensions-apiserver, and k8s.io/kube-aggregator" >&2
    exit 2
fi
if [[ "$api_v" != "$machinery_v" || "$api_v" != "$apiext_v" || "$api_v" != "$agg_v" ]]; then
    echo "ERROR: go.mod module versions disagree (api=$api_v apimachinery=$machinery_v apiextensions=$apiext_v aggregator=$agg_v)" >&2
    exit 2
fi
if [[ "$tag" != v1.* || "v0.${tag#v1.}" != "$api_v" ]]; then
    echo "ERROR: K8S_TAG $tag does not match go.mod k8s.io/api $api_v (want v1.X.Y <-> v0.X.Y)" >&2
    exit 2
fi

ir_dir="$repo_root/apigen/ir/$tag"

# The IR directory is read (index.json pins), replaced with `rm -rf` and
# rewritten below: refuse to do any of that through a symlink. None of
# apigen/, apigen/ir/ or apigen/ir/$tag may be a symlink, and the physical
# location of apigen/ir must be <physical repo root>/apigen/ir. Checked before
# anything is downloaded, and again right before the directory is replaced.
physical_dir() {
    (cd -P -- "$1" 2>/dev/null && pwd -P)
}
assert_ir_dir_confined() {
    local p
    for p in "$repo_root/apigen" "$repo_root/apigen/ir" "$ir_dir"; do
        if [[ -L "$p" ]]; then
            echo "ERROR: $p is a symlink; refusing to read, delete or write the apigen IR through it" >&2
            exit 1
        fi
        if [[ -e "$p" && ! -d "$p" ]]; then
            echo "ERROR: $p exists but is not a directory" >&2
            exit 1
        fi
    done
    local real_root real_ir
    real_root=$(physical_dir "$repo_root") || {
        echo "ERROR: cannot resolve repository root $repo_root" >&2
        exit 1
    }
    if [[ -d "$repo_root/apigen/ir" ]]; then
        real_ir=$(physical_dir "$repo_root/apigen/ir")
    elif [[ -d "$repo_root/apigen" ]]; then
        real_ir="$(physical_dir "$repo_root/apigen")/ir"
    else
        real_ir="$real_root/apigen/ir"
    fi
    case "$real_ir" in
        "$real_root/apigen/ir") ;;
        *)
            echo "ERROR: apigen/ir resolves to $real_ir, outside $real_root/apigen/ir; refusing to touch it" >&2
            exit 1
            ;;
    esac
}
assert_ir_dir_confined

files=(
    api__v1_openapi.json
    apis__admissionregistration.k8s.io__v1_openapi.json
    apis__admissionregistration.k8s.io__v1alpha1_openapi.json
    apis__admissionregistration.k8s.io__v1beta1_openapi.json
    apis__apiextensions.k8s.io__v1_openapi.json
    apis__apiregistration.k8s.io__v1_openapi.json
    apis__apps__v1_openapi.json
    apis__authentication.k8s.io__v1_openapi.json
    apis__authorization.k8s.io__v1_openapi.json
    apis__autoscaling__v1_openapi.json
    apis__autoscaling__v2_openapi.json
    apis__batch__v1_openapi.json
    apis__certificates.k8s.io__v1_openapi.json
    apis__certificates.k8s.io__v1beta1_openapi.json
    apis__coordination.k8s.io__v1_openapi.json
    apis__coordination.k8s.io__v1alpha2_openapi.json
    apis__coordination.k8s.io__v1beta1_openapi.json
    apis__discovery.k8s.io__v1_openapi.json
    apis__events.k8s.io__v1_openapi.json
    apis__flowcontrol.apiserver.k8s.io__v1_openapi.json
    apis__internal.apiserver.k8s.io__v1alpha1_openapi.json
    apis__lifecycle.k8s.io__v1alpha1_openapi.json
    apis__networking.k8s.io__v1_openapi.json
    apis__node.k8s.io__v1_openapi.json
    apis__policy__v1_openapi.json
    apis__rbac.authorization.k8s.io__v1_openapi.json
    apis__resource.k8s.io__v1_openapi.json
    apis__resource.k8s.io__v1alpha3_openapi.json
    apis__resource.k8s.io__v1beta1_openapi.json
    apis__resource.k8s.io__v1beta2_openapi.json
    apis__scheduling.k8s.io__v1_openapi.json
    apis__scheduling.k8s.io__v1alpha3_openapi.json
    apis__scheduling.k8s.io__v1beta1_openapi.json
    apis__storage.k8s.io__v1_openapi.json
    apis__storagemigration.k8s.io__v1_openapi.json
    apis__storagemigration.k8s.io__v1beta1_openapi.json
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
    # Re-check right before replacing: nothing above may have swapped a
    # component for a symlink while the extractor ran.
    assert_ir_dir_confined
    rm -rf -- "$ir_dir"
    mkdir -p -- "$ir_dir"
    assert_ir_dir_confined
    cp "$out"/*.json "$ir_dir/"
    echo "apigen IR $tag written to apigen/ir/$tag; now run: cargo xtask apigen"
fi
