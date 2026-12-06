#!/usr/bin/env bash
# Regenerates rk-controller-manager's pinned pod-template-hash golden vectors
# with the real upstream `controller.ComputeHash`.
#
#   K8S_SRC=~/k8s-src tools/pod-template-hash-golden/run.sh
#
# K8S_SRC must be a Kubernetes v1.37.3 source checkout (with vendor/) and a Go
# toolchain matching its .go-version must be on PATH. Reads
# crates/rk-controller-manager/src/template_hash/testdata/corpus.json and
# overwrites golden.json next to it.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
k8s_src=${K8S_SRC:?set K8S_SRC to a kubernetes v1.37.3 checkout}
testdata="$repo_root/crates/rk-controller-manager/src/template_hash/testdata"

dst="$k8s_src/cmd/pod-template-hash-golden"
mkdir -p "$dst"
sed '/^\/\/go:build ignore$/d' "$here/main.go" > "$dst/main.go"
trap 'rm -rf "$dst"' EXIT

(cd "$k8s_src" && go run ./cmd/pod-template-hash-golden corpus "$testdata/corpus.json") > "$testdata/golden.json.tmp"
mv "$testdata/golden.json.tmp" "$testdata/golden.json"
echo "wrote $testdata/golden.json"
