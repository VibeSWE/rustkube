#!/usr/bin/env bash
# build-tools.sh - fetches and builds every pinned input of the clusterloader2 harness into one
# directory (see pins.env):
#   clusterloader      kubernetes/perf-tests clusterloader2 at PERF_TESTS_SHA (go build ./cmd)
#   testing/           that commit's clusterloader2/testing tree (the upstream load/density configs)
#   prometheus-rules.yaml  that commit's recording rules (cl2report.py checks its own rules against it)
#   kubemark           kubernetes/kubernetes cmd/kubemark at KUBEMARK_VERSION (hollow nodes, upstream side)
#   prometheus         prometheus PROMETHEUS_VERSION (sha256-pinned release tarball)
#   kind, kubectl      sha256-pinned, the same pins as tools/e2e-extended/run-upstream-kind.sh
#
# Usage: build-tools.sh --out <dir> [--skip-kubemark]
# Needs git, curl and a Go toolchain (GOTOOLCHAIN=auto fetches the exact version each go.mod asks for).
# Exit 0 ok, 2 usage, 4 a fetch/build failed or a checksum did not match.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/clusterloader2/pins.env
. "$HERE/pins.env"
OUT=""; SKIP_KUBEMARK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --skip-kubemark) SKIP_KUBEMARK=1; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { echo "need --out <dir>"; exit 2; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export GOTOOLCHAIN=auto GOFLAGS=-trimpath CGO_ENABLED=0
say() { echo "[$(date +%FT%T)] $*"; }
fetch() { # url sha256 dest
  if [ -s "$3" ] && echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null; then return 0; fi
  curl -fsSL --retry 3 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --quiet - || { echo "sha256 mismatch for $1"; exit 4; }
  mv "$3.part" "$3"
}
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA256" "$OUT/kind"
fetch "https://dl.k8s.io/release/$K8S_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$OUT/kubectl"
chmod 0755 "$OUT/kind" "$OUT/kubectl"

if [ ! -x "$OUT/prometheus" ]; then
  say "prometheus $PROMETHEUS_VERSION"
  fetch "https://github.com/prometheus/prometheus/releases/download/v$PROMETHEUS_VERSION/prometheus-$PROMETHEUS_VERSION.linux-amd64.tar.gz" \
    "$PROMETHEUS_SHA256" "$W/prom.tgz"
  tar -xzf "$W/prom.tgz" -C "$W"
  install -m 0755 "$W/prometheus-$PROMETHEUS_VERSION.linux-amd64/prometheus" "$OUT/prometheus"
  install -m 0755 "$W/prometheus-$PROMETHEUS_VERSION.linux-amd64/promtool" "$OUT/promtool"
fi

if [ ! -x "$OUT/clusterloader" ]; then
  say "clusterloader2 @ $PERF_TESTS_SHA"
  git init -q "$W/pt"
  git -C "$W/pt" fetch -q --depth 1 https://github.com/kubernetes/perf-tests "$PERF_TESTS_SHA"
  git -C "$W/pt" checkout -q FETCH_HEAD
  got=$(git -C "$W/pt" rev-parse HEAD)
  [ "$got" = "$PERF_TESTS_SHA" ] || { echo "perf-tests fetched $got, want $PERF_TESTS_SHA"; exit 4; }
  ( cd "$W/pt/clusterloader2" && go build -o "$OUT/clusterloader" ./cmd/ ) || { echo "clusterloader2 build failed"; exit 4; }
  rm -rf "$OUT/testing"
  cp -r "$W/pt/clusterloader2/testing" "$OUT/testing"
  cp "$W/pt/clusterloader2/pkg/prometheus/manifests/prometheus-rules.yaml" "$OUT/prometheus-rules.yaml"
fi

if [ "$SKIP_KUBEMARK" = 0 ] && [ ! -x "$OUT/kubemark" ]; then
  say "kubemark @ kubernetes $KUBEMARK_VERSION"
  git clone -q --depth 1 --branch "$KUBEMARK_VERSION" https://github.com/kubernetes/kubernetes "$W/k8s"
  # The release's own version stamp, so the hollow nodes report the version they were built from.
  ldf="-X k8s.io/component-base/version.gitVersion=$KUBEMARK_VERSION -X k8s.io/client-go/pkg/version.gitVersion=$KUBEMARK_VERSION"
  ( cd "$W/k8s" && go build -ldflags "$ldf" -o "$OUT/kubemark" ./cmd/kubemark ) || { echo "kubemark build failed"; exit 4; }
  echo "kubemark $KUBEMARK_VERSION $(git -C "$W/k8s" rev-parse HEAD)" > "$OUT/kubemark.version"
fi

{ echo "perf-tests $PERF_TESTS_SHA"; echo "kubernetes $K8S_VERSION"; echo "kind $KIND_VERSION"
  echo "prometheus $PROMETHEUS_VERSION"; [ -s "$OUT/kubemark.version" ] && cat "$OUT/kubemark.version"; } > "$OUT/VERSIONS.txt"
ls -l "$OUT"
