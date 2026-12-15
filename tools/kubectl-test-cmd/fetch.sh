#!/usr/bin/env bash
# fetch.sh - stage the pinned upstream kubectl command suite for tools/kubectl-test-cmd.
#
# Usage: fetch.sh --dir <W> --side rustkube|upstream
#
# Writes <W>/k8s: the kubernetes/kubernetes tree at pins.json `commit` (sparse: hack/, test/cmd/,
# the fixtures and shell2junit only), after checking that the `tag` still peels to that commit,
# plus <W>/k8s/_output/bin (THIS_PLATFORM_BIN of hack/lib/init.sh) holding the sha256-verified
# release binaries the side needs: kubectl + kubectl-convert on both sides, kube-apiserver +
# kube-controller-manager on the upstream side, and <W>/etcd/etcd (upstream side; put it on PATH).
# No Go build of Kubernetes. Exit 0 ok, 2 usage, 4 fetch or verification failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
W=""; SIDE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) W=$2; shift 2 ;;
    --side) SIDE=$2; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
case "$SIDE" in rustkube|upstream) ;; *) SIDE="" ;; esac
if [ -z "$W" ] || [ -z "$SIDE" ]; then echo "need --dir <W> --side rustkube|upstream"; exit 2; fi
mkdir -p "$W"
W=$(cd "$W" && pwd)

pin() { # pin <key>... : one value of pins.json (a list prints one item per line)
  python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d = d[k]
print(d if isinstance(d, str) else "\n".join(d))' "$HERE/pins.json" "$@"
}
TAG=$(pin tag); COMMIT=$(pin commit); URL=$(pin repo)

fetch() { # url sha256 dest
  if [ -s "$3" ] && echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null; then return 0; fi
  curl -fsSL --retry 3 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --quiet - || { echo "sha256 mismatch for $1"; exit 4; }
  mv "$3.part" "$3"
}

# 1. The tree, by commit (git checks the content); the tag must still name that commit.
peeled=$(git ls-remote "$URL" "refs/tags/$TAG^{}" | cut -f1)
[ "$peeled" = "$COMMIT" ] || { echo "tag $TAG peels to '${peeled}', pins.json says $COMMIT: refusing"; exit 4; }
K=$W/k8s
if [ "$(git -C "$K" rev-parse HEAD 2>/dev/null)" != "$COMMIT" ]; then
  rm -rf "$K"
  git init -q "$K"
  git -C "$K" remote add origin "$URL"
  mapfile -t paths < <(pin sparse_paths)
  git -C "$K" sparse-checkout set --no-cone "${paths[@]}"
  git -C "$K" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$K" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[ "$(git -C "$K" rev-parse HEAD)" = "$COMMIT" ] || { echo "checkout is not $COMMIT"; exit 4; }
if [ ! -f "$K/hack/make-rules/test-cmd.sh" ] || [ ! -f "$K/test/cmd/legacy-script.sh" ]; then echo "sparse checkout incomplete"; exit 4; fi

# 2. Binaries into THIS_PLATFORM_BIN.
B=$K/_output/bin
mkdir -p "$B"
slot=$(pin kubectl_slot)
kurl=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["kubectl"][sys.argv[2]]["artifacts"]["linux/amd64"]["url"])' "$REPO/tools/kubectl-skew-harness/versions.json" "$slot")
ksha=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["kubectl"][sys.argv[2]]["artifacts"]["linux/amd64"]["sha256"])' "$REPO/tools/kubectl-skew-harness/versions.json" "$slot")
case "$kurl" in */"$TAG"/*) ;; *) echo "kubectl slot $slot ($kurl) is not $TAG"; exit 4 ;; esac
fetch "$kurl" "$ksha" "$B/kubectl"
for name in $(python3 -I -c 'import json,sys; print(" ".join(k for k,v in json.load(open(sys.argv[1]))["binaries"].items() if sys.argv[2] in v["sides"]))' "$HERE/pins.json" "$SIDE"); do
  fetch "$(pin binaries "$name" url)" "$(pin binaries "$name" sha256)" "$B/$name"
done
chmod 0755 "$B"/*

# 3. etcd (upstream side only: RustKube embeds its store).
if [ "$SIDE" = upstream ]; then
  mkdir -p "$W/etcd"
  fetch "$(pin etcd url)" "$(pin etcd sha256)" "$W/etcd/etcd.tgz"
  tar -xzf "$W/etcd/etcd.tgz" -C "$W/etcd" --strip-components=1 "$(pin etcd member)"
  "$W/etcd/etcd" --version | head -1
fi
"$B/kubectl" version --client=true
echo "staged $TAG @ $COMMIT for the $SIDE side in $W"
