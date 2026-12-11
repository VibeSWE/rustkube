#!/usr/bin/env bash
# upstream-test-cmd.sh - the upstream baseline: runs upstream's own, unmodified
# hack/make-rules/test-cmd.sh (kube-apiserver + kube-controller-manager v1.37.3 release binaries on
# etcd, exactly its flags: token auth file, RBAC,AlwaysAllow, its admission set) for one plan.py
# shard (WHAT tokens), so a function that passes here and fails on RustKube (rk-test-cmd.sh) is a
# RustKube gap, not the venue.
#
# Usage: upstream-test-cmd.sh --w <fetch.sh dir> --what-file <shard.what> --out <dir>
# Needs fetch.sh --side upstream first. Only two things differ from `make test-cmd`: `make` is a
# no-op on PATH (the binaries are the pinned release builds in _output/bin, see deviations.json
# D-BUILD) and shims.sh is sourced first (WHAT names for two oddly named functions + the inline
# api-resources step; see plan.py). Writes <out>/junit/junit_test-cmd.xml, <out>/test-cmd.log and
# <out>/exit. Exit 0 once the suite ran (results are the junit), 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=""; WHAT_FILE=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --w) W=$2; shift 2 ;;
    --what-file) WHAT_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -d "$W/k8s" ] && [ -s "$WHAT_FILE" ] && [ -n "$OUT" ] || { echo "need --w <dir with k8s/> --what-file <non-empty> --out <dir>"; exit 2; }
WHAT=$(cat "$WHAT_FILE")
[ -n "${WHAT// /}" ] || { echo "empty WHAT in $WHAT_FILE: refusing (that would run the whole suite)"; exit 2; }
mkdir -p "$OUT/junit" "$OUT/artifacts" "$OUT/stub"
OUT=$(cd "$OUT" && pwd); W=$(cd "$W" && pwd)
[ -x "$W/etcd/etcd" ] && [ -x "$W/k8s/_output/bin/kube-apiserver" ] || { echo "run fetch.sh --side upstream first"; exit 4; }

printf '#!/bin/sh\n# test-cmd.sh builds with make; the pinned release binaries are already in _output/bin\nexit 0\n' > "$OUT/stub/make"
chmod 0755 "$OUT/stub/make"

rc=0
(
  cd "$W/k8s"
  export PATH="$OUT/stub:$W/etcd:$PATH"
  # hack/lib/test.sh runs `tput setaf` when sourced (under errexit): it fails without a terminal
  # type that has colours (CI has none, or "dumb").
  tput setaf 0 >/dev/null 2>&1 || export TERM=xterm
  echo "TERM=${TERM}"
  # Fail early and readably if the upstream libraries cannot even be sourced here.
  if ! bash -c 'set -eu -o pipefail; KUBE_ROOT=.; source hack/lib/init.sh; source hack/lib/test.sh' >/dev/null 2>&1; then
    echo "sourcing hack/lib/{init,test}.sh fails:"
    bash -x -c 'set -eu -o pipefail; KUBE_ROOT=.; source hack/lib/init.sh; source hack/lib/test.sh' 2>&1 | tail -25
    exit 4
  fi
  export WHAT KUBE_JUNIT_REPORT_DIR="$OUT/junit" ARTIFACTS="$OUT/artifacts"
  # D-SKEW: upstream runTests adds --match-server-version unless ALLOW_SKEW is set (both sides).
  export ALLOW_SKEW=true
  # shellcheck disable=SC2016 # expanded by the inner bash
  exec bash -c 'source "$1"; source hack/make-rules/test-cmd.sh' upstream-test-cmd "$HERE/shims.sh"
) > "$OUT/test-cmd.log" 2>&1 || rc=$?
echo "$rc" > "$OUT/exit"
grep -E '^(FAILED TESTS|\+\+\+ \[.*\] TESTS PASSED)' "$OUT/test-cmd.log" | tail -2 || true
[ -s "$OUT/junit/junit_test-cmd.xml" ] || { echo "no junit written (exit $rc); log tail:"; tail -40 "$OUT/test-cmd.log"; exit 4; }
echo "upstream shard done (test-cmd exit $rc)"
