#!/usr/bin/env bash
# rk-test-cmd.sh - run one plan.py shard of the upstream kubectl command suite (kubernetes test/cmd
# v1.38.0, unmodified scripts) against a single-node `rustkube server` instead of kube-apiserver +
# kube-controller-manager. rk-driver.sh mirrors upstream hack/make-rules/test-cmd.sh; every
# difference is listed in deviations.json. The upstream baseline is upstream-test-cmd.sh.
#
# Usage: rk-test-cmd.sh --w <fetch.sh dir> --bin <rustkube binary> --what-file <shard.what> --out <dir>
# Needs fetch.sh --side rustkube first, openssl and curl. Runs as an ordinary user (no root, no
# kubelet, no runtime). Writes <out>/junit/junit_test-cmd.xml, <out>/test-cmd.log,
# <out>/artifacts/rustkube-server.log and <out>/exit. Exit 0 once the suite ran (results are the
# junit), 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=""; BIN=""; WHAT_FILE=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --w) W=$2; shift 2 ;;
    --bin) BIN=$2; shift 2 ;;
    --what-file) WHAT_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -d "$W/k8s" ] && [ -x "$BIN" ] && [ -s "$WHAT_FILE" ] && [ -n "$OUT" ] \
  || { echo "need --w <dir with k8s/> --bin <rustkube> --what-file <non-empty> --out <dir>"; exit 2; }
WHAT=$(cat "$WHAT_FILE")
[ -n "${WHAT// /}" ] || { echo "empty WHAT in $WHAT_FILE: refusing (that would run the whole suite)"; exit 2; }
[ "$(id -u)" != 0 ] || { echo "run as an ordinary user: test-cmd needs no node, and root would make rustkube start one"; exit 2; }
mkdir -p "$OUT/junit" "$OUT/artifacts" "$OUT/stub"
OUT=$(cd "$OUT" && pwd); W=$(cd "$W" && pwd); BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
if ! command -v openssl >/dev/null || ! command -v curl >/dev/null; then echo "need openssl and curl"; exit 4; fi

# D-BUILD: test-cmd.sh builds kubectl with make; the pinned release kubectl is in _output/bin.
printf '#!/bin/sh\n# test-cmd builds with make; the pinned release binaries are already in _output/bin\nexit 0\n' > "$OUT/stub/make"
chmod 0755 "$OUT/stub/make"

SCRATCH=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rk-test-cmd.XXXXXX")
rc=0
(
  # Keep the previous shard's namespace and the user's context out of
  # this cluster. The config directory must not contain the cert directory
  # or kubectl will make certificate paths relative in config view.
  client_dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/kubectl-config.XXXXXX")
  trap 'rm -rf -- "$client_dir"' EXIT
  export KUBECONFIG="$client_dir/config"
  # run_kubectl_help_tests changes LANG for each translation. Inherited
  # locale overrides mask it, and logging.sh uses V in arithmetic.
  unset LC_ALL LC_MESSAGES LANGUAGE
  export LANG=C.UTF-8
  [[ ${V:-0} =~ ^[0-9]+$ ]] || unset V
  cd "$W/k8s"
  export PATH="$OUT/stub:$PATH"
  # D-CERTDIR copies only apiserver.crt. Keep it with this shard so a later
  # upstream apiserver never sees a certificate without a matching key.
  export TMPDIR="$SCRATCH"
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
  export RK_BIN="$BIN" RK_DATA="$SCRATCH/data" RK_HERE="$HERE"
  bash "$HERE/rk-driver.sh"
) > "$OUT/test-cmd.log" 2>&1 || rc=$?
echo "$rc" > "$OUT/exit"
# The driver's EXIT trap kill -9s the server; make sure nothing outlives the shard.
pkill -9 -f -- "--data-dir $SCRATCH/data" 2>/dev/null || true
rm -rf "$SCRATCH"
grep -E '^(FAILED TESTS|\+\+\+ \[.*\] TESTS PASSED)' "$OUT/test-cmd.log" | tail -2 || true
[ -s "$OUT/junit/junit_test-cmd.xml" ] || { echo "no junit written (exit $rc); log tail:"; tail -40 "$OUT/test-cmd.log"; exit 4; }
echo "rustkube shard done (test-cmd exit $rc)"
