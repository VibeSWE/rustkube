#!/usr/bin/env bash
# upstream-test-cmd.sh - the upstream baseline: runs upstream's own, unmodified
# hack/make-rules/test-cmd.sh (kube-apiserver + kube-controller-manager v1.38.0 release binaries on
# etcd, exactly its flags: token auth file, RBAC,AlwaysAllow, its admission set) for one plan.py
# shard (WHAT tokens), so a function that passes here and fails on RustKube (rk-test-cmd.sh) is a
# RustKube gap, not the venue.
#
# Usage: upstream-test-cmd.sh --w <fetch.sh dir> --what-file <shard.what> --out <dir> [--admission rustkube]
# Needs fetch.sh --side upstream first. Only two things differ from `make test-cmd`: `make` is a
# no-op on PATH (the binaries are the pinned release builds in _output/bin, see deviations.json
# D-BUILD) and shims.sh is sourced first (WHAT names for two oddly named functions + the inline
# api-resources step; see plan.py). Writes <out>/junit/junit_test-cmd.xml, <out>/test-cmd.log and
# <out>/exit. Exit 0 once the suite ran (results are the junit), 2 usage, 4 setup failure.
# --admission rustkube (deviations.json D-ADMISSION-VARIANT) runs a copy of test-cmd.sh whose only
# change is an empty DISABLE_ADMISSION_PLUGINS, i.e. upstream with RustKube's default admission
# plugins (ServiceAccount, DefaultTolerationSeconds, ...) enabled.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=""; WHAT_FILE=""; OUT=""; ADMISSION=upstream
while [ $# -gt 0 ]; do
  case "$1" in
    --w) W=$2; shift 2 ;;
    --what-file) WHAT_FILE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --admission) ADMISSION=$2; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -d "$W/k8s" ] && [ -s "$WHAT_FILE" ] && [ -n "$OUT" ] || { echo "need --w <dir with k8s/> --what-file <non-empty> --out <dir>"; exit 2; }
WHAT=$(cat "$WHAT_FILE")
[ -n "${WHAT// /}" ] || { echo "empty WHAT in $WHAT_FILE: refusing (that would run the whole suite)"; exit 2; }
mkdir -p "$OUT/junit" "$OUT/artifacts" "$OUT/stub"
OUT=$(cd "$OUT" && pwd); W=$(cd "$W" && pwd)
case "$ADMISSION" in upstream|rustkube) ;; *) echo "--admission must be upstream or rustkube"; exit 2 ;; esac
[ -x "$W/etcd/etcd" ] && [ -x "$W/k8s/_output/bin/kube-apiserver" ] || { echo "run fetch.sh --side upstream first"; exit 4; }

printf '#!/bin/sh\n# test-cmd.sh builds with make; the pinned release binaries are already in _output/bin\nexit 0\n' > "$OUT/stub/make"
chmod 0755 "$OUT/stub/make"

DRIVER=hack/make-rules/test-cmd.sh
if [ "$ADMISSION" = rustkube ]; then
  # D-ADMISSION-VARIANT: the copy sits next to the original so its KUBE_ROOT resolves the same.
  DRIVER=hack/make-rules/test-cmd.rk-admission.sh
  disable_line='  DISABLE_ADMISSION_PLUGINS="ServiceAccount,DefaultStorageClass,DefaultTolerationSeconds,MutatingAdmissionWebhook,ValidatingAdmissionWebhook,StorageObjectInUseProtection"'
  [ "$(grep -cxF -- "$disable_line" "$W/k8s/hack/make-rules/test-cmd.sh")" = 1 ] \
    || { echo "test-cmd.sh no longer has the expected DISABLE_ADMISSION_PLUGINS line"; exit 4; }
  python3 -I -c 'import sys; s=open(sys.argv[1]).read(); open(sys.argv[2],"w").write(s.replace(sys.argv[3], "  DISABLE_ADMISSION_PLUGINS=\"\"", 1))' \
    "$W/k8s/hack/make-rules/test-cmd.sh" "$W/k8s/$DRIVER" "$disable_line"
  diff "$W/k8s/hack/make-rules/test-cmd.sh" "$W/k8s/$DRIVER" || true
fi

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
  bash -c 'source "$1"; source "$2"' upstream-test-cmd "$HERE/shims.sh" "$DRIVER"
) > "$OUT/test-cmd.log" 2>&1 || rc=$?
echo "$rc" > "$OUT/exit"
grep -E '^(FAILED TESTS|\+\+\+ \[.*\] TESTS PASSED)' "$OUT/test-cmd.log" | tail -2 || true
[ -s "$OUT/junit/junit_test-cmd.xml" ] || { echo "no junit written (exit $rc); log tail:"; tail -40 "$OUT/test-cmd.log"; exit 4; }
echo "upstream shard done (test-cmd exit $rc)"
