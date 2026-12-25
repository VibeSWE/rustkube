# shellcheck shell=bash
# host-common.sh - sourced by run-rustkube-host.sh and run-upstream-host.sh: the arguments, the pinned
# suite and THE one e2e.test invocation both sides use. Not executable on its own.
K8S=v1.38.0
HERE_COMMON=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# pin <NAME>: a version or sha256 the node suite's scripts and run-upstream-kind.sh already pin.
pin() {
  sed -n "s/^$1=//p" "$HERE_COMMON/../e2e-node/common.sh" "$HERE_COMMON/../e2e-node/run-upstream.sh" \
    "$HERE_COMMON/run-upstream-kind.sh" | head -1
}
say() { echo "[$(date +%FT%T)] $*"; }
fetch() { # url sha256 dest
  curl -fsSL --retry 8 --retry-all-errors --connect-timeout 20 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { echo "sha256 mismatch for $1"; exit 4; }
}

# host_args <args...>: sets FOCUS, OUT, PROCS and (for RustKube) RK and CHECK.
# shellcheck disable=SC2034
host_args() {
  local focus_file=""
  OUT=""; PROCS=2; RK=""; CHECK=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --rustkube) RK=$2; shift 2 ;;
      --check) CHECK=$2; shift 2 ;;
      --focus-file) focus_file=$2; shift 2 ;;
      --out) OUT=$2; shift 2 ;;
      --procs) PROCS=$2; shift 2 ;;
      *) echo "unknown arg $1"; exit 2 ;;
    esac
  done
  [ -s "$focus_file" ] && [ -n "$OUT" ] || { echo "need --focus-file <non-empty file> and --out <dir>"; exit 2; }
  [[ "$PROCS" =~ ^[1-9][0-9]?$ ]] || { echo "bad --procs"; exit 2; }
  [ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
  FOCUS=$(cat "$focus_file")
  mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
}

SUITE=${RUNNER_TEMP:-/tmp}/rk-ext-suite
T=$SUITE/kubernetes/test/bin
KUBECTL=$SUITE/kubectl
fetch_suite() {
  mkdir -p "$SUITE"
  fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubectl" "$(pin KUBECTL_SHA256)" "$KUBECTL"
  chmod 0755 "$KUBECTL"
  fetch "https://dl.k8s.io/$K8S/kubernetes-test-linux-amd64.tar.gz" "$(pin KT_SHA256)" "$SUITE/kt.tgz"
  tar -xzf "$SUITE/kt.tgz" -C "$SUITE" kubernetes/test/bin/e2e.test kubernetes/test/bin/ginkgo
}

# run_suite <kubeconfig>: spec failures are in <out>/junit_01.xml; only a missing JUnit fails.
run_suite() {
  local rc=0
  { "$KUBECTL" --kubeconfig "$1" version; "$KUBECTL" --kubeconfig "$1" get nodes,pods -A -o wide; } > "$OUT/cluster.txt" 2>&1 || true
  ( cd "$OUT" && timeout -k 120 100m "$T/ginkgo" --procs="$PROCS" --timeout=95m --no-color --poll-progress-after=20m \
      --focus="$FOCUS" ${SKIP:+--skip="$SKIP"} "$T/e2e.test" -- --kubeconfig="$1" --provider=skeleton --kubectl-path="$KUBECTL" \
      --report-dir="$OUT" --e2e-output-dir="$OUT" --allowed-not-ready-nodes=0 --num-nodes=1 ) > "$OUT/ginkgo.log" 2>&1 || rc=$?
  say "ginkgo exit $rc: $(grep -oE 'Ran [0-9]+ of [0-9]+ Specs in [0-9.]+ seconds' "$OUT/ginkgo.log" | tail -1)"
  [ -s "$OUT/junit_01.xml" ] || { tail -40 "$OUT/ginkgo.log"; echo "no junit_01.xml (ginkgo exit $rc)"; exit 4; }
}
