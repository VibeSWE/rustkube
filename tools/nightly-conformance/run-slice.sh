#!/usr/bin/env bash
# Root. run-slice.sh <slice>: upstream v1.37.3 e2e.test on the [Conformance] specs in slices/<slice>.regex.
# Output: $C/out/<slice>/{ginkgo.log,junit_01.xml,server.log}; EXIT line appended to ginkgo.log.
# Ginkgo suite timeout 72m (graceful, still writes JUnit); hard kill at 78m.
set -uo pipefail
C=/var/tmp/rk-conf-nightly
N=$1
O=${RK_OUT:-$C/out}/$N
mkdir -p "$O"
FOCUS=$(cat "${RK_SLICES:-$C/slices}/$N.regex")
T=$C/kt/kubernetes/test/bin
cd "$O"
export PATH=$C/upstream/bin:$PATH HOME=/root
timeout -k 120 78m "$T/ginkgo" --procs="${PROCS:-3}" --timeout=72m --no-color --poll-progress-after=20m \
  --focus="$FOCUS" "$T/e2e.test" -- \
  --kubeconfig="$C/admin.kubeconfig" --provider=skeleton --kubectl-path="$C/upstream/bin/kubectl" \
  --report-dir="$O" --e2e-output-dir="$O" \
  --allowed-not-ready-nodes=0 > "$O/ginkgo.log" 2>&1
rc=$?
cp "$C/work/server.log" "$O/server.log" 2>/dev/null
echo "EXIT=$rc" >> "$O/ginkgo.log"
