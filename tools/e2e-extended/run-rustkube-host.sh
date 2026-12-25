#!/usr/bin/env bash
# run-rustkube-host.sh - the RustKube side of run-upstream-host.sh: one plan.py shard on a one-node
# `sudo rustkube server` (README's quick start) in this host's own network namespace.
#
# Usage: sudo run-rustkube-host.sh --rustkube <bin> --focus-file <shard.focus> --out <dir> [--procs N] [--check <script>]
# Needs root on a fresh host (GitHub-hosted ubuntu runner) with containernetworking-plugins installed,
# Docker/containerd stopped and swap off. Writes <out>/junit_01.xml, ginkgo.log, server.log, cluster.txt.
# Exit 0 once ginkgo ran, 1 --check failed, 2 usage, 4 setup failure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/e2e-extended/host-common.sh
. "$HERE/host-common.sh"
host_args "$@"
[ -x "$RK" ] || { echo "need --rustkube <bin>"; exit 2; }
[ ! -e /var/lib/rustkube ] || { echo "/var/lib/rustkube exists: run on a fresh host"; exit 4; }
fetch_suite

say "starting rustkube server"
"$RK" server --kubelet-port 10250 > "$OUT/server.stdout" 2> "$OUT/server.log" &
SRV=$!
trap 'kill -TERM "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true' EXIT
KC=""
for _ in $(seq 1 600); do
  KC=$(sed -n 's/^next: export KUBECONFIG=\([^ ]*\) && kubectl get nodes$/\1/p' "$OUT/server.stdout" | head -1)
  [ -z "$KC" ] || break
  kill -0 "$SRV" 2>/dev/null || { tail -50 "$OUT/server.log"; echo "server exited before ready"; exit 4; }
  sleep 0.5
done
[ -n "$KC" ] || { tail -50 "$OUT/server.log"; echo "server never printed its next: line"; exit 4; }
"$KUBECTL" --kubeconfig "$KC" wait --for=condition=Ready nodes --all --timeout=300s
run_suite "$KC"
# After the specs: --check <script> gets kubectl and the kubeconfig; its failure is exit 1.
if [ -n "$CHECK" ]; then bash "$CHECK" "$KUBECTL" "$KC" 2>&1 | tee "$OUT/check.txt"; fi
