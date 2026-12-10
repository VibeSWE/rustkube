#!/usr/bin/env bash
# Phase-3 test-gate `test-e2e-disruptive` (docs/build-graph/graph.yaml):
# Runs unmodified, SHA-256-verified upstream `kubernetes/kubernetes` `e2e.test`
# `[Disruptive]` and `[Serial]` core-recovery focuses (tools/e2e-disruptive/focuses.json)
# over native protobuf across 3 consecutive runs against a throwaway multi-node
# RustKube HA cluster.
#
# Usage:
#   Hermetic self-test + mutation-killing suite (no cluster or e2e.test needed):
#     tools/e2e-disruptive/run.sh --self-test
#
#   Release-gate run against a throwaway 3-node RustKube HA cluster (the
#   e2e.test binary must be the upstream v1.37.3 release whose SHA-256 is pinned
#   per platform in focuses.json; no --e2e-sha256 override is accepted here):
#     tools/e2e-disruptive/run.sh \
#       --kubeconfig <path> \
#       --confirm-context <context-name> \
#       --allow-disruptive-cluster \
#       --e2e-bin <path/to/e2e.test> \
#       --ha-chaos-report <path/to/test-ha-chaos-report.json> \
#       --crash-powerloss-report <path/to/test-crash-powerloss-report.json> \
#       --rustkube-bin <path/to/deployed/rustkube-server-single> \
#       --server-pid <PID of the running rustkube-server-single serving the API> \
#       --runs 3 \
#       --require-multi-node \
#       --ledger-out <path/to/disruptive-ledger.json>
#
#   --server-pid binds the RUNNING server to --rustkube-bin: /proc/<pid>/exe
#   must hash to the --rustkube-bin digest before and after /version and after
#   the run, and that PID must own the only TCP LISTEN socket of the
#   kubeconfig's API host:port, which must be a LITERAL local IP of this host
#   (e.g. https://127.0.0.1:<port> or https://[::1]:<port>; any DNS name,
#   even localhost, is refused because DNS may re-route kubectl / e2e.test)
#   in the same network namespace (a load-balanced or remote endpoint is
#   refused, because it may route e2e.test to another replica). Run the harness as the
#   server's user or root so /proc/<pid>/fd is readable. It may be omitted
#   only when /version reports a build-specific
#   gitCommit (40-hex / sha256 digest) embedded in --rustkube-bin; the generic
#   gitVersion "v1.37.3" never binds a build, so without either proof the run
#   is refused in release-gate mode and never earns release credit.
#
#   Diagnostic runs (never count for the gate): add --allow-non-gate-runs
#   (enables --e2e-sha256 overrides, --runs < 3, reduced floors) and/or
#   --no-companion-gates (records gate_exclusions).
#
# Pass `--help` for all options. Invalid arguments still replace an existing
# --ledger-out with a FAIL ledger before exiting 2.
#
# Signals: `exec` replaces this shell with the Python harness, so SIGTERM /
# SIGINT / SIGHUP are delivered straight to it. Its handler only records the
# signal; the harness acts on it at explicit checkpoints, tears every child
# process group down (SIGTERM -> SIGKILL, leader kept unreaped until the last
# group signal), sweeps the child registry, removes its private workdir, and
# publishes an atomic FAIL ledger before exiting 128+signum. Shell traps here
# would be dropped by `exec`, so none are set.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 -B "${script_dir}/test_e2e_disruptive.py" "$@"
