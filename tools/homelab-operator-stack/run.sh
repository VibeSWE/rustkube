#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate `test-homelab-operator-stack` (public part):
# installs pinned, sha256-verified PUBLIC upstream operator charts
# (`versions.json`: cert-manager, KEDA, external-secrets) into isolated
# `rk-opstack-<run-id>` namespaces on a staging RustKube cluster, verifies
# CRDs Established, webhooks/APIServices Ready/Available, real reconciliation
# (self-signed X.509 issuance, ScaledObject -> External-metric HPA scaling,
# fake-provider ExternalSecret sync), then tears down in finalizer-safe,
# ownership-scoped order and writes a scrubbed JSON report.
#
# Only synthetic names (`example.invalid`, `cluster.local`) and public charts
# are used.  The kubeconfig is passed by path; the harness reads it only to
# validate it (strict parse, forbidden fields) and never reports it.
#
# Usage:
#   tools/homelab-operator-stack/run.sh --kubeconfig <path> [--report-out <file>] \
#       [--operators cert-manager,keda,external-secrets] [--allow-control] \
#       [--soak-seconds N] [--offline] [--timeout-scale F]
#   tools/homelab-operator-stack/run.sh --plan-only       # no cluster contact
#   tools/homelab-operator-stack/run.sh unit              # offline unit + mutation tests (-O0/-O1/-O2)
#
# Environment knobs:
#   KUBECTL=<path>   kubectl binary (default: kubectl on PATH)
#   HELM=<path>      helm v3+/v4 binary (default: helm on PATH)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
py=(python3 -I -B)

if [[ "${1:-}" == "unit" ]]; then
    shift
    for opt in "" "-O" "-OO"; do
        echo "==> [test-homelab-operator-stack] unit tests (python3 ${opt:--O0})"
        # shellcheck disable=SC2086
        (cd "$script_dir" && python3 -B $opt -m unittest discover -s "$script_dir" -p 'test_unit.py' "$@")
    done
    exit 0
fi

# Always exec Python: it performs the kubectl/helm presence checks itself so
# a missing tool (or any usage error) still publishes a FAIL --report-out.
exec "${py[@]}" "$script_dir/test_operator_stack.py" --kubectl "${KUBECTL:-kubectl}" --helm "${HELM:-helm}" "$@"
