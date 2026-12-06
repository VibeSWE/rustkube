#!/usr/bin/env bash
# Phase-3 test-gate `test-release-artifact-qualify` wrapper: qualify the exact
# PGO release artifact (inventory + ci-tier1 size budgets, SHA256SUMS /
# artifact digest, ELF hardening + linkage, --version provenance, and a live
# loopback smoke of rustkube-server-single).
#
# Usage:
#   tools/release-artifact-qualify/run.sh (--tarball <release.tar[.gz|.xz]> | --bin-dir <release-dir>) \
#       --sbom <spdx-or-cyclonedx.json> --pgo-provenance <json> --conformance-evidence <json> \
#       --chaos-evidence <json> --three-node-evidence <json> \
#       [--report-out report.json] [--write-sha256sums <release-dir>/SHA256SUMS] \
#       [--expect-artifact-digest <hex>] [--no-smoke] [--max-cold-start-ms N] [--max-idle-rss-kib N]
#   counts_for_gate=true requires the tarball, SBOM and all four digest-bound evidence files;
#   a --bin-dir-only run is PARTIAL-PASS with an explicit missing_evidence list.
#   tools/release-artifact-qualify/run.sh --self-test
#       unit tests at python -O0/-O1/-O2 plus mutation checks (no artifacts, no network).
#
# Exit codes: 0 PASS (counts_for_gate=true), 1 FAIL or PARTIAL-PASS, 2 usage/environment error.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)

if [[ "${1:-}" == "--self-test" ]]; then
    shift
    if (( $# > 0 )); then
        echo "--self-test takes no further arguments" >&2
        exit 2
    fi
    py_cache_dir=$(mktemp -d)
    trap 'rm -rf "$py_cache_dir"' EXIT
    for opt in "" "-O" "-OO"; do
        echo "==> [release-artifact-qualify] unit tests (python ${opt:--O0})"
        # shellcheck disable=SC2086 # $opt is intentionally empty or a single flag
        RK_QUALIFY_SKIP_MUTATION=1 PYTHONPYCACHEPREFIX="$py_cache_dir" \
            python3 $opt -m unittest discover -s "$script_dir" -p 'test_unit.py' -v
    done
    echo "==> [release-artifact-qualify] mutation checks"
    PYTHONPYCACHEPREFIX="$py_cache_dir" python3 "$script_dir/mutation_check.py"
    exit 0
fi

exec python3 "$script_dir/qualify_artifact.py" "$@"
