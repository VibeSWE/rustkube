#!/usr/bin/env bash
# Phase-3 test-gate `test-release-artifact-qualify` wrapper: qualify the exact
# release artifact (inventory + ci-tier1 size budgets, SHA256SUMS / artifact
# digest, ELF hardening + linkage, --version provenance, a live loopback smoke
# of rustkube-server-single, SBOM + digest-bound release evidence).
#
# Usage:
#   1. Produce the artifact + evidence for a CUT RC (no rebuild; from <rc>/bin and the RC's gate outputs):
#   tools/release-artifact-qualify/run.sh --package-rc package --rc <rc>/manifest.json --repo <git repo> --out-dir <out>
#       -> <out>/rustkube-<rc>.tar.gz (deterministic), <out>/rustkube-<rc>.cdx.json (CycloneDX SBOM from
#          Cargo.lock at the RC commit), <out>/SHA256SUMS, <out>/package.json (artifact_digest)
#   tools/release-artifact-qualify/run.sh --package-rc conformance --rc <m> --run-dir <nightly run dir> --out <json>
#   tools/release-artifact-qualify/run.sh --package-rc chaos --rc <m> --report <crash-powerloss report> --out <json>
#   tools/release-artifact-qualify/run.sh --package-rc three-node --rc <m> \
#       --measurement <three-rustkube>/rkvenue-out/three-node-measurement.json \
#       --baseline-measurement <three-k3s>/rkvenue-out/three-node-measurement.json --out <json>
#       (both from tools/bench-vs-k3s-baseline/venue, same venue/pods/settle/window, else refused.
#        F-095 ruling 2026-12-09: hard gate per node RustKube idle wakeups/s <= K3s, same scope; the
#        ADR-024 < 6/s goal is reported as adr_goal_6_per_s_met and does not block)
#       (exit 0 = written + pass, 1 = written but result fail, 2 = refused: input not bound to the RC)
#   2. Qualify:
#   tools/release-artifact-qualify/run.sh (--tarball <release.tar[.gz|.xz]> | --bin-dir <release-dir>) \
#       --sbom <spdx-or-cyclonedx.json> --conformance-evidence <json> --chaos-evidence <json> \
#       --three-node-evidence <json> [--pgo-provenance <json>] [--rc <rc>/manifest.json] \
#       [--report-out report.json] [--write-sha256sums <release-dir>/SHA256SUMS] \
#       [--expect-artifact-digest <hex>] [--no-smoke] [--max-cold-start-ms N] [--max-idle-rss-kib N]
#   Multicall RCs (manifest multicall_aliases): the tarball holds ONE rustkube ELF + SHA256SUMS (+ rk-shadow-mirror)
#   and `<alias> -> rustkube` symlinks (aliases are not in SHA256SUMS); rc1-style 5-binary RCs are unchanged.
#   The multicall rustkube size is INFORMATIONAL vs the 48 MiB reference (user decision 2026-12-08: size cap removed
#   for now) but it is still fully ELF-checked; rc1-style RCs keep the size gate.
#   counts_for_gate=true requires the tarball, SBOM and the conformance, chaos and three-node evidence,
#   all bound to artifact_digest (with --rc the SBOM must also declare rustkube:commit = RC commit).
#   PGO is optional (supervisor ruling 2026-12-08): absent -> report "pgo": "none" and the run can still
#   count; a supplied --pgo-provenance must be valid and digest-bound or the run FAILs.
#   A --bin-dir-only run is PARTIAL-PASS with an explicit missing_evidence list.
#   tools/release-artifact-qualify/run.sh --self-test
#       unit tests (qualifier + producer) at python -O0/-O1/-O2 plus mutation checks (no artifacts, no network).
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
            python3 $opt -m unittest discover -s "$script_dir" -p 'test_*.py' -v
    done
    echo "==> [release-artifact-qualify] mutation checks"
    PYTHONPYCACHEPREFIX="$py_cache_dir" python3 "$script_dir/mutation_check.py"
    exit 0
fi

if [[ "${1:-}" == "--package-rc" ]]; then
    shift
    exec python3 "$script_dir/package_rc.py" "$@"
fi

exec python3 "$script_dir/qualify_artifact.py" "$@"
