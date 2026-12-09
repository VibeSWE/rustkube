#!/usr/bin/env bash
# Appends the venue/provenance notes the verifier requires to a nightly-2n run dir's META (keys are
# new; nightly-2n's own keys are untouched). Usage: rc4-meta-note.sh <run-dir>
set -euo pipefail
M=$1/META; [ -f "$M" ] || { echo "no META in $1"; exit 0; }
cat >> "$M" <<NOTE
VENUE_HOST=GitHub Actions hosted runner ubuntu-24.04 (${GITHUB_REPOSITORY} run ${GITHUB_RUN_ID} attempt ${GITHUB_RUN_ATTEMPT}, workflow ref ${GITHUB_REF_NAME} @ ${GITHUB_SHA:0:8}); two systemd-nspawn nodes (tools/nightly-conformance/setup-nspawn.sh), not the gboat venue of rc4 run A
BINARIES_ORIGIN=rustkube rebuilt from e595dd11 on GHA (release, rustc 1.100.1, CARGO_HOME=/root/.cargo); sha256 required equal to the rc4 manifest in the build job and re-verified by rc.py verify here
SEEDED_STATE=RK_NIGHTLY_HOME seeded from rc4 run A (gboat nspawn venue) for the ledger/baseline only: pass-ledger.txt (456 ids), ratchet.log, gates.txt, run A 2026-12-09-e595dd11-2n-1324 META+results; serial-passes.tsv NOT seeded (serial R1 runs in this job); verdict from this run's own junit/ginkgo
NOTE
echo "META notes appended to $M"
