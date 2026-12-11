#!/usr/bin/env bash
# Appends the venue/provenance notes the verifier requires to a nightly-2n run dir's META (keys are
# new; nightly-2n's own keys are untouched). Usage: rc10-meta-note.sh <run-dir>
set -euo pipefail
M=$1/META; [ -f "$M" ] || { echo "no META in $1"; exit 0; }
cat >> "$M" <<NOTE
VENUE_HOST=GitHub Actions hosted runner ubuntu-24.04 (${GITHUB_REPOSITORY} run ${GITHUB_RUN_ID} attempt ${GITHUB_RUN_ATTEMPT}, workflow ref ${GITHUB_REF_NAME} @ ${GITHUB_SHA:0:8}); two systemd-nspawn nodes (tools/nightly-conformance/setup-nspawn.sh); rc10 pair = two independent dispatches of this workflow
BINARIES_ORIGIN=rustkube rebuilt from 857b7849 on GHA (release, rustc 1.100.1, CARGO_HOME=/root/.cargo); sha256 required equal to the rc10 manifest in the build job and re-verified by rc.py verify here
SEEDED_STATE=RK_NIGHTLY_HOME seeded from the rc4 qualifying pair state (e595dd11, 462/462) for the ledger/baseline only: pass-ledger.txt, ratchet.log, gates.txt, rc4 run A META+results; serial-passes.tsv NOT seeded (serial R1 runs in this job); verdict from this run's own junit/ginkgo
VENUE_RESET=between the serial R1 cluster and the full run the workflow deletes a stale inet rustkube_netpol table left by the R1 teardown (F-274 harness gap); nothing else is touched
NOTE
echo "META notes appended to $M"
