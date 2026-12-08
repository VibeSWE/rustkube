RustKube nightly conformance runbook
====================================

Unattended nightly run of the upstream v1.37.3 [Conformance] suite (462 specs) against the
RELEASE rustkube-server-single binary on one idle single-node venue. No agent is needed.

Files in this directory
-----------------------
  nightly.sh           entry point (runs on the operator host; `nightly.sh --help`)
  gboat-build.sh       builds the 4 release binaries on one gboat large behind a budget gate
  guard.sh             optional load guard for an operator host that also runs a live K3s
  ratelimit.py         stdin->stdout byte-rate limiter used for VM pulls
  nightly-analyze.py   JUnit -> results.tsv/json, summary, diff, pass ledger
  gates.py             conformance-70 / conformance-100 gate evaluation from ratchet.log
  setup-node.sh        idempotent venue prep: sha256-pinned upstream e2e.test, kubectl, CNI plugins
  start-rk.sh          starts the release server on the venue (root)
  node-up.sh           start-rk.sh + node Ready + stock CoreDNS (coredns.json, v1.13.1)
  node-reset.sh        stops the server/runtime and wipes all state between slices (root)
  run-one.sh           one slice: reset, node-up (3 tries), run-slice.sh, save pod logs, reset
  run-slice.sh         ginkgo + e2e.test on one slice (--procs=3, 72m suite timeout, 78m hard kill)
  prepull.py           opt-in (RK_PREPULL=1) e2e image pre-pull before a slice; usable by any harness
  slices/sNN.ids       the 16 slices (~29 spec names each); slices/sNN.regex is the ginkgo focus
  multinode.txt        the 2 multi-node specs, exempt until a multi-node venue exists
  vacuous.txt          passes that must not count (empty)

Run
---
  RK_NIGHTLY_NODE=<ssh-host> tools/nightly-conformance/nightly.sh

Schedule it nightly as a transient user unit, e.g. from cron at 01:30:
  systemd-run --user --unit=rk-nightly-conf --collect \
      env RK_NIGHTLY_NODE=<ssh-host> RK_NIGHTLY_BRANCH=<branch> <repo>/tools/nightly-conformance/nightly.sh

Partial or manual runs: --slices "s01 s07", --sha <rev>, --branch <name>, --node <ssh-host>.
Exit codes: 0 ok, 1 regressions, 2 usage, 3 build/budget, 4 node busy/unreachable/setup,
6 INCOMPLETE, 20 guard STOP, 75 locked by another nightly.

Configuration (all via environment; nothing host-specific is hard-coded)
------------------------------------------------------------------------
  RK_NIGHTLY_NODE          ssh destination of the venue (or --node). Required.
  RK_NIGHTLY_REFUSE_NODES  ssh destinations the script must refuse (e.g. a node whose own K3s must
                           stay up for a soak).
  RK_NIGHTLY_BRANCH        branch to test and bundle for the build (default: main).
  RK_REPO                  local RustKube checkout (default: the repo containing this directory).
  RK_NIGHTLY_HOME          state root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/rk-conformance).
  RK_NIGHTLY_GUARD=0       disables the local load guard (when the operator host runs no K3s).
  RK_NIGHTLY_GUARD_UNIT    unit the guard watches (default: k3s).
  RK_GUARD_PAUSE_SLOW / RK_GUARD_RESUME_SLOW / RK_GUARD_STOP_APPLY_SECS
                           guard thresholds (defaults 300 / 150 / 10).
  RK_GBOAT_LARGE_RATE / RK_GBOAT_BURN_CAP / RK_GBOAT_SNAPSHOTS
                           build budget gate and warm snapshots (see gboat-build.sh --help).
  RK_NODE_IFACE RK_POD_CIDR RK_POD_SUBNET RK_POD_GATEWAY RK_RESOLV_CONF PROCS
                           forwarded to the venue's start-rk.sh / run-slice.sh when set.
  RK_PREPULL=1             after each node-up, prepull.py pulls every image `e2e.test --list-images`
                           names (minus the deliberately unpullable ones) through the cluster's own
                           kubelet, in a private namespace it deletes before ginkgo starts. Cold
                           pulls then stay out of spec times (they cause most run-to-run variance);
                           the slice's wall time still includes them. Failed pulls are reported in
                           out/<slice>.prepull.json and never fatal; an undeletable pre-pull
                           namespace gives the slice up. Recorded as PREPULL in META. Default 0.

What it does
------------
1. Resolves the branch (or --sha) to a commit in the local checkout.
2. Reuses $RK_NIGHTLY_HOME/nightly/bin/<sha8> when its SHA256SUMS verify; otherwise builds on ONE
   gboat large (thin LTO, CGU 16, --locked). The VM is created only when the project burn plus one
   large fits under the cap, and it is always deleted on exit.
3. Stages the binaries and this harness to the venue with ionice -c3 and scp -l 20000.
4. Runs the 16 slices one at a time, each on a fresh single-node server.
5. Writes nightly/<date>-<sha8>/ (summary.md, results.tsv, results.json, diff.txt, META,
   nightly.log) and appends one line to nightly/ratchet.log. All of this stays in the state root,
   outside the repository.

Venue rules
-----------
- One idle node with no K3s. Preflight exits 4 if the node runs rustkube-server, e2e.test or K3s,
  or if ports 6443/10250 are taken. List nodes that must never be used in RK_NIGHTLY_REFUSE_NODES.
- The ssh user needs passwordless `sudo -n`. Batches start detached with `sudo setsid -f`.
- The server data dir (/var/lib/rk-conf/data by default) is root-owned 0700. A user-owned parent
  makes PrivateDir::open_root reject hostPath staging and produces false failures.

Operator-host load guard
------------------------
When the operator host also runs a live K3s, guard.sh reads that unit's journal before every
slice and every 5 minutes. More than 300 "took too long" lines per 5 min pauses the run until the
count drops below 150. Any apply of 10 s or more, or an NRestarts value above the one recorded at
start, is a STOP: e2e is killed on the venue, partial results are pulled, status=stopped, exit 20.
Set RK_NIGHTLY_GUARD=0 when the operator host runs no K3s.

Ledger rules
------------
- conformance/ledger.toml (in the repo) is the single authoritative, monotonic pass ledger. Only a
  QUALIFYING run updates it: a complete full run whose binaries verified against the policy-18 RC
  manifest for that commit (set RK_RC_MANIFEST; the harness refuses mismatched digests, exit 3). It
  writes <run>/ledger-proposed.toml; commit that (cargo xtask ledger-check enforces monotonicity).
  Runs without a manifest (gboat-build.sh thin-LTO or --profile gate builds) are iteration runs:
  analyzed, never counted (R3).
- nightly/pass-ledger.txt is retired: still read as a regression baseline, never written.
- A regression is an in-scope spec that did not pass, but passed in the previous complete full
  nightly or is a pass in either ledger.
- Timing-sensitive specs (timing-sensitive.txt) count only from a serial pass at default flags
  (PROCS=1, no extra e2e args) on the same commit (R1): a parallel pass is "timing-parallel" (not a
  pass, not a regression). A qualifying serial run, full or scoped (e.g. nightly-2n.sh --procs 1
  --focus <the set>), records its passes in nightly/serial-passes.tsv, which a later full run on the
  same sha honours. In ledger.toml they stay "pending" until then (ledger-check forbids "fail").
- Fail closed (policy 19): every in-scope spec gets one disposition (passed, failed, skipped,
  vacuous, multinode, interrupted, notrun). A slice that failed to launch, gave up, timed out or
  was interrupted (JUnit SpecialSuiteFailureReason), or any interrupted/notrun spec, makes the run
  INCOMPLETE: status=incomplete, regressions=-, exit 6, no ledger update, never counts. Specs an
  interrupted suite reports as skipped are interrupted, not results.
- The 2 multi-node specs (multinode.txt) count only from the two-node venue (nightly-2n.sh, META
  TOPOLOGY=two-node) (R2); on a single-node venue any result of theirs is "multinode", never a pass.
- vacuous.txt lists passes that must not count (empty now).

Gates (gates.py -> nightly/gates.txt and the summary)
------------------------------------------------------
Only `mode=full status=complete qualifying=1` ratchet lines count.
- conformance-70: the last 2 consecutive full nightlies have regressions=0 (and pass >= 324).
- conformance-100: 462/462 on a full run, confirmed by a second full run on the SAME build
  (`nightly.sh --sha <sha8>`); the gate then reads READY. 462 needs the 2 multi-node specs, which
  a single-node venue cannot run.

Definition of done is unchanged: a node counts as done only once it is proven on the release
rustkube-server-single binary (discovery plus one real client request). This harness provides the
conformance evidence; it does not replace that proof.

On a regression (exit 1)
------------------------
1. Read diff.txt and the spec's slices/sNN/ginkgo.log in the run directory.
2. Re-run only that slice on the same build: nightly.sh --slices sNN --sha <same sha>.
3. If it passes, record it as a flake in the summary. It still breaks the streak.
4. If it fails again, bisect between the previous nightly's sha and this one, and file it against
   the owning crate. Never edit the ledger to hide a regression.

On exit 20, 6, 3 or 4 there is no data point. Re-run the next night, or manually once the cause clears.
