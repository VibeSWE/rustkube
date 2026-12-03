# Review brief: RustKube build graph, revision 2

You are reviewing a revision to the RustKube build-order dependency graph. Work read-only: do not modify the repo or
any file in this scratchpad except your review output. Do not start subagents and do not create cloud sandboxes.

## Background
- Repo: /home/ajs/Projects/rustkube (Rust, Kubernetes-compatible orchestrator; only rk-store-api, rk-meta-soa, rk-dst exist).
- The graph (revision 1) was merged from independent proposals by Claude Fable 5.2, Gemini 4 Neon and GPT-6.2 Astra.
- Revision 2 folds in findings from a separate thread about upstream Jepsen-style suites:
  1. kubernetes/kubernetes storage correctness suite: test/integration/apiserver/storage/correctness_test.go +
     staging/src/k8s.io/apiserver/pkg/storage/testing/correctness (Porcupine KVModel, watch validator, faults.go,
     reproduce.sh with historical bug reproductions; issue kubernetes/kubernetes#141652). Baselined green on stock
     kube-apiserver v1.37.3 + etcd 3.7.3 in a gboat cloud sandbox.
  2. etcd-io/etcd tests/robustness with traffic/kubernetes.go (Kubernetes traffic profile, Porcupine). Scenarios are
     skipped unless etcd is built with gofail; with gofail, KubernetesHighTraffic/LowTraffic ClusterOfSize3 passed.
  3. Suggested RustKube integration: run (1) and (2) unmodified via the thin etcd v3 gRPC shim that
     docs/architecture/01-storage-and-consensus.md line 79 already mentions; later port the Porcupine model into rk-dst
     against rk-apiserver (the user deferred this item); upstream e2e [Disruptive]/[Serial] for black-box recovery.
  4. rk-dst golden fixtures were re-recorded live from kube-apiserver v1.37.3 (uncommitted in the working tree;
     `git diff` shows them) and an oracle fix for DELETE-precondition Status.details.kind (singular Kind).
  5. User preference: heavy builds/upstream suites run on ephemeral gboat cloud sandboxes, not the mini PCs
     (keep ajs-mini-pc-02 light).
- The coordinator verified the upstream paths/issue exist, inspected the recorded fixture, and ran
  `cargo test --workspace` (53/53 pass).

## Files
- Full revised graph (agent spec): /tmp/claude-1000/-home-ajs-Projects-rustkube/ddce2e32-4a62-4b02-b560-8400fa11f7e6/scratchpad/graph/build-graph.yaml
- Revision 1 for comparison:        /tmp/claude-1000/-home-ajs-Projects-rustkube/ddce2e32-4a62-4b02-b560-8400fa11f7e6/scratchpad/graph/build-graph.rev1.yaml
- Just the changes (7 new nodes + edited fields): /tmp/claude-1000/-home-ajs-Projects-rustkube/ddce2e32-4a62-4b02-b560-8400fa11f7e6/scratchpad/graph/rev2.diff.yaml
- Human-facing revision notes: /tmp/claude-1000/-home-ajs-Projects-rustkube/ddce2e32-4a62-4b02-b560-8400fa11f7e6/scratchpad/graph/pages/synthesis.md ("Revision history")
- Architecture docs: /home/ajs/Projects/rustkube/docs/architecture/ (01-storage-and-consensus.md, decisions.md ADR-020,
  dst-and-property-testing.md §7, roadmap.md, 10-deployment-conformance-and-ops.md)

## What to check
1. Are the revision-2 findings represented correctly and accurately (no overclaiming, correct upstream names/paths,
   correct caveats such as gofail and "upstream cacher, not rk-cacher")?
2. Dependency placement: is each new node's depends_on necessary and sufficient? Are the new gating edges right
   (test-k8s-storage-correctness -> single-node-dogfood; test-etcd-robustness-k8s -> three-node-ha;
   tool-apiserver-linearizability-checker -> test-ha-chaos; test-e2e-disruptive -> ops-cutover-rehearsal)?
   Would any of them wrongly delay the first pod or block something they shouldn't?
3. rk-etcd-shim: is it consistent with ADR-020 (no tonic/prost in the core daemon) and with Track 01? Right phase?
4. Anything from the findings that is missing, or anything that should be a separate node or an exit criterion instead?
5. Is the graph still a valid DAG with every id resolving? (You may parse the YAML with a script.)

## Output
Reply with a concise review (max ~40 lines):
- Verdict: approve / approve-with-changes / reject.
- Numbered findings, each with: node id(s), the problem, the concrete fix (exact field values where possible),
  and severity (blocking / should-fix / nit). Only include findings you are confident in.
- Do not restate the revision back.
