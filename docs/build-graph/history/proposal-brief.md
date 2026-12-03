# Brief: RustKube build-order dependency graph (independent proposal)

You are one of three models (Claude Fable 5.2, Gemini 4 Neon, GPT-6.2 Astra) each independently proposing a
work-ordering dependency graph for RustKube. A coordinator will merge the three. Work independently; don't try to
guess what the others will say. Disagreeing with the existing roadmap is welcome if you justify it.

## Project
Repo: /home/ajs/Projects/rustkube — a from-scratch, Kubernetes-compatible orchestrator in Rust.
READ-ONLY: do not modify any file in the repo. Your only write is your output file (below).

Read at least:
- README.md, Cargo.toml (workspace + tier comments)
- docs/architecture/roadmap.md (Phases 0–4)
- docs/architecture/10-deployment-conformance-and-ops.md (§2.1 the 4-tier crate DAG, CI gates, conformance ratchet)
- docs/architecture/overview.md, decisions.md, dst-and-property-testing.md
- Skim the track docs 01–09 for each crate's real dependencies (e.g. what rk-apiserver needs from rk-wire/rk-cacher/rk-authn).

Current state (verify yourself): only three crates exist — `rk-store-api` (KvStore trait), `rk-meta-soa`
(metadata SoA table), `rk-dst` (deterministic simulation harness). Everything else is design docs only.

## The user's goal
Dogfood RustKube on their homelab (3 mini PCs, Linux >= 6.15, btrfs+LUKS, Tailscale) which today runs a
3-node K3s v1.37 cluster with real workloads (~28 CRDs, 43 Services, Tailscale operator, KEDA, SeaweedFS).
Strategy the user is leaning toward: get to a running pod quickly, and dogfood components *incrementally
against the real K3s cluster* where possible (e.g. rk-scheduler as a secondary scheduler via schedulerName;
rk-kubelet + runtime joining K3s as a tainted worker on a dedicated test node; replacing individual K3s
controllers; API server + storage last because only they can lose data). Also: back up K3s etcd and capture a
K3s performance baseline (RSS, per-pod shim RAM, API p50/p95) before changing anything. Phase 0 hardware
spikes run on the homelab hardware.

## Client-tool testing (must be first-class in the graph)
Include explicit test-gate nodes for official Kubernetes client tooling against RustKube, each depending on
exactly the server features it needs. At minimum consider:
- kubectl, version-skew pinned (v1.36 / v1.37 / v1.38), broken into capability groups, e.g.:
  discovery & `api-resources`/`explain` (OpenAPI v2/v3), create/get/list/delete, `get -w` watch, `apply`
  (client-side 3-way SMP and `--server-side`), `diff`, `edit`, `patch` (json/merge/strategic), `logs -f`,
  `exec -it`, `attach`, `port-forward`, `cp`, `proxy`, `auth can-i`/`whoami`, `rollout`/`scale`/`wait`,
  `top` (metrics.k8s.io), `debug` (ephemeral containers), `events`, `kustomize`/`-k`, `drain`/`cordon`,
  table output (server-side printing / `as=Table`), protobuf vs JSON content negotiation.
- Official client libraries: client-go (informers, SharedInformer resync, leader election, dynamic client),
  controller-runtime/kubebuilder-style operators, and the kubernetes-client org libs (python, java,
  javascript, csharp) at least smoke-level.
- Other sig-maintained tools: kustomize, crictl (if/when a CRI endpoint exists), kubectl plugins via krew,
  Helm (CNCF, not k8s-org, but in the roadmap exit gates), sonobuoy / upstream e2e.test conformance.
Decide where each belongs in the order and what it depends on. Prefer tests that gate milestones.

## Output — write ONE YAML file to:
/tmp/claude-1000/-home-ajs-Projects-rustkube/ddce2e32-4a62-4b02-b560-8400fa11f7e6/scratchpad/proposals/<MODEL>.yaml
where <MODEL> is `fable`, `neon` or `astra` (whichever you are). If you cannot write there, put the full YAML
in your final reply inside a ```yaml fence instead.

Schema (follow exactly; it will be machine-merged):
```yaml
model: fable|neon|astra
nodes:
  - id: kebab-case-unique          # crate name for crates (rk-wal), else descriptive (spike-nvme-wal, test-kubectl-exec)
    kind: crate | spike | tooling | ops | test-gate | milestone
    title: short human title
    phase: 0 | 1 | 2 | 3 | 4       # roadmap phase it belongs to (yours may differ from the roadmap; say why in notes)
    track: "01".."10" | "test" | "ops"
    status: done | todo
    depends_on: [ids]              # HARD deps: cannot be completed without these
    soft_after: [ids]              # better done after, but not blocking
    deliverable: one sentence, concrete
    exit_criteria: [short verifiable checks]
    effort: S | M | L | XL         # S<=2d, M<=1w, L<=3w, XL>3w for one person
    dogfood: none | k3s-interop | homelab-test-node | homelab-cluster   # where it can first be exercised for real
    notes: optional, short
critical_path: [ordered ids from today to "first pod on rustkube" milestone]
milestones_order: [ordered milestone ids]
disagreements_with_roadmap: [short bullets]
top_risks: [short bullets: what could reorder the graph]
```
Rules: graph must be a DAG; every depends_on id must exist as a node; include the 3 done crates with
status: done; aim for roughly 50–90 nodes (split big crates only when parts land in different phases,
e.g. rk-raft-store single-voter vs 3-voter). Include milestone nodes at least for: k3s-baseline-captured,
phase0-spikes-done, first-pod-single-node, kubectl-core-green, helm-chart-installs, k3s-interop-dogfood,
three-node-ha, conformance-100, k3s-cutover.

Your final reply: 5–10 lines — the file path you wrote, node count, your critical path in one line, and
your 3 most important disagreements/insights.
