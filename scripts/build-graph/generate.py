"""Generate the agent spec, wiki pages (Mermaid) and interactive HTML graph from a build graph.

Defaults to RustKube (`docs/build-graph/graph.yaml` -> `target/build-graph/`).
Pass `--graph kubectl` to generate the independent Rust kubectl Mayfly wiki
(`docs/kubectl-build-graph/graph.yaml` -> `target/kubectl-build-graph/`).

Page IDs are fixed UUIDs (`mayfly.json`) so pages can link with page:ID before upload.
Usage: python3 scripts/build-graph/generate.py [--graph rustkube|kubectl]
"""
import argparse, json, pathlib, uuid, collections, yaml, html, datetime

PARSER = argparse.ArgumentParser(description="Generate Mayfly wiki pages and interactive HTML from graph.yaml")
PARSER.add_argument("--graph", choices=("rustkube", "kubectl"), default="rustkube",
                    help="Which build graph to generate (default: rustkube)")
ARGS = PARSER.parse_args()
GRAPH_NAME = ARGS.graph

HERE = pathlib.Path(__file__).parent
ROOT = HERE.parent.parent
if GRAPH_NAME == "kubectl":
    DOC = ROOT / "docs/kubectl-build-graph"
    G = ROOT / "target/kubectl-build-graph"
else:
    DOC = ROOT / "docs/build-graph"
    G = ROOT / "target/build-graph"
G.mkdir(parents=True, exist_ok=True)
nodes_list = yaml.safe_load((DOC / "graph.yaml").read_text())
N = {n["id"]: n for n in nodes_list}

def validate():
    """graph.yaml must be in topological order: every hard dependency appears earlier; soft ids must exist."""
    errs, seen = [], set()
    if len(N) != len(nodes_list): errs.append("duplicate ids")
    for n in nodes_list:
        for f in ("id", "kind", "title", "phase", "track", "status", "deliverable", "exit_criteria", "effort", "dogfood"):
            if n.get(f) in (None, "", []): errs.append(f"{n.get('id')}: missing {f}")
        n.setdefault("depends_on", []); n.setdefault("soft_after", []); n.setdefault("proposed_by", [])
        errs += [f"{n['id']}: depends on later or unknown {d}" for d in n["depends_on"] if d not in seen]
        errs += [f"{n['id']}: soft_after unknown {d}" for d in n["soft_after"] if d not in N]
        if n["status"] == "done":
            errs += [f"{n['id']}: done but depends on unfinished {d}" for d in n["depends_on"] if N[d]["status"] != "done"]
        seen.add(n["id"])
    if errs: raise SystemExit("graph.yaml invalid:\n  " + "\n  ".join(errs))
validate()
TODAY = datetime.date.today().isoformat()
EFFORT_DAYS = {"S": 2, "M": 5, "L": 15, "XL": 30}
if GRAPH_NAME == "kubectl":
    PHASES = {
        0: "Phase 0 · Foundations, Forge workspace & baselines",
        1: "Phase 1 · Hot kernels & Kustomize Day-1",
        2: "Phase 2 · Transport, discovery & core CRUD",
        3: "Phase 3 · Streaming, workloads, describe & templates",
        4: "Phase 4 · Conformance ratchet, Forge PGO & GA",
    }
    TRACKS = {
        "00": "Workspace, Forge & guardrails",
        "01": "Hot kernels (DOM, YAML, wire, patch)",
        "02": "Kustomize Day-1 engine",
        "03": "Transport, auth & discovery",
        "04": "Queries, templates & table output",
        "05": "Commands & CLI",
        "06": "Streaming & interactive I/O",
        "test": "Differential, perf & conformance gates",
        "ops": "Milestones & release",
    }
    PAGES = ["home", "agent-spec", "phase-0", "phase-1", "phase-2", "phase-3", "phase-4",
             "kustomize-day1", "perf-scorecard"]
else:
    PHASES = {0: "Phase 0 · Baseline, spikes & harnesses", 1: "Phase 1 · First pod, K3s interop & kubectl core",
              2: "Phase 2 · CRDs, CSI, aggregation & 3-node HA", 3: "Phase 3 · Conformance & hardening", 4: "Phase 4 · K3s cutover"}
    TRACKS = {"01": "Storage & consensus", "02": "API server & wire", "03": "Types & CRDs", "04": "Security & admission",
              "05": "Scheduler", "06": "Controllers", "07": "Kubelet & runtime", "08": "Networking", "09": "Volumes & CSI",
              "10": "Deployment & ops", "test": "Tests & client tools", "ops": "Homelab ops & milestones"}
    PAGES = ["home", "agent-spec", "phase-0", "phase-1", "phase-2", "phase-3", "phase-4", "client-tools", "synthesis"]

# ---- page ids ---------------------------------------------------------------
mayfly_meta = json.loads((DOC / "mayfly.json").read_text())
pids = mayfly_meta["pages"]
missing = [p for p in PAGES if p not in pids]
if missing:  # a new page gets a fixed id once, recorded in mayfly.json
    for p in missing: pids[p] = str(uuid.uuid4())
    (DOC / "mayfly.json").write_text(json.dumps(mayfly_meta, indent=2) + "\n")
def plink(page, text, anchor=""):
    return f"[{text}](page:{pids[page]}{anchor})"

# ---- graph computations ----------------------------------------------------
children = collections.defaultdict(list)
for n in nodes_list:
    for d in n["depends_on"]: children[d].append(n["id"])

def ancestors(i, soft=False):
    seen, st = set(), [i]
    while st:
        u = st.pop()
        for d in N[u]["depends_on"] + (N[u]["soft_after"] if soft else []):
            if d not in seen: seen.add(d); st.append(d)
    return seen

def descendants(i):
    seen, st = set(), [i]
    while st:
        u = st.pop()
        for c in children[u]:
            if c not in seen: seen.add(c); st.append(c)
    return seen

def remaining(i):
    return 0 if N[i]["status"] == "done" else EFFORT_DAYS[N[i]["effort"]]

topo = [n["id"] for n in nodes_list]  # merge.py writes topological order
best = {}
for i in topo:
    prev = max(N[i]["depends_on"], key=lambda d: best[d][0], default=None)
    best[i] = ((best[prev][0] if prev else 0) + remaining(i), (best[prev][1] if prev else []) + [i])

def critical_path(target):
    days, path = best[target]
    return days, [p for p in path if N[p]["status"] != "done"]

ready_now = [i for i in topo if N[i]["status"] == "todo" and all(N[d]["status"] == "done" for d in N[i]["depends_on"])]
milestones = [i for i in topo if N[i]["kind"] == "milestone"]
unblocks = {i: len(descendants(i)) for i in N}

# milestone-only DAG, transitively reduced
m_anc = {m: {a for a in ancestors(m) if N[a]["kind"] == "milestone"} for m in milestones}
m_edges = []
for m in milestones:
    direct = {a for a in m_anc[m] if not any(a in m_anc[b] for b in m_anc[m] if b != a)}
    m_edges += [(a, m) for a in sorted(direct, key=topo.index)]

# ---- spec (agent-readable) --------------------------------------------------
if GRAPH_NAME == "kubectl":
    spec = {
        "schema_version": 1,
        "revision": 1,
        "graph": "kubectl-build-order",
        "updated": TODAY,
        "source_of_truth": "Statuses: the yaml block on the wiki page 'Agent spec' (agents edit status/owner/evidence/blocked_reason there). Structure: docs/kubectl-build-graph/graph.yaml in the rustkube repo, changed by reviewed commits. scripts/build-graph/mayfly.py --graph kubectl pull merges wiki statuses into the repo; push republishes.",
        "authors": "Independent Rust kubectl workspace plan (Kustomize Day-1, Forge-first everywhere, zero rustkube crate dependencies).",
        "protocol": {
            "ready": "A node is READY when status is todo and every id in depends_on has status done.",
            "soft_after": "Ordering preference only. Never treat it as blocking.",
            "pick_next": ["READY nodes only", "lowest phase first",
                          "prefer nodes on critical_paths of the next unreached milestone",
                          "then the node that unblocks the most descendants (computed.unblocks)"],
            "start": "Set status: in-progress and owner: <agent-or-person> before starting, so two agents never take the same node.",
            "done": "Set status: done only when every exit_criteria item is verifiably met; add evidence: [links to PRs, CI runs, reports].",
            "blocked": "Set status: blocked with a blocked_reason when an exit criterion cannot be met; do not silently change depends_on.",
            "graph_changes": "Adding, removing or re-pointing nodes or depends_on edges needs human approval: propose it as a wiki comment on the node's heading in its phase page.",
            "ids": "ids are stable and never renamed; crate ids equal Cargo package names in kubectl/.",
            "forge_first": [
                "Use `kubectl/dev` (Forge v0.2.2) for all dev, clippy, xtask, verify-crate.sh, ci-tier1.sh, and local PGO (`kubectl/dev release`) runs.",
                "Reserve Cargo/LLVM strictly for official CI/CD release artifact pipelines (`KCTL_RELEASE_PIPELINE=1`), MSRV 1.87.0 checks, and explicit `KCTL_DEV_TOOL=cargo` controls.",
                "Heavy builds and upstream Go kubectl e2e suites run on ephemeral gboat cloud sandboxes (`dogfood: cloud-sandbox`); delete sandboxes when done.",
            ],
            "independence": "Zero dependencies on `rk-*` or `rustkube*` crates; verified on every PR by `kubectl/dev xtask dep-lint`.",
            "effort_scale_days": EFFORT_DAYS,
        },
        "enums": {
            "kind": ["crate", "spike", "tooling", "ops", "test-gate", "milestone"],
            "status": ["todo", "in-progress", "blocked", "done"],
            "phase": PHASES,
            "track": TRACKS,
            "effort": "S <= 2 days, M <= 1 week, L <= 3 weeks, XL > 3 weeks (one person)",
            "dogfood": {"none": "offline/CI only", "k3s-interop": "runs against K3s/kind/RustKube test clusters",
                        "cloud-sandbox": "ephemeral gboat cloud sandbox; delete on exit"},
        },
        "computed": {
            "note": f"Snapshot as of {TODAY}; recompute from nodes after any status change.",
            "ready_now": ready_now,
            "milestone_order": milestones,
            "critical_paths": {m: {"remaining_effort_days": critical_path(m)[0], "path": critical_path(m)[1]} for m in milestones},
            "unblocks": {i: unblocks[i] for i in topo if unblocks[i] >= 5},
        },
        "nodes": nodes_list,
    }
else:
    cp_first = critical_path("first-pod-single-node")
    spec = {
        "schema_version": 1,
        "revision": 2,
        "graph": "rustkube-build-order",
        "updated": TODAY,
        "source_of_truth": "Statuses: the yaml block on the wiki page 'Agent spec' (agents edit status/owner/evidence/blocked_reason there). Structure: docs/build-graph/graph.yaml in the rustkube repo, changed by reviewed commits. scripts/build-graph/mayfly.py pull merges wiki statuses into the repo; push republishes.",
        "authors": "Merged by Claude Opus 5.5 from independent proposals by Claude Fable 5.2, Gemini 4 Neon and GPT-6.2 Astra.",
        "protocol": {
            "ready": "A node is READY when status is todo and every id in depends_on has status done.",
            "soft_after": "Ordering preference only. Never treat it as blocking.",
            "pick_next": ["READY nodes only", "lowest phase first",
                          "prefer nodes on critical_paths of the next unreached milestone",
                          "then the node that unblocks the most descendants (computed.unblocks)"],
            "start": "Set status: in-progress and owner: <agent-or-person> before starting, so two agents never take the same node.",
            "done": "Set status: done only when every exit_criteria item is verifiably met; add evidence: [links to PRs, CI runs, reports].",
            "blocked": "Set status: blocked with a blocked_reason when an exit criterion cannot be met; do not silently change depends_on.",
            "graph_changes": "Adding, removing or re-pointing nodes or depends_on edges needs human approval: propose it as a wiki comment on the node's heading in its phase page.",
            "ids": "ids are stable and never renamed; crate ids equal Cargo package names.",
            "homelab_safety": ["Never act on the production K3s cluster (dogfood: homelab-cluster or k3s-interop) before k3s-baseline-captured is done.",
                               "Anything that writes to production K3s, restarts K3s or touches the mini PCs needs explicit human go-ahead.",
                               "dogfood: homelab-test-node work runs only on the dedicated wipeable test machine.",
                               "Heavy builds, upstream Go suites and fault-injection runs go to ephemeral gboat cloud sandboxes (dogfood: cloud-sandbox), not the mini PCs; keep ajs-mini-pc-02 light. Delete sandboxes when done."],
            "effort_scale_days": EFFORT_DAYS,
        },
        "enums": {
            "kind": ["crate", "spike", "tooling", "ops", "test-gate", "milestone"],
            "status": ["todo", "in-progress", "blocked", "done"],
            "phase": PHASES,
            "track": TRACKS,
            "effort": "S <= 2 days, M <= 1 week, L <= 3 weeks, XL > 3 weeks (one person)",
            "dogfood": {"none": "offline/CI only", "k3s-interop": "runs against the live K3s API with an opt-in or read-only scope",
                        "homelab-test-node": "dedicated wipeable mini PC / VM", "homelab-cluster": "the three production mini PCs",
                        "cloud-sandbox": "ephemeral gboat cloud sandbox; never the mini PCs"},
        },
        "computed": {
            "note": f"Snapshot as of {TODAY}; recompute from nodes after any status change.",
            "ready_now": ready_now,
            "milestone_order": milestones,
            "critical_paths": {m: {"remaining_effort_days": critical_path(m)[0], "path": critical_path(m)[1]} for m in milestones},
            "unblocks": {i: unblocks[i] for i in topo if unblocks[i] >= 10},
        },
        "nodes": nodes_list,
    }
spec_yaml = yaml.safe_dump(spec, sort_keys=False, width=140, allow_unicode=True)
(G / "build-graph.yaml").write_text(spec_yaml)
(G / "build-graph.json").write_text(json.dumps(spec, indent=1))

# ---- mermaid helpers --------------------------------------------------------
MID = {i: f"n{k}" for k, i in enumerate(topo)}
CLASSDEF = """classDef crate fill:#dbeafe,stroke:#2563eb,color:#0b1f44
classDef spike fill:#fef3c7,stroke:#d97706,color:#3d2600
classDef tooling fill:#ede9fe,stroke:#7c3aed,color:#24104d
classDef ops fill:#e0f2fe,stroke:#0891b2,color:#06303b
classDef gate fill:#fce7f3,stroke:#db2777,color:#4a0a26
classDef milestone fill:#fde68a,stroke:#b45309,color:#3d2600,stroke-width:2px
classDef done fill:#bbf7d0,stroke:#16a34a,color:#052e14
classDef ext fill:#f3f4f6,stroke:#9ca3af,color:#4b5563,stroke-dasharray:3 3"""
KCLASS = {"crate": "crate", "spike": "spike", "tooling": "tooling", "ops": "ops", "test-gate": "gate", "milestone": "milestone"}

def mnode(i, ext=False, label=None):
    n = N[i]; lab = label or (i if ext else f"{i} · {n['effort']}")
    if n["kind"] == "milestone": shape = f'(["{lab}"])'
    elif n["kind"] == "test-gate": shape = f'{{{{"{lab}"}}}}'
    else: shape = f'["{lab}"]'
    cls = "ext" if ext else ("done" if n["status"] == "done" else KCLASS[n["kind"]])
    return f"{MID[i]}{shape}:::{cls}"

def mermaid(ids, direction="LR", include_ext=True, label=None):
    ids = [i for i in topo if i in set(ids)]
    s = set(ids); lines = [f"flowchart {direction}"]
    ext = []
    if include_ext:
        ext = sorted({d for i in ids for d in N[i]["depends_on"] if d not in s}, key=topo.index)
    for e in ext: lines.append("  " + mnode(e, ext=True))
    for i in ids: lines.append("  " + mnode(i, label=label(i) if label else None))
    for i in ids:
        for d in N[i]["depends_on"]:
            if d in s or d in ext: lines.append(f"  {MID[d]} --> {MID[i]}")
    lines += CLASSDEF.splitlines()
    return "\n".join(lines)

def fence(src):
    assert len(src.encode()) <= 8192, f"mermaid too large: {len(src.encode())}"
    return f"```mermaid\n{src}\n```"

LEGEND = ("**Legend:** blue = crate · amber = spike · violet = tooling · cyan = ops · pink hexagon = test gate · "
          "gold pill = milestone · green = done · grey dashed = dependency from an earlier phase. "
          "Arrows point from prerequisite to dependent. Each label shows `id · effort`.")

def ilist(ids):
    return ", ".join(f"`{d}`" for d in ids) if ids else "—"

def node_section(i):
    n = N[i]
    unb = sorted(children[i], key=topo.index)
    out = [f"### {i} — {n['title']}",
           f"**{n['kind']}** · {PHASES[n['phase']].split(' · ')[0]} · track {n['track']} ({TRACKS.get(n['track'], n['track'])}) · effort **{n['effort']}** · "
           f"runs on: {n['dogfood']} · status: **{n['status']}** · proposed by: {', '.join(n['proposed_by'])}",
           "",
           f"- **Needs:** {ilist(n['depends_on'])}",
           f"- **Better after:** {ilist(n['soft_after'])}" if n["soft_after"] else None,
           f"- **Unblocks:** {ilist(unb)}",
           "", n["deliverable"], "", "Done when:"]
    out += [f"- [{'x' if n['status']=='done' else ' '}] {c}" for c in n["exit_criteria"]]
    if n.get("notes"): out += ["", f"_Notes:_ {n['notes'].strip()}"]
    if n.get("evidence"): out += ["", "_Evidence:_"] + [f"- {e}" for e in n["evidence"]]
    return "\n".join(o for o in out if o is not None)

if GRAPH_NAME == "kubectl":
    NAV = (f"{plink('home','Overview')} · {plink('agent-spec','Agent spec')} · " +
           " · ".join(plink(f"phase-{p}", f"Phase {p}") for p in range(5)) +
           f" · {plink('kustomize-day1','Kustomize Day-1')} · {plink('perf-scorecard','Perf scorecard')}")
    SLUG_PREFIX = "kubectl-build-graph"
    GROUPS = [("Foundations, hot kernels & Kustomize Day-1", {"00", "01", "02"}),
              ("Transport, queries, commands & streaming", {"03", "04", "05", "06"}),
              ("Gates & milestones", {"test", "ops"})]
else:
    NAV = (f"{plink('home','Overview')} · {plink('agent-spec','Agent spec')} · " +
           " · ".join(plink(f"phase-{p}", f"Phase {p}") for p in range(5)) +
           f" · {plink('client-tools','Client-tool testing')} · {plink('synthesis','How this was made')}")
    SLUG_PREFIX = "rustkube-build-graph"
    GROUPS = [("API, types, storage & security", {"01", "02", "03", "04", "10"}),
              ("Scheduler, controllers, node plane & networking", {"05", "06", "07", "08", "09"}),
              ("Tests, client tools, ops & milestones", {"test", "ops"})]

pages = {}

# ---- phase pages ------------------------------------------------------------
for p in range(5):
    ids = [i for i in topo if N[i]["phase"] == p]
    src = mermaid(ids)
    blocks = []
    if len(src.encode()) <= 7800:
        blocks.append(fence(src))
    else:
        for title, tracks in GROUPS:
            sub = [i for i in ids if N[i]["track"] in tracks]
            if sub: blocks.append(f"#### {title}\n\n" + fence(mermaid(sub)))
    days = sum(remaining(i) for i in ids)
    counts = collections.Counter(N[i]["kind"] for i in ids)
    body = [f"# {PHASES[p]}", "", NAV, "",
            f"{len(ids)} nodes ({', '.join(f'{v} {k}' for k, v in counts.items())}), about **{days} person-days** of remaining effort if done serially.",
            "Comment on a node's heading below to discuss or propose a change to it.", "",
            "## Diagram", "", LEGEND, "", *[b + "\n" for b in blocks],
            "## Nodes in build order", ""]
    body += [node_section(i) + "\n" for i in ids]
    pages[f"phase-{p}"] = (f"{SLUG_PREFIX}/phase-{p}", PHASES[p], "\n".join(body))

# ---- home & graph-specific pages -------------------------------------------
done = [i for i in topo if N[i]["status"] == "done"]
kinds = collections.Counter(n["kind"] for n in nodes_list)
m_src = ["flowchart TB"]
for m in milestones:
    d, _ = critical_path(m)
    m_src.append("  " + mnode(m, label=f"{m}<br/>~{d}d critical path"))
for a, b in m_edges: m_src.append(f"  {MID[a]} --> {MID[b]}")
m_src += CLASSDEF.splitlines()

if GRAPH_NAME == "kubectl":
    cp_k_days, cp_k_path = critical_path("m-kustomize-day1")
    cp_dd_days, cp_dd_path = critical_path("m-daily-driver")
    cp_ga_days, cp_ga_path = critical_path("m-ga")
    cp_days, cp_path = cp_ga_days, cp_ga_path
    cp_src = mermaid(cp_ga_path, direction="TB", include_ext=False, label=lambda i: f"{i} · {N[i]['effort']}")

    home = f"""# Rust kubectl (`kctl`) build order

{NAV}

This wiki holds the dependency graph for building an **independent, fully compatible, high-performance Rust `kubectl`**
(`kubectl/` workspace in this repo, zero dependencies on `rustkube` crates), with **native Kustomize Day-1** and
**Forge-first everywhere** (`kubectl/dev`).

- **Humans:** start with the milestone & critical-path diagrams below, then open a phase page or the interactive graph in **Artifacts**.
- **Agents:** read {plink('agent-spec', 'Agent spec')}. Its yaml block is the source of truth, with the Forge-first workflow and node claim/finish protocol.

_Updated {TODAY}. Reviewed source of truth: `docs/kubectl-build-graph/graph.yaml`._

## Where things stand

| | |
|---|---|
| Nodes | {len(nodes_list)} ({', '.join(f'{v} {k}' for k, v in kinds.items())}) |
| Done | {len(done)}: {ilist(done)} |
| Ready to start now | {len(ready_now)} nodes (listed below) |
| Critical path to Kustomize Day-1 (`m-kustomize-day1`) | ~{cp_k_days} person-days across {len(cp_k_path)} nodes |
| Critical path to Daily-Driver Drop-in (`m-daily-driver`) | ~{cp_dd_days} person-days across {len(cp_dd_path)} nodes |
| Critical path to GA Release (`m-ga`) | ~{cp_ga_days} person-days across {len(cp_ga_path)} nodes |

Critical-path days are the longest chain of dependent work, assuming parallel tracks overlap. Effort: S ≤ 2d, M ≤ 1w, L ≤ 3w, XL > 3w.

## Milestones

{LEGEND}

{fence(chr(10).join(m_src))}

## Critical path to GA

{fence(cp_src)}

## Ready to start now

| Node | Kind | Phase | Effort | Unblocks | Runs on |
|---|---|---|---|---|---|
""" + "\n".join(
        f"| `{i}` | {N[i]['kind']} | {N[i]['phase']} | {N[i]['effort']} | {unblocks[i]} | {N[i]['dogfood']} |"
        for i in sorted(ready_now, key=lambda i: (N[i]["phase"], -unblocks[i]))) + f"""

## Phases

""" + "\n".join(
        f"- {plink(f'phase-{p}', PHASES[p])}: {sum(1 for n in nodes_list if n['phase']==p)} nodes, "
        f"~{sum(remaining(n['id']) for n in nodes_list if n['phase']==p)} person-days" for p in range(5)) + """

## Core architectural decisions

1. **Zero `rustkube` crate dependencies:** `kubectl/` is its own Cargo workspace excluded from root `Cargo.toml`. `kctl-xtask dep-lint` fails if any crate imports `rk-*` or `rustkube*`.
2. **Kustomize Day-1:** `kctl-kustomize` is built in Phase 1 directly over `kctl-dyndoc` + `kctl-yaml` + `kctl-patch` + `kctl-openapi`, and `apply -k` lands in Phase 2 core CRUD.
3. **Forge-first everywhere:** `kubectl/dev` uses Forge v0.2.2 for dev, clippy, `xtask`, `verify-crate.sh`, `ci-tier1.sh`, and local PGO (`kubectl/dev release`). Cargo/LLVM is reserved for official release artifact pipelines (`KCTL_RELEASE_PIPELINE=1`), MSRV 1.87.0, and explicit `KCTL_DEV_TOOL=cargo` controls.
4. **Hot vs. Cold split:** Tier-0/1 data kernels compile at `opt-level = 3` (zero async, zero `unsafe`, `#![deny(clippy::indexing_slicing)]`, `CountingAlloc` zero-alloc steady-state tests); CLI/command crates compile at `opt-level = "z"` (`lto = "fat"`, `panic = "abort"`, `strip = "symbols"`).
5. **Differential parity from Phase 0:** Pinned Go `kubectl` baselines and Kustomize golden outputs gate every milestone.
"""
    pages["home"] = (SLUG_PREFIX, "Rust kubectl (kctl) build order", home)

    agent = f"""# Agent spec: Rust kubectl (`kctl`) build graph

{NAV}

This page is the machine-readable source of truth for the independent Rust `kubectl` build order.
Parse the single `yaml` code block below. The `nodes` list is authoritative, and `computed` is a convenience snapshot.

## Protocol

1. **Ready:** a node is ready when `status: todo` and every id in `depends_on` has `status: done`. `soft_after` is an ordering hint only.
2. **Pick:** choose ready nodes in the lowest phase first. Prefer nodes on `computed.critical_paths` of the next unreached milestone, then the highest `computed.unblocks`.
3. **Claim:** set `status: in-progress` and `owner:` with `If-Match` before starting.
4. **Finish:** set `status: done` only when every `exit_criteria` item is verifiably met, with `evidence:`.
5. **Forge-first everywhere:** run `kubectl/dev setup` on fresh hosts/VMs and use `kubectl/dev` (Forge v0.2.2) for all dev, clippy, `xtask`, `verify-crate.sh`, and `ci-tier1.sh` runs. Reserve `cargo` strictly for `KCTL_RELEASE_PIPELINE=1`, MSRV 1.87.0, and explicit `KCTL_DEV_TOOL=cargo` LLVM controls.
6. **Zero RustKube deps:** never add any `rk-*` or `rustkube*` dependency in `kubectl/`.
7. **Cloud sandboxes:** run heavy builds and upstream Go `kubectl` suites on ephemeral `gboat` sandboxes (`./scripts/gboat-new.sh` -> `./scripts/gboat-sync.sh` -> `gboat rm`).

Sync with `python3 scripts/build-graph/mayfly.py --graph kubectl pull|check|push` and regenerate with `python3 scripts/build-graph/generate.py --graph kubectl`.

## Graph

```yaml
{spec_yaml}```
"""
    pages["agent-spec"] = (f"{SLUG_PREFIX}/agent-spec", "Agent spec (machine-readable graph)", agent)

    k_ids = sorted(ancestors("m-kustomize-day1") | {"m-kustomize-day1", "kctl-cmd-core", "kctl-cli-bin", "m-daily-driver"}, key=topo.index)
    kustomize_page = f"""# Kustomize Day-1 compatibility matrix

{NAV}

Native Kustomize v5 support is a **Day-1 deliverable** (Phase 1 offline engine + Phase 2 live `apply -k`), running directly
over `kctl-dyndoc`, `kctl-yaml`, `kctl-patch`, and `kctl-openapi` at `opt-level = 3`.

## Dependency subgraph

{LEGEND}

{fence(mermaid(k_ids, direction="LR", include_ext=False))}

## Day-1 feature matrix

| Feature | Crate | Target Gate | Status |
|---|---|---|---|
| `kustomization.yaml` / `kustomization.yml` / `Kustomization` loader | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| Recursive `resources`, bases & multi-layer overlays | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `components` composition | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `configMapGenerator` & `secretGenerator` (exact SHA-256 content-hash suffix + `behavior`) | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `patches` (inline/file SMP + JSON6902 + target selectors) | `kctl-patch` + `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `replacements` (source -> target field propagation) | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `namespace`, `namePrefix`, `nameSuffix`, cross-resource name references | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `replicas`, `images`, `labels` / `commonLabels` / `commonAnnotations` | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| `LoadRestrictionsRootOnly` traversal guard | `kctl-kustomize` | `gate-kustomize` | {N['kctl-kustomize']['status']} |
| Live `kctl apply -k <dir>` (ordered HTTP/2 pipelining + SSA/3-way) | `kctl-cmd-core` | `m-daily-driver` | {N['kctl-cmd-core']['status']} |
"""
    pages["kustomize-day1"] = (f"{SLUG_PREFIX}/kustomize-day1", "Kustomize Day-1 compatibility matrix", kustomize_page)

    perf_page = f"""# Differential & performance scorecard

{NAV}

Every performance target is measured apples-to-apples against pinned upstream Go `kubectl` by `kctl-baseline-bench`
and enforced by `gate-kustomize`, `m-daily-driver`, and `gate-perf-alloc`.

## Target budgets vs. upstream Go `kubectl`

| Metric / Workload | Upstream Go `kubectl` (typical) | `kctl` Gate Target | Enforcing Node |
|---|---|---|---|
| Cold start (`version --client`, `__complete`) | 25–60 ms, 15–40 MiB RSS | **<= 3 ms**, <= 8 MiB RSS | `kctl-cli-bin` / `gate-perf-alloc` |
| Warm discovery cache load | 5–15 ms (multi-file JSON) | **< 0.5 ms** (single binary mmap) | `kctl-discovery` |
| Offline `kustomize build` (multi-overlay corpus) | 1.0x baseline | **>= 5x faster**, >= 3x lower RSS | `gate-kustomize` |
| Large list (`get pods -A`, 10k objs, `-o wide` / `jsonpath`) | 0.8–4+ s, 250–700 MiB RSS | **>= 4x faster**, >= 3x lower RSS | `kctl-query` / `gate-perf-alloc` |
| Streaming `logs -f` / `port-forward` steady-state allocs | GC churn per frame | **0 steady-state heap allocs** (`CountingAlloc`) | `kctl-stream` / `gate-perf-alloc` |
| Stripped release binary size | ~55 MiB | **<= 12 MiB** (<= 10 MiB at Phase 2) | `kctl-workspace` / `gate-perf-alloc` |

## Build & verification policy (Forge-first)

- **Default everywhere:** `kubectl/dev` runs Forge v0.2.2 (`check`, `clippy`, `test --fast`, `xtask`, `verify-crate.sh`, `ci-tier1.sh`, and `kubectl/dev release` native PGO).
- **Cargo/LLVM reserve:** `KCTL_RELEASE_PIPELINE=1` / `KCTL_DEV_TOOL=cargo` for official release artifact builds, MSRV 1.87.0 verification, and explicit LLVM controls.
"""
    pages["perf-scorecard"] = (f"{SLUG_PREFIX}/perf-scorecard", "Differential & performance scorecard", perf_page)

else:
    cp_days, cp_path = cp_first
    cp_src = mermaid(cp_path, direction="TB", include_ext=False, label=lambda i: f"{i} · {N[i]['effort']}")
    k3s_days, k3s_path = critical_path("k3s-interop-dogfood")

    home = f"""# RustKube build order

{NAV}

This wiki holds the dependency graph for building RustKube, in the order the work should be done, from today's
three Tier-0 crates through dogfooding inside the homelab K3s cluster and finally the K3s cutover.
It covers every crate in the architecture docs plus the hardware spikes, homelab safety steps and
the tests against kubectl and the other official Kubernetes client tools.

- **Humans:** start with the diagrams below, then open a phase page. The interactive graph is in this wiki's
  **Artifacts** (header) as **RustKube build graph**: click any node to see what it needs and what it unblocks.
- **Agents:** read {plink('agent-spec', 'Agent spec')}. Its yaml block is the source of truth, with a protocol for picking and finishing work.

_Updated {TODAY}. Merged from independent proposals by Claude Fable 5.2, Gemini 4 Neon and GPT-6.2 Astra. See {plink('synthesis', 'How this was made')}. The reviewed copy lives in the rustkube repo at `docs/build-graph/`._

## Where things stand

| | |
|---|---|
| Nodes | {len(nodes_list)} ({', '.join(f'{v} {k}' for k, v in kinds.items())}) |
| Done | {len(done)}: {ilist(done)} |
| Ready to start now | {len(ready_now)} nodes (listed below) |
| Critical path to first pod on RustKube alone | ~{cp_days} person-days across {len(cp_path)} nodes |
| Critical path to dogfooding inside K3s | ~{k3s_days} person-days |

Critical-path days are the longest chain of dependent work, assuming everything else runs in parallel.
With one person working serially it takes longer. Effort: S ≤ 2d, M ≤ 1w, L ≤ 3w, XL > 3w.

## Milestones

Each milestone with the remaining effort on its critical path. Arrows mean "must come before".

{LEGEND}

{fence(chr(10).join(m_src))}

## Critical path to the first pod

The longest chain of hard dependencies ending at `first-pod-single-node`. Delays on any of these delay the first pod.

{fence(cp_src)}

## Ready to start now

All hard dependencies are done. Sorted by phase, then by how much work each one unblocks.

| Node | Kind | Phase | Effort | Unblocks | Runs on |
|---|---|---|---|---|---|
""" + "\n".join(
        f"| `{i}` | {N[i]['kind']} | {N[i]['phase']} | {N[i]['effort']} | {unblocks[i]} | {N[i]['dogfood']} |"
        for i in sorted(ready_now, key=lambda i: (N[i]["phase"], -unblocks[i]))) + f"""

## Phases

""" + "\n".join(
        f"- {plink(f'phase-{p}', PHASES[p])}: {sum(1 for n in nodes_list if n['phase']==p)} nodes, "
        f"~{sum(remaining(n['id']) for n in nodes_list if n['phase']==p)} person-days" for p in range(5)) + f"""

## The main ordering decisions

1. **Protect K3s first.** Back up etcd, rehearse a restore and capture a performance baseline before anything touches the cluster.
2. **Each spike gates only its own implementation.** The apigen/wire and runtime spikes block the first pod. The NVMe/Raft spikes block storage and the Tailscale spike blocks the proxy. `phase0-spikes-done` is a report, not a gate.
3. **Dogfood inside K3s during Phase 1**, not Phase 4. The remote client comes early so that the scheduler, kubelet + runtime, proxy and controllers (shadow mode) run against live K3s before RustKube's own API server holds real data.
4. **The first pod does not wait for durable storage, SSA, streaming or Helm.** Durability gates `single-node-dogfood`. The kubectl capability groups each gate on exactly the server features they use.
5. **Client-tool suites are written and proven against K3s in Phase 0**, so every later kubectl/Helm/client-go gate is a diff against a known-good control.
"""
    pages["home"] = ("rustkube-build-graph", "RustKube build order", home)

    # ---- agent spec -------------------------------------------------------------
    agent = f"""# Agent spec: RustKube build graph

{NAV}

This page is the machine-readable source of truth for the RustKube build order.
Parse the single `yaml` code block below. The `nodes` list is authoritative, and `computed` is a convenience snapshot.

## Protocol

1. **Ready:** a node is ready when `status: todo` and every id in `depends_on` has `status: done`. `soft_after` is an ordering hint only.
2. **Pick:** choose ready nodes in the lowest phase first. Prefer nodes on `computed.critical_paths` of the next unreached milestone, then the highest `computed.unblocks`.
3. **Claim:** before starting, set `status: in-progress` and `owner:` on that node by editing this page with the revision you read (`If-Match`). If you get a 412, re-read, merge and retry. Never overwrite someone else's edit.
4. **Finish:** set `status: done` only when every `exit_criteria` item is verifiably met, and add `evidence:` (PR, CI run or report links).
5. **Blocked:** set `status: blocked` with `blocked_reason:`. Do not edit `depends_on` yourself.
6. **Graph changes** (new nodes, edges, splits) need human approval. Propose them as a comment on the node's heading on its phase page.
7. **Homelab safety:** do nothing that touches production K3s (`dogfood: k3s-interop` or `homelab-cluster`) before `k3s-baseline-captured` is done. Anything that writes to K3s, restarts it or touches the three mini PCs needs a human go-ahead. Work marked `homelab-test-node` runs only on the dedicated wipeable machine.
8. **Where it runs:** heavy builds, upstream Go suites and fault-injection runs go to ephemeral gboat cloud sandboxes (`dogfood: cloud-sandbox`), not the mini PCs. Keep `ajs-mini-pc-02` light and delete sandboxes when done.
9. **Ids are stable.** Crate ids equal Cargo package names.

Status edits made here are merged into the repo with `python3 scripts/build-graph/mayfly.py pull` (it copies only `status`, `owner`, `evidence` and `blocked_reason`). The reviewed graph lives in `docs/build-graph/graph.yaml`. After a commit, `generate.py` and `mayfly.py push` refresh these pages, the diagrams and the interactive graph. `push` refuses to run while the wiki holds status edits that haven't been pulled.

## Node fields

`id`, `kind` (crate · spike · tooling · ops · test-gate · milestone), `title`, `phase` (0–4), `track` (architecture track 01–10, `test`, `ops`),
`status` (todo · in-progress · blocked · done), `depends_on` (hard), `soft_after` (hint), `deliverable`, `exit_criteria`,
`effort` (S ≤ 2d · M ≤ 1w · L ≤ 3w · XL > 3w), `dogfood` (none · k3s-interop · homelab-test-node · homelab-cluster · cloud-sandbox), `proposed_by`, `notes`.
Optional, added while working: `owner`, `evidence`, `blocked_reason`.

## Graph

```yaml
{spec_yaml}```
"""
    pages["agent-spec"] = ("rustkube-build-graph/agent-spec", "Agent spec (machine-readable graph)", agent)

    # ---- client tools -----------------------------------------------------------
    TOOLS = [
        ("kubectl v1.36 / v1.37 / v1.38", "kubernetes/kubectl (SIG CLI)", [i for i in topo if i.startswith("test-kubectl-")] + ["kubectl-core-green"]),
        ("kustomize (standalone and `kubectl -k`)", "kubernetes-sigs/kustomize", ["test-kubectl-apply-client"]),
        ("client-go v0.36–v0.38", "kubernetes/client-go", ["test-client-go-core", "test-controller-runtime-operator"]),
        ("controller-runtime / kubebuilder", "kubernetes-sigs", ["test-controller-runtime-operator"]),
        ("python, java, javascript, csharp clients", "kubernetes-client org", ["test-client-libs-polyglot"]),
        ("krew and kubectl plugins", "kubernetes-sigs/krew", ["test-kubectl-krew-plugins"]),
        ("kube-state-metrics", "kubernetes/kube-state-metrics", ["test-kube-state-metrics"]),
        ("metrics-server", "kubernetes-sigs/metrics-server", ["test-metrics-server-apiservice"]),
        ("crictl", "kubernetes-sigs/cri-tools", ["test-crictl"]),
        ("CoreDNS (default cluster DNS)", "CNCF / coredns", ["test-coredns-stock"]),
        ("Helm 3.x and 4.x", "CNCF / helm (not the k8s org; used by the roadmap exit gates)", ["helm-chart-installs"]),
        ("e2e.test + sonobuoy (conformance)", "kubernetes/kubernetes + sonobuoy", ["test-sonobuoy-quick", "conformance-70", "conformance-100"]),
    ]
    tool_rows = []
    for name, owner, gates in TOOLS:
        ph = sorted({N[g]["phase"] for g in gates})
        tool_rows.append(f"| {name} | {owner} | {ilist(gates)} | {', '.join(map(str, ph))} |")
    kgates = [i for i in topo if i.startswith("test-kubectl-")]
    krows = []
    for g in kgates:
        srv = [d for d in N[g]["depends_on"] if not d.startswith("test-") and d not in ("tool-kubectl-skew-harness", "kubectl-core-green")]
        krows.append(f"| `{g}` | {N[g]['title']} | {N[g]['phase']} | {ilist(srv)} |")
    test_ids = [i for i in topo if N[i]["kind"] in ("test-gate", "milestone") or i in ("tool-kubectl-skew-harness", "tool-conformance-ratchet", "ops-k3s-corpus-and-census")]
    test_ids = [i for i in test_ids if N[i]["phase"] <= 3]
    def gate_mermaid(ids):
        s = set(ids); lines = ["flowchart LR"]
        for i in ids: lines.append("  " + mnode(i, label=i))
        for i in ids:
            anc = ancestors(i) & s
            direct = {a for a in anc if not any(a in ancestors(b) for b in anc if b != a)}
            for a in sorted(direct, key=topo.index): lines.append(f"  {MID[a]} --> {MID[i]}")
        lines += CLASSDEF.splitlines()
        return "\n".join(lines)
    p01 = [i for i in test_ids if N[i]["phase"] <= 1]
    p23 = [i for i in test_ids if N[i]["phase"] >= 2] + ["kubectl-core-green", "three-node-ha"]
    client = f"""# Client-tool testing

{NAV}

Every official Kubernetes client tool gets its own test gate, and each gate depends only on the server features it uses.
All suites run through `tool-kubectl-skew-harness` (Phase 0), which pins the client binaries and is **proven
against the K3s cluster first**. Every later gate is then a diff against a known-good control.
Each kubectl gate runs on three minors (v1.36, v1.37 and v1.38) over both protobuf and JSON.

## Tools and gates

| Tool | Maintainer | Gate(s) | Phase |
|---|---|---|---|
""" + "\n".join(tool_rows) + """

## kubectl capability groups

| Gate | Commands covered | Phase | Server features it needs |
|---|---|---|---|
""" + "\n".join(krows) + f"""

`kubectl-core-green` requires the Phase 1 groups and makes them PR-blocking. `top`, `drain/cordon` and `debug` follow in later phases once metrics, multi-node and ephemeral containers exist.

## Test-gate ordering

Only test gates, harnesses and milestones are shown here. An arrow means the gate must pass first, possibly through crates that aren't drawn.

{LEGEND}

### Phases 0–1

{fence(gate_mermaid(p01))}

### Phases 2–3

{fence(gate_mermaid([i for i in topo if i in set(p23)]))}

## Version policy

- Pin each client to exact release binaries and checksums in the harness. Record missing releases as `pending` and don't skip them.
- When the homelab K3s moves past v1.37, re-base the apigen pin, the skew window and the conformance ledger together.
"""
    pages["client-tools"] = ("rustkube-build-graph/client-tools", "Client-tool testing", client)

    # ---- synthesis --------------------------------------------------------------
    props = {m: yaml.safe_load((DOC / f"history/proposals/{m}.yaml").read_text()) for m in ("fable", "neon", "astra")}
    pc = {m: len(p["nodes"]) for m, p in props.items()}
    synth = f"""# How this graph was made

{NAV}

Three models each read the architecture docs and wrote an independent dependency graph in the same schema.
Claude Opus 5.5 then merged them. Fable's graph was the most complete ({pc['fable']} nodes), so it became the base.
Nodes from Neon ({pc['neon']}) and Astra ({pc['astra']}) were folded in, and every node records `proposed_by`.

## What all three agreed on

- **Move K3s interop from Phase 4 into Phase 1.** The remote client, a secondary scheduler, a tainted worker node and controllers all run against live K3s while RustKube's own API server and storage mature on isolated data.
- **Split Phase 1.** The first pod should not wait for SSA, streaming, the hybrid proxy or Helm, and each of those gets its own later gate.
- **Use one `rk-mvcc-cacher`** (ADR-013) instead of separate `rk-mvcc` and `rk-cacher` crates.
- **Back up K3s and capture the baseline** before any spike or interop work.
- **Test client tools incrementally,** with a version-skewed kubectl matrix tied to the server features each group needs.

## Disagreements and how they were resolved

| Question | Fable | Neon | Astra | Decision |
|---|---|---|---|---|
| Does the first pod need durable storage? | No: in-memory store, durability gates dogfood | Yes (zero mocks) | Yes: must survive a restart | **No.** `first-pod-single-node` uses the in-memory `rk-mvcc-cacher`. Durability is enforced by `test-single-node-crash-recovery` before `single-node-dogfood`, which keeps storage spikes off the first-pod path. |
| First pod inside K3s before standalone? | Yes: `first-pod-on-k3s-node` milestone | Interop parallel to standalone | Interop before first pod | **Yes.** A hostNetwork pod on a RustKube kubelet under K3s needs no RustKube API server, storage or scheduler, and K3s validates the kubelet's status writes for free. |
| Is `phase0-spikes-done` a gate? | Report only | Gate | Gate | **Report only.** Each spike gates the crates it de-risks, so a slow NVMe spike doesn't hold up the runtime work. |
| When do StatefulSet/DaemonSet/Job controllers land? | Phase 2 | Phase 3 | Phase 3 | **Phase 2.** The SeaweedFS CSI, sonobuoy and Tailscale-operator gates in Phase 2 can't pass without them. |
| API aggregation (APIService)? | Added (Phase 2) | — | — | **Added.** KEDA and metrics-server need it, and the roadmap omits it. `test-metrics-server-apiservice` proves it. |
| Cluster DNS | stock CoreDNS | `rk-dns-wire` (ADR-023) | — | **Both.** Stock CoreDNS in Phase 1, `rk-dns-wire` as an optional Phase 3 crate. |
| Polyglot client libraries | Phase 2 | Phase 3 | Phase 1 | **Phase 2**, after `kubectl-core-green` and client-go, as smoke tests. |

## What each model contributed beyond the base

- **Fable 5.2:** a K3s restore drill, RustKube snapshot/restore, an on-disk format upgrade/rollback gate, a shadow 3-voter control plane fed by a one-way K3s mirror, a K3s object corpus for offline round-trip tests, and harness-first client testing.
- **Neon 4:** the `rk-dns-wire` drift fix (ADR-023), keeping CRI/tonic out of the core daemon, efficiency gates (ADR-024 PSS ceiling, PGO build) and separate kustomize/krew gates.
- **Astra 6.2:** write fencing during controller takeover (K3s Leases don't fence RustKube writes, so disable the K3s controller first and rehearse handback), a rollback drill *after* new writes land, qualifying the exact release artifact, and the note that etcd snapshots don't cover volume data or external credentials.
- **Coordinator:** gates for stock kube-state-metrics (an informer stress test across all resources) and metrics-server through aggregation.

## Each model's own critical path to the first pod

- **Fable:** {' → '.join(props['fable']['critical_path'])}
- **Neon:** {' → '.join(props['neon']['critical_path'])}
- **Astra:** {' → '.join(props['astra']['critical_path'])}
- **Merged (computed, hard dependencies only):** {' → '.join(cp_path)}

## Revision history

**Revision 2 (2026-12-03): upstream Jepsen-style suites.** Source: Neon's findings thread, verified by the coordinator. The upstream paths and issue kubernetes/kubernetes#141652 exist, the recorded fixture really does show the singular-Kind quirk on a failed DELETE precondition, and `cargo test --workspace` passes 53/53.

- Added `ops-upstream-suite-baselines` (done): both upstream suites run green on stock kube-apiserver v1.37.3 + etcd 3.7.3.
- Added `tool-golden-recorder`, so the hand-recorded golden fixtures become re-runnable. `rk-apiserver-core` now replays its fixtures.
- Added `rk-etcd-shim`, the etcd v3 shim already planned in Track 01. It runs outside the core daemon (ADR-020).
- Added `test-k8s-storage-correctness`: upstream TestCorrectness via the shim. It now gates `single-node-dogfood`.
- Added `test-etcd-robustness-k8s`: etcd's Kubernetes-traffic robustness suite against 3 voters. It now gates `three-node-ha`.
- Added `tool-apiserver-linearizability-checker`, a Porcupine port into rk-dst. The user deferred it, so it sits in Phase 3 and gates `ops-cutover-rehearsal`. Phase 2 HA gets its Porcupine coverage from the etcd robustness suite.
- Added `test-e2e-disruptive`: upstream [Disruptive]/[Serial] on cloud sandboxes, after `conformance-70`. It now gates `ops-cutover-rehearsal`.
- Protocol: heavy builds and upstream suites run on gboat cloud sandboxes (`dogfood: cloud-sandbox`), not the mini PCs.
- Neon 4 reviewed the revision (approve-with-changes, 7 findings). All seven were applied: the recorder became a hard dependency of `rk-apiserver-core`, the robustness gate gained an anti-vacuity check (etcd skips scenarios silently without gofail), the checker moved to Phase 3, and stale notes were fixed. The one exception: committing Neon's working-tree changes is left to the user.

## Risks that could reorder the graph

- **Runtime spike fails** (`spike-runtime-3proc`): pull `rustkube-cri-client` into Phase 1 and run `rk-kubelet-core` on containerd first.
- **Apigen/FieldDesc codec misses byte-compatibility:** fall back to generated serde/prost for core/v1, then migrate before the Phase 3 size gates.
- **Consumer NVMe on btrfs+LUKS misses the 250 ms p95:** the WAL may need a dedicated partition or a different sync mode, which moves `rk-wal` earlier.
- **A foreign kubelet can't cleanly join K3s** (flannel, the agent tunnel for exec, K3s cert layout): fall back to hostNetwork-only interop plus a kind/kubeadm staging cluster.
- **No spare hardware:** if the test node must be a VM, runtime RSS and NVMe numbers move to the shadow control plane.
- **`rk-ssa-apply` and `rk-cel` are the two XL correctness sinks.** Record differential corpora from K3s early.
- **Running spikes on live etcd hosts can worsen K3s write latency.** Throttle I/O and use a maintenance window.
- **One contributor:** the node-plane and control-plane chains add up rather than overlap. The K3s detour only pays off if it surfaces bugs sooner than it costs.
- **The homelab K3s upgrades past v1.37:** re-base the apigen pin, the skew matrix and the ledger together.
"""
    pages["synthesis"] = ("rustkube-build-graph/synthesis", "How this graph was made", synth)

(G / "pages").mkdir(exist_ok=True)
manifest = {}
for key, (path, title, md) in pages.items():
    f = G / "pages" / f"{key}.md"; f.write_text(md)
    manifest[key] = {"id": pids[key], "path": path, "title": title, "file": str(f),
                     "parent": None if key == "home" else pids["home"]}
(G / "pages/manifest.json").write_text(json.dumps(manifest, indent=2))

# ---- interactive HTML (layered layout computed here) --------------------------
layer = {}
for i in topo:
    layer[i] = 1 + max((layer[d] for d in N[i]["depends_on"]), default=-1)
L = max(layer.values()) + 1
cols = [[i for i in topo if layer[i] == l] for l in range(L)]
def bary(i, ref, pos):
    ns = [pos[r] for r in ref(i) if r in pos]
    return sum(ns) / len(ns) if ns else None
for sweep in range(12):
    rng = range(1, L) if sweep % 2 == 0 else range(L - 2, -1, -1)
    for l in rng:
        pos = {i: k for c in cols for k, i in enumerate(c)}
        ref = (lambda i: N[i]["depends_on"]) if sweep % 2 == 0 else (lambda i: children[i])
        keyed = [(bary(i, ref, pos), k, i) for k, i in enumerate(cols[l])]
        keyed.sort(key=lambda t: (t[0] if t[0] is not None else t[1], t[1]))
        cols[l] = [t[2] for t in keyed]
H = max(len(c) for c in cols)
coords = {}
for l, c in enumerate(cols):
    off = (H - len(c)) / 2
    for k, i in enumerate(c): coords[i] = (l, k + off)
data = {"nodes": [{**{k: N[i][k] for k in ("id", "kind", "title", "phase", "track", "status", "effort", "dogfood", "deliverable", "exit_criteria", "depends_on", "soft_after", "proposed_by")},
                   "notes": N[i].get("notes", ""), "x": coords[i][0], "y": coords[i][1], "unblocks": unblocks[i]} for i in topo],
        "milestones": milestones, "critical": {m: critical_path(m)[1] for m in milestones},
        "ready": ready_now, "phases": PHASES, "tracks": TRACKS, "rows": H, "cols": L, "updated": TODAY}
tmpl = (HERE / "graph_template.html").read_text()
(G / "graph.html").write_text(tmpl.replace("/*__DATA__*/null", json.dumps(data, separators=(",", ":"))))

print(f"graph={GRAPH_NAME} pages:", {k: len(v[2].encode()) for k, v in pages.items()})
print("layers:", L, "max rows:", H, "ready_now:", len(ready_now), "cp days:", cp_days, "nodes:", len(cp_path))
