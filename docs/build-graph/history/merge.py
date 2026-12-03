"""HISTORICAL: how graph.yaml was first built (revision 2). Do not re-run to update the graph;
edit ../graph.yaml instead. Writes ./merged.yaml for comparison only.

Merge the three model proposals into the canonical RustKube build graph.

Base: Fable 5.2 (most complete). Adds/adjusts nodes from Neon 4 and Astra 6.2 and the
coordinator's own additions, records which models proposed an equivalent node, validates
the DAG and writes build-graph.yaml.
"""
import copy, pathlib, sys, yaml

HERE = pathlib.Path(__file__).parent
fable = yaml.safe_load((HERE / "proposals/fable.yaml").read_text())
nodes = {n["id"]: copy.deepcopy(n) for n in fable["nodes"]}
order = [n["id"] for n in fable["nodes"]]

def rename(old, new):
    nodes[new] = nodes.pop(old); nodes[new]["id"] = new
    order[order.index(old)] = new
    for n in nodes.values():
        for k in ("depends_on", "soft_after"):
            if n.get(k): n[k] = [new if d == old else d for d in n[k]]

def add(after, **n):
    n.setdefault("status", "todo"); n.setdefault("soft_after", [])
    nodes[n["id"]] = n
    order.insert(order.index(after) + 1, n["id"])

# ---- splits / renames -------------------------------------------------------
rename("test-client-libs-and-krew-smoke", "test-client-libs-polyglot")
c = nodes["test-client-libs-polyglot"]
c.update(
    title="Official kubernetes-client libraries (python, java, javascript, csharp) smoke",
    deliverable="Per-language smoke suites for the official kubernetes-client org libraries pinned to releases matching v1.36-v1.38: kubeconfig TLS auth, CRUD, watch with resourceVersion resume, pod logs and exec.",
    exit_criteria=["python, java, javascript and csharp suites green against RustKube",
                   "same suites green against the K3s control first",
                   "any unsupported endpoint recorded as a pending ledger entry, not skipped silently"],
    depends_on=["kubectl-core-green", "tool-kubectl-skew-harness", "test-client-go-core"],
    soft_after=["rk-crd"],
)

# ---- additions --------------------------------------------------------------
add("test-client-libs-polyglot",
    id="test-kubectl-krew-plugins", kind="test-gate", title="kubectl plugins via krew",
    phase=2, track="test", effort="S", dogfood="homelab-test-node",
    depends_on=["kubectl-core-green", "test-kubectl-exec-attach-cp"],
    deliverable="krew-installed plugins (ctx, ns, tree, neat, who-can, view-secret, stern) and `kubectl plugin list` discovery work against a RustKube kubeconfig.",
    exit_criteria=["each plugin's primary command succeeds on v1.37 kubectl", "stern follows logs across pod restarts",
                   "who-can output matches K3s for the same RBAC objects"],
    notes="Split out of Fable's combined smoke gate (Neon and Astra both listed plugins separately).")
add("test-kubectl-krew-plugins",
    id="test-kube-state-metrics", kind="test-gate", title="Stock kube-state-metrics (list/watch every resource)",
    phase=2, track="test", effort="S", dogfood="homelab-test-node",
    depends_on=["test-client-go-core", "rk-api-groups-rest", "kubectl-core-green"],
    deliverable="Unmodified kube-state-metrics (kubernetes org, client-go informers over every built-in resource) runs on RustKube and its /metrics output matches K3s for the same object set.",
    exit_criteria=["all default collectors start and report has-synced", "metric families diff clean vs K3s after normalising UIDs/timestamps",
                   "no relist storms in 24h (watch bookmark + 410 handling)"],
    notes="Coordinator addition: cheapest real-world informer stress test across all resource types.")
add("rk-apiserver-aggregation",
    id="test-metrics-server-apiservice", kind="test-gate", title="Stock metrics-server through APIService aggregation",
    phase=2, track="test", effort="S", dogfood="homelab-test-node",
    depends_on=["rk-apiserver-aggregation", "rustkube-agent-join", "rk-metrics-api"],
    deliverable="Unmodified kubernetes-sigs/metrics-server registers v1beta1.metrics.k8s.io as an APIService and `kubectl top` works through aggregation, with native rk-metrics-api yielding to it.",
    exit_criteria=["APIService Available=True", "kubectl top nodes/pods served via the aggregated path", "native endpoint yields and resumes cleanly"],
    notes="Coordinator addition: proves the aggregation layer KEDA also relies on, with a sig-maintained server.")
add("rk-proxy-ebpf",
    id="rk-dns-wire", kind="crate", title="rk-dns-wire node-local cluster DNS (ADR-023)",
    phase=3, track="08", effort="M", dogfood="homelab-test-node",
    depends_on=["rk-proxy", "rk-informer", "rk-meta-soa"], soft_after=["test-coredns-stock"],
    deliverable="Zero-alloc node-local DNS server replacing Hickory per ADR-023, answering cluster names from EndpointSlices behind the kube-dns ClusterIP.",
    exit_criteria=["upstream DNS conformance tests pass", "< 0.65 MiB RSS per node", "stock CoreDNS remains a supported alternative"],
    notes="From Neon. Optional: stock CoreDNS (test-coredns-stock) is the Phase 1 path.")
add("test-bench-vs-k3s-baseline",
    id="test-release-artifact-qualify", kind="test-gate", title="Qualify the exact PGO release artifact",
    phase=3, track="10", effort="L", dogfood="homelab-cluster",
    depends_on=["three-node-ha", "tool-conformance-ratchet", "k3s-baseline-captured", "test-crash-powerloss"],
    soft_after=["test-bench-vs-k3s-baseline"],
    deliverable="The exact binary from scripts/build-release.sh (PGO + post-link layout) passes ADR-024 efficiency gates, conformance and chaos runs under load.",
    exit_criteria=["3-node PSS <= 96 MiB hard ceiling (target 58-70 MiB)", "BPF maps <= 2 MiB/node", "idle wakeups < 6/s, sched_yield == 0",
                   "binary size <= 14-16 MiB full / <= 8 MiB agent-only", "same artifact hash used for conformance and chaos runs"],
    notes="Merged from Neon (test-chaos-and-efficiency) and Astra (qualify-artifact).")

# ---- adjustments from Astra / Neon -----------------------------------------
n = nodes["dogfood-controller-swap-k3s"]
n["exit_criteria"] += ["the K3s controller is disabled (--kube-controller-manager-arg=controllers=-<name>) before RustKube leads it: K3s Leases do not fence RustKube writes",
                       "handback to K3s rehearsed and timed"]
n = nodes["ops-cutover-rehearsal"]
n["exit_criteria"] += ["rollback to K3s rehearsed after new writes have landed on RustKube",
                       "external volume data (SeaweedFS, local-path) and operator credentials backed up separately: an etcd snapshot does not cover them"]
n["depends_on"].append("test-release-artifact-qualify")
n["soft_after"] = [d for d in n["soft_after"]] + ["test-kube-state-metrics", "test-metrics-server-apiservice", "test-kubectl-krew-plugins"]
nodes["ops-k3s-restore-drill"]["exit_criteria"].append("documents what the snapshot does not restore (volume data, external secrets)")
nodes["conformance-100"]["soft_after"] = nodes["conformance-100"].get("soft_after", []) + ["test-client-libs-polyglot", "test-kubectl-krew-plugins"]

# ---- revision 2 (2026-12-03): upstream Jepsen-style suites, from Neon's findings thread -----
add("phase0-spikes-done",
    id="ops-upstream-suite-baselines", kind="ops", title="Upstream linearizability suites baselined on stock Kubernetes",
    phase=0, track="test", effort="S", dogfood="cloud-sandbox", status="done",
    depends_on=[],
    deliverable="kubernetes/kubernetes storage correctness (TestCorrectness, Porcupine) and etcd-io/etcd tests/robustness (Kubernetes traffic) run green against stock kube-apiserver v1.37.3 + etcd 3.7.3 on a gboat sandbox.",
    exit_criteria=["TestCorrectness 10/10 subtests pass (k8s commit 95543ece, 120.6 s)",
                   "KubernetesHighTraffic + KubernetesLowTraffic ClusterOfSize3 pass with a gofail-enabled etcd build (etcd commit d53e2e0)",
                   "commands and pinned commits recorded in dst-and-property-testing.md §7.3"],
    notes="Done 2026-12-03 in Neon's 'RustKube' thread (sandbox bx_6y232y72, deleted). The robustness suite silently skips scenarios unless etcd is built with `make gofail-enable && make build`.")
add("ops-upstream-suite-baselines",
    id="tool-golden-recorder", kind="tooling", title="Re-runnable golden-transcript recorder against pinned kube-apiserver",
    phase=1, track="test", effort="S", dogfood="cloud-sandbox",
    depends_on=["rk-dst"], soft_after=["ops-upstream-suite-baselines"],
    deliverable="A checked-in script that starts pinned kube-apiserver + etcd in a gboat sandbox and records rk-dst golden transcripts verbatim, so fixtures can be re-recorded on every minor bump.",
    exit_criteria=["configmap_crud.json and watch_semantics.json regenerate byte-identically after normalisation",
                   "pinned versions written into each fixture's `source`",
                   "new scenarios (pods/status, binding, eviction, WatchList, 410) recorded the same way"],
    notes="Two fixtures were already recorded by hand on 2026-12-03 and caught a real quirk: a failed DELETE precondition returns the singular Kind in Status.details.kind. Those changes are uncommitted in the working tree.")
add("rk-raft-store-single",
    id="rk-etcd-shim", kind="crate", title="Thin etcd v3 gRPC shim over KvStore (test oracle and migration tool)",
    phase=1, track="01", effort="M", dogfood="cloud-sandbox",
    depends_on=["rk-store-api", "rk-mvcc-cacher"], soft_after=["rk-raft-store-single"],
    deliverable="An etcd v3 KV/Watch/Lease gRPC front end over any KvStore, so unmodified upstream Go suites (and kube-apiserver itself) can drive RustKube storage.",
    exit_criteria=["upstream kube-apiserver v1.37 starts and serves against it", "Range/Txn/Watch(prevKV)/Compact/Lease semantics match etcd for the Kubernetes traffic profile",
                   "ships outside the core daemon (rustkube-helper or test binary), so the ADR-020 tonic ban holds"],
    notes="Already planned in 01-storage-and-consensus.md §2 as a differential conformance oracle and backup/migration tool; this gives it a place in the order.")
add("rk-etcd-shim",
    id="test-k8s-storage-correctness", kind="test-gate", title="Upstream k8s storage correctness suite (Porcupine) against RustKube storage",
    phase=1, track="test", effort="M", dogfood="cloud-sandbox",
    depends_on=["rk-etcd-shim", "rk-raft-store-single", "ops-upstream-suite-baselines"], soft_after=["tool-golden-recorder"],
    deliverable="Unmodified kubernetes/kubernetes test/integration/apiserver/storage TestCorrectness (etcd3 and cacher variants, fault wrappers) and the reproduce.sh historical bug reproductions pass against rk-raft-store-single via rk-etcd-shim.",
    exit_criteria=["10/10 TestCorrectness subtests pass against rk-mvcc-cacher, then rk-raft-store-single", "all reproduce.sh reproductions that apply to storage are detected or pass",
                   "same pinned commit as the stock baseline", "runs in CI on a gboat sandbox"],
    notes="Exercises store linearizability, RV and watch semantics through upstream's own Go cacher; it does not test rk-cacher's watch hub (see tool-apiserver-linearizability-checker).")
add("rk-raft-store-ha",
    id="test-etcd-robustness-k8s", kind="test-gate", title="etcd robustness suite (Kubernetes traffic) against 3-voter RustKube storage",
    phase=2, track="test", effort="M", dogfood="cloud-sandbox",
    depends_on=["rk-raft-store-ha", "rk-etcd-shim", "test-k8s-storage-correctness"],
    deliverable="etcd-io/etcd tests/robustness with traffic.Kubernetes and KubernetesCreateDelete drives a 3-voter rk-raft-store through rk-etcd-shim under kill, partition and blackhole faults, and the Porcupine, watch and serializable validators pass.",
    exit_criteria=["KubernetesHighTraffic and KubernetesLowTraffic pass at ClusterOfSize3", "black-box failpoints only (kill, partition, blackhole, slow disk); etcd-internal gofail points mapped or recorded as N/A",
                   "100 seeded runs without a linearizability violation"],
    notes="Complements rk-dst: real OS, network and timing instead of simulation. Run it on gboat first and on the mini PCs only during the shadow control-plane window.")
add("test-etcd-robustness-k8s",
    id="tool-apiserver-linearizability-checker", kind="tooling", title="Porcupine KVModel + watch validator ported into rk-dst, driving rk-apiserver over HTTP",
    phase=2, track="test", effort="L", dogfood="cloud-sandbox",
    depends_on=["rk-dst", "rk-apiserver-core"], soft_after=["test-k8s-storage-correctness"],
    deliverable="A Rust port of upstream correctness.Model + WatchValidator that records concurrent HTTP/protobuf histories against rk-apiserver-core (and kube-apiserver as control) and checks linearizability, covering rk-cacher's watch hub.",
    exit_criteria=["passes against stock kube-apiserver v1.37 as control", "passes against rk-apiserver-core under rk-dst faults and on a real 3-voter cluster",
                   "a seeded known-bad cacher variant is caught"],
    notes="Item 3 from Neon's thread, deliberately deferred by the user; placed in Phase 2 so it isn't on the first-pod path.")
add("test-crash-powerloss",
    id="test-e2e-disruptive", kind="test-gate", title="Upstream e2e [Disruptive]/[Serial] suites",
    phase=3, track="test", effort="M", dogfood="homelab-test-node",
    depends_on=["three-node-ha", "tool-conformance-ratchet", "rustkube-agent-join"],
    deliverable="Upstream kubernetes/kubernetes e2e.test [Disruptive] and [Serial] focuses (component restarts, node partition, reboot) run unmodified against a multi-node RustKube cluster.",
    exit_criteria=["selected focus list checked into the ledger with pass/pending", "no regression across 3 consecutive runs", "runs over native protobuf"],
    notes="From Neon's thread: the black-box recovery complement to conformance (which has no fault injection).")
nodes["single-node-dogfood"]["depends_on"].append("test-k8s-storage-correctness")
nodes["three-node-ha"]["depends_on"].append("test-etcd-robustness-k8s")
nodes["test-ha-chaos"]["depends_on"].append("tool-apiserver-linearizability-checker")
nodes["ops-cutover-rehearsal"]["depends_on"].append("test-e2e-disruptive")
n = nodes["rk-apiserver-core"]
n["soft_after"] = (n.get("soft_after") or []) + ["tool-golden-recorder"]
n["exit_criteria"] = ["golden transcripts recorded by tool-golden-recorder from pinned kube-apiserver v1.37 replay clean" if "golden transcripts" in c else c for c in n["exit_criteria"]]
nodes["rk-dst"]["notes"] = ((nodes["rk-dst"].get("notes") or "") + " Golden fixtures became live kube-apiserver v1.37.3 recordings on 2026-12-03 (uncommitted).").strip()

# ---- revision 2 review fixes (Neon 4 review, 2026-12-03) ----------------------
# F5 (+F1): keep the user's deferral -- checker moves to Phase 3 and gates the cutover rehearsal, not HA chaos.
c = nodes["tool-apiserver-linearizability-checker"]
c["phase"] = 3
c["depends_on"] = ["rk-dst", "rk-apiserver-core", "rk-raft-store-ha"]
c["deliverable"] = c["deliverable"].replace("covering rk-cacher's watch hub", "covering rk-mvcc-cacher's watch hub")
c["notes"] = "Item 3 from Neon's thread, deferred by the user. Phase 3 and gates the cutover rehearsal; 3-voter Porcupine coverage in Phase 2 comes from test-etcd-robustness-k8s."
nodes["test-ha-chaos"]["depends_on"].remove("tool-apiserver-linearizability-checker")
nodes["ops-cutover-rehearsal"]["depends_on"].append("tool-apiserver-linearizability-checker")
# F2: the recorder is a hard prerequisite of the criterion that names it.
a = nodes["rk-apiserver-core"]
a["soft_after"].remove("tool-golden-recorder")
a["depends_on"].append("tool-golden-recorder")
a["notes"] = "Develop against rk-mvcc-cacher in memory; replays fixtures produced by tool-golden-recorder (dst doc §7.4)."
# F3
e = nodes["test-e2e-disruptive"]
e["depends_on"] = ["three-node-ha", "conformance-70"]
e["dogfood"] = "cloud-sandbox"
e["exit_criteria"][0] = "selected core-recovery focus list checked into a separate disruptive ledger section with all required focuses passing"
# F4
r = nodes["test-etcd-robustness-k8s"]
r["exit_criteria"].append("verified non-zero black-box fault injections and zero silently skipped target scenarios")
r["notes"] = "Complements rk-dst: real OS, network and timing instead of simulation. Runs on gboat sandboxes."
# F6 (partial): describe what actually exists; committing the working tree is left to the user.
b = nodes["ops-upstream-suite-baselines"]
b["exit_criteria"][2] = "pinned commits and results recorded in dst-and-property-testing.md §7.3 (exact go test invocations still to be added)"
b["evidence"] = ["Neon 'RustKube' thread, 2026-12-03 (gboat sandbox bx_6y232y72)",
                 "working-tree edits to dst-and-property-testing.md, oracle.rs and golden fixtures: not yet committed"]
# F7
nodes["rk-dst"]["notes"] = "Golden fixtures became live kube-apiserver v1.37.3 recordings on 2026-12-03 (uncommitted); tool-golden-recorder makes them re-runnable."
t = nodes["test-k8s-storage-correctness"]
t["notes"] = t["notes"].replace("rk-cacher's watch hub", "rk-mvcc-cacher's watch hub")
nodes["rk-etcd-shim"]["notes"] += (" etcd Lease, Maintenance and Cluster RPCs (absent from rk-store-api) and any etcd flags"
                                   " the robustness harness expects are synthesised inside the shim.")

# ---- provenance -------------------------------------------------------------
NEON = {"ops-k3s-etcd-backup","tool-baseline-harness","k3s-baseline-captured","workspace-ci-guardrails","spike-nvme-wal","spike-raft-lib",
 "spike-apigen-wire","spike-runtime-3proc","spike-tailscale-hybrid-proxy","phase0-spikes-done","rk-store-api","rk-meta-soa","rk-dst","rk-metrics",
 "xtask-apigen","rk-api-meta","rk-api-core","rk-client-api","rk-wire","rk-client-remote","rk-informer","rk-scheduler-core","dogfood-scheduler-on-k3s",
 "rustkube-rt","rustkube-oci","rk-mount","rk-cni","rk-kubelet-core","rk-stream","rk-kubelet-streaming","rk-proxy","dogfood-k3s-worker-pod-network",
 "rk-controller-runtime","rk-controllers-core","dogfood-controllers-shadow-k3s","k3s-interop-dogfood","rk-mvcc-cacher","rk-wal","rk-raft-store-single",
 "rk-authn","rk-authz-rbac","rk-apiserver-core","rk-apiserver-discovery-openapi","rk-ssa-patch","rk-ssa-apply","rustkube-server-single",
 "first-pod-single-node","test-kubectl-discovery","test-kubectl-crud","test-kubectl-watch","test-kubectl-table-and-negotiation","test-kubectl-patch-edit",
 "test-kubectl-apply-client","test-kubectl-apply-ssa","test-kubectl-logs","test-kubectl-exec-attach-cp","test-kubectl-port-forward-proxy",
 "test-kubectl-auth","test-kubectl-rollout-scale-events","test-client-go-core","kubectl-core-green","helm-chart-installs","rk-api-groups-rest",
 "rk-schema","rk-cel","rk-crd","rk-admission-policy-webhooks","rk-apf","rk-crypto-kms","rustkube-agent-join","rk-raft-store-ha","test-ha-chaos",
 "three-node-ha","rk-controllers-workloads","rk-controllers-storage","rk-volume-manager","rk-csi-local","test-seaweedfs-csi","rk-metrics-api",
 "test-kubectl-top","test-kubectl-drain-cordon","test-controller-runtime-operator","test-client-libs-polyglot","test-kubectl-krew-plugins",
 "tool-import-snapshot","tool-conformance-ratchet","conformance-70","rk-controllers-rest","rk-scheduler-preemption-dra","rk-kubelet-advanced",
 "test-kubectl-debug","rk-admission-psa-quota","rk-proxy-ebpf","rustkube-cri-client","test-crictl","test-homelab-operator-stack","test-crash-powerloss",
 "conformance-100","test-bench-vs-k3s-baseline","ops-cutover-rehearsal","k3s-cutover","rk-dns-wire","test-release-artifact-qualify","test-sonobuoy-quick"}
ASTRA = {"ops-k3s-etcd-backup","ops-k3s-restore-drill","k3s-baseline-captured","ops-k3s-corpus-and-census","workspace-ci-guardrails",
 "tool-kubectl-skew-harness","spike-nvme-wal","spike-raft-lib","spike-apigen-wire","spike-runtime-3proc","spike-tailscale-hybrid-proxy",
 "phase0-spikes-done","rk-store-api","rk-meta-soa","rk-dst","xtask-apigen","rk-api-meta","rk-api-core","rk-client-api","rk-wire","rk-client-remote",
 "rk-informer","rk-scheduler-core","dogfood-scheduler-on-k3s","rustkube-rt","rustkube-oci","rk-mount","rk-cni","rk-kubelet-core","first-pod-on-k3s-node",
 "rk-stream","rk-kubelet-streaming","rk-proxy","dogfood-k3s-worker-pod-network","rk-controller-runtime","rk-controllers-core","k3s-interop-dogfood",
 "rk-mvcc-cacher","rk-wal","rk-raft-store-single","rk-authn","rk-authz-rbac","rk-apiserver-core","rk-apiserver-discovery-openapi","rk-ssa-patch",
 "rk-ssa-apply","rk-apiserver-node-proxy","rustkube-server-single","first-pod-single-node","test-kubectl-discovery","test-kubectl-crud",
 "test-kubectl-watch","test-kubectl-table-and-negotiation","test-kubectl-patch-edit","test-kubectl-apply-client","test-kubectl-apply-ssa",
 "test-kubectl-logs","test-kubectl-exec-attach-cp","test-kubectl-port-forward-proxy","test-kubectl-auth","test-kubectl-rollout-scale-events",
 "test-client-go-core","kubectl-core-green","helm-chart-installs","rk-cel","rk-crd","rk-admission-policy-webhooks","rk-apf","rk-crypto-kms",
 "rk-raft-store-ha","three-node-ha","rk-controllers-workloads","rk-controllers-storage","rk-volume-manager","rk-csi-local","rk-metrics-api",
 "test-kubectl-top","test-kubectl-drain-cordon","test-controller-runtime-operator","test-client-libs-polyglot","test-kubectl-krew-plugins",
 "tool-import-snapshot","tool-conformance-ratchet","test-sonobuoy-quick","conformance-70","dogfood-controller-swap-k3s","rk-controllers-rest",
 "rk-kubelet-advanced","test-kubectl-debug","test-crictl","test-homelab-operator-stack","test-crash-powerloss","conformance-100",
 "test-bench-vs-k3s-baseline","ops-cutover-rehearsal","k3s-cutover","test-release-artifact-qualify","rk-proxy-ebpf"}
COORD = {"test-kube-state-metrics", "test-metrics-server-apiservice"}
REV2 = {"ops-upstream-suite-baselines","tool-golden-recorder","rk-etcd-shim","test-k8s-storage-correctness","test-etcd-robustness-k8s","tool-apiserver-linearizability-checker","test-e2e-disruptive"}
FABLE_ADDED_NOT = REV2 | {"test-kube-state-metrics", "test-metrics-server-apiservice", "rk-dns-wire", "test-release-artifact-qualify", "test-kubectl-krew-plugins"}
for i, n in nodes.items():
    src = []
    if i not in FABLE_ADDED_NOT: src.append("fable")
    if i == "test-kubectl-krew-plugins": src.append("fable")
    if i in NEON: src.append("neon")
    if i in ASTRA: src.append("astra")
    if i in REV2: src += ["neon-findings", "coordinator"]
    if i in COORD: src.append("coordinator")
    n["proposed_by"] = src

# ---- validate ---------------------------------------------------------------
KEYS = ["id","kind","title","phase","track","status","depends_on","soft_after","deliverable","exit_criteria","effort","dogfood","proposed_by","notes","evidence"]
errs = []
for i, n in nodes.items():
    for k in ("depends_on", "soft_after"):
        n[k] = list(dict.fromkeys(n.get(k) or []))
        for d in n[k]:
            if d not in nodes: errs.append(f"{i}.{k} -> missing {d}")
    for k in ("kind","title","phase","track","status","deliverable","exit_criteria","effort","dogfood"):
        if n.get(k) in (None, "", []): errs.append(f"{i} missing {k}")
# cycle check over hard + soft edges
state = {}
def dfs(u, path):
    state[u] = 1
    for v in nodes[u]["depends_on"] + nodes[u]["soft_after"]:
        if state.get(v) == 1: errs.append("cycle: " + " -> ".join(path + [u, v]))
        elif not state.get(v): dfs(v, path + [u])
    state[u] = 2
sys.setrecursionlimit(10000)
for u in nodes:
    if not state.get(u): dfs(u, [])
# a done node must not depend on a todo node
for i, n in nodes.items():
    if n["status"] == "done":
        for d in n["depends_on"]:
            if nodes[d]["status"] != "done": errs.append(f"done {i} depends on todo {d}")
if errs:
    print("\n".join(errs)); sys.exit(1)

# stable topological order (Kahn, ties broken by phase then original order)
indeg = {i: 0 for i in nodes}
for n in nodes.values():
    for d in n["depends_on"]: indeg[n["id"]] += 1
pos = {i: k for k, i in enumerate(order)}
ready = sorted([i for i in nodes if indeg[i] == 0], key=lambda i: (nodes[i]["phase"], pos[i]))
topo = []
children = {i: [] for i in nodes}
for n in nodes.values():
    for d in n["depends_on"]: children[d].append(n["id"])
while ready:
    u = ready.pop(0); topo.append(u)
    for c in children[u]:
        indeg[c] -= 1
        if indeg[c] == 0: ready.append(c)
    ready.sort(key=lambda i: (nodes[i]["phase"], pos[i]))
assert len(topo) == len(nodes)

out = [{k: nodes[i][k] for k in KEYS if k in nodes[i] and nodes[i][k] not in (None, "")} for i in topo]
(HERE / "merged.yaml").write_text(yaml.safe_dump(out, sort_keys=False, width=140, allow_unicode=True))
print(f"ok: {len(out)} nodes, {sum(len(n['depends_on']) for n in out)} hard edges, {sum(len(n['soft_after']) for n in out)} soft edges")
