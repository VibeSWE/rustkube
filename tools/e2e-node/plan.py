#!/usr/bin/env python3
"""Upstream node e2e (test/e2e_node) [NodeConformance] selection + sharding for .github/workflows/e2e-node.yml.

Source: tools/e2e-node/node-conformance-v1.38.0.tsv (classify.py: every [NodeConformance] spec of the
pinned e2e_node.test v1.38.0 with the kubelet facilities it needs). The same shard files drive the
RustKube run (run-rustkube.sh: a single-node `rustkube server` on the runner) and the upstream baseline
(run-upstream.sh: e2e_node.test starting its own apiserver + upstream v1.38.0 kubelet + containerd on the
same runner type), so both sides run exactly the same specs with the same e2e_node.test flags.

Phase 1 runs a kubelet that the suite does not manage. Excluded, with the reason recorded in plan.json:
  [Serial] [Disruptive] [Flaky]  upstream's node e2e presubmit skips (they also restart / reconfigure
                                 the kubelet or the node)
  [Alpha]                        feature gates that are off in a default kubelet
  [Feature:*]                    special node environments (CPU/memory/topology managers, device
                                 plugins, SR-IOV, ...)
  needs kubelet-config           rewrites ./kubelet-config and restarts a `*kubelet*` unit   (phase 2)
  needs kubelet-restart          stops / restarts / kills the kubelet unit                  (phase 2)
  needs cri                      dials the CRI runtime socket; `rustkube agent --expose-cri-socket`
                                 serves it read-only                                        (phase 2)
  needs podresources             dials the kubelet podresources socket                     (phase 2)
  not registered on this host    the other host variant of a spec (AppArmor on / off): with
                                 --verify-e2e the host's own dry-run decides which specs exist
Tiers:
  default  phase 1 non-[Slow] specs (parallel, no kubelet restart/reconfig/CRI/podresources)
  slow     phase 1 [Slow] specs
  all      default + slow
  serial   [Serial] specs including the default NoSwap checks on cgroup v2 (no kubelet
           restart/reconfig/CRI/podresources, no [Disruptive]/[Flaky]/[Alpha]); --procs 1

  config, restart, tls, oom, cri-write, cpu, sriov, cri-metrics, registry, runtime-outage
           isolated cases, one fresh host per case per side, complete selection only,
           serial, both sides must pass with no skips. Every case here is outside all/serial/phase2
           (the cgroup v2 NoSwap cases belong to serial).

Ginkgo matches --focus against "<suite description> <spec text>", so a spec is selected exactly by
`(?:^|\\s)<escaped name>$`. `--verify-e2e <e2e_node.test>` dry-runs every shard and fails unless ginkgo
selects exactly the planned number of specs.

Usage:
  plan.py --list node-conformance-v1.38.0.tsv --tier default --shards 3 [--limit N] --out <dir>
          [--verify-e2e <e2e_node.test>] [--matrix-out matrix.json]
Writes <dir>/plan.json and <dir>/<shard>.focus (+ <shard>.txt, the plain spec names).
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "e2e_extended_plan", os.path.join(HERE, "..", "e2e-extended", "plan.py"))
ext = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ext)

EXCLUDE_TAGS = ("Serial", "Disruptive", "Flaky", "Alpha")
SERIAL_EXCLUDE_TAGS = ("Disruptive", "Flaky", "Alpha")
PHASE2_NEEDS = ("kubelet-config", "kubelet-restart", "cri", "podresources")
PHASE2_SUPPORTED_NEEDS = ("kubelet-restart", "podresources", "cri")
# These stop a sandbox or remove a container over CRI while the kubelet is down; RustKube's CRI
# socket is read-only and lives in the kubelet process.
PHASE2_UNSUPPORTED_PAIR = frozenset(("kubelet-restart", "cri"))
PHASE2_ALLOWED_FEATURES = ("Feature:PodResourcesAPI",)
# Opt-in only. Each case gets a fresh runner on both sides. Match only
# reviewed families and fail if the pinned inventory or host changes.
ISOLATED = {
    "tls": (2, ("KubletTLS certificate reload ", "ReloadKubeletClientCAFileTest certificate reload ")),
    "oom": (5, ("OOMKiller [LinuxOnly] ",)),
    "config": (3, ("Kubelet Endpoints when config is updated ", "SeccompDefault ")),
    # testPodUpdateOnReboot(false) lists sandboxes before stopping the
    # kubelet. Only the other branch writes to CRI while it is down.
    "restart": (3, (
        "Containers Lifecycle when A node running restartable init containers reboots "
        "when A node is rebooting and receives an update request should handle an update during the kubelet restart ",
        "Device Plugin [Feature:DevicePlugin] DevicePlugin Can schedule a pod with a restartable init container ",
        "MirrorPod [FeatureGate:ChangeContainerStatusOnKubeletRestart] when kubelet restarts ",
    )),
    # Mutate the runtime over CRI, four of them while the kubelet is stopped.
    "cri-write": (6, (
        "Containers Lifecycle when A node running restartable init containers reboots "
        "should restart the containers in right order after the node reboot ",
        "Containers Lifecycle when A node running restartable init containers reboots "
        "when A node is rebooting and receives an update request should handle an update during the node reboot ",
        "ImageGarbageCollect when ImageMaximumGCAge is set ",
        "StaticPod when the static pod has ",
    )),
    "cpu": (2, (
        "CPU Manager [Feature:CPUManager] When checking the sidecar containers ",
        "POD Resources API [Feature:PodResourcesAPI] without SRIOV devices in the system "
        "with CPU manager Static policy ",
    )),
    # Needs a host with provisioned SR-IOV virtual functions.
    "sriov": (1, ("POD Resources API [Feature:PodResourcesAPI] with SRIOV devices in the system ",)),
    "cri-metrics": (1, ("CRIContainerMetrics ",)),
    "registry": (1, ("Container Runtime Conformance Test container runtime conformance blackbox test "
                     "when running a container with a new image should be able to pull from private registry ",)),
    "runtime-outage": (1, ("MirrorPodWithGracePeriod when create a mirror pod and the container runtime "
                           "is temporarily down ",)),
}
TIERS = (*ext.TIERS, "serial", "phase2", *ISOLATED)
_RAN = re.compile(r"Ran (\d+) of (\d+) Specs")


def read_list(path):
    """[(name, needs tuple)] from the classify.py TSV."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            needs, name = line.split("\t", 1)
            rows.append((name, tuple(x for x in needs.split(",") if x and x != "-")))
    names = [n for n, _ in rows]
    if len(set(names)) != len(names):
        raise SystemExit(f"{path}: duplicate spec names")
    unknown = {x for _, ns in rows for x in ns} - set(PHASE2_NEEDS)
    if unknown:
        raise SystemExit(f"{path}: unknown needs {sorted(unknown)}")
    return rows


NOT_REGISTERED = "not registered on this host"


def norm(name):
    return re.sub(" +", " ", name)


def exclusion_reason(name, needs=(), registered=None, *, include_serial=False):
    """Why a spec is outside the selected tier, or None if it is selectable. `registered`
    (normalised names the host's dry-run registers, see host_registered) drops the other host
    variant of a spec."""
    if registered is not None and norm(name) not in registered:
        return NOT_REGISTERED
    tg = ext.tags(name)
    for t in (SERIAL_EXCLUDE_TAGS if include_serial else EXCLUDE_TAGS):
        if t in tg:
            return t
    for t in tg:
        # The NodeConformance swap cases read memory.swap.max with the default
        # kubelet policy. They do not require swap space or LimitedSwap.
        if include_serial and "Serial" in tg and "NodeConformance" in tg and t == "Feature:NodeSwap":
            continue
        if t.startswith("Feature:"):
            return t
    for n in PHASE2_NEEDS:
        if n in needs:
            return "needs " + n
    return None


def classify(name, needs=(), registered=None):
    """'default', 'slow' or None (excluded from phase 1)."""
    if exclusion_reason(name, needs, registered) is not None:
        return None
    return "slow" if "Slow" in ext.tags(name) else "default"


def is_pure_serial(name, needs=(), registered=None):
    """True when `name` is a [Serial] spec that needs no kubelet restart/reconfig/CRI/podresources."""
    return ("Serial" in ext.tags(name)
            and exclusion_reason(name, needs, registered, include_serial=True) is None)


def is_phase2(name, needs=(), registered=None):
    """True when `name` is a Phase-2 [NodeConformance] spec needing only a systemd kubelet restart,
    the podresources socket or CRI reads (no kubelet-config rewrite, no Disruptive/Flaky/Alpha)."""
    if registered is not None and norm(name) not in registered:
        return False
    if not needs or any(n not in PHASE2_SUPPORTED_NEEDS for n in needs):
        return False
    if PHASE2_UNSUPPORTED_PAIR <= set(needs):
        return False
    tg = ext.tags(name)
    if any(t in tg for t in SERIAL_EXCLUDE_TAGS):
        return False
    if any(t.startswith("Feature:") and t not in PHASE2_ALLOWED_FEATURES for t in tg):
        return False
    return True


def focus_regex(names):
    """Exact-match focus. Ginkgo's --focus text skips empty container texts while the spec's
    FullText (the JUnit name, what the list holds) keeps them as a double space
    ("[LinuxOnly]  The containers ..."), so every run of spaces matches one or more."""
    return r"(?:^|\s)(?:" + "|".join(re.sub(" +", " +", ext.go_escape(n)) for n in names) + r")$"


# test/e2e_node/container_lifecycle_test.go: ginkgo.Ordered containers whose first spec runs the pod and
# whose later specs read what it logged. A later spec alone in another shard finds an empty log and fails,
# on upstream too, and ginkgo then skips the rest of the container.
_ORDERED = re.compile(r"^(\[sig-node\] Containers Lifecycle when .*?) should ")


def shard_unit(name):
    """What `name` must share a shard with: its ordered container, else only itself."""
    m = _ORDERED.match(name)
    return m.group(1) if m else name


def split(names, shards):
    """Deals the sorted names round robin, so one Describe's specs spread over every shard; an ordered
    container goes whole to the shard with the fewest specs."""
    units = {}
    for n in sorted(names):
        units.setdefault(shard_unit(n), []).append(n)
    parts = [[] for _ in range(shards)]
    for unit in sorted(units.values(), key=lambda u: -len(u)):
        min(parts, key=len).extend(unit)
    return [sorted(p) for p in parts]


def build_plan(rows, tier, shards, limit=0, registered=None):
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {TIERS}")
    if shards < 1 or shards > 10:
        raise ValueError("shards must be 1..10")
    if tier in ISOLATED:
        count, prefixes = ISOLATED[tier]
        picked = sorted(n for n, _ in rows if n.removeprefix("[sig-node] ").startswith(prefixes))
        if len(picked) != count or any(registered is not None and norm(n) not in registered for n in picked):
            raise ValueError(f"{tier} requires all {count} pinned cases on this host")
        if limit:
            raise ValueError("isolated tiers require the complete selection")
        shards = len(picked)
    elif tier == "serial":
        picked = ext.thin(sorted(n for n, needs in rows if is_pure_serial(n, needs, registered)),
                          limit)
    elif tier == "phase2":
        picked = ext.thin(sorted(n for n, needs in rows if is_phase2(n, needs, registered)),
                          limit)
    else:
        tiers = {n: classify(n, needs, registered) for n, needs in rows}
        picked = ext.thin(sorted(n for n, t in tiers.items() if t is not None and (tier == "all" or t == tier)),
                          limit)
    parts = split(picked, shards)
    plan = {"schema_version": 1, "suite": "e2e_node", "tier": tier, "limit": limit,
            "source_spec_count": len(rows), "selected": len(picked), "shards": []}
    for i, p in enumerate(x for x in parts if x):
        rx = focus_regex(p)
        if len(rx.encode()) > ext.MAX_FOCUS_BYTES:
            raise ValueError(f"shard {i}: focus regex is {len(rx.encode())} bytes; use more shards")
        plan["shards"].append({"id": f"s{i:02d}", "count": len(p), "names": p, "focus": rx})
    return plan


def excluded_summary(rows, registered=None, *, include_serial=False):
    counts = {}
    for n, needs in rows:
        r = exclusion_reason(n, needs, registered, include_serial=include_serial)
        if r is not None:
            counts[r] = counts.get(r, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def dry_run_names(e2e_node, focus):
    """FullText of every spec a dry-run with `focus` selects (from its JSON report)."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        report = os.path.join(d, "dry.json")
        result = subprocess.run([e2e_node, "--ginkgo.dry-run", "--ginkgo.no-color", f"--ginkgo.focus={focus}",
                        f"--ginkgo.json-report={report}"],
                       capture_output=True, text=True, timeout=600, cwd=os.environ.get("RUNNER_TEMP"))
        if result.returncode:
            return None
        try:
            with open(report, encoding="utf-8") as f:
                suites = json.load(f)
        except (OSError, ValueError):
            return None
    names = set()
    for suite in suites:
        for spec in suite.get("SpecReports") or []:
            if spec.get("LeafNodeType") == "It" and spec.get("State") != "skipped":
                names.add(" ".join(list(spec.get("ContainerHierarchyTexts") or []) + [spec.get("LeafNodeText", "")]))
    return names


def host_registered(rows, e2e_node):
    """Normalised names of the [NodeConformance] specs e2e_node.test registers on this host; every one
    must be in the list (a spec registered here but never classified is an error)."""
    names = dry_run_names(e2e_node, r"\[NodeConformance\]")
    if not names:
        raise SystemExit("the [NodeConformance] dry-run of e2e_node.test selected nothing")
    registered = {norm(n) for n in names}
    unlisted = sorted(registered - {norm(n) for n, _ in rows})
    if unlisted:
        raise SystemExit("registered on this host but not in the list (re-run classify.py):\n  "
                         + "\n  ".join(unlisted))
    return registered


def verify(plan, e2e_node):
    """Dry-run each shard's focus through the real e2e_node.test; exact count or fail, naming the
    planned specs this binary on this host does not select (and any it selects unplanned)."""
    bad = []
    for s in plan["shards"]:
        r = subprocess.run([e2e_node, "--ginkgo.dry-run", "--ginkgo.no-color", f"--ginkgo.focus={s['focus']}"],
                           capture_output=True, text=True, timeout=600, cwd=os.environ.get("RUNNER_TEMP"))
        m = _RAN.findall(r.stdout + r.stderr)
        got = int(m[-1][0]) if m else None
        print(f"{s['id']}: planned {s['count']}, ginkgo dry-run selects {got}")
        names = dry_run_names(e2e_node, s["focus"]) if plan["tier"] in ISOLATED else None
        mismatch = plan["tier"] in ISOLATED and (
            names is None or {norm(n) for n in names} != {norm(n) for n in s["names"]})
        if r.returncode or got != s["count"] or mismatch:
            bad.append(s["id"])
            if plan["tier"] not in ISOLATED:
                names = dry_run_names(e2e_node, s["focus"])
            if names is not None:
                got_names = {norm(n) for n in names}
                for n in s["names"]:
                    if norm(n) not in got_names:
                        print(f"  planned, not selected: {n}")
                planned = {norm(n) for n in s["names"]}
                for n in sorted(got_names - planned):
                    print(f"  selected, not planned: {n}")
    if bad:
        raise SystemExit(f"focus verification failed for {', '.join(bad)}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", required=True, help="classify.py TSV (<needs>\\t<spec name>)")
    ap.add_argument("--tier", default="default", choices=TIERS)
    ap.add_argument("--shards", type=int, default=3)
    ap.add_argument("--limit", type=int, default=0, help="smoke run: at most N specs in total (0 = all)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify-e2e", help="path to e2e_node.test: keep the specs it registers on this host, "
                    "dry-run every shard and require exact counts")
    ap.add_argument("--matrix-out", help="write the GitHub Actions matrix JSON (shard ids) here")
    a = ap.parse_args(argv)
    rows = read_list(a.list)
    registered = host_registered(rows, a.verify_e2e) if a.verify_e2e else None
    try:
        plan = build_plan(rows, a.tier, a.shards, a.limit, registered)
    except ValueError as e:
        raise SystemExit(str(e))
    if a.tier in ISOLATED:
        plan["excluded"] = {"outside isolated tier": len(rows) - plan["selected"]}
    else:
        plan["excluded"] = excluded_summary(rows, registered, include_serial=(a.tier in ("serial", "phase2")))
    ext.write(plan, a.out)
    print(f"tier={a.tier} selected={plan['selected']} of {len(rows)} specs in {len(plan['shards'])} shards: "
          + ", ".join(f"{s['id']}={s['count']}" for s in plan["shards"]))
    print("excluded: " + ", ".join(f"{k} {v}" for k, v in plan["excluded"].items()))
    if a.verify_e2e:
        verify(plan, a.verify_e2e)
    if a.matrix_out:
        with open(a.matrix_out, "w", encoding="utf-8") as f:
            json.dump([s["id"] for s in plan["shards"]], f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
