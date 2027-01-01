#!/usr/bin/env python3
"""Extended upstream e2e selection + sharding for .github/workflows/e2e-extended.yml.

Picks the non-[Conformance] upstream kubernetes/kubernetes e2e.test v1.38.0 specs that a
production cluster should pass (the 467 [Conformance] specs have their own workflow), splits them
into N shards and writes, per shard, an exact-match ginkgo --focus regex. The same shard files drive
the RustKube run (tools/nightly-conformance/nightly-2n.sh --focus) and the upstream kind baseline
(run-upstream-kind.sh), so both sides run exactly the same specs.

Tiers (by the spec-name tags; the source list is the checked-in `e2e.test --list-tests` output):
  default   untagged specs, [Serial] (non-disruptive) specs, default-on [FeatureGate:*] / [Beta]
            specs, plus the production-relevant [Feature:*] allowlist (FEATURE_ALLOW)
  slow      the [Slow] specs that otherwise pass the default filters
  features  opt-in production [Feature:*] probe tier (FEATURE_PROBES: DRA, LoadBalancer, NodeLogQuery,
            RuntimeClass handlers, pod GC, async preemption, ...). FEATURE_DEFERRED has the other Linux
            features and what each of them lacks
  ipv6-egress  experimental Internet connectivity on hosts with a public IPv6 route
  dualstack Linux IPv6DualStack specs on isolated IPv4-primary dual-stack nodes
  zones     the default/slow specs that say more on a larger cluster (six nodes, two in each of three
            zones): every network, scheduling and apps spec, and the storage specs about topology or
            different nodes. They also run on two nodes in their own tier
  disruptive  the [Disruptive] specs and those limited to providers with SSH: they stop kubelets and
            network services under running pods. Three nodes, one of them a dedicated control plane,
            and one spec at a time. Not iSCSI, which needs another venue
  iscsi     the default/slow (and XFS) specs of the in-tree iSCSI driver. A node can log in only from the
            host's own network namespace, so they run on one-node clusters made on the runner itself
            (run-rustkube-host.sh, run-upstream-host.sh) and are in no other tier
  all       default + slow
Always excluded: [Conformance], [Disruptive], [Flaky], [Alpha], [Feature:OffByDefault],
[Provider:*] (cloud-provider bound; they skip under --provider=skeleton anyway), Windows, and every
[Feature:*] not in FEATURE_ALLOW (SELinux hosts, DRA, dual-stack, SCTP, LoadBalancer, GPUs, ...).

Ginkgo matches --focus against "<suite description> <spec text>", so a spec is selected exactly by
`(?:^|\\s)<escaped name>$`. `--verify-e2e <e2e.test>` dry-runs every shard and fails unless ginkgo
selects exactly the planned number of specs (catches a regex/semantics drift before hours of runs).

Usage:
  plan.py --list <list-tests.txt> --tier default --shards 6 [--limit N] [--only <regex>] --out <dir> [--verify-e2e <e2e.test>]
Writes <dir>/plan.json and <dir>/<shard>.focus (+ <shard>.txt, the plain spec names).
"""
import argparse
import json
import os
import re
import subprocess
import sys

# [Feature:*] tags worth running for production workloads (everything else tagged Feature: is skipped).
FEATURE_ALLOW = frozenset({
    "NetworkPolicy",
    "HPA",
    "VolumeSnapshotDataSource",
    "VolumeGroupSnapshotDataSource",
    "Volumes",
    "PodPriority",
    "NodeAuthorizer",
    "InPlacePodVerticalScaling",
    "VolumeAttributesClass",
    "UserNamespacesSupport",
    "EnvFiles",
    "SCTPConnectivity",
    "LocalhostNodePorts",
    "StorageCapacityScoring",
})
# Opt-in [Feature:*] probe tier (`--tier features`): features already implemented (or partially
# implemented) in RustKube that are probed side-by-side against upstream kind before graduating
# into FEATURE_ALLOW.
FEATURE_PROBES = frozenset({
    "DynamicResourceAllocation",
    "LoadBalancer",
    "KubeProxyNFAcct",
    "Networking-Performance",
    "Networking-IPv4",
    "Networking-DNS",
    "PerformanceDNS",
    "NodeLogQuery",
    "VolumeSourceXFS",
    "Example",
    "HostAccess",
    "RuntimeHandler",
    "ComprehensiveNamespaceDraining",
    "SchedulerAsyncPreemption",
    "KubeletInUserNamespace",
    "PodGarbageCollector",
    "ExperimentalResourceUsageTracking",
})
# Probes that count objects of the whole cluster, so each gets a shard (a cluster) of its own. The pod GC spec
# passes only if exactly 100 terminated pods are left and all of them are its own.
ALONE_FEATURES = frozenset({"PodGarbageCollector"})
# Linux [Feature:*] specs in no tier, and why: what has to exist before one can move to FEATURE_PROBES.
FEATURE_DEFERRED = {
    "RegularResourceUsageTracking":
        "asserts CPU and RSS limits meant for a kubelet and a runtime alone; RustKube's `kubelet` system container is "
        "the cgroup of the whole server process (API server, store, controllers, scheduler), so a result says nothing "
        "about the kubelet. ExperimentalResourceUsageTracking runs the same 100 pods per node without limits",
    "KubeletCredentialProviders":
        "needs the kubelet exec credential provider plugins (--image-credential-provider-config), which RustKube does "
        "not implement, and a credential for upstream's private registry, which neither venue has",
    "StorageVersionAPI":
        "needs internal.apiserver.k8s.io/v1alpha1 and its garbage collector: alpha and off by default upstream; "
        "RustKube has the types but serves no such API and runs no such controller",
    "CBOR":
        "the client sends its APIService as application/cbor, which kube-apiserver answers with 415 unless the alpha "
        "CBORServingAndStorage gate is on; RustKube decodes no CBOR request bodies",
    "KubeDNSAutoscaler":
        "needs the cluster-proportional-autoscaler add-on and its ConfigMap in kube-system; neither venue installs it, "
        "so both sides would skip",
    "StorageProvider":
        "every case is for a cloud provider, so under --provider=skeleton or local it provisions nothing and passes",
    "Flexvolumes":
        "RustKube rejects attachable FlexVolume drivers: no controller attach/detach calls and no kubelet "
        "waitforattach/mountdevice; the spec also skips without a kube-controller-manager pod",
}
ALWAYS_EXCLUDE_TAGS = frozenset({"Conformance", "Disruptive", "Flaky", "Alpha"})
TIERS = ("default", "slow", "features", "dualstack", "ipv6-egress", "zones", "disruptive", "iscsi", "all")
# upstream framework.ProvidersWithSSH: --provider=local is one of them
_SSH_TAG = "Provider:gce,aws,local,azure"
_DISRUPTIVE_FEATURES = frozenset({"Feature:DownwardAPIHugePages", "Feature:EphemeralStorage"})
ZONES_SIGS = frozenset({"sig-network", "sig-scheduling", "sig-apps"})
# Local PV StatefulSet anti-affinity requires at least three schedulable nodes.
_ZONES_STORAGE = re.compile(r"topolog|different node|volumes spread across nodes")
# Linux caps one argv string at 128 KiB (MAX_ARG_STRLEN); the focus travels as one argument.
MAX_FOCUS_BYTES = 120_000
_ISCSI = "Driver: iscsi"
_TAG = re.compile(r"\[([^\]]+)\]")
_META = re.compile(r"([\\.+*?()|\[\]{}^$])")
_RAN = re.compile(r"Ran (\d+) of (\d+) Specs")


def tags(name):
    tg = _TAG.findall(name)
    # v1.38 tags the Windows event log probes as sig-node without a Windows tag.
    if "Feature:NodeLogQuery" in tg and "Microsoft-Windows-Security-SPP" in name:
        tg.append("sig-windows")
    return tg


def _base_exclusion(tg):
    for t in tg:
        if t in ALWAYS_EXCLUDE_TAGS:
            return t
        if t.startswith("Provider:"):
            return "Provider"
        if t == "sig-windows" or t.startswith("Feature:Windows"):
            return "Windows"
        if t == "Feature:OffByDefault":
            return "OffByDefault"
    return None


def exclusion_reason(name):
    """Why a spec is outside every default/slow tier, or None if it is selectable."""
    tg = tags(name)
    base = _base_exclusion(tg)
    if base is not None:
        return base
    if _ISCSI in tg:
        return _ISCSI
    for t in tg:
        if t.startswith("Feature:") and t[len("Feature:"):] not in FEATURE_ALLOW:
            return t
    return None


def in_features_tier(name):
    """True when a spec belongs to the opt-in FEATURE_PROBES tier (disjoint from default/slow)."""
    tg = tags(name)
    if "Feature:NodeLogQuery" in tg:
        # Both feature runners provide SSH with --provider=local.
        tg = [t for t in tg if t != _SSH_TAG]
    if _base_exclusion(tg) is not None or _ISCSI in tg:
        return False
    feats = [t[len("Feature:"):] for t in tg if t.startswith("Feature:")]
    if not feats:
        return False
    allowed = FEATURE_ALLOW | FEATURE_PROBES
    return all(f in allowed for f in feats) and any(f in FEATURE_PROBES for f in feats)


def classify(name):
    """'default', 'slow' or None (excluded)."""
    if exclusion_reason(name) is not None:
        return None
    return "slow" if "Slow" in tags(name) else "default"


def in_zones_tier(name):
    """True for a default/slow spec whose result depends on the node count or the zones."""
    if classify(name) is None:
        return False
    tg = tags(name)
    return bool(ZONES_SIGS.intersection(tg)) or ("sig-storage" in tg and _ZONES_STORAGE.search(name) is not None)


def in_iscsi_tier(name):
    """True for an iSCSI spec that is not excluded for another reason."""
    tg = tags(name)
    if _ISCSI not in tg or _base_exclusion(tg) is not None:
        return False
    return all(t[len("Feature:"):] in FEATURE_ALLOW | {"VolumeSourceXFS"} for t in tg if t.startswith("Feature:"))


def in_disruptive_tier(name):
    """True for a spec that only its disruption or its need for SSH keeps out of default/slow."""
    tg = tags(name)
    if not {"Disruptive", _SSH_TAG}.intersection(tg) or _ISCSI in tg:
        return False
    rest = [t for t in tg if t not in _DISRUPTIVE_FEATURES and t not in ("Disruptive", _SSH_TAG)]
    return exclusion_reason("".join(f"[{t}]" for t in rest)) is None


def in_tier(name, tier):
    if tier in ("dualstack", "ipv6-egress"):
        feature = "Feature:IPv6DualStack" if tier == "dualstack" else "Feature:Networking-IPv6"
        tg = tags(name)
        return ("sig-network" in tg and feature in tg
                and exclusion_reason(name.replace(f"[{feature}]", "")) is None)
    if tier == "disruptive":
        return in_disruptive_tier(name)
    if tier == "features":
        return in_features_tier(name)
    if tier == "zones":
        return in_zones_tier(name)
    if tier == "iscsi":
        return in_iscsi_tier(name)
    c = classify(name)
    if c is None:
        return False
    return tier == "all" or c == tier


def read_list(path):
    names = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                names.append(line)
    if len(set(names)) != len(names):
        raise SystemExit(f"{path}: duplicate spec names")
    return names


def go_escape(name):
    """Escape for Go RE2 (and Python re): backslash only the regex metacharacters."""
    return _META.sub(r"\\\1", name)


def focus_regex(names):
    return r"(?:^|\s)(?:" + "|".join(go_escape(n) for n in names) + r")$"


def thin(names, limit):
    """Deterministic, evenly spread subset of at most `limit` names (0 = all)."""
    if limit <= 0 or limit >= len(names):
        return list(names)
    step = len(names) / limit
    return [names[int(i * step)] for i in range(limit)]


def shard(names, n):
    """Round-robin over the sorted names, [Serial] and parallel specs dealt separately, so every
    shard gets an even share of the slow-to-run serial tail."""
    serial = sorted(x for x in names if "Serial" in tags(x))
    par = sorted(x for x in names if "Serial" not in tags(x))
    out = [[] for _ in range(n)]
    for i, x in enumerate(par):
        out[i % n].append(x)
    for i, x in enumerate(serial):
        out[(i + len(par)) % n].append(x)
    return [sorted(s) for s in out if s]


def runs_alone(name):
    """True for a spec that must not share its cluster with other specs."""
    return any(f"Feature:{f}" in tags(name) for f in ALONE_FEATURES)


def build_plan(names, tier, shards, limit=0, only=""):
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {TIERS}")
    if shards < 1 or shards > 20:
        raise ValueError("shards must be 1..20")
    try:
        rx_only = re.compile(only)
    except re.error as e:
        raise ValueError(f"bad --only regex: {e}") from e
    picked = thin(sorted(x for x in names if in_tier(x, tier) and rx_only.search(x)), limit)
    if only and not picked:
        raise ValueError(f"no {tier} spec matches --only {only!r}")
    parts = shard([x for x in picked if not runs_alone(x)], shards) + [[x] for x in picked if runs_alone(x)]
    plan = {"schema_version": 1, "tier": tier, "limit": limit, "only": only, "source_spec_count": len(names),
            "selected": len(picked), "shards": []}
    for i, p in enumerate(parts):
        rx = focus_regex(p)
        if len(rx.encode()) > MAX_FOCUS_BYTES:
            raise ValueError(f"shard {i}: focus regex is {len(rx.encode())} bytes "
                             f"(> {MAX_FOCUS_BYTES}); use more shards")
        plan["shards"].append({"id": f"s{i:02d}", "count": len(p),
                               "serial": sum(1 for x in p if "Serial" in tags(x)),
                               "names": p, "focus": rx})
    return plan


def excluded_summary(names):
    counts = {}
    for x in names:
        r = exclusion_reason(x)
        if r is not None:
            counts[r] = counts.get(r, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def verify(plan, e2e):
    """Dry-run each shard's focus through the real e2e.test; exact count or fail."""
    bad = []
    for s in plan["shards"]:
        r = subprocess.run([e2e, "--ginkgo.dry-run", "--ginkgo.no-color", f"--ginkgo.focus={s['focus']}",
                            "--provider=skeleton"], capture_output=True, text=True, timeout=600)
        m = _RAN.findall(r.stdout + r.stderr)
        got = int(m[-1][0]) if m else None
        print(f"{s['id']}: planned {s['count']}, ginkgo dry-run selects {got}")
        if got != s["count"]:
            bad.append(s["id"])
    if bad:
        raise SystemExit(f"focus verification failed for {', '.join(bad)}")


def write(plan, out):
    os.makedirs(out, exist_ok=True)
    for s in plan["shards"]:
        with open(os.path.join(out, s["id"] + ".focus"), "w", encoding="utf-8") as f:
            f.write(s["focus"])
        with open(os.path.join(out, s["id"] + ".txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(s["names"]) + "\n")
    slim = dict(plan, shards=[{k: v for k, v in s.items() if k != "focus"} for s in plan["shards"]])
    with open(os.path.join(out, "plan.json"), "w", encoding="utf-8") as f:
        json.dump(slim, f, indent=1)
        f.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", required=True, help="e2e.test --list-tests output (one spec per line)")
    ap.add_argument("--tier", default="default", choices=TIERS)
    ap.add_argument("--shards", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0, help="smoke run: at most N specs in total (0 = all)")
    ap.add_argument("--only", default="", help="re-run: only the tier's specs whose name matches this regex")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify-e2e", help="path to e2e.test: dry-run every shard and require exact counts")
    ap.add_argument("--matrix-out", help="write the GitHub Actions matrix JSON (shard ids) here")
    a = ap.parse_args(argv)
    names = read_list(a.list)
    try:
        plan = build_plan(names, a.tier, a.shards, a.limit, a.only)
    except ValueError as e:
        raise SystemExit(str(e))
    plan["excluded"] = excluded_summary(names)
    write(plan, a.out)
    print(f"tier={a.tier} selected={plan['selected']} of {len(names)} specs in {len(plan['shards'])} shards: "
          + ", ".join(f"{s['id']}={s['count']} ({s['serial']} serial)" for s in plan["shards"]))
    if a.verify_e2e:
        verify(plan, a.verify_e2e)
    if a.matrix_out:
        with open(a.matrix_out, "w", encoding="utf-8") as f:
            json.dump([s["id"] for s in plan["shards"]], f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
