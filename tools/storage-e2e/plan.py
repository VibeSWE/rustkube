#!/usr/bin/env python3
"""Storage e2e selection + sharding for .github/workflows/storage-e2e.yml.

Two suites, one plan (the same shard files drive the RustKube two-node run and the upstream kind
baseline, exactly like tools/e2e-extended/plan.py, whose focus / shard / exclusion rules this reuses):

  external  upstream e2e.test v1.38.0's own storage testsuite instantiated for a CSI driver through
            `--storage.testdriver` (test/e2e/storage/external): every
            `External Storage [Driver: <driver>]` spec of `e2e.test --list-tests --storage.testdriver=...`
            except [Disruptive], [Flaky], [Alpha], [Provider:*], Windows and [Feature:*] outside
            e2e-extended's FEATURE_ALLOW. [Slow] specs are included (the suite is small).
  intree    exact spec names from --intree-names (e.g. intree-representative.txt: a rerun subset of
            the in-tree sig-storage gaps), each of which must exist in the list.

`--list` takes the raw `e2e.test --list-tests` output (`<file>:<line>: <name>` lines and log noise) or
a plain names file. `--verify-e2e` dry-runs every shard with the same `--storage.testdriver` and fails
unless ginkgo selects exactly the planned number of specs. `--baseline-driver` also writes
<shard>.up.focus: the same specs under the baseline driver's `[Driver: ...]` name, for the upstream kind
run (verified with `--baseline-testdriver`).

Usage:
  plan.py --list <list.txt> [--driver local.csi.rustkube.io] [--suite external|intree|both]
          [--intree-names <file>] [--shards N] [--limit N] --out <dir>
          [--baseline-driver hostpath.csi.k8s.io]
          [--verify-e2e <e2e.test> --testdriver <yaml> [--baseline-testdriver <yaml>]] [--matrix-out <json>]
Writes <dir>/plan.json and <dir>/<shard>.focus + <shard>.txt (plan.json "suite" per spec in "suites").
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys



def _load_e2e_extended(name):
    """tools/e2e-extended/<name>.py under a unique module name (this file has the same name)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e-extended", name + ".py")
    spec = importlib.util.spec_from_file_location("e2e_extended_" + name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ext = _load_e2e_extended("plan")

SUITES = ("external", "intree", "both")
_LISTED = re.compile(r"^\s*\S+\.go:\d+: (.+)$")


def read_names(path):
    """Spec names from raw `--list-tests` output or a plain names file (comments and noise dropped)."""
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            m = _LISTED.match(line)
            if m:
                out.append(m.group(1))
            elif line.startswith(("[", "External Storage [Driver: ")):
                out.append(line)
    return sorted(set(out))


def external_prefix(driver):
    return f"External Storage [Driver: {driver}] "


def external_specs(names, driver):
    """(selected, excluded-reason counts) of the external suite for `driver`."""
    pre = external_prefix(driver)
    picked, excluded = [], {}
    for n in names:
        if not n.startswith(pre):
            continue
        why = ext.exclusion_reason(n)
        if why is None:
            picked.append(n)
        else:
            excluded[why] = excluded.get(why, 0) + 1
    return sorted(picked), dict(sorted(excluded.items(), key=lambda kv: (-kv[1], kv[0])))


def intree_specs(names, wanted):
    known = set(names)
    missing = [w for w in wanted if w not in known]
    if missing:
        raise ValueError(f"{len(missing)} --intree-names entries are not e2e.test specs, e.g. {missing[0]!r}")
    return sorted(set(wanted))


def to_baseline(name, driver, baseline_driver):
    """`name` as the baseline driver's instance of the same external spec (in-tree names unchanged)."""
    prefix = external_prefix(driver)
    return external_prefix(baseline_driver) + name[len(prefix):] if name.startswith(prefix) else name


def build(names, driver, suite, intree_names, shards, limit=0, baseline_driver=None):
    if suite not in SUITES:
        raise ValueError(f"suite must be one of {SUITES}")
    if not 1 <= shards <= 10:
        raise ValueError("shards must be 1..10")
    suites, excluded = {}, {}
    if suite in ("external", "both"):
        picked, excluded = external_specs(names, driver)
        if not picked:
            raise ValueError(f"no External Storage specs for driver {driver!r}: was the list made with "
                             "--storage.testdriver?")
        suites.update(dict.fromkeys(picked, "external"))
    if suite in ("intree", "both"):
        suites.update(dict.fromkeys(intree_specs(names, intree_names or []), "intree"))
    selected = ext.thin(sorted(suites), limit)
    parts = ext.shard(selected, shards)
    plan = {"schema_version": 1, "tier": f"storage-{suite}", "driver": driver, "limit": limit,
            "source_spec_count": len(names), "selected": len(selected), "excluded": excluded,
            "suites": {n: suites[n] for n in selected}, "shards": []}
    for i, p in enumerate(parts):
        rx = ext.focus_regex(p)
        shard = {"id": f"s{i:02d}", "count": len(p), "serial": sum(1 for x in p if "Serial" in ext.tags(x)),
                 "names": p, "focus": rx}
        if baseline_driver:
            shard["up_focus"] = ext.focus_regex([to_baseline(n, driver, baseline_driver) for n in p])
        if max(len(shard[k].encode()) for k in ("focus", "up_focus") if k in shard) > ext.MAX_FOCUS_BYTES:
            raise ValueError(f"shard {i}: focus regex too long; use more shards")
        plan["shards"].append(shard)
    if baseline_driver:
        plan["baseline_driver"] = baseline_driver
    return plan


def write(plan, out):
    """e2e-extended's layout (plan.json, <id>.focus, <id>.txt) plus <id>.up.focus."""
    ext.write(dict(plan, shards=[{k: v for k, v in s.items() if k != "up_focus"} for s in plan["shards"]]), out)
    for s in plan["shards"]:
        if "up_focus" in s:
            with open(os.path.join(out, s["id"] + ".up.focus"), "w", encoding="utf-8") as f:
                f.write(s["up_focus"])


def verify(plan, e2e, testdriver, key="focus"):
    """Dry-run each shard's `key` focus (with the testdriver loaded): exact count or fail."""
    bad = []
    for s in plan["shards"]:
        argv = [e2e, "--ginkgo.dry-run", "--ginkgo.no-color", f"--ginkgo.focus={s[key]}", "--provider=skeleton"]
        if testdriver:
            argv.append(f"--storage.testdriver={testdriver}")
        r = subprocess.run(argv, capture_output=True, text=True, timeout=600, check=False)
        m = ext._RAN.findall(r.stdout + r.stderr)
        got = int(m[-1][0]) if m else None
        print(f"{s['id']} {key}: planned {s['count']}, ginkgo dry-run selects {got}")
        if got != s["count"]:
            bad.append(s["id"])
    if bad:
        raise SystemExit(f"focus verification failed for {', '.join(bad)}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", required=True, help="e2e.test --list-tests output (raw or names only)")
    ap.add_argument("--driver", default="local.csi.rustkube.io")
    ap.add_argument("--suite", default="both", choices=SUITES)
    ap.add_argument("--intree-names", help="in-tree spec names to rerun (one per line, # comments)")
    ap.add_argument("--shards", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0, help="smoke run: at most N specs in total (0 = all)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify-e2e", help="path to e2e.test: dry-run every shard and require exact counts")
    ap.add_argument("--testdriver", help="the --storage.testdriver file for --verify-e2e")
    ap.add_argument("--baseline-driver", help="also write <shard>.up.focus for this driver's spec names")
    ap.add_argument("--baseline-testdriver", help="the baseline's --storage.testdriver file for --verify-e2e")
    ap.add_argument("--matrix-out", help="write the GitHub Actions matrix JSON (shard ids) here")
    a = ap.parse_args(argv)
    names = read_names(a.list)
    intree = ext.read_list(a.intree_names) if a.intree_names else []
    try:
        plan = build(names, a.driver, a.suite, intree, a.shards, a.limit, a.baseline_driver)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    write(plan, a.out)
    by_suite = {}
    for s in plan["suites"].values():
        by_suite[s] = by_suite.get(s, 0) + 1
    print(f"suite={a.suite} driver={a.driver} selected={plan['selected']} {by_suite} excluded={plan['excluded']} "
          f"in {len(plan['shards'])} shards: " + ", ".join(f"{s['id']}={s['count']}" for s in plan["shards"]))
    if a.verify_e2e:
        verify(plan, a.verify_e2e, a.testdriver)
        if a.baseline_driver:
            if not a.baseline_testdriver:
                raise SystemExit("--baseline-driver with --verify-e2e needs --baseline-testdriver")
            verify(plan, a.verify_e2e, a.baseline_testdriver, "up_focus")
    if a.matrix_out:
        with open(a.matrix_out, "w", encoding="utf-8") as f:
            json.dump([s["id"] for s in plan["shards"]], f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
