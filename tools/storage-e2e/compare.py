#!/usr/bin/env python3
"""Diff the storage e2e results of RustKube against the upstream v1.38.0 kind baseline.

tools/e2e-extended/compare.py's buckets and report, with two storage-specific steps:
  * the baseline ran the external suite against csi-driver-host-path, so its
    `External Storage [Driver: <baseline driver>]` names are mapped onto the RustKube driver's
    names before matching (the specs are otherwise identical: plan.py + test_unit.py);
  * every RustKube failure gets its first `[FAILED]` line and location (failures.tsv), so a gap
    arrives with the reason, not only the name.

Usage:
  compare.py --plan plan.json --rk <dir> [--up <dir>] [--baseline-driver hostpath.csi.k8s.io]
             [--note TEXT] [--fail-on-gap] --out <dir>
Writes summary.txt, results.tsv, counts.json, rk-pass.txt (as e2e-extended) and failures.tsv.
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import xml.etree.ElementTree as ET



def _load_e2e_extended(name):
    """tools/e2e-extended/<name>.py under a unique module name (this file has the same name)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e-extended", name + ".py")
    spec = importlib.util.spec_from_file_location("e2e_extended_" + name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ext = _load_e2e_extended("compare")

_LOC = re.compile(r"In \[(\w+)\] at: (\S+)")


def mapper(baseline_driver, driver):
    if not baseline_driver or baseline_driver == driver:
        return lambda n: n
    a, b = f"[Driver: {baseline_driver}]", f"[Driver: {driver}]"
    return lambda n: n.replace(a, b, 1)


def load_side(root, owners, rename=lambda n: n):
    """{spec: state} (worst result wins) and {spec: first failure line} for planned specs."""
    rank = {"fail": 3, "pass": 2, "skip": 1}
    states, reasons = {}, {}
    for path in ext.junit_files(root) if root and os.path.isdir(root) else []:
        try:
            tree = ET.parse(path)
        except ET.ParseError as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
            continue
        shard = ext.shard_of(path, root, owners)
        for tc in tree.getroot().iter("testcase"):
            n = ext.spec_name(tc.get("name") or "")
            n = rename(n) if n is not None else None
            if n is None or n not in owners:
                continue
            s = ext.tc_state(tc)
            if ext.not_selected(s, shard, owners[n]):
                continue
            if n not in states or rank[s] > rank[states[n]]:
                states[n] = s
            if s == "fail":
                el = tc.find("failure")
                el = el if el is not None else tc.find("error")
                text = "" if el is None else (el.get("message") or "") + "\n" + (el.text or "")
                reasons[n] = first_failure(text)
    return states, reasons


def first_failure(text):
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    msg = next((x for x in lines if x.startswith("[FAILED]") or x.startswith("[TIMEDOUT]")), lines[0] if lines else "")
    loc = _LOC.search(text)
    where = f"{loc.group(1)} {loc.group(2).rsplit('/', 1)[-1]}" if loc else ""
    return (msg[:300] + (f" @ {where}" if where else "")).replace("\t", " ")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", required=True)
    ap.add_argument("--rk", required=True)
    ap.add_argument("--up")
    ap.add_argument("--fail-on-gap", action="store_true")
    ap.add_argument("--baseline-driver", default="hostpath.csi.k8s.io")
    ap.add_argument("--note", default="")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    planned = [n for s in plan["shards"] for n in s["names"]]
    owners = ext.shard_owners(plan)
    suites = plan.get("suites", {})
    rk, reasons = load_side(a.rk, owners)
    have_up = bool(a.up and os.path.isdir(a.up) and ext.junit_files(a.up))
    up = load_side(a.up, owners, mapper(a.baseline_driver, plan.get("driver", "")))[0] if have_up else {}
    rename = mapper(a.baseline_driver, plan.get("driver", ""))
    stray = sorted(set(ext.unmatched(a.rk, owners)) | set(ext.unmatched(a.up, owners, rename)))
    rows, counts, regressions = ext.compare(planned, rk, up)
    os.makedirs(a.out, exist_ok=True)
    meta = {"tier": plan.get("tier"), "shards": len(plan["shards"]), "limit": plan.get("limit"), "note": a.note}
    text = ext.render(rows, counts, regressions, meta, have_up, False, stray)
    text = text.replace("## Extended e2e: RustKube vs upstream v1.38.0",
                        f"## Storage e2e ({plan.get('driver')} external suite + in-tree subset): "
                        "RustKube vs upstream v1.38.0", 1)
    by_suite = {}
    for n, _, r, b in rows:
        k = (suites.get(n, "?"), b)
        by_suite[k] = by_suite.get(k, 0) + 1
    text += "\n### Buckets by suite\n\n| Suite | Bucket | Specs |\n|---|---|---:|\n"
    text += "".join(f"| {s} | {b} | {c} |\n" for (s, b), c in sorted(by_suite.items()))
    with open(os.path.join(a.out, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(a.out, "results.tsv"), "w", encoding="utf-8") as f:
        f.write("bucket\tupstream\trustkube\tsuite\tspec\n")
        for n, u, r, b in sorted(rows, key=lambda x: (x[3], x[0])):
            f.write(f"{b}\t{u}\t{r}\t{suites.get(n, '?')}\t{n}\n")
    with open(os.path.join(a.out, "failures.tsv"), "w", encoding="utf-8") as f:
        f.write("bucket\tsuite\tspec\tfirst failure\n")
        for n, u, r, b in sorted(rows, key=lambda x: (x[3], x[0])):
            if r == "fail":
                f.write(f"{b}\t{suites.get(n, '?')}\t{n}\t{reasons.get(n, '')}\n")
    with open(os.path.join(a.out, "rk-pass.txt"), "w", encoding="utf-8") as f:
        f.write("".join(n + "\n" for n in planned if rk.get(n) == "pass"))
    with open(os.path.join(a.out, "counts.json"), "w", encoding="utf-8") as f:
        json.dump({"buckets": dict(counts), "planned": len(planned), "unmatched": len(stray), "upstream_run": have_up,
                   "by_suite": {f"{s}/{b}": c for (s, b), c in sorted(by_suite.items())}}, f, indent=1)
        f.write("\n")
    print(f"planned={len(planned)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
          + f" unmatched={len(stray)}")
    if stray:
        print(f"::error::{len(stray)} specs ran under a name the plan lacks, first: {stray[0]}")
        return 1
    return ext.check_gaps(rows, counts) if a.fail_on_gap else 0


if __name__ == "__main__":
    sys.exit(main())
