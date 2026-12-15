#!/usr/bin/env python3
"""Diff the extended e2e results of RustKube against upstream v1.37.3 (kind) on the same runner type.

Inputs are the per-shard artifacts of .github/workflows/e2e-extended.yml: every directory under
--rk / --up that contains a junit_01.xml (searched recursively) contributes results. Only specs in the
plan (plan.json from plan.py) are counted; ginkgo's suite-level pseudo testcases are ignored.

Per spec, each side is pass | fail | skip | missing (no result: the shard died or timed out).
Buckets:
  gap            upstream pass, RustKube fail            <- the signal
  gap-skip       upstream pass, RustKube skip            (RustKube lacks a prerequisite the spec probes)
  gap-missing    upstream pass, RustKube no result
  both-pass / both-fail (venue) / both-skip / rk-only-pass / rk-fail-up-skip / up-missing / other
Writes <out>/summary.txt (Markdown-formatted text for $GITHUB_STEP_SUMMARY), <out>/results.tsv,
<out>/counts.json and <out>/rk-pass.txt (a candidate --baseline for later ratchets).
With --baseline <file> (spec names RustKube passed before), every baseline spec that no longer passes
is a regression; --fail-on-regression then exits 1.
"""
import argparse
import collections
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

STATES = ("pass", "fail", "skip", "missing")
GAP_BUCKETS = ("gap", "gap-skip", "gap-missing")
SUMMARY_LIST_CAP = 250
DEFAULT_TITLE = "Extended e2e: RustKube vs upstream v1.37.3"
DEFAULT_UP_LABEL = "Upstream (kind)"
_SIG = re.compile(r"^\[(sig-[a-z-]+)\]")


def spec_name(tc_name):
    """JUnit testcase name ('[It] <full text>') -> e2e.test --list-tests name."""
    if tc_name.startswith("[It] "):
        return tc_name[len("[It] "):]
    return None


def junit_files(root):
    found = []
    for d, _, files in os.walk(root):
        if "junit_01.xml" in files:
            found.append(os.path.join(d, "junit_01.xml"))
    return sorted(found)


def tc_state(tc):
    if tc.find("failure") is not None or tc.find("error") is not None:
        return "fail"
    st = (tc.get("status") or "").lower()
    if st in ("failed", "panicked", "timedout", "interrupted", "aborted"):
        return "fail"
    if tc.find("skipped") is not None or st in ("skipped", "pending"):
        return "skip"
    return "pass"


def load_side(root, wanted):
    """{spec: state} for planned specs. A spec seen several times keeps its worst result."""
    rank = {"fail": 3, "pass": 2, "skip": 1}
    out = {}
    for path in junit_files(root) if root and os.path.isdir(root) else []:
        try:
            tree = ET.parse(path)
        except ET.ParseError as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
            continue
        for tc in tree.getroot().iter("testcase"):
            n = spec_name(tc.get("name") or "")
            if n is None or n not in wanted:
                continue
            s = tc_state(tc)
            if n not in out or rank[s] > rank[out[n]]:
                out[n] = s
    return out


def bucket(rk, up):
    if up == "pass":
        return {"pass": "both-pass", "fail": "gap", "skip": "gap-skip", "missing": "gap-missing"}[rk]
    if up == "missing":
        return "up-missing"
    if rk == "pass":
        return "rk-only-pass"
    if rk == "fail" and up == "fail":
        return "both-fail"
    if rk == "fail" and up == "skip":
        return "rk-fail-up-skip"
    if rk == "skip" and up == "skip":
        return "both-skip"
    return "other"


def compare(planned, rk, up, baseline=None):
    rows = []
    for n in planned:
        r, u = rk.get(n, "missing"), up.get(n, "missing")
        rows.append((n, u, r, bucket(r, u)))
    counts = collections.Counter(b for *_, b in rows)
    regressions = sorted(n for n in (baseline or ()) if n in planned and rk.get(n) != "pass")
    return rows, counts, regressions


def sig_of(name):
    m = _SIG.match(name)
    return m.group(1) if m else "other"


def render(rows, counts, regressions, meta, have_up, baseline_given):
    L = [f"## {meta.get('title') or DEFAULT_TITLE} ({meta.get('tier', '?')} tier)", ""]
    if meta.get("note"):
        L += [meta["note"], ""]
    L += [f"- Planned specs: {len(rows)} in {meta.get('shards', '?')} shards"
          + (f" (smoke limit {meta['limit']})" if meta.get("limit") else "")]
    rk_c = collections.Counter(r for _, _, r, _ in rows)
    up_c = collections.Counter(u for _, u, _, _ in rows)
    L.append("- RustKube: " + ", ".join(f"{k} {rk_c.get(k, 0)}" for k in STATES))
    if have_up:
        L.append(f"- {meta.get('up_label') or DEFAULT_UP_LABEL}: " + ", ".join(f"{k} {up_c.get(k, 0)}" for k in STATES))
    else:
        L.append("- Upstream baseline: not run (gaps below are RustKube failures without a diff)")
    if baseline_given:
        L.append(f"- Regressions vs baseline: **{len(regressions)}**")
    L += ["", "| Bucket | Specs |", "|---|---:|"]
    for b in GAP_BUCKETS + ("both-pass", "both-fail", "rk-fail-up-skip", "rk-only-pass", "both-skip",
                            "up-missing", "other"):
        if counts.get(b):
            L.append(f"| {'**' + b + '**' if b in GAP_BUCKETS else b} | {counts[b]} |")
    gaps = [r for r in rows if r[3] in GAP_BUCKETS] if have_up else [r for r in rows if r[2] in ("fail", "missing")]
    if gaps:
        by_sig = collections.Counter(sig_of(n) for n, *_ in gaps)
        L += ["", "### Gaps by SIG", "", "| SIG | Gaps |", "|---|---:|"]
        L += [f"| {s} | {c} |" for s, c in by_sig.most_common()]
        L += ["", f"### Gaps ({len(gaps)}; first {min(len(gaps), SUMMARY_LIST_CAP)}, full list in results.tsv)", ""]
        for n, u, r, b in sorted(gaps, key=lambda x: (sig_of(x[0]), x[0]))[:SUMMARY_LIST_CAP]:
            L.append(f"- `{b}` (rk {r}, upstream {u}): {n}")
    if regressions:
        L += ["", f"### Regressions vs baseline ({len(regressions)})", ""]
        L += [f"- {n}" for n in regressions[:SUMMARY_LIST_CAP]]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", required=True, help="plan.json written by plan.py")
    ap.add_argument("--rk", required=True, help="directory with the RustKube shard results")
    ap.add_argument("--up", help="directory with the upstream (kind) shard results; omit if not run")
    ap.add_argument("--baseline", help="spec names RustKube passed before (one per line, # comments)")
    ap.add_argument("--fail-on-regression", action="store_true")
    ap.add_argument("--note", default="", help="one line placed under the heading (ref, sha, runner)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default=DEFAULT_TITLE, help="summary heading (other suites reuse this diff)")
    ap.add_argument("--up-label", default=DEFAULT_UP_LABEL, help="how the summary names the upstream side")
    a = ap.parse_args(argv)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    planned = [n for s in plan["shards"] for n in s["names"]]
    wanted = set(planned)
    rk = load_side(a.rk, wanted)
    have_up = bool(a.up and os.path.isdir(a.up) and junit_files(a.up))
    up = load_side(a.up, wanted) if have_up else {}
    baseline = None
    if a.baseline and os.path.exists(a.baseline):
        with open(a.baseline, encoding="utf-8") as f:
            baseline = [x.strip() for x in f if x.strip() and not x.startswith("#")]
    rows, counts, regressions = compare(planned, rk, up, baseline)
    os.makedirs(a.out, exist_ok=True)
    meta = {"tier": plan.get("tier"), "shards": len(plan["shards"]), "limit": plan.get("limit"), "note": a.note,
            "title": a.title, "up_label": a.up_label}
    with open(os.path.join(a.out, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(render(rows, counts, regressions, meta, have_up, baseline is not None))
    with open(os.path.join(a.out, "results.tsv"), "w", encoding="utf-8") as f:
        f.write("bucket\tupstream\trustkube\tsig\tspec\n")
        for n, u, r, b in sorted(rows, key=lambda x: (x[3], x[0])):
            f.write(f"{b}\t{u}\t{r}\t{sig_of(n)}\t{n}\n")
    with open(os.path.join(a.out, "rk-pass.txt"), "w", encoding="utf-8") as f:
        f.write(f"# RustKube passes of {a.title} (candidate --baseline); tier "
                f"{plan.get('tier')}, {sum(1 for n in planned if rk.get(n) == 'pass')} specs\n")
        f.write("".join(n + "\n" for n in planned if rk.get(n) == "pass"))
    with open(os.path.join(a.out, "counts.json"), "w", encoding="utf-8") as f:
        json.dump({"buckets": dict(counts), "regressions": len(regressions), "planned": len(planned),
                   "upstream_run": have_up}, f, indent=1)
        f.write("\n")
    print(f"planned={len(planned)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
          + f" regressions={len(regressions)}")
    return 1 if (a.fail_on_regression and regressions) else 0


if __name__ == "__main__":
    sys.exit(main())
