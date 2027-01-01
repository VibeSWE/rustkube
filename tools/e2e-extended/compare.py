#!/usr/bin/env python3
"""Diff the extended e2e results of RustKube against upstream v1.38.0 (kind) on the same runner type.

Inputs are the per-shard artifacts of .github/workflows/e2e-extended.yml: every directory under
--rk / --up that contains a junit_01.xml (searched recursively) contributes results. Only specs in the
plan (plan.json from plan.py) are counted; ginkgo's suite-level pseudo testcases are ignored.

Per spec, each side is pass | fail | skip | missing (no result: the shard died or timed out). Every
shard's JUnit also lists the specs of all other shards as skipped; those entries are not results.
Buckets:
  gap            upstream pass, RustKube fail            <- the signal
  gap-skip       upstream pass, RustKube skip            (RustKube lacks a prerequisite the spec probes)
  gap-missing    upstream pass, RustKube no result
  by-design      upstream pass, RustKube fails at one exact check that asserts a deliberate difference
                 (BY_DESIGN); any other failure of the same spec stays a gap
  both-pass / both-fail (venue) / both-skip / rk-only-pass / rk-fail-up-skip / up-missing / other
Writes <out>/summary.txt (Markdown-formatted text for $GITHUB_STEP_SUMMARY), <out>/results.tsv,
<out>/storage-coverage.tsv (both sides of each storage spec), <out>/skip-reasons.tsv, <out>/counts.json and <out>/rk-pass.txt
(a candidate --baseline for later ratchets).
A spec that ran (pass or fail) under a name the plan does not have is reported as unmatched: its result
is in no bucket, so it can hide a gap. The report is written, then the exit code is 1.
With --baseline <file> (spec names RustKube passed before), every baseline spec that no longer passes
is a regression; --fail-on-regression then exits 1. --fail-on-gap exits 1 when any spec is in a gap
bucket, the plan is empty, or either side lacks a result for any planned spec.
"""
import argparse
import collections
import csv
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

STATES = ("pass", "fail", "skip", "missing")
GAP_BUCKETS = ("gap", "gap-skip", "gap-missing")
SUMMARY_LIST_CAP = 250
# (spec name regex, failure message regex, why RustKube differs). The message names the failing v1.38.0
# source line or its text, so a later step of the same spec, or a moved check, is reported as a gap again.
BY_DESIGN = tuple((re.compile(n), re.compile(m), why) for n, m, why in (
    (r"subPath should unmount if pod is (gracefully|force) deleted while kubelet is down",
     r"storage/utils/utils\.go:149 ",
     "looks for upstream's bind mounts under <pod>/volume-subpaths; RustKube hands the runtime a pinned "
     "directory and makes no host mount for a subPath"),
    (r"subPath should remount stale subpath bind mount",
     r"subPath bind-mount target must exist",
     "looks for upstream's bind mounts under <pod>/volume-subpaths; RustKube makes none that could go stale"),
    (r"\(block volmode\)\] disruptive .* cleans up when the kubelet returns",
     r"storage/utils/utils\.go:263 ",
     "looks for upstream's symlinks under <pod>/volumeDevices; RustKube passes the device to the runtime"),
    (r"after stopping the nfs-server and deleting the \((sleeping|active)\) client pod",
     r"Expected an error to have occurred.*node/kubelet\.go:424 ",
     "expects the pod to stay stuck while its NFS server is down; RustKube deletes it"),
))
DEFAULT_TITLE = "Extended e2e: RustKube vs upstream v1.38.0"
DEFAULT_UP_LABEL = "Upstream (kind)"
_SIG = re.compile(r"^\[(sig-[a-z-]+)\]")
# Ginkgo's JUnit reporter appends a spec's component version constraints (WithKubeletMinVersion("1.34") ->
# " [kubelet: [>=1.34]]") after its text; e2e.test --list-tests does not print them.
_COMPONENT_CONSTRAINTS = re.compile(r"(?: \[[A-Za-z0-9_.-]+: \[[^\[\]]*\]\])+$")


def spec_name(tc_name):
    """JUnit testcase name ('[It] <full text>') -> e2e.test --list-tests name."""
    if tc_name.startswith("[It] "):
        return _COMPONENT_CONSTRAINTS.sub("", tc_name[len("[It] "):])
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


def shard_owners(plan):
    """{spec: id of the shard that runs it}."""
    return {n: s["id"] for s in plan["shards"] for n in s["names"]}


def shard_of(path, root, owners):
    """The shard id among the directories between `root` and a JUnit file, or None."""
    ids = set(owners.values())
    return next((p for p in os.path.relpath(path, root).split(os.sep)[:-1] if p in ids), None)


def not_selected(state, shard, owner):
    """A skip reported by another shard than the spec's own only says that shard did not select it."""
    return state == "skip" and shard is not None and shard != owner


def load_side(root, owners, rename=lambda n: n, failures=None):
    """Return planned states and skip reasons. A repeated spec keeps its worst result."""
    rank = {"fail": 3, "pass": 2, "skip": 1}
    out, reasons = {}, {}
    for path in junit_files(root) if root and os.path.isdir(root) else []:
        try:
            tree = ET.parse(path)
        except ET.ParseError as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
            continue
        shard = shard_of(path, root, owners)
        for tc in tree.getroot().iter("testcase"):
            n = spec_name(tc.get("name") or "")
            n = rename(n) if n is not None else None
            if n is None or n not in owners:
                continue
            s = tc_state(tc)
            if not_selected(s, shard, owners[n]):
                continue
            if n not in out or rank[s] > rank[out[n]]:
                out[n] = s
            if s == "fail" and failures is not None:
                el = tc.find("failure")
                if el is None:
                    el = tc.find("error")
                failures[n] = "" if el is None else (el.get("message") or "") + "\n" + (el.text or "")
            if out[n] != "skip":
                reasons.pop(n, None)
            elif (el := tc.find("skipped")) is not None:
                # Ginkgo puts the reason in message. Keep multiline diagnostics on one TSV row.
                msg = " ".join((el.get("message") or "").split())
                if msg in ("", "skipped"):
                    msg = " ".join((el.text or "").split())
                if msg and msg != "skipped":
                    reasons[n] = msg.removeprefix("skipped - ")
    return out, reasons


def by_design(root, owners):
    """{spec: why} for the planned specs whose failure is exactly a BY_DESIGN check."""
    out, unexpected = {}, set()
    for path in junit_files(root) if root and os.path.isdir(root) else []:
        try:
            tree = ET.parse(path)
        except ET.ParseError:
            continue  # load_side warned
        for tc in tree.getroot().iter("testcase"):
            n = spec_name(tc.get("name") or "")
            if n not in owners or tc_state(tc) != "fail":
                continue
            # Every failing attempt must match one known check. An error,
            # additional failure or unexplained retry keeps the gap visible.
            failures = tc.findall("failure")
            if len(failures) != 1 or tc.find("error") is not None:
                unexpected.add(n)
                continue
            f = failures[0]
            msg = " ".join(((f.get("message") or "") + " " + (f.text or "")).split()) + " "
            why = next((w for nr, mr, w in BY_DESIGN if nr.search(n) and mr.search(msg)), None)
            if why:
                out[n] = why
            else:
                unexpected.add(n)
    return {n: why for n, why in out.items() if n not in unexpected}


def unmatched(root, wanted, rename=lambda n: n):
    """Names of the specs under `root` that ran (pass or fail) but are not in the plan. Both sides are
    focused on exactly the planned specs, so any entry means a name mismatch, not an extra spec."""
    out = set()
    for path in junit_files(root) if root and os.path.isdir(root) else []:
        try:
            tree = ET.parse(path)
        except ET.ParseError:
            continue  # load_side warned
        for tc in tree.getroot().iter("testcase"):
            n = spec_name(tc.get("name") or "")
            if n is not None and rename(n) not in wanted and tc_state(tc) != "skip":
                out.add(n)
    return sorted(out)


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


def compare(planned, rk, up, baseline=None, deliberate=None):
    rows = []
    for n in planned:
        r, u = rk.get(n, "missing"), up.get(n, "missing")
        b = bucket(r, u)
        rows.append((n, u, r, "by-design" if b == "gap" and n in (deliberate or {}) else b))
    counts = collections.Counter(b for *_, b in rows)
    regressions = sorted(n for n in (baseline or ()) if n in planned and rk.get(n) != "pass")
    return rows, counts, regressions




def driver_of(name):
    match = re.search(r"\[Driver:\s*([^\]]+)\]", name)
    if match:
        return match[1].strip()
    if name.startswith("[sig-storage] CSI Mock "):
        return "CSI Mock"
    if "[LocalVolumeType:" in name or "PersistentVolumes-local" in name:
        return "local"
    return "unspecified"


def prerequisite(name, reason):
    """Classify observed reasons first. A fixture hint alone cannot establish why a spec skipped."""
    lower = reason.lower()
    if "until flakiness is resolved" in lower or "not implemented" in lower:
        return "upstream-disabled"
    if "localssd" in lower:
        return "localSSD filesystem layout"
    if "volumeattributesclass" in lower or "volume attributes class" in lower:
        return "VolumeAttributesClass and CSI modify support"
    if "performance" in lower or "provisioningoptions" in lower:
        return "PerformanceTestOptions and Immediate binding"
    if "zone" in lower:
        return "multi-zone topology"
    if "does not support" in lower or "doesn't support" in lower or "unsupported" in lower:
        return "unsupported by driver"
    if "snapshot" in lower:
        return "snapshot controller, class and CSI snapshotter"
    if "iscsi" in lower:
        return "iSCSI initiator and target"
    if "loop" in lower:
        return "isolated loop device"
    if "gce-localssd-scsi-fs" in name:
        return "localSSD filesystem layout"
    if "[Driver: iscsi]" in name:
        return "iSCSI initiator and target"
    if "volume-modify " in name:
        return "VolumeAttributesClass and CSI modify support"
    if "-performance " in name:
        return "PerformanceTestOptions and Immediate binding"
    return "unknown"


def write_storage_coverage(out, rows, rk_skips, up_skips, baseline_driver=None):
    with open(os.path.join(out, "storage-coverage.tsv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_NONE, quotechar=None)
        writer.writerow(("bucket", "side", "driver", "state", "prerequisite", "reason", "spec"))
        for name, up, rk, bucket in sorted(rows):
            external = name.startswith("External Storage [Driver: ")
            if not external and "[sig-storage]" not in name:
                continue
            driver = driver_of(name)
            for side, state, skips in (("rustkube", rk, rk_skips), ("upstream", up, up_skips)):
                actual = baseline_driver if external and side == "upstream" and baseline_driver else driver
                hint = reason = ""
                if state == "missing":
                    reason = "no matching JUnit result"
                elif state == "skip":
                    reason = skips.get(name, "unspecified")
                    hint = prerequisite(name, reason)
                writer.writerow((bucket, side, actual, state, hint, reason, name))


def skip_reason_key(name, reason):
    """Ignore only the variable discovery dump following the SSR skip message."""
    prefix = "expected SelfSubjectReview API group/version, got "
    if (name.startswith("[sig-auth] SelfSubjectReview testing SSR in different API groups authentication/")
            and reason.startswith(prefix + "[]v1.APIGroup{")):
        return prefix.removesuffix(", got ")
    return reason


def shared_skip(name, rk_reason, up_reason):
    if any(r in ("", "skipped", "unspecified") for r in (rk_reason, up_reason)):
        return False
    return skip_reason_key(name, rk_reason) == skip_reason_key(name, up_reason)


def sig_of(name):
    m = _SIG.match(name)
    return m.group(1) if m else "other"


def render(rows, counts, regressions, meta, have_up, baseline_given, stray=(), deliberate=None):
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
        if "matched_skips" in meta:
            L.append(f"- RustKube skips with a matching upstream reason: {meta['matched_skips']} of {rk_c['skip']}")
    else:
        L.append("- Upstream baseline: not run (gaps below are RustKube failures without a diff)")
    if baseline_given:
        L.append(f"- Regressions vs baseline: **{len(regressions)}**")
    if stray:
        L.append(f"- **{len(stray)} specs ran under a name that is not in the plan: the buckets below do not count them**")
    L += ["", "| Bucket | Specs |", "|---|---:|"]
    for b in GAP_BUCKETS + ("by-design", "both-pass", "both-fail", "rk-fail-up-skip", "rk-only-pass", "both-skip",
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
    chosen = collections.defaultdict(list)
    for n, _, _, b in rows:
        if b == "by-design":
            chosen[(deliberate or {})[n]].append(n)
    if chosen:
        L += ["", f"### Deliberate differences ({sum(map(len, chosen.values()))}; not counted as gaps)", ""]
        for why, names in sorted(chosen.items()):
            L += [f"- {why}:"] + [f"  - {n}" for n in sorted(names)]
    no_ref = [n for n, u, r, _ in rows if have_up and u == "missing" and r == "fail"]
    if no_ref:
        L += ["", f"### RustKube failures without an upstream result ({len(no_ref)}; not counted as gaps)", ""]
        L += [f"- {n}" for n in sorted(no_ref)[:SUMMARY_LIST_CAP]]
    if stray:
        L += ["", f"### Specs that ran but are not in the plan ({len(stray)})", ""]
        L += [f"- {n}" for n in stray[:SUMMARY_LIST_CAP]]
    if regressions:
        L += ["", f"### Regressions vs baseline ({len(regressions)})", ""]
        L += [f"- {n}" for n in regressions[:SUMMARY_LIST_CAP]]
    return "\n".join(L) + "\n"


def check_gaps(rows, counts):
    """Return a failing exit code for incomplete or divergent paired runs."""
    gaps = sum(counts.get(b, 0) for b in GAP_BUCKETS)
    no_upstream = sum(u == "missing" for _, u, _, _ in rows)
    no_rustkube = sum(r == "missing" for _, _, r, _ in rows)
    if not rows or gaps or no_upstream or no_rustkube:
        print(f"::error::{len(rows)} planned, {gaps} gaps vs upstream, "
              f"{no_upstream} missing upstream results, {no_rustkube} missing RustKube results")
        return 1
    return 0


def write_skips(out, rows, rk_skips, up_skips):
    with open(os.path.join(out, "skip-reasons.tsv"), "w", encoding="utf-8") as f:
        f.write("bucket\tside\treason\tspec\n")
        for n, u, r, b in sorted(rows):
            for side, state, reasons in (("rustkube", r, rk_skips), ("upstream", u, up_skips)):
                if state == "skip":
                    f.write(f"{b}\t{side}\t{reasons.get(n, 'unspecified')}\t{n}\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", required=True, help="plan.json written by plan.py")
    ap.add_argument("--rk", required=True, help="directory with the RustKube shard results")
    ap.add_argument("--up", help="directory with the upstream (kind) shard results; omit if not run")
    ap.add_argument("--baseline", help="spec names RustKube passed before (one per line, # comments)")
    ap.add_argument("--fail-on-regression", action="store_true")
    ap.add_argument("--fail-on-gap", action="store_true")
    ap.add_argument("--fail-on-unmatched-skip", action="store_true",
                    help="require an explicit matching upstream reason for every RustKube skip")
    ap.add_argument("--retry", help="separate targeted JUnit results, for diagnosis only")
    ap.add_argument("--fail-on-incomplete", action="store_true",
                    help="reject missing, skipped or failed RustKube specs, even without an upstream pass")
    ap.add_argument("--note", default="", help="one line placed under the heading (ref, sha, runner)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default=DEFAULT_TITLE, help="summary heading (other suites reuse this diff)")
    ap.add_argument("--up-label", default=DEFAULT_UP_LABEL, help="how the summary names the upstream side")
    a = ap.parse_args(argv)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    planned = [n for s in plan["shards"] for n in s["names"]]
    owners = shard_owners(plan)
    rk, rk_skips = load_side(a.rk, owners)
    up, up_skips = load_side(a.up, owners)
    have_up = bool(up)
    stray = sorted(set(unmatched(a.rk, owners)) | set(unmatched(a.up, owners)))
    baseline = None
    if a.baseline and os.path.exists(a.baseline):
        with open(a.baseline, encoding="utf-8") as f:
            baseline = [x.strip() for x in f if x.strip() and not x.startswith("#")]
    deliberate = by_design(a.rk, owners)
    rows, counts, regressions = compare(planned, rk, up, baseline, deliberate)
    os.makedirs(a.out, exist_ok=True)
    write_storage_coverage(a.out, rows, rk_skips, up_skips)
    incomplete = sorted(n for n in planned if rk.get(n) != "pass")
    skipped = {n for n in planned if rk.get(n) == "skip"}
    matched = {n for n in skipped if up.get(n) == "skip" and
               shared_skip(n, rk_skips.get(n, ""), up_skips.get(n, ""))}
    with open(os.path.join(a.out, "unmatched-skips.txt"), "w", encoding="utf-8") as f:
        for name in sorted(skipped - matched):
            print(name, file=f)
    if a.retry:
        if not junit_files(a.retry):
            ap.error("--retry needs at least one junit_01.xml")
        retry, _ = load_side(a.retry, owners)
        # Keep the primary result and regression ratchet independent of retries.
        with open(os.path.join(a.out, "retry.tsv"), "w", encoding="utf-8") as f:
            f.write("primary\tretry\tspec\n")
            for n in incomplete:
                f.write(f"{rk.get(n, 'missing')}\t{retry.get(n, 'missing')}\t{n}\n")
    write_skips(a.out, rows, rk_skips, up_skips)
    meta = {"tier": plan.get("tier"), "shards": len(plan["shards"]), "limit": plan.get("limit"), "note": a.note,
            "title": a.title, "up_label": a.up_label, "matched_skips": len(matched)}
    with open(os.path.join(a.out, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(render(rows, counts, regressions, meta, have_up, baseline is not None, stray, deliberate))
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
                   "unmatched": len(stray), "upstream_run": have_up,
                   "unmatched_skips": len(skipped - matched)}, f, indent=1)
        f.write("\n")
    print(f"planned={len(planned)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
          + f" regressions={len(regressions)} unmatched={len(stray)}")
    if stray:
        print(f"::error::{len(stray)} specs ran under a name the plan lacks, first: {stray[0]}")
        return 1
    if a.fail_on_unmatched_skip and skipped - matched:
        print(f"::error::{len(skipped - matched)} RustKube skips without a matching upstream reason")
        return 1
    if a.fail_on_gap and check_gaps(rows, counts):
        return 1
    if a.fail_on_incomplete and (not planned or incomplete):
        print(f"::error::{len(incomplete)} incomplete RustKube specs out of {len(planned)}")
        return 1
    return 1 if (a.fail_on_regression and regressions) else 0


if __name__ == "__main__":
    sys.exit(main())
