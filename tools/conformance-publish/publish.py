#!/usr/bin/env python3
"""publish.py: turn one GitHub Actions conformance run into a job summary, a persisted status, a
shields.io endpoint badge and a regression verdict.

    publish.py --results <dir> --state <dir> [--run-url URL] [--update-state]
               [--summary-out FILE] [--github-output FILE] [--issue-body-out FILE] [--top N]

<results>  the run directory nightly-2n.sh wrote (META, results.tsv, ...) as conformance.yml uploads it.
<state>    a checkout of the `conformance-status` branch (may be empty on the first run). Files:
             ratchet.log              nightly-2n.sh ratchet format (gates.py reads it), one line per full run,
                                      always qualifying=0 (GitHub runs have no RC manifest: policy 19)
             last-full-results.tsv    results.tsv of the last COMPLETE full run (the regression baseline;
                                      conformance.yml also seeds nightly-analyze.py with it)
             last-full-label.txt      "<date> <sha8> <run url>" of that run
             status.json, badge.json  latest attempt + last complete run; shields.io endpoint JSON
             gates.txt                written by gates.py
Only --update-state writes <state>; without it the state is read only (PRs, partial runs, other refs).

A regression candidate = a spec that passed in last-full-results.tsv and is not passing now, in a
COMPLETE run, plus every REGRESSION line nightly-analyze.py wrote to <results>/diff.txt (that also
compares against conformance/ledger.toml, so nothing is lost before the first published baseline).
`timing-parallel` (passed, but only in parallel) is neither a pass nor a regression, as in
nightly-analyze.py. An incomplete run never reports regressions and never moves the badge.

Flake policy (one explicit retry). nightly-2n.sh re-runs the main run's failed specs once, alone
(--procs 1, <= 25 specs, <= 40 min) into <results>/rerun/junit_01.xml. Every regression candidate is
then either
  flaky      failed in the main run, PASSED on that retry: reported (summary, status.json, ratchet
             `flaky=`), not counted as a regression, and its baseline entry stays `passed` so a later
             real failure is still caught;
  confirmed  failed twice (main run + retry), or was never retried (> 25 failures, retry cut short,
             --no-rerun): counted in `regressions=` (the ratchet line gates.py reads), opens/updates
             the conformance-regression issue and sets `regressed=true` (conformance.yml fails that run).
The pass count, badge and baseline otherwise use the MAIN run only: a retry never turns a failure into
a pass in the counted result. Because the baseline then records a confirmed regression as failing, the
NEXT run no longer reports it (the open issue tracks it), so one real regression turns exactly one run
red, not every later push; the policy gates keep gates.py's two-consecutive-runs rule.

Exit codes: 0 always when the inputs were readable (the verdict is in --github-output), 2 usage.
This tool never touches conformance/ledger.toml.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import importlib.util
import json
import os
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from typing import Any

TOTAL = 462
MIN_70 = 324
HERE = pathlib.Path(__file__).resolve().parent
GATES_PY = HERE.parent / "nightly-conformance" / "gates.py"
BADGE_LABEL = "conformance v1.37.3"
NOT_PASSING = ("failed", "notrun", "interrupted", "skipped", "multinode", "vacuous")


def load_gates() -> Any:
    spec = importlib.util.spec_from_file_location("rk_gates", GATES_PY)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {GATES_PY}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_meta(path: pathlib.Path) -> dict[str, str]:
    """META is `KEY=value` lines; the last occurrence of a key wins (as in nightly-analyze.py)."""
    if not path.is_file():
        return {}
    meta: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k] = v
    return meta


def read_results(path: pathlib.Path) -> list[dict[str, Any]]:
    """results.tsv: status, slice, seconds, spec id, first message line."""
    rows: list[dict[str, Any]] = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        f = line.split("\t")
        if len(f) < 4:
            continue
        try:
            secs = float(f[2])
        except ValueError:
            secs = 0.0
        rows.append({"status": f[0], "slice": f[1], "time": secs, "id": f[3], "message": f[4] if len(f) > 4 else ""})
    return rows


def read_retry(path: pathlib.Path) -> dict[str, str]:
    """The harness retry JUnit (rerun/junit_01.xml): spec id -> passed|failed; skipped specs are absent."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return out  # an unreadable retry proves nothing: every candidate stays confirmed
    for tc in root.iter("testcase"):
        name = re.sub(r"^\[It\] ", "", tc.get("name", ""))
        if "[Conformance]" not in name or tc.find("skipped") is not None or tc.get("status") == "skipped":
            continue
        bad = tc.find("failure") is not None or tc.find("error") is not None or \
            tc.get("status") in ("interrupted", "aborted", "failed")
        out[name] = "failed" if bad else "passed"
    return out


def harness_regressions(path: pathlib.Path) -> set[str]:
    """Spec ids nightly-analyze.py marked REGRESSION in diff.txt (baseline seed + conformance/ledger.toml)."""
    if not path.is_file():
        return set()
    ids = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        f = line.split("\t")
        if len(f) >= 3 and f[0] == "REGRESSION":
            ids.add(f[2])
    return ids


def status_map(rows: list[dict[str, Any]]) -> dict[str, str]:
    return {r["id"]: r["status"] for r in rows}


def analyze(meta: dict[str, str], rows: list[dict[str, Any]], prev: dict[str, str] | None,
            retry: dict[str, str] | None = None, harness_reg: set[str] | None = None) -> dict[str, Any]:
    mode = meta.get("MODE", "unknown")
    status = meta.get("STATUS", "missing" if not meta else "unknown")
    if not rows and status == "complete":
        status = "incomplete"  # a "complete" run without per-spec results is never a data point
    scoped = [r for r in rows if r["status"] != "unscheduled"]
    counts: dict[str, int] = {}
    for r in scoped:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    passed = counts.get("passed", 0)
    total = TOTAL if mode == "full" else len(scoped)
    complete = status == "complete"
    retry = retry or {}
    harness_reg = harness_reg or set()
    candidates: list[dict[str, Any]] = []
    newly: list[str] = []
    if complete:
        for r in scoped:
            if r["status"] in ("timing-parallel", "passed"):
                if r["status"] == "passed" and prev and prev.get(r["id"]) != "passed":
                    newly.append(r["id"])
                continue
            if (prev and prev.get(r["id"]) == "passed") or r["id"] in harness_reg:
                candidates.append(r)
    # One explicit retry: a candidate that passed on the retry is a flake, everything else is confirmed.
    flaky = [r for r in candidates if retry.get(r["id"]) == "passed"]
    regressions = [r for r in candidates if retry.get(r["id"]) != "passed"]
    failing = [r for r in scoped if r["status"] in ("failed", "interrupted")]
    for r in failing:
        r["retry"] = retry.get(r["id"], "not retried")
    return {
        "date": meta.get("DATE", ""),
        "sha": meta.get("SHA", ""),
        "sha8": meta.get("SHA8", meta.get("SHA", "")[:8]),
        "mode": mode,
        "status": status,
        "complete": complete,
        "pass": passed,
        "total": total,
        "counts": dict(sorted(counts.items())),
        "baseline": prev is not None,
        "regressions": regressions,
        "flaky": flaky,
        "retried": bool(retry),
        "newly_passing": newly,
        "failing": failing,
    }


def ratchet_line(a: dict[str, Any], dirname: str, run_url: str) -> str:
    """Same layout as nightly-2n.sh's ratchet() so gates.py reads it; never qualifying (policy 19)."""
    complete = a["complete"]
    reg = str(len(a["regressions"])) if complete else "-"
    new = str(len(a["newly_passing"])) if complete else "-"
    flaky = str(len(a["flaky"])) if complete else "-"
    pr = f"{a['pass']}/{TOTAL}" if complete else f"{a['pass'] if a['counts'] else '-'}/{TOTAL}"
    # Fields 0..8 are what gates.py reads; run= and flaky= are trailing extras it ignores.
    return (f"{a['date']}\t{a['sha8']}\t{pr}\tregressions={reg}\tnew={new}\tmode=full\tstatus={a['status']}"
            f"\tdir={dirname}\tqualifying=0\trun={run_url}\tflaky={flaky}\n")


def baseline_text(rows: list[dict[str, Any]], flaky: list[dict[str, Any]]) -> str:
    """results.tsv for the next baseline: the main run, except a flaky regression (passed before, failed
    once, passed on the retry) stays `passed`, so a later real failure of it is still a regression."""
    fl = {r["id"] for r in flaky}
    out = []
    for r in rows:
        st, msg = r["status"], r["message"]
        if r["id"] in fl:
            st, msg = "passed", f"flaky: failed in the main run, passed on the retry: {msg}"
        out.append(f"{st}\t{r['slice']}\t{r['time']:g}\t{r['id']}\t{msg}".replace("\n", " ") + "\n")
    return "".join(out)


def iteration_runs(ratchet: pathlib.Path) -> list[dict[str, Any]]:
    """gates.py's loader without the qualifying filter: the gate RULES over the GitHub iteration runs."""
    runs: list[dict[str, Any]] = []
    if not ratchet.is_file():
        return runs
    for line in ratchet.read_text(encoding="utf-8").splitlines():
        f = line.split("\t")
        if len(f) < 9 or f[5] != "mode=full" or f[6] != "status=complete":
            continue
        try:
            runs.append({"date": f[0], "sha": f[1], "pass": int(f[2].split("/")[0]), "reg": int(f[3].split("=")[1])})
        except (ValueError, IndexError):
            continue
    return runs


def badge(last_complete: dict[str, Any] | None) -> dict[str, Any]:
    if not last_complete:
        return {"schemaVersion": 1, "label": BADGE_LABEL, "message": "no complete run", "color": "lightgrey"}
    p = last_complete["pass"]
    color = "brightgreen" if p == TOTAL else ("yellow" if p >= MIN_70 else "red")
    return {"schemaVersion": 1, "label": BADGE_LABEL, "message": f"{p}/{TOTAL}", "color": color}


def summary_md(a: dict[str, Any], gates_line: str, iter_line: str, run_url: str, top: int,
               baseline_label: str, updated: bool) -> str:
    L = ["## Conformance (upstream v1.37.3, two nspawn nodes)", ""]
    if a["status"] == "missing":
        L += ["**No results**: the run produced no run directory (build/setup failure; see the job log).", ""]
        return "\n".join(L) + "\n"
    head = f"**{a['pass']}/{a['total']}** passed" if a["mode"] == "full" else \
        f"**{a['pass']}/{a['total']}** of the focused specs passed (partial run: not a ratchet data point)"
    L += [f"{head}; status **{a['status']}**; commit `{a['sha8']}`.", ""]
    L += ["| status | specs |", "|---|---:|"] + [f"| {k} | {v} |" for k, v in a["counts"].items()] + [""]
    if not a["complete"]:
        L += ["Run INCOMPLETE: no regression count, the badge and baseline are unchanged (policy 19).", ""]
    else:
        if not a["baseline"]:
            L += ["No published baseline yet: regressions are counted against conformance/ledger.toml only "
                  "(nightly-analyze.py diff.txt) until the next complete full run is published.", ""]
        L += [f"Regressions vs the last complete published run ({baseline_label}) and the ledger, failed twice "
              f"(main run + retry, or not retried): **{len(a['regressions'])}**; flaky (passed on the retry): "
              f"{len(a['flaky'])}; newly passing: {len(a['newly_passing'])}.", ""]
        L += [f"- {r['id']}: {r['message'][:200]}" for r in a["regressions"][:top]]
        if len(a["regressions"]) > top:
            L.append(f"- ... and {len(a['regressions']) - top} more")
        L.append("")
    if a["complete"] and a["flaky"]:
        L += ["### Flaky (failed once, passed on the single retry; not counted as regressions)", ""]
        L += [f"- {r['id']}: {r['message'][:200]}" for r in a["flaky"][:top]] + [""]
    if a["complete"] and a["regressions"] and not a["retried"]:
        L += ["No retry results (more than 25 failures, retry cut short, or --no-rerun): every regression "
              "candidate counts as confirmed.", ""]
    if a["failing"]:
        L += [f"### Failing specs (first {min(top, len(a['failing']))} of {len(a['failing'])})", ""]
        L += [f"- [retry: {r.get('retry', 'not retried')}] `{r['slice']}` {r['id']}: {r['message'][:200]}"
              for r in a["failing"][:top]] + [""]
    L += ["### Gates", "",
          f"- Policy gates (qualifying RC runs only; GitHub runs never qualify): {gates_line}",
          f"- Same rules over the published GitHub iteration runs (informational): {iter_line}", ""]
    L.append("Published to the `conformance-status` branch." if updated else
             "Not published (only full runs on the default branch update the status branch).")
    if run_url:
        L.append(f"Run: {run_url}")
    return "\n".join(L) + "\n"


def issue_body(a: dict[str, Any], baseline_label: str, run_url: str) -> str:
    L = [f"Conformance run on `{a['sha8']}` ({a['date']}) has **{len(a['regressions'])}** confirmed regression(s) "
         f"(failed in the main run and again on the single retry, or not retried) vs the last complete "
         f"published run ({baseline_label}); {a['pass']}/{TOTAL} passed.", ""]
    L += [f"- {r['id']}: {r['message'][:300]}" for r in a["regressions"][:50]]
    if len(a["regressions"]) > 50:
        L.append(f"- ... and {len(a['regressions']) - 50} more (see results.tsv in the run artifact)")
    if a["flaky"]:
        L += ["", f"Also flaky in this run (passed on the retry, not counted): {len(a['flaky'])}"]
        L += [f"- {r['id']}" for r in a["flaky"][:20]]
    L += ["", "Later runs compare against this run's baseline, so a spec that keeps failing is not re-reported "
          "as a new regression: this issue tracks it until it passes again. Close it when fixed."]
    L += ["", f"Run: {run_url}" if run_url else "",
          "", "Iteration run (no RC manifest): this never changes conformance/ledger.toml or the policy gates."]
    return "\n".join(L) + "\n"


def write_atomic(path: pathlib.Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=pathlib.Path, required=True)
    ap.add_argument("--state", type=pathlib.Path, required=True)
    ap.add_argument("--run-url", default="")
    ap.add_argument("--update-state", action="store_true")
    ap.add_argument("--summary-out", type=pathlib.Path)
    ap.add_argument("--github-output", type=pathlib.Path)
    ap.add_argument("--issue-body-out", type=pathlib.Path)
    ap.add_argument("--top", type=int, default=25)
    ns = ap.parse_args(argv)
    if ns.top < 1:
        ap.error("--top must be >= 1")

    state: pathlib.Path = ns.state
    state.mkdir(parents=True, exist_ok=True)
    prev_p = state / "last-full-results.tsv"
    prev = status_map(read_results(prev_p)) if prev_p.is_file() else None
    label_p = state / "last-full-label.txt"
    baseline_label = label_p.read_text(encoding="utf-8").strip() if label_p.is_file() else "none"

    rows = read_results(ns.results / "results.tsv")
    a = analyze(read_meta(ns.results / "META"), rows, prev,
                retry=read_retry(ns.results / "rerun" / "junit_01.xml"),
                harness_reg=harness_regressions(ns.results / "diff.txt"))
    update = ns.update_state and a["mode"] == "full" and a["status"] != "missing"

    status_p = state / "status.json"
    old = json.loads(status_p.read_text(encoding="utf-8")) if status_p.is_file() else {}
    latest = {k: a[k] for k in ("date", "sha", "sha8", "mode", "status", "pass", "total", "counts")}
    latest.update(regressions=len(a["regressions"]) if a["complete"] else None,
                  regressed_specs=[r["id"] for r in a["regressions"]] if a["complete"] else None,
                  flaky=[r["id"] for r in a["flaky"]] if a["complete"] else None,
                  newly_passing=len(a["newly_passing"]) if a["complete"] else None, run_url=ns.run_url)
    last_complete = latest if (a["complete"] and a["mode"] == "full") else old.get("last_complete")

    gates = load_gates()
    if update:
        with open(state / "ratchet.log", "a", encoding="utf-8") as fh:
            fh.write(ratchet_line(a, ns.results.name, ns.run_url))
    pol70, pol100 = gates.evaluate(gates.load_runs(str(state)))
    it70, it100 = gates.evaluate(iteration_runs(state / "ratchet.log"))
    gates_line = f"conformance-70: {pol70} | conformance-100: {pol100}"
    iter_line = f"conformance-70: {it70} | conformance-100: {it100}"

    if update:
        if a["complete"]:
            write_atomic(prev_p, baseline_text(rows, a["flaky"]))
            write_atomic(label_p, f"{a['date']} {a['sha8']} {ns.run_url}".strip() + "\n")
        doc = {"schema": 1, "updated": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "latest": latest, "last_complete": last_complete,
               "gates": {"policy": gates_line, "iteration": iter_line},
               "note": "GitHub iteration runs (no RC manifest): never qualifying, never update conformance/ledger.toml"}
        write_atomic(status_p, json.dumps(doc, indent=1, sort_keys=True) + "\n")
        write_atomic(state / "badge.json", json.dumps(badge(last_complete), sort_keys=True) + "\n")
        with contextlib.redirect_stdout(sys.stderr):
            gates.main(["gates.py", str(state)])  # writes gates.txt (policy view)

    md = summary_md(a, gates_line, iter_line, ns.run_url, ns.top, baseline_label, update)
    if ns.summary_out:
        with open(ns.summary_out, "a", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    regressed = bool(a["complete"] and a["regressions"])
    if ns.issue_body_out and regressed:
        write_atomic(ns.issue_body_out, issue_body(a, baseline_label, ns.run_url))
    if ns.github_output:
        with open(ns.github_output, "a", encoding="utf-8") as fh:
            fh.write(f"mode={a['mode']}\nstatus={a['status']}\npass={a['pass']}\ntotal={a['total']}\n"
                     f"regressions={len(a['regressions'])}\nflaky={len(a['flaky'])}\n"
                     f"regressed={'true' if regressed else 'false'}\n"
                     f"published={'true' if update else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
