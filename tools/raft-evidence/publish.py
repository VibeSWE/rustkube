#!/usr/bin/env python3
"""publish.py: record one "HA (three voters)" run (ha-3node.yml) as public evidence.

    publish.py --reports <dir> --state <dir> --suites <json list> --commit SHA --profile P
               --run-url URL [--summary-out FILE] [--now ISO]

<reports>  downloaded artifacts: ha-<suite>-<sha>/report.json (missing: the suite wrote none)
<state>    a checkout of the `raft-evidence` branch (empty on the first run). Files:
             evidence.json          per suite: the latest result, its figures, its limits, the last 20 runs
             badge.json             shields.io endpoint: suites whose latest result passed
             reports/<suite>.json   the latest raw report

Only the suites the run was asked for change. A suite without a readable report is recorded as
failed, never skipped. A crash-powerloss run of at least 1000 kill cycles is also recorded as
`crash-1000`, which the short weekly runs do not replace.
Exit codes: 0 recorded (whatever the verdicts), 2 usage.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import shutil
from typing import Any, Callable

HISTORY = 20
Report = dict[str, Any]
Figures = tuple[bool, list[str], list[str]]


def n(value: Any) -> str:
    return f"{value:,}" if isinstance(value, int) else str(value)


def three_node(r: Report) -> Figures:
    c = r["checks"]
    kill = c["sigkill"]
    api = c["totals"]["api"]
    facts = [
        f"leader killed: new leader after {kill['failover_s']} s",
        f"{n(c['acked_writes'])} acknowledged writes, identical on all voters: {c['integrity']['identical_on_all_voters']}",
        f"rolling restart and kill: {n(api['ok'])} API calls succeeded, {api['failed']} failed, {api.get('retries', 0)} needed a retry",
    ]
    return bool(r["ok"]), facts, []


def leader_kills(r: Report) -> Figures:
    f = r["failover"]
    return bool(r["ok"]), [
        f"{f['n']} leader kills: failover p50 {f['p50']} s, slowest {f['max']} s (budget {r['budget_s']} s)",
        f"{n(r['api']['ok'])} API calls succeeded, {r['api']['failed']} failed, {r['api'].get('retries', 0)} needed a retry",
    ], []


def ha_chaos(r: Report) -> Figures:
    s = r["summary"]
    names = [x.get("name") or x.get("scenario") for x in r.get("scenarios", [])]
    facts = [
        f"{n(s['acked_writes_total'])} acknowledged writes, {s['lost_acked_writes']} lost",
        f"terms with two leaders: {len(s['dual_leader_terms'])}",
    ]
    if all(names) and names:
        facts.insert(0, "faults: " + ", ".join(names))
    return bool(r["passed"]), facts, list(r.get("gate_exclusions") or [])


CRASH_LIMITS = {
    "kill-cycles-below-target": "short run: the 1000-crash target needs a manual dispatch",
    "fake-runtime-uncovered-criteria": "simulated pods: container re-adoption and network clean-up are not covered here",
}


def crash(r: Report) -> Figures:
    e, k = r["exit_criteria"], r["scenarios"]["kill"]
    facts = [
        f"{n(k['kill_cycles'])} SIGKILLs, {n(k['kills_under_write_load'])} of them with writes in flight",
        f"{n(k['total_acks'])} acknowledged writes, {e['lost_acknowledged_writes']} lost",
    ]
    return bool(r["passed"]), facts, [CRASH_LIMITS.get(g, g) for g in r.get("gate_gaps") or []]


def robustness(r: Report) -> Figures:
    kinds = ", ".join(sorted(k for k, v in (r.get("fault_counts_by_type") or {}).items() if v))
    ok = r["failed_runs"] == 0 and r["passed_runs"] == r["total_runs"] > 0
    consistent = min(r["porcupine_passed"], r["watch_passed"], r["serializable_passed"])
    facts = [
        f"{consistent} of {r['total_runs']} seeded cluster runs passed etcd's linearizability, watch and serializable checks",
        f"{n(r['total_faults_injected'])} faults injected ({kinds})",
        f"{n(r['total_kv_operations'])} key-value operations, {n(r['total_watch_events'])} watch events",
    ]
    slow, tries = r["too_slow_runs"], len(r["low_traffic_tries"])
    # The last slow try of a run that failed for it was not followed by another.
    facts.append(f"{tries - slow} slow tries repeated (etcd needs 100 requests/s before the fault to trust a run)")
    limits = []
    if slow:
        limits.append(f"{slow} runs failed: below 100 requests/s in every try, so etcd's suite does not trust them")
    if other := r["failed_runs"] - slow:
        limits.append(f"{other} runs failed another check: see the job log")
    return ok, facts, limits


def linearizability(r: Report) -> Figures:
    return bool(r["passed"]), [
        f"{r['rounds_passed']} of {r['rounds']} rounds passed ({r['histories']} histories: JSON, protobuf, mixed)",
        f"{n(r['operations'])} operations and {n(r['watch_events'])} watch events checked",
    ], ["single server: the multi-voter histories are etcd-robustness and raft-dst"]


def dst(r: Report) -> Figures:
    faults = r["faults"]
    facts = [
        f"{n(r['seeds'])} fresh seeds, {n(r['simulated_seconds'])} simulated seconds, {len(r['failures'])} failed",
        f"{n(r['acknowledged_ops'])} acknowledged operations, {n(r['elections'])} elections, {n(sum(faults.values()))} faults",
        f"planted bugs caught: {len(r['controls'])} ({', '.join(c['planted'] for c in r['controls'])})",
    ]
    return bool(r["passed"]), facts, [f"replay: {f['replay']}" for f in r["failures"]]


def crash_rig(r: Report) -> Figures:
    rows = r["results"]
    good = sum(x["verdict"] == "PASS" for x in rows)
    bad = [f"{x['fs']} {x['test']}: {x['verdict']}" for x in rows if x["verdict"] != "PASS"]
    fs = ", ".join(sorted({x["fs"] for x in rows}))
    return bool(r["passed"]), [f"{good} of {len(rows)} crash tests passed on {fs} (Linux {r['kernel']})"], bad


SUITES: dict[str, tuple[str, Callable[[Report], Figures]]] = {
    "crash-1000": ("Crash durability, 1000+ kill cycles", crash),
    "crash-powerloss": ("Crash durability, weekly", crash),
    "raft-crash-rig": ("Kill at every durable syscall, power loss at every flush", crash_rig),
    "etcd-robustness": ("etcd robustness suite, three voters", robustness),
    "raft-dst": ("Deterministic simulation of Raft", dst),
    "linearizability": ("API linearizability and watch order", linearizability),
    "ha-chaos": ("Three-voter chaos", ha_chaos),
    "three-node-ha": ("Three-voter upgrade and failover", three_node),
    "leader-kills": ("20 leader kills", leader_kills),
}


def judge(suite: str, path: pathlib.Path) -> Figures:
    if not path.is_file():
        return False, [], ["no report: the job failed before it could write one"]
    try:
        return SUITES[suite][1](json.loads(path.read_text(encoding="utf-8")))
    except (ValueError, KeyError, TypeError) as exc:
        return False, [], [f"unreadable report: {type(exc).__name__}: {exc}"]


def kill_cycles(path: pathlib.Path) -> int:
    try:
        return int(json.loads(path.read_text(encoding="utf-8"))["config"]["kill_cycles"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def record(args: argparse.Namespace) -> dict[str, Any]:
    state: pathlib.Path = args.state
    file = state / "evidence.json"
    evidence = json.loads(file.read_text(encoding="utf-8")) if file.is_file() else {"schema": 1, "suites": {}}
    wanted = [(s, s) for s in json.loads(args.suites)]
    report = lambda s: args.reports / f"ha-{s}-{args.commit}" / "report.json"  # noqa: E731
    if ("crash-powerloss",) * 2 in wanted and kill_cycles(report("crash-powerloss")) >= 1000:
        wanted.insert(0, ("crash-1000", "crash-powerloss"))
    (state / "reports").mkdir(parents=True, exist_ok=True)
    for name, source in wanted:
        path = report(source)
        passed, facts, limits = judge(name, path)
        run = {"passed": passed, "date": args.now, "commit": args.commit, "run_url": args.run_url}
        old = evidence["suites"].get(name, {}).get("history", [])
        evidence["suites"][name] = {
            "title": SUITES[name][0], **run, "profile": args.profile,
            "facts": facts, "limits": limits, "history": [run, *old][:HISTORY],
        }
        kept = state / "reports" / f"{name}.json"
        if path.is_file():
            shutil.copyfile(path, kept)
        else:
            kept.unlink(missing_ok=True)
    evidence["updated"] = args.now
    evidence["suites"] = {k: evidence["suites"][k] for k in SUITES if k in evidence["suites"]}
    good = sum(s["passed"] for s in evidence["suites"].values())
    total = len(evidence["suites"])
    badge = {"schemaVersion": 1, "label": "raft and crash evidence", "message": f"{good}/{total} suites pass",
             "color": "brightgreen" if good == total else "red"}
    file.write_text(json.dumps(evidence, indent=1) + "\n", encoding="utf-8")
    (state / "badge.json").write_text(json.dumps(badge) + "\n", encoding="utf-8")
    return evidence


def summary(evidence: dict[str, Any]) -> str:
    lines = ["| Suite | Latest | Figures | Limits |", "|---|---|---|---|"]
    for s in evidence["suites"].values():
        cell = lambda xs: "<br>".join(x.replace("|", "\\|") for x in xs)  # noqa: E731
        verdict = "pass" if s["passed"] else "**fail**"
        lines.append(f"| {s['title']} | [{verdict}]({s['run_url']}) {s['date'][:10]} `{s['commit'][:8]}` | {cell(s['facts'])} | {cell(s['limits'])} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--reports", type=pathlib.Path, required=True)
    p.add_argument("--state", type=pathlib.Path, required=True)
    p.add_argument("--suites", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--profile", required=True)
    p.add_argument("--run-url", required=True)
    p.add_argument("--summary-out", type=pathlib.Path)
    p.add_argument("--now", default=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    args = p.parse_args(argv)
    text = summary(record(args))
    if args.summary_out:
        args.summary_out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
