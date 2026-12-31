#!/usr/bin/env python3
"""Join exact planned storage names to Ginkgo JUnit, excluding out-of-focus skips.

Use --run LABEL NAMES.txt JUNIT.xml once per base group/shard (e.g. original
skips vs extra alternative coverage) and --rerun STAGE NAMES.txt JUNIT.xml in
chronological order (oldest first) to attach rerun outcomes for exact test
names already present in the base runs. A later completed attempt supersedes
the same exact name only; a skip never clears an earlier failure. A different
driver, binding mode or volume mode stays a separate result.
"""
import argparse
import collections
import csv
import json
import math
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

BASE_COLUMNS = ("run", "test", "status", "seconds", "category", "reason")
RESERVED_STAGES = frozenset((*BASE_COLUMNS, "final"))
FAIL_ATTR_STATUSES = frozenset(("failed", "failure", "panicked", "timedout", "interrupted", "aborted"))
FINAL_STATUSES = frozenset(("passed", "skipped", "failure", "error"))
_COMPONENT_CONSTRAINTS = re.compile(r"(?: \[[A-Za-z0-9_.-]+: \[[^\[\]]*\]\])+$")


def category(reason):
    for text, label in (
        ("skipping test until flakiness is resolved", "upstream-disabled"),
        ("until DialFromNode supports SCTP", "upstream-disabled"),
        ("expected SelfSubjectReview API group/version", "api-version-unavailable"),
        ("Requires at least 1 scsi fs localSSD", "requires-scsi-local-ssd"),
        ("/proc/net/nf_conntrack not available", "kernel-conntrack"),
        ("does not support ROX access mode", "no-rox"),
        ("does not define supported mount option", "no-mount-option"),
        ("does not support populating data from snapshot", "no-snapshot-restore"),
        ("does not support online volume expansion", "no-online-expansion"),
        ("does not support filesystem resizing", "no-fs-resize"),
        ("Skipping CSIInlineVolume test for expansion", "no-inline-expansion"),
        ("only works with CSI drivers", "requires-csi"),
        ('volume type "DynamicPV" is not ephemeral', "requires-ephemeral"),
        ('volume type "GenericEphemeralVolume" is ephemeral', "requires-persistent"),
        ("skipping multiple PV mount test for block mode", "filesystem-only"),
        ("Test is not valid for Block volume", "filesystem-only"),
        ("Test for Block volumes is not implemented", "upstream-disabled"),
        ("raw block volumes cannot be read-only", "filesystem-only"),
        ("Filesystem volume case should be covered by block", "block-pattern-only"),
        ("doesn't work with pre-provisioned", "requires-dynamic"),
        ("don't set fsGroup on block", "filesystem-only"),
        ("doesn't support RWX", "no-rwx"),
        ("only supports singleNodeVolume", "node-local"),
        ("doesn't support readOnly source", "no-readonly-source"),
        ("does not support cloning", "no-cloning"),
        ("Multiple generic ephemeral volumes with immediate binding", "requires-late-binding"),
    ):
        if text in reason:
            return label
    return "unclassified"


def _first_line(element):
    msg = (element.get("message") or "").strip()
    text = (element.text or "").strip()
    raw = msg if (msg and msg.lower() not in ("skipped", "failed", "error")) else (text or msg)
    return raw.splitlines()[0].strip() if raw else ""


def _parse_seconds(label, name, raw_time):
    if raw_time is None or not raw_time.strip():
        return None
    try:
        value = float(raw_time)
    except ValueError as exc:
        raise ValueError(f"{label} invalid duration {raw_time!r} for {name}") from exc
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{label} invalid duration {raw_time!r} for {name}")
    return value


def _validate_suite(label, root):
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = root.findall("testsuite")
    else:
        raise ValueError(f"{label} unexpected JUnit root <{root.tag}>")
    if not suites:
        raise ValueError(f"{label} JUnit contains no <testsuite>")
    for suite in suites:
        for prop in suite.findall("./properties/property"):
            pname = prop.get("name", "")
            pval = (prop.get("value") or "").strip()
            if pname == "DryRun" and pval.lower() == "true":
                raise ValueError(f"{label} JUnit came from a Ginkgo dry run")
            if pname == "SpecialSuiteFailureReason" and pval:
                raise ValueError(f"{label} suite failure: {pval}")
            if pname == "FlakeAttempts" and pval:
                try:
                    attempts = int(pval)
                except ValueError as exc:
                    raise ValueError(f"{label} invalid FlakeAttempts {pval!r}") from exc
                if attempts > 1:
                    raise ValueError(f"{label} JUnit allowed in-process flake retries (FlakeAttempts={attempts})")


def _is_failed_case(case):
    if case.find("error") is not None or case.find("failure") is not None:
        return True
    raw_status = (case.get("status") or "").strip().lower()
    return raw_status == "error" or raw_status in FAIL_ATTR_STATUSES


def _validate_names(label, names):
    if not names:
        raise ValueError(f"{label} empty selection")
    seen = set()
    dups = []
    for name in names:
        if not name or name != name.strip():
            raise ValueError(f"{label} invalid selection entry {name!r}")
        if name in seen:
            dups.append(name)
        seen.add(name)
    if dups:
        raise ValueError(f"{label} duplicate selection: {sorted(set(dups))}")
    return seen


def results(label, names, junit):
    if not label or label != label.strip():
        raise ValueError(f"invalid run label {label!r}")
    wanted = _validate_names(label, names)
    root = ET.parse(junit).getroot()
    _validate_suite(label, root)
    found = {}
    for case in root.iter("testcase"):
        raw_name = case.get("name", "")
        if not raw_name.startswith("[It] "):
            if _is_failed_case(case):
                raise ValueError(f"{label} suite lifecycle failure in {raw_name or '<unnamed>'}")
            continue
        spec_name = raw_name[len("[It] "):]
        name = spec_name if spec_name in wanted else _COMPONENT_CONSTRAINTS.sub("", spec_name)
        if name not in wanted:
            continue
        raw_status = (case.get("status") or "").strip().lower()
        raw_time = case.get("time")
        secs = _parse_seconds(label, name, raw_time)

        err = case.find("error")
        fail = case.find("failure")
        skip = case.find("skipped")
        if err is not None:
            status, reason = "error", _first_line(err)
        elif fail is not None:
            status, reason = "failure", _first_line(fail)
        elif raw_status == "error":
            status, reason = "error", raw_status
        elif raw_status in FAIL_ATTR_STATUSES:
            status, reason = "failure", raw_status
        elif skip is not None or raw_status in ("skipped", "pending"):
            if raw_status == "pending":
                continue
            reason = _first_line(skip) if skip is not None else ""
            if (secs is None or secs == 0.0) and reason in ("", "skipped"):
                continue  # Ginkgo out-of-focus / unexecuted skip
            status = "skipped"
        elif raw_status == "passed":
            if secs is not None and secs <= 0.0:
                raise ValueError(f"{label} non-positive duration for passed case {name}")
            status, reason = "passed", ""
        else:
            raise ValueError(f"{label} missing final status for {name}")

        if name in found:
            raise ValueError(f"{label} duplicate case {name}")
        found[name] = {
            "run": label,
            "test": name,
            "status": status,
            "seconds": raw_time if raw_time is not None else "",
            "category": category(reason) if status == "skipped" else "",
            "reason": reason,
        }
    if wanted != found.keys():
        raise ValueError(f"{label} missing {sorted(wanted - found.keys())}")
    return {name: found[name] for name in sorted(found)}


def final_status(row, stages=()):
    cur = row["status"]
    if cur not in FINAL_STATUSES:
        raise ValueError(f"invalid status {cur!r} for {row.get('test', '')}")
    for stage in stages:
        outcome = row.get(stage, "")
        if not outcome:
            continue
        if outcome not in FINAL_STATUSES:
            raise ValueError(f"invalid rerun status {outcome!r} in {stage} for {row.get('test', '')}")
        if outcome == "passed":
            cur = "passed"
        elif outcome in ("failure", "error"):
            cur = outcome
        elif outcome == "skipped":
            # A skip downgrades an earlier pass, but never clears an unresolved failure/error.
            if cur == "passed":
                cur = "skipped"
    return cur


def collect(runs, reruns=()):
    if not runs:
        raise ValueError("at least one --run is required")
    rows_by_test = {}
    run_order = []
    for label, names, junit in runs:
        if label not in run_order:
            run_order.append(label)
        batch = results(label, names, junit)
        overlap = rows_by_test.keys() & batch.keys()
        if overlap:
            raise ValueError(f"duplicate cases across runs: {sorted(overlap)}")
        rows_by_test.update(batch)

    stages = []
    seen_in_stage = {}
    for stage, names, junit in reruns:
        if not stage or stage != stage.strip() or any(ch.isspace() for ch in stage):
            raise ValueError(f"invalid rerun stage {stage!r}")
        if stage in RESERVED_STAGES:
            raise ValueError(f"rerun stage {stage!r} collides with reserved column")
        if stage in seen_in_stage:
            if stages[-1] != stage:
                raise ValueError(f"rerun stage {stage!r} reappears out of chronological order")
        else:
            stages.append(stage)
            seen_in_stage[stage] = set()
        batch = results(stage, names, junit)
        unknown = batch.keys() - rows_by_test.keys()
        if unknown:
            raise ValueError(f"rerun stage {stage!r} contains tests not in base runs: {sorted(unknown)}")
        dup = seen_in_stage[stage] & batch.keys()
        if dup:
            raise ValueError(f"duplicate cases in rerun stage {stage!r}: {sorted(dup)}")
        seen_in_stage[stage].update(batch.keys())
        for name, rerun_row in batch.items():
            rows_by_test[name][stage] = rerun_row["status"]

    ordered = []
    for label in run_order:
        group = [r for r in rows_by_test.values() if r["run"] == label]
        group.sort(key=lambda r: r["test"])
        for row in group:
            for stage in stages:
                row.setdefault(stage, "")
            ordered.append(row)
    return ordered, stages


def summarize(rows, stages=()):
    runs = {}
    unresolved_failures = 0
    for row in rows:
        label = row["run"]
        info = runs.setdefault(label, {
            "total": 0,
            "initial": collections.Counter(),
            "final": collections.Counter(),
            "reruns": collections.defaultdict(collections.Counter),
            "initial_skip_categories": collections.Counter(),
            "skip_categories": collections.Counter(),
            "transitions": collections.Counter(),
        })
        info["total"] += 1
        init_st = row["status"]
        fin_st = final_status(row, stages)
        info["initial"][init_st] += 1
        info["final"][fin_st] += 1
        if init_st == "skipped":
            info["initial_skip_categories"][row.get("category") or "unclassified"] += 1
        if fin_st == "skipped":
            info["skip_categories"][row.get("category") or "unclassified"] += 1
        if fin_st in ("failure", "error"):
            unresolved_failures += 1
        steps = [init_st]
        for stage in stages:
            outcome = row.get(stage, "")
            if outcome:
                info["reruns"][stage][outcome] += 1
                steps.append(f"{stage}:{outcome}")
        if len(steps) > 1:
            chain = " -> ".join(steps)
            if fin_st != steps[-1].split(":", 1)[1]:
                chain += f" (unresolved:{fin_st})"
            info["transitions"][chain] += 1

    formatted_runs = {}
    for label, info in runs.items():
        formatted_runs[label] = {
            "total": info["total"],
            "initial": dict(sorted(info["initial"].items())),
            "final": dict(sorted(info["final"].items())),
            "reruns": {s: dict(sorted(info["reruns"][s].items())) for s in stages if s in info["reruns"]},
            "initial_skip_categories": dict(sorted(info["initial_skip_categories"].items())),
            "skip_categories": dict(sorted(info["skip_categories"].items())),
            "transitions": dict(sorted(info["transitions"].items())),
        }
    return {
        "runs": formatted_runs,
        "stages": list(stages),
        "unresolved_failures": unresolved_failures,
    }


def _read_names(path):
    return pathlib.Path(path).read_text(encoding="utf-8").splitlines()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="append", nargs=3, required=True, metavar=("LABEL", "NAMES", "JUNIT"))
    parser.add_argument("--rerun", action="append", nargs=3, default=[], metavar=("STAGE", "NAMES", "JUNIT"))
    parser.add_argument("--out", help="Write CSV report to PATH instead of stdout")
    parser.add_argument("--summary", help="Write JSON summary to PATH instead of stderr")
    args = parser.parse_args(argv)
    try:
        runs = [(label, _read_names(names_path), junit) for label, names_path, junit in args.run]
        reruns = [(stage, _read_names(names_path), junit) for stage, names_path, junit in args.rerun]
        rows, stages = collect(runs, reruns)
        report = summarize(rows, stages)
    except (OSError, ET.ParseError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    fieldnames = [*BASE_COLUMNS, *stages]
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as out_fh:
            writer = csv.DictWriter(out_fh, fieldnames=fieldnames, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    summary_text = json.dumps(report, indent=2) + "\n"
    if args.summary:
        pathlib.Path(args.summary).write_text(summary_text, encoding="utf-8")
    else:
        sys.stderr.write(summary_text)
    return int(report["unresolved_failures"] > 0)


if __name__ == "__main__":
    sys.exit(main())
