"""Report prior retries honestly. Require three consecutive independent clean runs.

Pass chronological run directories with conformance.csv and kubectl.csv
(name, initial, rerun), plus build.json recording run_id, sha256, mode,
uninterrupted and attempt. Supply all attempts, including failed ones.
Alternatively set build.json "junit" to a map of suite names to lists of XML paths.
Use --reference for the pinned v1.38 test inventory and extended.csv.
"""
import argparse
import collections
import csv
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

SUITES = {"conformance": ("spec", 467), "kubectl": ("function", 93)}


def read(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def inventory(root):
    result = {}
    for name, (key, size) in SUITES.items():
        rows = read(root / (name + ".csv"))
        names = {r[key] for r in rows}
        if len(names) != size or len(rows) != size or not all(names):
            raise ValueError(f"{name}: incomplete or duplicate inventory")
        result[name] = names
    return result


def junit_rows(paths, key, expected):
    rows = []
    for path in paths:
        for case in ET.parse(path).iter("testcase"):
            name = case.attrib["name"].removeprefix("[It] ")
            failed = any(case.find(tag) is not None for tag in ("failure", "error"))
            skipped = case.find("skipped") is not None
            if name not in expected and not failed:
                # Ginkgo emits out-of-focus cases and suite hooks in every shard.
                if skipped or (key == "spec" and not case.attrib["name"].startswith("[It] ")):
                    continue
            rows.append({key: name, "initial": "failed" if failed else "skipped" if skipped else "passed",
                         "rerun": "yes" if any(child.tag.startswith(("flaky", "rerun"))
                                               for child in case) else ""})
    return rows


def streak(roots, reference):
    seen, modes, sources = set(), set(), set()
    previous = None
    clean = 0
    for root in roots:
        meta = json.loads((root / "build.json").read_text())
        digest, uid, attempt = meta["sha256"], meta["run_id"], meta["attempt"]
        if type(attempt) is not int or attempt < 1:
            raise ValueError("expected a positive attempt number")
        if not re.fullmatch("[0-9a-f]{64}", digest) or not uid or uid in seen:
            raise ValueError("bad binary hash or repeated run")
        seen.add(uid)
        passed = meta["uninterrupted"] is True and meta["mode"] in ("serial", "parallel")
        for name, (key, size) in SUITES.items():
            if "junit" in meta:
                paths = [root / path for path in meta["junit"][name]]
                rows = junit_rows(paths, key, reference[name])
            else:
                paths = [root / (name + ".csv")]
                rows = read(paths[0])
            for path in paths:
                stat = path.stat()
                identity = (stat.st_dev, stat.st_ino)
                if identity in sources:
                    raise ValueError("reused result file")
                sources.add(identity)
            passed &= (len(rows) == size and {r[key] for r in rows} == reference[name]
                       and all(r["initial"] == "passed" and r["rerun"] == "" for r in rows))
        if not passed or previous != (digest, attempt - 1):
            clean, modes = 0, set()
        if passed:
            clean += 1
            modes.add(meta["mode"])
        previous = (digest, attempt)
    return {"clean_streak": clean, "modes": sorted(modes), "qualified": clean >= 3 and len(modes) == 2}


def scenario(name):
    # Preserve the driver identity. Alternative volume patterns are only
    # supporting evidence and never change the original result.
    return re.sub(r"\[Testpattern: [^]]+\]", "[Testpattern]", name)


def classify(row):
    category = row["category"]
    if category == "upstream-disabled":
        return "upstream exclusion"
    if category.startswith("requires-") or category in {"block-pattern-only", "filesystem-only"}:
        return "fixture or test pattern"
    if category.startswith("no-") or category == "node-local":
        return "driver capability"
    if category in {"api-version-unavailable", "kernel-conntrack"}:
        return "API or environment"
    return "needs triage"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--backlog", required=True, type=Path)
    parser.add_argument("runs", nargs="*", type=Path)
    args = parser.parse_args()
    report = streak(args.runs, inventory(args.reference))
    rows = read(args.reference / "extended.csv")
    alternatives = collections.defaultdict(set)
    for row in rows:
        if row["run"] == "extra" and (row["patched"] or row["serial"] or row["status"]) == "passed":
            alternatives[scenario(row["test"])].add(row["test"])
    covered = 0
    with args.backlog.open("x", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerow(["bucket", "category", "test", "reason", "other_passing_patterns"])
        counts = collections.Counter()
        for row in rows:
            status = row["patched"] or row["serial"] or row["status"]
            if row["run"] == "original" and status != "passed":
                bucket = classify(row) if status == "skipped" else "failed"
                others = sorted(alternatives[scenario(row["test"])] - {row["test"]})
                covered += bool(others)
                out.writerow([bucket, row["category"], row["test"], row["reason"], " | ".join(others)])
                counts[bucket] += 1
    print(json.dumps({**report, "backlog": counts, "with_alternative_pattern": covered}, indent=2))
    return bool(args.runs and not report["qualified"])


if __name__ == "__main__":
    raise SystemExit(main())
