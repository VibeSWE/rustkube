#!/usr/bin/env python3
"""compare.py - per-function diff of the upstream kubectl command suite, RustKube vs upstream.

Inputs are the shard output dirs of rk-test-cmd.sh (--rk) and upstream-test-cmd.sh (--up): each
holds junit/junit_test-cmd.xml (one testcase per record_command function) and test-cmd.log. Every
planned function gets a status per side: pass, fail or missing (its shard never reached it).

  gap         upstream pass, RustKube fail or missing   <- the RustKube work list
  venue-admission  upstream pass, RustKube fail, AND fails on upstream run with RustKube's
              admission plugins (--up-adm, deviations.json D-ADMISSION-VARIANT): not RustKube
  both-fail   fails on both: the venue, not RustKube
  rk-only     RustKube pass, upstream fail
  unknown     no upstream result (upstream side not run)

For every RustKube failure the evidence is carved from test-cmd.log (the function's own section
between `+++ Running case: test-cmd.<fn>` and `+++ exit code:`): the first FAIL! assertion block
(Expected/Got) or the errexit `Error in ...` line, and the kubectl/server error lines before it.
Hints, never verdicts: `cosmetic?` when Expected and Got hold the same words in another order or
spacing (column / ordering text), `server-error` when the API server answered an error, and the
ids of deviations.json entries whose evidence_re matches (likely venue).

Usage: compare.py --plan plan.json --rk <dir> --up <dir> [--up-adm <dir>] [--deviations deviations.json]
                  [--note TEXT] --out <dir>
Writes <out>/summary.txt, <out>/report.json, <out>/gaps.txt. Exit 0 (gaps are data, not errors).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASE_RE = re.compile(r'<testcase\b[^>]*\bname="([^"]+)"[^>]*>(.*?)</testcase>', re.S)
CASE_START = "+++ Running case: test-cmd."
EVIDENCE_LINES = 14
# Lines before the failure point that deviation hints look at (a whole section also holds the
# output of earlier, passing assertions: object dumps would match every venue pattern).
HINT_WINDOW = 40
# Colour / charset escapes upstream's hack/lib/logging.sh writes when TERM is set.
ANSI_RE = re.compile(r"\x1b(?:\[[0-9;]*[A-Za-z]|\([A-Z0-9])")
SERVER_ERR_RE = re.compile(r"Error from server|the server (?:could not|rejected|has asked|doesn't have)|"
                           r"\b(?:InternalError|internal error)\b|\b50[0-4]\b")
ERR_LINE_RE = re.compile(r"(?i)^(?:error|Error from server|!!! |FAIL!|.*: FAIL!|.*\bexited with status\b)")


def junit_cases(path: pathlib.Path) -> dict[str, bool]:
    """name -> passed, from one sh2ju junit file (regex: CDATA may hold anything)."""
    if not path.is_file():
        return {}
    out: dict[str, bool] = {}
    for name, body in CASE_RE.findall(path.read_text(errors="replace")):
        out[name] = "<failure" not in body
    return out


def log_sections(text: str) -> dict[str, list[str]]:
    """name -> the function's own lines of test-cmd.log."""
    out: dict[str, list[str]] = {}
    cur: list[str] | None = None
    for line in ANSI_RE.sub("", text).splitlines():
        if line.startswith(CASE_START):
            name = line[len(CASE_START):].strip()
            cur = out.setdefault(name, [])
            continue
        if cur is not None:
            if line.startswith("+++ exit code:"):
                cur.append(line)
                cur = None
            else:
                cur.append(line)
    return out


def failure_index(lines: list[str]) -> tuple[int | None, int]:
    """(index of the first FAIL! line, else of the errexit `Error in` line; lines shown after it)."""
    idx = next((i for i, l in enumerate(lines) if "FAIL!" in l), None)
    if idx is not None:
        return idx, 4
    idx = next((i for i, l in enumerate(lines) if "Error in " in l or "exited with status" in l), None)
    return idx, 1


def evidence(lines: list[str]) -> list[str]:
    """First FAIL! block, else the errexit `Error in` line, with the error lines just before it."""
    idx, after = failure_index(lines)
    if idx is not None:
        return _with_context(lines, idx, after=after)
    tail = [l for l in lines if l.strip()]
    return tail[-EVIDENCE_LINES:]


def hint_text(lines: list[str]) -> str:
    """The part of a section deviation hints match: the lines up to and around the failure."""
    idx, after = failure_index(lines)
    if idx is None:
        return "\n".join(lines[-HINT_WINDOW:])
    return "\n".join(lines[max(0, idx - HINT_WINDOW):idx + 1 + after])


def _with_context(lines: list[str], idx: int, after: int) -> list[str]:
    before = [l for l in lines[max(0, idx - 40):idx] if ERR_LINE_RE.match(l.strip()) or "Error from server" in l]
    block = before[-6:] + lines[idx:idx + 1 + after]
    return [l[:400] for l in block][:EVIDENCE_LINES]


def _words(s: str) -> list[str]:
    return sorted(re.findall(r"[^\s:,]+", s))


def cosmetic_hint(ev: list[str]) -> bool:
    """Expected and Got hold the same words, only reordered or re-spaced."""
    exp = next((l.split("Expected:", 1)[1] for l in ev if "Expected:" in l), None)
    got = next((l.split("Got:", 1)[1] for l in ev if "Got:" in l), None)
    if exp is None or got is None or exp.strip() == got.strip():
        return False
    return _words(exp) == _words(got) and bool(_words(exp))


def load_side(root: pathlib.Path) -> tuple[dict[str, bool], dict[str, list[str]]]:
    results: dict[str, bool] = {}
    sections: dict[str, list[str]] = {}
    if not root.is_dir():
        return results, sections
    for junit in sorted(root.rglob("junit_test-cmd.xml")):
        results.update(junit_cases(junit))
        log = junit.parent.parent / "test-cmd.log"
        if log.is_file():
            sections.update(log_sections(log.read_text(errors="replace")))
    return results, sections


def classify(rk: str, up: str | None, _up_adm: str | None = None) -> str:
    if up is None:
        return "unknown" if rk != "pass" else "pass"
    if rk == "pass" and up == "pass":
        return "pass"
    if up == "pass":
        # rk-driver.sh now runs the upstream baseline admission flags, so every
        # upstream-pass / RustKube-fail result is a genuine gap (up_adm stays
        # recorded on the row as diagnostic context only).
        return "gap"
    if rk == "pass":
        return "rk-only"
    return "both-fail"


def compare(plan: dict, rk_dir: pathlib.Path, up_dir: pathlib.Path | None, deviations: list[dict],
            up_adm_dir: pathlib.Path | None = None) -> list[dict]:
    rk_res, rk_log = load_side(rk_dir)
    up_res, up_log = load_side(up_dir) if up_dir else ({}, {})
    adm_res, adm_log = load_side(up_adm_dir) if up_adm_dir else ({}, {})
    have_up = bool(up_res)
    devs = [(d["id"], re.compile(d["evidence_re"])) for d in deviations if d.get("evidence_re")]
    rows = []
    for f in plan["functions"]:
        name = f["junit"]
        rk = "pass" if rk_res.get(name) else ("fail" if name in rk_res else "missing")
        up = None
        if have_up:
            up = "pass" if up_res.get(name) else ("fail" if name in up_res else "missing")
        adm = None
        if adm_res:
            adm = "pass" if adm_res.get(name) else ("fail" if name in adm_res else "missing")
        row = {"function": f["name"], "junit": name, "shard": f.get("shard", ""), "rk": rk, "up": up,
               "up_adm": adm, "class": classify(rk, up, adm), "hints": [], "evidence": []}
        if rk != "pass":
            sec = rk_log.get(name, [])
            ev = evidence(sec)
            row["evidence"] = ev
            text = hint_text(sec)
            if cosmetic_hint(ev):
                row["hints"].append("cosmetic?")
            if SERVER_ERR_RE.search("\n".join(ev)):
                row["hints"].append("server-error")
            row["hints"] += [i for i, rx in devs if rx.search(text)]
        if up not in (None, "pass"):
            row["up_evidence"] = evidence(up_log.get(name, []))
        if adm == "fail":
            row["up_adm_evidence"] = evidence(adm_log.get(name, []))
        rows.append(row)
    return rows


def render(rows: list[dict], note: str) -> tuple[str, str]:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["class"]] = counts.get(r["class"], 0) + 1
    rk_pass = sum(r["rk"] == "pass" for r in rows)
    up_pass = sum(r["up"] == "pass" for r in rows)
    lines = [f"kubectl test-cmd v1.38.0: RustKube vs upstream ({note})", "",
             f"functions: {len(rows)}   RustKube pass: {rk_pass}   upstream pass: {up_pass}",
             "classes: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())), ""]
    gaps = [r for r in rows if r["class"] in ("gap", "unknown")]
    lines.append(f"gaps (upstream pass, RustKube fail/missing): {sum(r['class'] == 'gap' for r in rows)}")
    for r in gaps:
        lines.append(f"  {r['function']} [{r['shard']}] rk={r['rk']} {' '.join(r['hints'])}".rstrip())
    other = [r for r in rows if r["class"] in ("both-fail", "rk-only", "venue-admission")]
    if other:
        lines += ["", "venue (both-fail, venue-admission) / rk-only:"]
        lines += [f"  {r['function']}: {r['class']} (rk={r['rk']} up={r['up']})" for r in other]
    detail = []
    for r in gaps + [r for r in rows if r["class"] == "venue-admission"]:
        detail.append(f"=== {r['function']} ({r['junit']}, shard {r['shard']}, rk={r['rk']}) "
                      f"{' '.join(r['hints'])}".rstrip())
        detail += ["  " + l for l in r["evidence"]] or ["  (no log section: the shard never reached it)"]
        if r.get("up_adm_evidence"):
            detail += ["  -- upstream with RustKube's admission plugins:"] + ["  " + l for l in r["up_adm_evidence"]]
        detail.append("")
    return "\n".join(lines) + "\n", "\n".join(detail) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", required=True, type=pathlib.Path)
    ap.add_argument("--rk", required=True, type=pathlib.Path)
    ap.add_argument("--up", type=pathlib.Path)
    ap.add_argument("--up-adm", type=pathlib.Path)
    ap.add_argument("--deviations", type=pathlib.Path, default=HERE / "deviations.json")
    ap.add_argument("--note", default="")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    a = ap.parse_args(argv)
    plan = json.loads(a.plan.read_text())
    devs = json.loads(a.deviations.read_text())["deviations"]
    rows = compare(plan, a.rk, a.up, devs, a.up_adm)
    summary, detail = render(rows, a.note)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "summary.txt").write_text(summary)
    (a.out / "gaps.txt").write_text(detail)
    (a.out / "report.json").write_text(json.dumps({"note": a.note, "functions": rows}, indent=1) + "\n")
    sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
