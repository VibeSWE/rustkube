"""Structural and textual diffs between normalised transcripts.

A later ``test-kubectl-*`` gate is ``run.py diff <control-transcripts> <rustkube-transcripts>``:
empty output and exit 0 mean the group is wire-compatible after normalisation.
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Any

MISSING = object()


def _esc(k: str) -> str:
    return str(k).replace("~", "~0").replace("/", "~1")


def _show(v: Any) -> str:
    if v is MISSING:
        return "<missing>"
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= 120 else s[:117] + "..."


def json_diff(expected: Any, actual: Any, path: str = "") -> list[str]:
    """JSON-pointer style differences: ``/a/b: expected X got Y``."""
    if type(expected) is not type(actual) or not isinstance(expected, (dict, list)):
        if expected != actual or type(expected) is not type(actual):
            return [f"{path or '/'}: expected {_show(expected)} got {_show(actual)}"]
        return []
    out: list[str] = []
    if isinstance(expected, dict):
        for k in sorted(set(expected) | set(actual), key=str):
            e, a = expected.get(k, MISSING), actual.get(k, MISSING)
            if e is MISSING or a is MISSING:
                out.append(f"{path}/{_esc(k)}: expected {_show(e)} got {_show(a)}")
            else:
                out += json_diff(e, a, f"{path}/{_esc(k)}")
        return out
    for i in range(max(len(expected), len(actual))):
        e = expected[i] if i < len(expected) else MISSING
        a = actual[i] if i < len(actual) else MISSING
        if e is MISSING or a is MISSING:
            out.append(f"{path}/{i}: expected {_show(e)} got {_show(a)}")
        else:
            out += json_diff(e, a, f"{path}/{i}")
    return out


def text_diff(expected: str, actual: str, label: str) -> list[str]:
    if expected == actual:
        return []
    return list(difflib.unified_diff(expected.splitlines(), actual.splitlines(), f"expected/{label}", f"actual/{label}", lineterm="", n=2))


def _value_diff(exp: Any, act: Any, label: str) -> list[str]:
    if isinstance(exp, str) and isinstance(act, str):
        return text_diff(exp, act, label)
    return [f"{label}{d}" if d.startswith("/") else f"{label} {d}" for d in json_diff(exp, act)]


def diff_step(exp: dict, act: dict) -> list[str]:
    compare = exp.get("compare", "full")
    if compare == "none" or exp.get("status") == "skip" or act.get("status") == "skip":
        if exp.get("status") != act.get("status") and "skip" in (exp.get("status"), act.get("status")):
            return [f"status: expected {exp.get('status')} got {act.get('status')}"]
        return []
    out = []
    if exp.get("rc") != act.get("rc"):
        out.append(f"rc: expected {exp.get('rc')} got {act.get('rc')}")
    if compare in ("full", "stdout"):
        out += _value_diff(exp.get("stdout"), act.get("stdout"), "stdout")
    if compare == "full":
        out += _value_diff(exp.get("stderr"), act.get("stderr"), "stderr")
    return out


def diff_transcripts(exp: dict, act: dict) -> list[str]:
    out = []
    es = {s["id"]: s for s in exp.get("steps", [])}
    as_ = {s["id"]: s for s in act.get("steps", [])}
    for sid in [s["id"] for s in exp.get("steps", [])] + [s for s in as_ if s not in es]:
        if sid not in as_:
            out.append(f"[{sid}] missing from actual")
            continue
        if sid not in es:
            out.append(f"[{sid}] unexpected step")
            continue
        out += [f"[{sid}] {line}" for line in diff_step(es[sid], as_[sid])]
    return out


def diff_dirs(expected: Path, actual: Path, groups: list[str] | None = None) -> dict[str, list[str]]:
    """Compare every ``<group>/<client>.json`` transcript under two run dirs."""
    result: dict[str, list[str]] = {}
    for ef in sorted(expected.glob("*/*.json")):
        group = ef.parent.name
        if groups and group not in groups:
            continue
        key = f"{group}/{ef.stem}"
        af = actual / group / ef.name
        if not af.exists():
            result[key] = ["transcript missing from actual"]
            continue
        result[key] = diff_transcripts(json.loads(ef.read_text()), json.loads(af.read_text()))
    return result
