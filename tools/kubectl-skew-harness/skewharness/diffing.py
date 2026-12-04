"""Structural and textual diffs between normalised transcripts.

A later ``test-kubectl-*`` gate is ``run.py diff <control-transcripts> <rustkube-transcripts>``:
empty output and exit 0 mean the group is wire-compatible after normalisation.

The diff fails closed: a missing or empty expected directory, an unknown group
or client filter (a client must be in the pinned matrix, ``versions.json``), or
an empty comparison set is an error (``DiffError``), never "0 differences".

``run.py diff`` exit codes:

* ``0``: every compared transcript is identical after normalisation;
* ``1``: at least one difference: a step/check/rc/payload difference (a
  trailing newline included), a transcript missing from actual, or an
  unexpected transcript with no expected counterpart;
* ``2``: the comparison itself is invalid: bad CLI arguments, a missing or
  empty expected (baseline) or actual directory, an unknown group or client
  filter, or filters that leave nothing to compare. Transcripts are compared over the *union* of both sides, so a
missing golden and an unexpected extra transcript are both differences.

Per step, ``status`` (pass/fail/skip), the checks (description + outcome), the
recorded ``cmd``, the exit code and any transport evidence are always compared;
``compare`` only selects which payloads (stdout / stderr) are compared as well.
"""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MISSING = object()
CLIENT_ID = re.compile(r"^(?:kubectl-\d+\.\d+|helm-\d+)$")


class DiffError(ValueError):
    """The comparison itself is invalid (nothing to compare, bad filter...)."""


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
    # split("\n") (not splitlines) so a trailing newline, "\r" or other line
    # separators are differences too.
    out = list(difflib.unified_diff(expected.split("\n"), actual.split("\n"), f"expected/{label}", f"actual/{label}", lineterm="", n=2))
    if not out:  # pragma: no cover - defensive: strings differ but no line does
        out = [f"{label}: expected {_show(expected)} got {_show(actual)}"]
    return out


def _value_diff(exp: Any, act: Any, label: str) -> list[str]:
    if isinstance(exp, str) and isinstance(act, str):
        return text_diff(exp, act, label)
    return [f"{label}{d}" if d.startswith("/") else f"{label} {d}" for d in json_diff(exp, act)]


def _checks(step: dict) -> list[tuple[str, bool]]:
    return [(str(c.get("check")), bool(c.get("ok"))) for c in step.get("checks") or []]


def diff_step(exp: dict, act: dict) -> list[str]:
    out: list[str] = []
    for key in ("status", "kind", "compare"):
        if exp.get(key) != act.get(key):
            out.append(f"{key}: expected {_show(exp.get(key, MISSING))} got {_show(act.get(key, MISSING))}")
    if exp.get("cmd") != act.get("cmd"):
        out += [f"cmd{d}" if d.startswith("/") else f"cmd {d}" for d in json_diff(exp.get("cmd"), act.get("cmd"))]
    if exp.get("status") == "skip" or act.get("status") == "skip":
        return out  # nothing ran on at least one side; the status line says so
    if exp.get("rc", MISSING) != act.get("rc", MISSING):
        out.append(f"rc: expected {_show(exp.get('rc', MISSING))} got {_show(act.get('rc', MISSING))}")
    ec, ac = _checks(exp), _checks(act)
    if ec != ac:
        for i in range(max(len(ec), len(ac))):
            e = ec[i] if i < len(ec) else None
            a = ac[i] if i < len(ac) else None
            if e != a:
                show = lambda c: "<missing>" if c is None else f"{'ok' if c[1] else 'FAILED'}: {c[0]}"
                out.append(f"checks/{i}: expected [{show(e)}] got [{show(a)}]")
    if "transport" in exp or "transport" in act:
        out += [f"transport{d}" if d.startswith("/") else f"transport {d}" for d in json_diff(exp.get("transport"), act.get("transport"))]
    compare = exp.get("compare", "full")
    if compare in ("full", "stdout"):
        out += _value_diff(exp.get("stdout"), act.get("stdout"), "stdout")
    if compare == "full":
        out += _value_diff(exp.get("stderr"), act.get("stderr"), "stderr")
    return out


TRANSCRIPT_KEYS = ("group", "client", "profile", "status", "counts", "error", "cleanup_errors")


def diff_transcripts(exp: dict, act: dict) -> list[str]:
    out = []
    for key in TRANSCRIPT_KEYS:
        if key in exp or key in act:
            if exp.get(key, MISSING) != act.get(key, MISSING):
                out.append(f"transcript {key}: expected {_show(exp.get(key, MISSING))} got {_show(act.get(key, MISSING))}")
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


def _transcripts(root: Path) -> dict[tuple[str, str], Path]:
    return {(f.parent.name, f.stem): f for f in sorted(root.glob("*/*.json"))}


def _load(path: Path) -> tuple[dict | None, str | None]:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        return None, f"unreadable transcript {path.name}: {type(e).__name__}: {e}"
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        return None, f"{path.name} is not a transcript (no steps list)"
    return data, None


def known_client_ids(versions: dict) -> list[str]:
    """The pinned client matrix (``versions.json``) as transcript client ids."""
    return [f"kubectl-{s}" for s in versions.get("kubectl", {})] + [f"helm-{s}" for s in versions.get("helm", {})]


def diff_dirs(expected: Path, actual: Path, groups: Iterable[str] | None = None, clients: Iterable[str] | None = None,
              known_groups: Iterable[str] | None = None, known_clients: Iterable[str] | None = None) -> dict[str, list[str]]:
    """Compare every ``<group>/<client>.json`` transcript present on *either* side.

    Raises ``DiffError`` for a missing/empty expected or actual directory, an
    unknown group, a malformed client filter or (with ``known_clients``) one
    outside the pinned client matrix, or when the filters leave nothing to
    compare."""
    expected, actual = Path(expected), Path(actual)
    groups = sorted(set(groups)) if groups else None
    clients = sorted(set(clients)) if clients else None
    if groups and known_groups is not None:
        unknown = [g for g in groups if g not in set(known_groups)]
        if unknown:
            raise DiffError(f"unknown group(s) {unknown}")
    if clients:
        bad = [c for c in clients if not CLIENT_ID.match(c)]
        if bad:
            raise DiffError(f"unknown client(s) {bad} (expected kubectl-<major>.<minor> or helm-<major>)")
        if known_clients is not None:
            pinned = list(known_clients)
            unpinned = [c for c in clients if c not in pinned]
            if unpinned:
                raise DiffError(f"unknown client(s) {unpinned}; pinned: {', '.join(pinned)}")
    for label, d in (("expected", expected), ("actual", actual)):
        if not d.is_dir():
            raise DiffError(f"{label} directory {d} does not exist")
    exp_files, act_files = _transcripts(expected), _transcripts(actual)
    if not exp_files:
        raise DiffError(f"expected directory {expected} contains no <group>/<client>.json transcripts")

    def keep(key: tuple[str, str]) -> bool:
        return (not groups or key[0] in groups) and (not clients or key[1] in clients)

    keys = sorted(k for k in set(exp_files) | set(act_files) if keep(k))
    if not keys:
        raise DiffError(f"nothing to compare (groups={groups or 'all'}, clients={clients or 'all'})")
    if groups:
        for g in groups:
            if not any(k[0] == g for k in keys):
                raise DiffError(f"group {g!r} has no transcript on either side")
    if clients:
        for c in clients:
            if not any(k[1] == c for k in keys):
                raise DiffError(f"client {c!r} has no transcript on either side")
    result: dict[str, list[str]] = {}
    for key in keys:
        name = f"{key[0]}/{key[1]}"
        if key not in act_files:
            result[name] = ["transcript missing from actual"]
            continue
        if key not in exp_files:
            result[name] = ["unexpected transcript (no expected/golden counterpart)"]
            continue
        e, err_e = _load(exp_files[key])
        a, err_a = _load(act_files[key])
        if err_e or err_a:
            result[name] = [f"expected: {err_e}" if err_e else f"actual: {err_a}"]
            continue
        result[name] = diff_transcripts(e, a)
    return result
