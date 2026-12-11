#!/usr/bin/env python3
"""plan.py - list and shard the upstream kubectl command suite (kubernetes test/cmd).

Reads the pinned upstream test/cmd/legacy-script.sh, takes every `record_command <fn>` of
`runTests` in upstream order (the canary and the `run_${pkg}_tests` WHAT loop excluded), and maps
each to the WHAT token both drivers pass to `runTests` (which then runs `run_<token>_tests`). The
two upstream functions not named `run_*_tests` get a token whose `run_<token>_tests` is a shim in
shims.sh; the two inline kubectl commands runTests runs after the RESTMapper tests (outside
record_command) become the synthetic shim `run_inline_api_resources_get_all_tests`, inserted at
the same place. Every shim the plan relies on must exist in shims.sh (checked here).

Shards are contiguous runs of that order (upstream order kept inside a shard), each run on a fresh
API server by the drivers. Some functions do not switch to a namespace of their own
(create_and_use_new_namespace) and rely on the one the previous function left in the kubeconfig
context, as in a full upstream run; a shard therefore never starts with such a function (its
boundary moves forward to the next self-contained one).

Usage: plan.py --k8s <upstream tree> --shards N [--only REGEX] --out <dir> [--matrix-out FILE]
Writes <out>/plan.json and <out>/<shard>.what (space-separated WHAT tokens).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
SHIMS = HERE / "shims.sh"

RECORD_RE = re.compile(r"^\s*record_command\s+([A-Za-z_][A-Za-z0-9_]*)\s*$")
STD_RE = re.compile(r"^run_([A-Za-z0-9_]+)_tests$")
SHIM_DEF_RE = re.compile(r"^(run_[A-Za-z0-9_]+_tests)\(\)\s*\{\s*(.*)$")
# The two commands runTests runs inline after run_RESTMapper_evaluation_tests.
INLINE_ANCHOR = "run_RESTMapper_evaluation_tests"
INLINE_MARKERS = (
    'kubectl "${kube_flags[@]}" api-resources\n',
    'api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl "${kube_flags[@]}" get -o name',
)
INLINE_TOKEN = "inline_api_resources_get_all"


def functions(legacy_text: str) -> list[str]:
    """record_command targets of runTests, upstream order, without the canary."""
    body = legacy_text.split("\nrunTests() {", 1)
    if len(body) != 2:
        raise ValueError("runTests() not found in legacy-script.sh")
    out: list[str] = []
    for line in body[1].splitlines():
        m = RECORD_RE.match(line)
        if m and m.group(1) != "record_command_canary":
            out.append(m.group(1))
    if not out:
        raise ValueError("no record_command in runTests")
    return out


def shim_defs(shims_text: str) -> set[str]:
    return {m.group(1) for line in shims_text.splitlines() if (m := SHIM_DEF_RE.match(line))}


def token_for(fn: str) -> tuple[str, bool]:
    """(WHAT token, needs a shim) for an upstream function name."""
    m = STD_RE.match(fn)
    if m:
        return m.group(1), False
    if not fn.startswith("run_"):
        raise ValueError(f"unexpected record_command target {fn}")
    return fn[len("run_"):], True


def entries(legacy_text: str, shims_text: str) -> list[dict]:
    defs = shim_defs(shims_text)
    rows: list[dict] = []
    inline = all(m in legacy_text for m in INLINE_MARKERS)
    for fn in functions(legacy_text):
        tok, shim = token_for(fn)
        if shim and f"run_{tok}_tests" not in defs:
            raise ValueError(f"{fn} is not run_*_tests and shims.sh lacks run_{tok}_tests")
        rows.append({"name": fn, "what": tok, "shim": shim, "junit": f"run_{tok}_tests"})
        if fn == INLINE_ANCHOR and inline:
            if f"run_{INLINE_TOKEN}_tests" not in defs:
                raise ValueError(f"shims.sh lacks run_{INLINE_TOKEN}_tests")
            rows.append({"name": f"(inline) {INLINE_TOKEN}", "what": INLINE_TOKEN, "shim": True,
                         "junit": f"run_{INLINE_TOKEN}_tests"})
    if len({r["what"] for r in rows}) != len(rows):
        raise ValueError("duplicate WHAT tokens")
    return rows


FUNC_RE = re.compile(r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{?\s*$")


def function_bodies(cmd_dir: pathlib.Path) -> dict[str, str]:
    """name -> body of every top-level function in test/cmd/*.sh (up to the closing `}`)."""
    out: dict[str, str] = {}
    for f in sorted(cmd_dir.glob("*.sh")):
        name, buf = None, []
        for line in f.read_text().splitlines():
            if name is None:
                m = FUNC_RE.match(line)
                if m:
                    name, buf = m.group(1), []
            elif line.startswith("}"):
                out[name] = "\n".join(buf)
                name = None
            else:
                buf.append(line)
    return out


def mark_self_contained(rows: list[dict], bodies: dict[str, str]) -> None:
    """row["fresh_ns"]: the function switches to a namespace of its own before anything else."""
    for r in rows:
        fn = r["name"] if not r["name"].startswith("(inline)") else ""
        r["fresh_ns"] = "create_and_use_new_namespace" in bodies.get(fn, "")


def shard(rows: list[dict], n: int) -> dict[str, list[dict]]:
    """n contiguous, near-equal shards s1..sn (empty shards dropped); a shard after the first starts
    at a row with fresh_ns (rows without the key count as self-contained)."""
    if n < 1:
        raise ValueError("shards must be >= 1")
    q, r = divmod(len(rows), n)
    starts, i = [], 0
    for k in range(n):
        starts.append(i)
        i += q + (1 if k < r else 0)
    fixed = [0]
    for b in starts[1:]:
        b = max(b, fixed[-1] + 1)
        while b < len(rows) and not rows[b].get("fresh_ns", True):
            b += 1
        if b < len(rows):
            fixed.append(b)
    fixed.append(len(rows))
    return {f"s{k + 1}": rows[a:z] for k, (a, z) in enumerate(zip(fixed, fixed[1:])) if z > a}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--k8s", required=True, type=pathlib.Path)
    ap.add_argument("--shards", type=int, default=3)
    ap.add_argument("--only", default="", help="regex on the upstream function name")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--matrix-out", type=pathlib.Path)
    a = ap.parse_args(argv)
    if not 1 <= a.shards <= 10:
        print("--shards must be 1..10", file=sys.stderr)
        return 2
    legacy = (a.k8s / "test/cmd/legacy-script.sh").read_text()
    rows = entries(legacy, SHIMS.read_text())
    mark_self_contained(rows, function_bodies(a.k8s / "test/cmd"))
    total = len(rows)
    if a.only:
        rx = re.compile(a.only)
        rows = [r for r in rows if rx.search(r["name"])]
        if not rows:
            print(f"--only {a.only!r} selects nothing", file=sys.stderr)
            return 2
    shards = shard(rows, min(a.shards, len(rows)))
    a.out.mkdir(parents=True, exist_ok=True)
    for s, rs in shards.items():
        for r in rs:
            r["shard"] = s
        (a.out / f"{s}.what").write_text(" ".join(r["what"] for r in rs) + "\n")
    plan = {"total_functions": total, "selected": len(rows), "only": a.only,
            "shards": {s: [r["what"] for r in rs] for s, rs in shards.items()}, "functions": rows}
    (a.out / "plan.json").write_text(json.dumps(plan, indent=1) + "\n")
    if a.matrix_out:
        a.matrix_out.write_text(json.dumps(list(shards)))
    print(f"{len(rows)} of {total} functions in {len(shards)} shard(s): "
          + ", ".join(f"{s}={len(rs)}" for s, rs in shards.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
