#!/usr/bin/env python3
"""Mutation check for `test_metrics_server_apiservice.py`: every mutant in
`test_unit.MUTATIONS` disables exactly one guard (identity, ownership,
pre-flight refusal, a check judge, teardown verification, PEM validation, ...)
and must be KILLED, i.e. its probe -- an offline end-to-end gate run against
the in-memory fake API server -- must stop holding.

Run: ``python3 tools/metrics-server-apiservice/mutation_check.py`` (exit 0 =
all killed). Mutants are compiled in memory; no file is written.
"""

from __future__ import annotations

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import test_metrics_server_apiservice as harness  # noqa: E402
import test_unit  # noqa: E402


def main() -> int:
    src = test_unit.HARNESS_SRC
    survived = 0
    for mid, old, new, probe in test_unit.MUTATIONS:
        if src.count(old) != 1:
            print(f"INVALID   {mid}: snippet occurs {src.count(old)} times")
            survived += 1
            continue
        if not probe(harness):
            print(f"INVALID   {mid}: probe fails on the unmutated harness")
            survived += 1
            continue
        mutant = test_unit.load_variant(src.replace(old, new), mid)
        if probe(mutant):
            print(f"SURVIVED  {mid}")
            survived += 1
        else:
            print(f"KILLED    {mid}")
    total = len(test_unit.MUTATIONS)
    print(f"{total - survived}/{total} mutants killed")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
