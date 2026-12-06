#!/usr/bin/env python3
"""Mutation checks for tools/crash-powerloss: every mutant harness must be killed by test_unit.py.

Each mutant disables one qualification check (or its defense-in-depth twin) in a
copy of test_crash_powerloss.py; the targeted unit tests then run against the
mutant via `CRASH_POWERLOSS_HARNESS`. A surviving mutant means a check without
teeth, and this script exits 1. The unmutated harness must pass the same tests.

  python3 tools/crash-powerloss/mutation_check.py [-k NAME]
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
HARNESS = HERE / "test_crash_powerloss.py"
T = "test_unit."

# (name, [(old, new), ...], [test ids])
MUTANTS: list[tuple[str, list[tuple[str, str]], list[str]]] = [
    ("lost-write-ignored",
     [('            return VERDICT_LOST, {"acked_rv"', '            return VERDICT_OK, {"acked_rv"')],
     [T + "TestVerdicts"]),
    ("rv-regression-ignored",
     [("    if rv < acked.rv:\n        return VERDICT_RV_REGRESSION", "    if False:\n        return VERDICT_RV_REGRESSION")],
     [T + "TestVerdicts"]),
    ("content-mismatch-ignored",
     [("    if digest == acked.digest:\n        return VERDICT_OK", "    if True:\n        return VERDICT_OK")],
     [T + "TestVerdicts"]),
    ("uid-mismatch-ignored",
     [("    if uid != acked.uid:\n", "    if False:\n")],
     [T + "TestVerdicts"]),
    ("identity-unchecked",
     [("        if version.get(field) != want:\n", "        if False:\n")],
     [T + "TestSafety.test_identity", T + "TestEndToEndFake.test_non_rustkube_server_refused"]),
    ("fdatasync-dropped",
     [('        "--wal-fdatasync",\n        "--fake-runtime",', '        "--fake-runtime",'),
      (' or "--wal-fdatasync" not in argv:', ":")],
     [T + "TestSafety.test_server_argv_durable_wal_only"]),
    ("volatile-flag-accepted",
     [("    if a.allow_volatile_wal or a.ephemeral:\n", "    if False:\n")],
     [T + "TestSafety.test_cli_refuses_volatile_and_bad_input_before_starting_anything", T + "TestRunSh"]),
    ("volatile-passthrough-accepted",
     [('        if arg.split("=", 1)[0] in FORBIDDEN_SERVER_FLAGS:\n            raise', '        if False:\n            raise'),
      ("    if any(a.split(\"=\", 1)[0] in FORBIDDEN_SERVER_FLAGS for a in argv) or", "    if False or")],
     [T + "TestSafety.test_server_argv_durable_wal_only"]),
    ("tmpfs-work-dir-accepted",
     [("    if fstype in VOLATILE_FSTYPES:\n", "    if False:\n")],
     [T + "TestSafety.test_refuse_volatile", T + "TestSafety.test_cli_refuses_volatile_and_bad_input_before_starting_anything"]),
    ("crc-polynomial-wrong",
     [("CRC32C_POLY = 0x82F63B78", "CRC32C_POLY = 0xEDB88320")],
     [T + "TestCodec"]),
    ("torn-tail-fully-written",
     [("    torn = frame[:TORN_WRITE_BYTES]", "    torn = frame")],
     [T + "TestWalInjection.test_torn_tail_is_partial_valid_header_frame_and_detected"]),
    ("midfile-flip-outside-crc",
     [("        offset = frame.offset + FRAME_HEADER_LEN + frame.payload_len // 2", "        offset = frame.offset + frame.frame_len - 1")],
     [T + "TestWalInjection.test_midfile_older_segment_breaks_chain"]),
    ("wal-lock-probe-blind",
     [("        except BlockingIOError:\n            return False", "        except BlockingIOError:\n            return True")],
     [T + "TestSafety.test_wal_lock_probe", T + "TestEndToEndFake.test_orphaned_wal_lock_detected_and_cleaned"]),
    ("orphan-scan-blind",
     [("        if any((ln + \"/\").startswith(prefix) for ln in links):", "        if False:")],
     [T + "TestEndToEndFake.test_orphaned_wal_lock_detected_and_cleaned"]),
    ("list-rv-regression-ignored",
     [("    if lrv < rv_floor:\n", "    if False:\n")],
     [T + "TestEndToEndFake.test_rv_regression_fails"]),
    ("silent-loss-passes",
     [('        return "silent-loss", False', '        return "silent-loss", True')],
     [T + "TestVerdicts.test_midfile_verdicts", T + "TestEndToEndFake.test_midfile_silent_truncation_fails"]),
    ("ledger-not-fsynced",
     [("        os.write(self._fd, line)\n        os.fsync(self._fd)", "        os.write(self._fd, line)")],
     [T + "TestLedger"]),
    ("sigterm-status-ignored",
     [("    if rc != 0:\n        failures.append(f\"SIGTERM shutdown", "    if False:\n        failures.append(f\"SIGTERM shutdown")],
     [T + "TestEndToEndFake.test_nonzero_sigterm_exit_fails"]),
    ("cleanup-skipped",
     [("        for s in servers:\n            s.cleanup()\n", "        pass\n"),
      ("            if leftovers:\n", "            if False:\n")],
     [T + "TestEndToEndFake.test_process_cleanup_on_exception"]),
    ("uncertain-write-never-adopted",
     [("        if verdict == VERDICT_ADOPTED and p is not None:\n            ledger.record_ack", "        if False:\n            ledger.record_ack")],
     [T + "TestVerdicts.test_uncertain_writes_adopted_or_cleared"]),
]


def run_tests(harness: pathlib.Path, tests: list[str], tmp: pathlib.Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "CRASH_POWERLOSS_HARNESS": str(harness), "TMPDIR": str(tmp)}
    return subprocess.run(
        [sys.executable, "-m", "unittest", *tests], cwd=HERE, env=env, capture_output=True, text=True, timeout=600
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", action="append", default=[], help="only mutants whose name contains this")
    args = ap.parse_args()
    src = HARNESS.read_text()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-mut-"))
    survivors: list[str] = []
    try:
        selected = [m for m in MUTANTS if not args.k or any(k in m[0] for k in args.k)]
        all_tests = sorted({t for _, _, ts in selected for t in ts})
        base = run_tests(HARNESS, all_tests, tmp)
        if base.returncode != 0:
            print(f"BASELINE FAILED (unmutated harness):\n{base.stderr[-3000:]}")
            return 1
        print(f"baseline: unmutated harness passes {len(all_tests)} targeted test groups")
        for name, edits, tests in selected:
            mutated = src
            for old, new in edits:
                if mutated.count(old) != 1:
                    print(f"STALE   {name}: pattern occurs {mutated.count(old)}x: {old[:70]!r}")
                    survivors.append(name)
                    break
                mutated = mutated.replace(old, new)
            else:
                path = tmp / f"mutant_{name.replace('-', '_')}.py"
                path.write_text(mutated)
                res = run_tests(path, tests, tmp)
                killed = res.returncode != 0
                summary = (res.stderr.strip().splitlines() or ["?"])[-1]
                print(f"{'KILLED ' if killed else 'SURVIVED'} {name}: {summary}")
                if not killed:
                    survivors.append(name)
                path.unlink()
        print(f"mutants: {len(selected)} total, {len(selected) - len(survivors)} killed, {len(survivors)} survived/stale")
        return 1 if survivors else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
