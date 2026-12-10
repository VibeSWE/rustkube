#!/usr/bin/env python3
"""Unit + mock tests of the release `test-kubectl-logs` stage (`logs_release.py`)
and, through the imported classes, of the shared driver. `logs_release.py
--self-test` runs exactly this module."""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import logs_release as lr  # noqa: E402
import rk_release as rk  # noqa: E402
import rk_release_testlib as tl  # noqa: E402
from test_rk_release_unit import (  # noqa: E402,F401 - re-exported so --self-test covers the shared driver
    LibArgvTests,
    LibCliTests,
    LibMiscTests,
    LibProbeTests,
    LibPtyTests,
    LibRunGateTests,
    LibServerLifecycleTests,
    LibTeardownTests,
    LibTransportTests,
    LibVerdictTests,
)


def ts(t: float) -> str:
    d = dt.datetime.fromtimestamp(t, dt.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{d.microsecond * 1000 + 123:09d}Z"


class JudgeTests(unittest.TestCase):
    def test_lines(self) -> None:
        self.assertEqual(lr.judge_lines("a\nb\n", ["a", "b"], "x"), [])
        self.assertTrue(lr.judge_lines("a\n", ["a", "b"], "x"))
        self.assertTrue(lr.judge_lines("a\nb", ["a", "c"], "x"))

    def test_follow_mutations(self) -> None:
        want = [f"l{i}" for i in range(10)]
        good = "".join(f"{w}\n" for w in want)
        self.assertEqual(lr.judge_follow(good, want, "f"), [])
        dup = good.replace("l4\n", "l4\nl4\n")
        self.assertIn("duplicated", " ".join(lr.judge_follow(dup, want, "f")))
        lost = good.replace("l4\n", "")
        self.assertIn("missing", " ".join(lr.judge_follow(lost, want, "f")))
        swapped = good.replace("l3\nl4\n", "l4\nl3\n")
        self.assertIn("out-of-order", " ".join(lr.judge_follow(swapped, want, "f")))
        self.assertIn("unexpected", " ".join(lr.judge_follow(good + "zz\n", want, "f")))

    def test_timestamps(self) -> None:
        now = time.time()
        good = f"{ts(now - 2)} a\n{ts(now - 1)} b\n"
        self.assertEqual(lr.judge_timestamps(good, ["a", "b"], now - 60, now + 5, "t"), [])
        mutations = {
            "RFC3339Nano trimmed": "2026-12-05T10:00:00.12345Z a\n",
            "micro": "2026-12-05T10:00:00.123456Z a\n",
            "offset": "2026-12-05T10:00:00.123456789+00:00 a\n",
            "no space": f"{ts(now)}a\n",
            "two spaces": f"{ts(now)}  a\n",
            "lower t": ts(now).replace("T", "t") + " a\n",
        }
        for name, text in mutations.items():
            self.assertTrue(lr.judge_timestamps(text, ["a"], now - 60, now + 5, "t"), name)
        self.assertTrue(lr.judge_timestamps(f"{ts(now - 1)} a\n{ts(now - 2)} b\n", ["a", "b"], now - 60, now + 5, "t"))
        self.assertTrue(lr.judge_timestamps(f"{ts(now - 7200)} a\n", ["a"], now - 60, now + 5, "t"))
        self.assertTrue(lr.judge_timestamps(f"{ts(now)} x\n", ["a"], now - 60, now + 5, "t"))

    def test_prefix_and_failure(self) -> None:
        self.assertEqual(lr.judge_prefix("[pod/m/a] 1\n[pod/m/b] 2\n", "m", {"a": ["1"], "b": ["2"]}), [])
        self.assertTrue(lr.judge_prefix("[m/a] 1\n[pod/m/b] 2\n", "m", {"a": ["1"], "b": ["2"]}))

    def test_prefix_container_order_is_random_upstream(self) -> None:
        """P1-6: kubectl's sequentialConsumeRequest ranges over a Go map."""
        want = {"alpha": ["a1", "a2", "a3"], "beta": ["b1", "b2"]}
        ab = "[pod/m/alpha] a1\n[pod/m/alpha] a2\n[pod/m/alpha] a3\n[pod/m/beta] b1\n[pod/m/beta] b2\n"
        ba = "[pod/m/beta] b1\n[pod/m/beta] b2\n[pod/m/alpha] a1\n[pod/m/alpha] a2\n[pod/m/alpha] a3\n"
        self.assertEqual(lr.judge_prefix(ab, "m", want), [])
        self.assertEqual(lr.judge_prefix(ba, "m", want), [])  # beta first: still upstream-correct
        mutations = {
            "a line lost": ba.replace("[pod/m/alpha] a2\n", ""),
            "a line duplicated": ba.replace("[pod/m/beta] b2\n", "[pod/m/beta] b2\n[pod/m/beta] b2\n"),
            "order within a container": ba.replace("a1\n[pod/m/alpha] a2", "a2\n[pod/m/alpha] a1"),
            "interleaved containers": "[pod/m/alpha] a1\n[pod/m/beta] b1\n[pod/m/alpha] a2\n[pod/m/alpha] a3\n[pod/m/beta] b2\n",
            "line under the wrong container": ba.replace("[pod/m/beta] b1", "[pod/m/alpha] b1"),
            "unknown container": ba + "[pod/m/gamma] g1\n",
            "container missing": "[pod/m/alpha] a1\n[pod/m/alpha] a2\n[pod/m/alpha] a3\n",
            "wrong pod": ba.replace("[pod/m/beta]", "[pod/x/beta]"),
            "no trailing newline": ba[:-1],
        }
        for name, text in mutations.items():
            self.assertTrue(lr.judge_prefix(text, "m", want), name)
        self.assertEqual(lr.judge_clean_failure(1, "Error ... not found", "not found", "x"), [])
        self.assertTrue(lr.judge_clean_failure(0, "not found", "not found", "x"))
        self.assertTrue(lr.judge_clean_failure(124, "not found", "not found", "x"))
        self.assertTrue(lr.judge_clean_failure(-9, "not found", "not found", "x"))
        self.assertTrue(lr.judge_clean_failure(1, "other", "not found", "x"))

    def test_baseline_and_previous(self) -> None:
        fake = f"rustkube fake runtime: started container alpha (attempt 0) of pod {lr.NS}/multi\n"
        self.assertEqual(lr.judge_baseline(rk.MODE_FAKE, fake, "multi", "alpha"), [])
        self.assertTrue(lr.judge_baseline(rk.MODE_FAKE, fake.replace("alpha", "beta"), "multi", "alpha"))
        self.assertTrue(lr.judge_baseline(rk.MODE_FAKE, fake * 2, "multi", "alpha"))
        self.assertEqual(lr.judge_baseline(rk.MODE_REAL, "alpha-1\nalpha-2\nalpha-3\nalpha-4\nalpha-5\n", "multi", "alpha"), [])
        self.assertTrue(lr.judge_baseline(rk.MODE_REAL, "alpha-1\n", "multi", "alpha"))
        f = lambda n: f"rustkube fake runtime: started container app (attempt {n}) of pod {lr.NS}/restarter\n"  # noqa: E731
        self.assertEqual(lr.judge_previous(rk.MODE_FAKE, f(0), f(1), "restarter", "app"), [])
        self.assertTrue(lr.judge_previous(rk.MODE_FAKE, f(1), f(1), "restarter", "app"))
        self.assertTrue(lr.judge_previous(rk.MODE_FAKE, f(1), f(0), "restarter", "app"))
        self.assertEqual(lr.judge_previous(rk.MODE_REAL, "attempt-1-a\nattempt-1-b\n", "attempt-2-a\nattempt-2-b\n", "r", "app"), [])
        self.assertTrue(lr.judge_previous(rk.MODE_REAL, "attempt-2-a\nattempt-2-b\n", "attempt-2-a\nattempt-2-b\n", "r", "app"))
        self.assertTrue(lr.judge_previous(rk.MODE_REAL, "attempt-1-a\n", "attempt-2-a\nattempt-2-b\n", "r", "app"))

    def test_rotated_files(self) -> None:
        """P1-7: exactly rustkube-rt `crilog::rotation_suffix` (`YYYYMMDD-HHMMSS.nnnnnnnnn`,
        crates/rustkube-rt/src/crilog.rs `is_rotation_suffix`), regular, non-empty."""
        rec = cri(["x"])
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            c = root / f"{lr.NS}_rot_uid1" / "rotator"
            c.mkdir(parents=True)
            (c / "0.log").write_bytes(rec)
            self.assertEqual(lr.rotated_files(root, "rot", "rotator"), [])
            (c / "0.log.tmp").write_bytes(rec)  # an in-flight temp file is not a rotation
            (c / "0.log.20261205-100000").write_bytes(rec)  # old fixture: no nanoseconds (not crilog's suffix)
            (c / "0.log.20261205-100000.12345678").write_bytes(rec)  # 8 fraction digits
            (c / "0.log.20261205-100002.000000000").write_bytes(b"")  # empty
            (c / "0.log.20261205-100003.000000000").mkdir()  # a directory
            os.symlink(c / "0.log", c / "0.log.20261205-100004.000000000")  # a symlink
            (c / "1.log.20261205-100005.000000000").write_bytes(rec)  # another attempt
            self.assertEqual(lr.rotated_files(root, "rot", "rotator"), [])
            (c / "0.log.20261205-100001.000000007").write_bytes(rec)
            (c / "0.log.20261205-095959.999999999").write_bytes(rec)
            self.assertEqual([p.name for p in lr.rotated_files(root, "rot", "rotator")],
                             ["0.log.20261205-095959.999999999", "0.log.20261205-100001.000000007"])  # fmt: skip
            self.assertTrue(lr.CRI_ROTATED_NAME_RE.match("0.log.20261203-120000.000000005"))  # crilog.rs unit-test value

    def test_cri_records(self) -> None:
        data = b"2026-12-05T10:00:00.000000001Z stdout P ab\n2026-12-05T10:00:00.000000002Z stdout F cd\n2026-12-05T10:00:00.000000003Z stderr F e f\n"
        self.assertEqual(lr.cri_records(data), ["abcd", "e f"])
        with self.assertRaises(rk.GateError):
            lr.cri_records(b"garbage\n")

    def test_judge_rotation_boundary(self) -> None:
        lines = ["rot-ready", *[f"rot-{i}" for i in range(10)], "rot-done"]
        follow = "".join(f"{x}\n" for x in lines)
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            write_rotation(root, "rot", lines, 6)
            self.assertEqual(lr.judge_rotation(follow, root, "rot", "rotator"), [])
            # lines[6] == "rot-5": "rot-4" is the last record before the boundary, "rot-5" the first after it.
            self.assertTrue(lr.judge_rotation(follow.replace("rot-4\n", ""), root, "rot", "rotator"))  # pre-boundary lost
            self.assertTrue(lr.judge_rotation(follow.replace("rot-5\n", ""), root, "rot", "rotator"))  # post-boundary lost
            self.assertTrue(lr.judge_rotation(follow.replace("rot-5\n", "rot-5\nrot-5\n"), root, "rot", "rotator"))
            self.assertTrue(lr.judge_rotation(follow.replace("rot-4\nrot-5\n", "rot-4\nrot-x\nrot-5\n"), root, "rot", "rotator"))
        with tempfile.TemporaryDirectory() as d:  # rotated after the stream ended: no record after the boundary
            root = pathlib.Path(d)
            write_rotation(root, "rot", lines, len(lines))
            self.assertIn("no record was written after", " ".join(lr.judge_rotation(follow, root, "rot", "rotator")))
        with tempfile.TemporaryDirectory() as d:  # nothing rotated
            self.assertIn("no regular non-empty", " ".join(lr.judge_rotation(follow, pathlib.Path(d), "rot", "rotator")))


# ---------------------------------------------------------------------------
# Scripted end-to-end of LogsSuite.run_slot: every assertion is driven against
# canned kubectl output, then mutated one at a time.
# ---------------------------------------------------------------------------


def cri(lines: list[str], t0: int = 0) -> bytes:
    return "".join(f"2026-12-05T10:00:{(t0 + i) % 60:02d}.{i:09d}Z stdout F {x}\n" for i, x in enumerate(lines)).encode()


def write_rotation(log_root: pathlib.Path, pod: str, lines: list[str], boundary: int, mutate: str = "") -> None:
    """The on-disk CRI layout of rustkube-rt after one rotation at `boundary`:
    `0.log.<YYYYMMDD-HHMMSS.nnnnnnnnn>` holds the records before it (tail
    only, to keep the fixture small), the live `0.log` those after it."""
    d = log_root / f"{lr.NS}_{pod}_uid" / "rotator"
    d.mkdir(parents=True, exist_ok=True)
    pre, post = lines[max(0, boundary - 5) : boundary], lines[boundary : boundary + 5]
    name = {"rotation-old-suffix": "0.log.20261205-100000", "rotation-tmp-only": "0.log.tmp"}.get(mutate, "0.log.20261205-100000.123456789")
    if mutate == "rotation-dir":
        (d / name).mkdir()
    else:
        (d / name).write_bytes(b"" if mutate == "rotation-empty" else cri(pre))
    (d / "0.log").write_bytes(cri(post))


def running_pod(name: str, containers: list[str], restarts: int = 0, exit_code: int = 3) -> dict[str, Any]:
    return {"metadata": {"name": name}, "status": {"phase": "Running", "containerStatuses": [
        {"name": c, "restartCount": restarts, "state": {"running": {}},
         "lastState": {"terminated": {"exitCode": exit_code}} if restarts else {}} for c in containers]}}  # fmt: skip


class World:
    """Upstream-correct kubectl answers for the logs suite; `mutate` breaks one."""

    def __init__(self, mode: str, log_root: pathlib.Path, mutate: str = "") -> None:
        self.mode, self.mutate, self.log_root = mode, mutate, log_root
        self.t0 = time.time() - 30
        if mode == rk.MODE_REAL:
            self.lines = {"alpha": lr.MULTI_REAL["alpha"], "beta": lr.MULTI_REAL["beta"]}
            self.prev, self.cur = ["attempt-1-a", "attempt-1-b"], ["attempt-2-a", "attempt-2-b"]
        else:
            fl = lambda c, n, p: f"rustkube fake runtime: started container {c} (attempt {n}) of pod {lr.NS}/{p}"  # noqa: E731
            self.lines = {"alpha": [fl("alpha", 0, "multi")], "beta": [fl("beta", 0, "multi")]}
            self.prev, self.cur = [fl("app", 0, "restarter")], [fl("app", 1, "restarter")]

    def text(self, lines: list[str]) -> str:
        return "".join(f"{x}\n" for x in lines)

    def stamped(self, lines: list[str]) -> str:
        out = "".join(f"{ts(self.t0 + i)} {x}\n" for i, x in enumerate(lines))
        if self.mutate == "timestamps-rfc3339nano":
            out = out.replace("123Z", "Z", 1)
        return out

    def respond(self, args: tuple[str, ...], transport: str | None, stdin: bytes | None) -> tuple[int, str | bytes, str]:
        m = self.mutate
        if args[0] == "apply" or args[:2] == ("delete", "pod"):
            return 0, "", ""
        if args[:2] == ("get", "pod"):
            name = args[2]
            if name.startswith("rotator"):
                return 0, json.dumps(running_pod(name, ["rotator"])), ""
            return 0, json.dumps(running_pod(name, ["app"], 1, 2 if m == "last-exit" else 3)), ""
        if args[0] == "exec":
            return 0, "", ""
        if args[0] != "logs":
            return 1, "", f"unexpected {args}"
        a = args[3:]
        if a[0] == "nope":
            return 1, "", 'Error from server (NotFound): pods "nope" not found\n'
        if a[0] == "restarter":
            if "--previous" in a and "--timestamps" in a:
                # R2 P1-5: correct stdout from a timed-out (124) or failed (1) run is no evidence.
                rc = {"previous-ts-timeout": 124, "previous-ts-rc1": 1}.get(m, 0)
                return rc, self.stamped(self.prev[-1:]), ""
            if "--previous" in a:
                return 0, self.text(self.cur if m == "previous-is-current" else self.prev), ""
            return 0, self.text(self.cur), ""
        if "-c" in a:
            c = a[a.index("-c") + 1]
            if c == "nope":
                return 1, "", "Error from server (BadRequest): container nope is not valid for pod multi\n"
            if "--previous" in a:
                if m == "previous-none-succeeds":
                    return 0, "", ""
                return 1, "", f'Error from server (BadRequest): previous terminated container "{c}" in pod "multi" not found\n'
            lines = self.lines[c]
            if "--tail=2" in a:
                return 0, self.text(lines[-2:] if m != "tail-ignored" else lines), ""
            if "--tail=0" in a:
                return 0, "", ""
            if "--limit-bytes=6" in a:
                return 0, self.text(lines)[: 7 if m == "limit-off-by-one" else 6], ""
            if "--since=2s" in a:
                return 0, self.text(lines) if m == "since-ignored" else "", ""
            if any(x.startswith("--since-time=") for x in a):
                st = next(x for x in a if x.startswith("--since-time="))
                future = st.split("=", 1)[1] > rk.now_rfc3339()
                return 0, "" if future else self.text(lines), ""
            if "--timestamps" in a:
                return 0, self.stamped(lines), ""
            return 0, self.text(lines), ""
        if "--all-containers" in a:
            order = ("beta", "alpha") if m in ("prefix-beta-first", "prefix-beta-first-dup") else ("alpha", "beta")
            out = "".join(f"[pod/multi/{c}] {x}\n" for c in order for x in self.lines[c])
            if m == "prefix-beta-first-dup":
                out = out.replace("\n", "\n" + out.split("\n")[0] + "\n", 1)
            return 0, out.replace("[pod/multi/beta]", "[multi/beta]") if m == "prefix-format" else out, ""
        notice = "" if m == "no-default-notice" else 'Defaulted container "alpha" out of: alpha, beta\n'
        return 0, self.text(self.lines["alpha"]), notice

    def bg(self, args: tuple[str, ...], transport: str | None) -> tl.FakeBg:
        pod = args[4]
        if pod.startswith("rotator"):
            lines = ["rot-ready", *lr.rot_lines()]
            if self.mutate != "rotation-no-file":
                boundary = len(lines) if self.mutate == "rotation-after-stream" else 50_000
                write_rotation(self.log_root, pod, lines, boundary, self.mutate)
            if self.mutate == "rotation-dup":
                lines.insert(50_000, lines[49_999])
            if self.mutate == "rotation-boundary-lost":  # the stream reconnected and skipped the new file's first record
                del lines[50_000]
            return tl.FakeBg(self.text(lines))
        lines = self.lines["alpha"] * (2 if self.mutate == "follow-dup" else 1)
        return tl.FakeBg(self.text(lines), alive=self.mutate != "follow-exits")


class ScriptedSuiteTests(unittest.TestCase):
    def run_suite(self, mode: str, mutate: str = "", full_names: bool = False) -> dict[str, str]:
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-logs-unit-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        world = World(mode, tmp / "data" / "logs", mutate)
        ctx = rk.Context(mode, tmp, tmp / "data", rk.NODE_NAME, "img", time.time() - 120)
        suite = lr.LogsSuite(ctx)
        suite.lines_written_by = time.time() - 30
        suite.restarter_pod = running_pod("restarter", ["app"], 1, 2 if mutate == "last-exit" else 3)
        k = tl.ScriptedKubectl(world.respond, world.bg, home=tmp)
        g = rk.Gate(lr.GATE, mode)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(lr, "FOLLOW_SETTLE_S", 0.01):
            suite.run_slot(k, g)
        if full_names:
            return {r.name: r.status for r in g.results}
        return {r.name.split("] ", 1)[1]: r.status for r in g.results}

    def test_fake_all_pass_and_rotation_not_verified(self) -> None:
        res = self.run_suite(rk.MODE_FAKE)
        self.assertEqual(res.pop("logs-follow-rotation"), rk.NOT_VERIFIED)
        self.assertEqual(set(res.values()), {rk.PASS}, res)
        self.assertEqual(len(res), 10)

    def test_real_all_pass(self) -> None:
        res = self.run_suite(rk.MODE_REAL)
        self.assertEqual(set(res.values()), {rk.PASS}, res)
        self.assertEqual(len(res), 11)

    def test_rows_match_required_inventory(self) -> None:
        """P1-1: what run_slot records is exactly the declared inventory."""
        for mode in (rk.MODE_FAKE, rk.MODE_REAL):
            rows = self.run_suite(mode, full_names=True)
            req = lr.LogsSuite.required_rows(["1.37"])
            self.assertEqual(set(rows) | {"setup"}, set(req), mode)
            results = [rk.CheckResult(n, st, "") for n, st in rows.items()] + [rk.CheckResult("setup", rk.PASS, "")]
            self.assertEqual(rk.inventory_errors(results, req), [], mode)
        req = lr.LogsSuite.required_rows(["1.36", "1.37", "1.38"])
        self.assertEqual(len(req), 1 + 3 * len(lr.REQUIREMENTS))
        self.assertEqual(req["[1.38] logs-follow-rotation"], rk.ROW_REAL_ONLY)
        self.assertFalse(any(rk.NOT_APPLICABLE in v for v in req.values()), "logs has no N/A rows")

    def test_prefix_beta_first_passes(self) -> None:
        res = self.run_suite(rk.MODE_FAKE, "prefix-beta-first")
        self.assertEqual(res["logs-all-containers-prefix"], rk.PASS, res)

    def test_each_mutation_fails_its_requirement(self) -> None:
        cases: dict[str, tuple[str, str]] = {
            "timestamps-rfc3339nano": ("logs-timestamps", rk.MODE_FAKE),
            "no-default-notice": ("logs-default-container", rk.MODE_FAKE),
            "prefix-format": ("logs-all-containers-prefix", rk.MODE_FAKE),
            "tail-ignored": ("logs-tail", rk.MODE_REAL),
            "limit-off-by-one": ("logs-limit-bytes", rk.MODE_FAKE),
            "since-ignored": ("logs-since", rk.MODE_FAKE),
            "previous-none-succeeds": ("logs-errors", rk.MODE_FAKE),
            "previous-is-current": ("logs-previous", rk.MODE_FAKE),
            "last-exit": ("logs-previous", rk.MODE_REAL),
            "previous-ts-timeout": ("logs-previous", rk.MODE_FAKE),
            "previous-ts-rc1": ("logs-previous", rk.MODE_REAL),
            "follow-dup": ("logs-follow", rk.MODE_FAKE),
            "follow-exits": ("logs-follow", rk.MODE_FAKE),
            "rotation-dup": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-no-file": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-old-suffix": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-tmp-only": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-empty": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-dir": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-after-stream": ("logs-follow-rotation", rk.MODE_REAL),
            "rotation-boundary-lost": ("logs-follow-rotation", rk.MODE_REAL),
            "prefix-beta-first-dup": ("logs-all-containers-prefix", rk.MODE_REAL),
        }
        for mutate, (req, mode) in cases.items():
            with self.subTest(mutate=mutate):
                res = self.run_suite(mode, mutate)
                self.assertEqual(res[req], rk.FAIL, (mutate, res))
                passed = {n for n, s in res.items() if s == rk.PASS}
                self.assertNotIn(req, passed)

    def test_missing_baseline_stops_dependents(self) -> None:
        def broken(args: tuple[str, ...], t: str | None, stdin: bytes | None) -> tuple[int, str, str]:
            return 0, "garbage\n", ""

        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        suite = lr.LogsSuite(rk.Context(rk.MODE_FAKE, tmp, tmp, rk.NODE_NAME, "img", time.time()))
        g = rk.Gate(lr.GATE, rk.MODE_FAKE)
        with contextlib.redirect_stdout(io.StringIO()):
            suite.run_slot(tl.ScriptedKubectl(broken, home=tmp), g)
        self.assertEqual([r.status for r in g.results], [rk.FAIL] * len(lr.REQUIREMENTS))
        self.assertEqual([r.name for r in g.results], [f"[1.37] {n}" for n, _ in lr.REQUIREMENTS])
        req = lr.LogsSuite.required_rows(["1.37"])
        self.assertEqual(rk.verdict(rk.MODE_FAKE, g.results, [], required=req, full_matrix=False), rk.VERDICT_FAIL)


class CliTests(unittest.TestCase):
    def test_bad_cli_exits_2(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(lr.main([]), 2)  # no --bin-dir
            self.assertEqual(lr.main(["--bin-dir", "/nonexistent-rk-bin"]), 2)  # missing binaries
            self.assertEqual(lr.main(["--bin-dir", "x", "--cni-bin-dir", "y"]), 2)

    def test_probe_listener_closes(self) -> None:
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        s = lr.LogsSuite(rk.Context(rk.MODE_FAKE, tmp, tmp, rk.NODE_NAME, "img", time.time()))
        s._listen()
        port = s.probe_port
        for _ in range(100):  # more than the backlog: the drain thread accepts them
            import socket

            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        s.close()
        import socket

        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2)


if __name__ == "__main__":
    unittest.main()
