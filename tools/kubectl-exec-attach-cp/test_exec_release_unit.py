#!/usr/bin/env python3
"""Unit + mock tests of the release `test-kubectl-exec-attach-cp` stage
(`exec_release.py`) and, through the imported classes, of the shared driver.
`exec_release.py --self-test` runs exactly this module."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import pathlib
import shutil
import sys
import tempfile
import time
import unittest
import urllib.parse
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
LIB = HERE.parent / "kubectl-logs"
for _p in (HERE, LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import exec_release as er  # noqa: E402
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

CMD_EXIT7 = "echo out; echo err >&2; exit 7"


class JudgeTests(unittest.TestCase):
    def test_exit(self) -> None:
        err = "err\ncommand terminated with exit code 7\n"
        self.assertEqual(er.judge_exit(7, "out\n", tl.KLOG_WS + err, 7, "out\n", "err\n"), [])
        self.assertTrue(er.judge_exit(1, "out\n", err, 7, "out\n", "err\n"))  # wrong exit code
        self.assertTrue(er.judge_exit(0, "out\n", err, 7, "out\n", "err\n"))
        self.assertTrue(er.judge_exit(7, "out\nerr\n", err, 7, "out\n", "err\n"))  # streams merged
        self.assertTrue(er.judge_exit(7, "out\n", "err\n", 7, "out\n", "err\n"))  # no upstream message
        self.assertTrue(er.judge_exit(7, "out\n", "out\n" + err, 7, "out\n", "err\n"))

    def test_half_close(self) -> None:
        sent = b"x" * 1000 + b"\n"
        self.assertEqual(er.judge_half_close(0, sent + b"after-eof\n", sent), [])
        self.assertIn("after-eof", " ".join(er.judge_half_close(0, sent, sent)))
        self.assertTrue(er.judge_half_close(0, sent[:-5] + b"after-eof\n", sent))
        self.assertTrue(er.judge_half_close(124, sent + b"after-eof\n", sent))

    def test_tty(self) -> None:
        self.assertEqual(er.judge_tty_size(0, "31 97\n", (31, 97)), [])
        self.assertTrue(er.judge_tty_size(0, "24 80\n", (31, 97)))
        self.assertTrue(er.judge_tty_size(0, "131 97\n", (31, 97)))
        out = "/ # stty size\n31 97\n/ # stty size\n45 140\n/ # exit 5\n"
        self.assertEqual(er.judge_tty_resize(5, out, (31, 97), (45, 140), 5), [])
        self.assertTrue(er.judge_tty_resize(0, out, (31, 97), (45, 140), 5))
        self.assertTrue(er.judge_tty_resize(5, out.replace("45 140", "31 97"), (31, 97), (45, 140), 5))

    def test_attach(self) -> None:
        self.assertEqual(er.judge_attach_stdin(rk.MODE_REAL, 0, "attach-ready\ngot:a\ngot:b\nstdin-eof\n", ["a", "b"]), [])
        self.assertEqual(er.judge_attach_stdin(rk.MODE_REAL, 0, "got:a\ngot:b\nstdin-eof\n", ["a", "b"]), [])
        self.assertTrue(er.judge_attach_stdin(rk.MODE_REAL, 0, "got:a\ngot:b\n", ["a", "b"]))  # EOF never reached
        self.assertTrue(er.judge_attach_stdin(rk.MODE_REAL, 1, "got:a\ngot:b\nstdin-eof\n", ["a", "b"]))
        self.assertEqual(er.judge_attach_stdin(rk.MODE_FAKE, 0, "a\nb\n", ["a", "b"]), [])
        self.assertTrue(er.judge_attach_stdin(rk.MODE_FAKE, 0, "a\n", ["a", "b"]))
        self.assertTrue(er.attach_output_seen(rk.MODE_REAL, "tick-3\n"))
        self.assertFalse(er.attach_output_seen(rk.MODE_REAL, "tick-\n"))
        self.assertTrue(er.attach_output_seen(rk.MODE_FAKE, f"rustkube fake runtime: attached to container app of pod {er.NS}/ticker\n"))

    def test_cp(self) -> None:
        sha = "a" * 64
        good = er.judge_cp((100, sha), 0, 0, f"{sha}  /tmp/x\n", 0, (100, sha))
        self.assertEqual(good, [])
        self.assertTrue(er.judge_cp((100, sha), 0, 0, f"{'b' * 64}  /tmp/x\n", 0, (100, sha)))  # truncated upload
        self.assertTrue(er.judge_cp((100, sha), 0, 0, f"{sha}  /tmp/x\n", 0, (99, "c" * 64)))  # truncated download
        self.assertTrue(er.judge_cp((100, sha), 0, 0, f"{sha}  /tmp/x\n", 0, (100, "c" * 64)))  # corrupted
        self.assertTrue(er.judge_cp((100, sha), 1, 0, f"{sha}  /tmp/x\n", 0, (100, sha)))
        self.assertTrue(er.judge_cp((100, sha), 0, 0, f"{sha}  /tmp/x\n", 0, None))
        self.assertTrue(er.judge_cp((100, sha), 0, 0, "sha256sum: can't open\n", 0, (100, sha)))

    def test_cp_checksum_requires_exit_zero(self) -> None:
        """R2 P1-5: the in-container digest only counts if `sha256sum` exited 0:
        the right stdout from a timed-out (124) or failed (1) exec fails."""
        sha = "a" * 64
        for rc in (124, 1, -9):
            with self.subTest(rc=rc):
                errs = er.judge_cp((100, sha), 0, rc, f"{sha}  /tmp/x\n", 0, (100, sha))
                self.assertTrue(any("sha256sum in the container: rc" in e for e in errs), errs)

    def test_constants(self) -> None:
        self.assertEqual(er.CP_BYTES, 100 * 1024 * 1024)
        self.assertEqual(set(rk.TRANSPORTS), {"websocket", "spdy"})

    def test_exec_path(self) -> None:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(er.exec_path("shell", "app", ["sh", "-c", "exit 3"])).query)
        self.assertEqual(q["command"], ["sh", "-c", "exit 3"])
        self.assertEqual((q["container"], q["stdout"], q["stderr"]), (["app"], ["true"], ["true"]))


# ---------------------------------------------------------------------------
# Scripted end-to-end of ExecSuite (kubectl answers + PTY fake + mock mTLS server)
# ---------------------------------------------------------------------------


def running(name: str, containers: list[str]) -> dict[str, Any]:
    return {"status": {"phase": "Running", "containerStatuses": [{"name": c, "restartCount": 0, "state": {"running": {}}} for c in containers]}}


class World:
    """Upstream-correct kubectl answers (each connection with its own -v=8
    evidence when asked for it); `mutate` breaks exactly one thing."""

    def __init__(self, mode: str, mutate: str = "", slot: str = "1.37") -> None:
        self.mode, self.m, self.slot = mode, mutate, slot
        self.remote: dict[str, bytes] = {}
        self.nonce: str | None = None
        self.cur_as: str | None = None
        self.as_calls: list[tuple[str, ...]] = []
        self.spdy_probed = False

    def klog(self, args: tuple[str, ...], t: str | None, sub: str = "exec", fallback_on: str = "") -> str:
        if "-v=8" not in args:
            return ""
        if t == "spdy" and self.slot in rk.SPDY_OPT_OUT_REMOVED and self.m == "opt-out-honored":
            return tl.klog_rc("spdy", sub)  # a kubectl that honored the opt-out: SPDY only
        if self.cur_as == rk.SPDY_FALLBACK_USER:
            if self.m == "fallback-not-rejected":  # the user could `get`: WebSocket upgraded, no fallback
                return tl.klog_rc("websocket", sub)
            return tl.klog_rc_forced_fallback(sub, rejected=self.m != "fallback-no-403")
        if t == "spdy" and self.slot in rk.SPDY_OPT_OUT_REMOVED:  # admin on v1.38: WebSocket first, then fallback
            return tl.KLOG_WS + tl.KLOG_FALLBACK + tl.KLOG_SPDY
        fb = t == "websocket" and bool(fallback_on) and self.m == fallback_on
        return tl.klog_rc(t, sub, fallback=fb)

    def respond(self, args: tuple[str, ...], t: str | None, stdin: bytes | None) -> tuple[int, str | bytes, str]:
        m = self.m
        self.cur_as, args = tl.split_as(args)
        if self.cur_as:
            self.as_calls.append(args)
        if args[0] == "apply" or args[:2] == ("delete", "pod"):
            return 0, "", ""
        if args[:2] == ("auth", "can-i"):
            verb = args[2]
            if verb == "create" or m == "rbac-get-allowed":
                return 0, "yes\n", ""
            return 1, "no\n", ""
        if args[:2] == ("get", "pod"):
            return 0, json.dumps(running(args[2], ["app", "side"] if args[2] == "shell" else ["app"])), ""
        if args[0] == "attach":
            lines = (stdin or b"").decode().splitlines()
            if self.mode == rk.MODE_REAL:
                out = "".join(f"got:{x}\n" for x in lines) + ("" if m == "attach-no-eof" else "stdin-eof\n")
            else:
                out = "".join(f"{x}\n" for x in (lines[:-1] if m == "attach-no-eof" else lines))
            return 0, out, self.klog(args, t, "attach", "attach-stdin-fallback")
        if args[0] == "cp":
            src, dst = args[1], args[2]
            if not src.startswith(er.NS + "/"):
                data = pathlib.Path(src).read_bytes()
                self.remote[dst.split(":", 1)[1]] = data[:-1] if m == "cp-truncated-up" else data
                # Like upstream kubectl cp: TWO execs on their own streams, `test -d <dest>` then `tar xmf -`.
                test_d = self.klog(args, t, fallback_on="cp-test-d-fallback")
                tar = self.klog(args, t, fallback_on="cp-up-fallback")
                if m == "cp-test-d-spdy-tar-ws" and self.cur_as == rk.SPDY_FALLBACK_USER:
                    tar = tl.klog_rc("websocket")  # R3 P1-2: `tar` upgraded over WebSocket on the SPDY row
                return 0, "", test_d + tar
            data = self.remote[src.split(":", 1)[1]]
            pathlib.Path(dst).write_bytes(data[: -(1 << 20)] if m == "cp-truncated-down" else data)
            return 0, "", self.klog(args, t, fallback_on="cp-down-fallback") + "tar: removing leading '/' from member names\n"
        if args[0] != "exec":
            return 1, "", f"unexpected {args}"
        a = tuple(x for x in args[3:] if x != "-v=8")
        if a[0] == "nope":
            return 1, "", 'Error from server (NotFound): pods "nope" not found\n'
        if a[-2:] == ("echo", "transport-probe"):
            if m == "opt-out-incomplete" and t == "spdy" and not self.spdy_probed:  # the first: the opt-out probe
                # R4 P1-9: the opt-out probe's capture was cut off (rc 125, stderr still open).
                self.spdy_probed = True
                return rk.KResult(list(args), rk.RC_CAPTURE_INCOMPLETE, b"transport-probe\n", self.klog(args, t),
                                  stderr_complete=False, exit_rc=0)  # fmt: skip
            self.spdy_probed = self.spdy_probed or t == "spdy"
            return 0, "transport-probe\n", self.klog(args, t, fallback_on="ws-fallback")
        if a[0] == "ticker" and a[-1].endswith("> /tmp/mark"):
            self.nonce = a[-1].split()[1]
            if m == "marker-spdy" and t == "websocket":  # R4 P1-3: ONLY the marker exec fell to SPDY
                return 0, "", tl.klog_rc("spdy")
            return 0, "", self.klog(args, t)
        if a[-1] == CMD_EXIT7:
            klog = self.klog(args, t, fallback_on="exit-fallback")
            if m == "exit-code-wrong":
                return 1, "out\n", klog + "err\ncommand terminated with exit code 1\n"
            if m == "streams-merged":
                return 7, "out\nerr\n", klog + "command terminated with exit code 7\n"
            return 7, "out\n", klog + "err\ncommand terminated with exit code 7\n"
        if a[-1] == "false":
            return 1, "", self.klog(args, t, fallback_on="false-fallback") + "command terminated with exit code 1\n"
        if a[:2] == ("shell", "--"):
            return 0, "hi\n", self.klog(args, t, fallback_on="default-fallback") + ("" if m == "no-default-notice" else er.DEFAULT_NOTICE + "\n")
        if a[-1] == "cat; echo after-eof":
            data = stdin or b""
            return 0, data if m == "half-close-lost" else data + b"after-eof\n", self.klog(args, t, fallback_on="half-close-fallback")
        if "sha256sum" in a:
            # sha-timeout: the right digest, but the exec timed out (124) -- never accepted.
            return 124 if m == "sha-timeout" else 0, f"{hashlib.sha256(self.remote[a[-1]]).hexdigest()}  {a[-1]}\n", self.klog(args, t, fallback_on="sha-fallback")
        if "rm" in a:
            return 0, "", ""
        return 1, "", f"unexpected exec {a}"

    def bg(self, args: tuple[str, ...], t: str | None) -> tl.FakeBg:
        m = self.m
        self.cur_as, args = tl.split_as(args)
        if self.cur_as:
            self.as_calls.append(args)
        if m == "attach-silent":
            return tl.FakeBg("", self.klog(args, t, "attach"))
        err = self.klog(args, t, "attach", "attach-output-fallback")
        if m == "attach-no-101":
            err = tl.drop_101(err)
        if m == "attach-replayed":  # kubectl attach on an exited container: logs replayed
            err = tl.klog_rc(t, "attach", status101=False) + tl.KLOG_LOGS_FALLBACK
        if self.mode == rk.MODE_FAKE:
            return tl.FakeBg(f"rustkube fake runtime: attached to container app of pod {er.NS}/ticker\n", err, alive=m not in ("attach-dies", "attach-replayed"))

        def out() -> str:
            mark = f"mark-{self.nonce}\n" if self.nonce and m != "attach-no-fresh-marker" else ""
            return "tick-0\ntick-1\n" + mark

        return tl.FakeBg(out, err, alive=m not in ("attach-dies", "attach-replayed"), complete=m != "attach-incomplete")

    def handler(self, conn: Any, method: str, path: str, hdrs: dict[str, list[str]]) -> None:
        if method == "POST":
            proto = "v3.channel.k8s.io" if self.m == "spdy-protocol" else "v4.channel.k8s.io"
            return tl.spdy_handler(protocol=proto)(conn, method, path, hdrs)
        cmd = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["command"]
        if cmd == ["echo", "ws-probe"]:
            return tl.ws_exec_handler(b"ws-probe\n", 0)(conn, method, path, hdrs)
        return tl.ws_exec_handler(b"", 2 if self.m == "ws-exit-code" else 3)(conn, method, path, hdrs)


@unittest.skipUnless(tl.have_openssl(), "openssl CLI needed for the mock mTLS server")
class ScriptedSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-exec-unit-"))
        cls.pki = tl.make_pki(cls.tmp / "pki")
        cls.tty = tl.tty_script(cls.tmp)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, True)

    def run_suite(self, mode: str, mutate: str = "", env: dict[str, str] | None = None, slot: str = "1.37", world_out: list | None = None) -> dict[str, str]:
        run = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        world = World(mode, mutate, slot)
        if world_out is not None:
            world_out.append(world)
        srv = tl.MockServer(world.handler, self.pki)
        self.addCleanup(srv.close)
        ctx = rk.Context(mode, run, run / "data", rk.NODE_NAME, "img", time.time())
        ctx.endpoint = srv.endpoint(self.pki)
        suite = er.ExecSuite(ctx)
        k = tl.ScriptedKubectl(world.respond, world.bg, slot=slot, tty_script=self.tty, home=run)
        k.extra_env = env or {}
        g = rk.Gate(er.GATE, mode)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(er, "CP_BYTES", 3 << 20), mock.patch.object(er, "PTY_EXPECT_S", 2.0), mock.patch.object(er, "ATTACH_UPGRADE_WAIT_S", 0.2):
            suite.run_slot(k, g)
            suite.run_once(g)
        self.assertFalse(list(run.glob("cp-down-*")), "downloaded copies are removed")
        return {r.name: r.status for r in g.results}

    def test_fake_all_pass(self) -> None:
        res = self.run_suite(rk.MODE_FAKE)
        nv = sorted(n for n, s in res.items() if s == rk.NOT_VERIFIED)
        self.assertEqual(nv, sorted(f"[1.37/{t}] {r}" for t in rk.TRANSPORTS for r in ("cp-100mib", "exec-tty-resize")))
        self.assertEqual({s for n, s in res.items() if n not in nv}, {rk.PASS}, res)
        self.assertEqual(len(res), 2 * 10 + 2)

    def test_real_all_pass(self) -> None:
        res = self.run_suite(rk.MODE_REAL)
        self.assertEqual(set(res.values()), {rk.PASS}, res)

    def test_rows_match_required_inventory(self) -> None:
        """P1-1: the recorded rows are exactly the declared inventory (incl. the v1.38 N/A allowlist)."""
        for mode, slot in ((rk.MODE_FAKE, "1.37"), (rk.MODE_REAL, "1.37"), (rk.MODE_REAL, "1.38")):
            res = self.run_suite(mode, slot=slot)
            req = er.ExecSuite.required_rows([slot])
            self.assertEqual(set(res) | {"setup"}, set(req), (mode, slot))
            results = [rk.CheckResult(n, st, "") for n, st in res.items()] + [rk.CheckResult("setup", rk.PASS, "")]
            self.assertEqual(rk.inventory_errors(results, req), [], (mode, slot))
        req = er.ExecSuite.required_rows(["1.36", "1.37", "1.38"])
        self.assertFalse([n for n, v in req.items() if rk.NOT_APPLICABLE in v], "no row may be N/A (R2 P1-4)")
        for n, real_only in er.REQUIREMENTS:
            self.assertEqual(req[f"[1.38/spdy] {n}"], rk.ROW_REAL_ONLY if real_only else rk.ROW_PASS)

    def test_attach_output_requests_marker_after_attaching(self) -> None:
        """P1-3: the nonce is generated and requested only after the attach is up."""
        res = self.run_suite(rk.MODE_REAL)
        self.assertEqual(res["[1.37/websocket] attach-output"], rk.PASS)

    def test_kubectl_without_spdy_opt_out(self) -> None:
        """R2 P1-4: kubectl v1.38's SPDY leg runs EVERY requirement with real
        payloads through the forced create-only RBAC fallback (never N/A)."""
        worlds: list[World] = []
        res = self.run_suite(rk.MODE_REAL, slot="1.38", world_out=worlds)
        self.assertEqual(res.pop("[1.38/spdy] spdy-opt-out-removed"), rk.PASS)
        self.assertEqual(set(res.values()), {rk.PASS}, res)
        self.assertEqual(len([n for n in res if n.startswith("[1.38/spdy] ")]), len(er.REQUIREMENTS))
        # Every streaming command of that leg (and only those) ran as the create-only user.
        verbs = {a[0] for a in worlds[0].as_calls}
        self.assertEqual(verbs, {"exec", "attach", "cp"}, worlds[0].as_calls)
        res = self.run_suite(rk.MODE_REAL, "opt-out-honored", slot="1.38")
        self.assertEqual(res["[1.38/spdy] spdy-opt-out-removed"], rk.FAIL)
        # Slots that still honor the opt-out get no such check (their SPDY leg is gated by exec-transport).
        res = self.run_suite(rk.MODE_FAKE, slot="1.37")
        self.assertNotIn("[1.37/spdy] spdy-opt-out-removed", res)

    def test_forced_spdy_fallback_must_be_exercised(self) -> None:
        """R2 P1-4: on kubectl v1.38's SPDY leg, a WebSocket upgrade that was
        NOT rejected (no fallback) or a fallback without the 403 fails every
        streaming row; the RBAC must settle to create-only before anything runs."""
        for mutate in ("fallback-not-rejected", "fallback-no-403"):
            with self.subTest(mutate=mutate):
                res = self.run_suite(rk.MODE_REAL, mutate, {"FAKE_TTY_FORCED": mutate}, slot="1.38")
                failed = sorted(n for n, st in res.items() if st == rk.FAIL)
                self.assertEqual(failed, sorted(f"[1.38/spdy] {n}" for n in (
                    "exec-transport", "exec-exit-code", "exec-default-container", "exec-stdin-half-close", "exec-tty",
                    "exec-tty-resize", "attach-stdin", "attach-output", "cp-100mib",
                )), res)  # fmt: skip
        k = tl.ScriptedKubectl(World(rk.MODE_REAL, "rbac-get-allowed", "1.38").respond, home=self.tmp)
        with mock.patch.object(rk, "wait_until", lambda desc, fn, timeout, **kw: rk.expect(fn(), f"timed out: {desc}")):
            with self.assertRaisesRegex(rk.GateError, "create-only RBAC"):
                rk.ensure_spdy_fallback_rbac(k, er.NS, er.FALLBACK_SUBRESOURCES, er.FALLBACK_READ_RULES)

    def test_cp_streams_are_judged_one_by_one(self) -> None:
        """R3 P1-2: on kubectl v1.38's forced-fallback SPDY row, `kubectl cp`'s
        `test -d` exec fell back to SPDY but its `tar` exec upgraded over
        WebSocket: the combined transcript has every piece of fallback evidence,
        yet the row FAILS (and nothing else does)."""
        res = self.run_suite(rk.MODE_REAL, "cp-test-d-spdy-tar-ws", slot="1.38")
        failed = {n for n, st in res.items() if st == rk.FAIL}
        self.assertEqual(failed, {"[1.38/spdy] cp-100mib"}, res)
        # The unmutated world (both execs fell back) passes the same row.
        res = self.run_suite(rk.MODE_REAL, slot="1.38")
        self.assertEqual(res["[1.38/spdy] cp-100mib"], rk.PASS)

    def test_attach_marker_exec_transport_is_judged(self) -> None:
        """R4 P1-3: only the marker exec's transcript is SPDY on the WebSocket
        row: `[1.37/websocket] attach-output` FAILS (and nothing else does)."""
        res = self.run_suite(rk.MODE_REAL, "marker-spdy")
        failed = {n for n, st in res.items() if st == rk.FAIL}
        self.assertEqual(failed, {"[1.37/websocket] attach-output"}, res)

    def test_spdy_opt_out_probe_needs_a_complete_capture(self) -> None:
        """R4 P1-9: the v1.38 SPDY opt-out probe never reads a transcript from
        an `rc=125` / incomplete capture as evidence."""
        res = self.run_suite(rk.MODE_REAL, "opt-out-incomplete", slot="1.38")
        self.assertEqual({n for n, st in res.items() if st == rk.FAIL}, {"[1.38/spdy] spdy-opt-out-removed"}, res)
        self.assertEqual(self.run_suite(rk.MODE_REAL, slot="1.38")["[1.38/spdy] spdy-opt-out-removed"], rk.PASS)

    def test_attach_output_needs_a_complete_capture(self) -> None:
        """R4 P1-8: the background attach's capture was cut off (a writer
        outlived the drain): the row FAILS whatever the partial transcript says."""
        res = self.run_suite(rk.MODE_REAL, "attach-incomplete")
        failed = {n for n, st in res.items() if st == rk.FAIL}
        self.assertEqual(failed, {"[1.37/websocket] attach-output", "[1.37/spdy] attach-output"}, res)

    def test_each_mutation_fails_its_requirement(self) -> None:
        cases = {
            "ws-fallback": ("[1.37/websocket] exec-transport", rk.MODE_FAKE, None),
            "exit-code-wrong": ("[1.37/spdy] exec-exit-code", rk.MODE_FAKE, None),
            "streams-merged": ("[1.37/websocket] exec-exit-code", rk.MODE_FAKE, None),
            "no-default-notice": ("[1.37/websocket] exec-default-container", rk.MODE_FAKE, None),
            "half-close-lost": ("[1.37/spdy] exec-stdin-half-close", rk.MODE_FAKE, None),
            "attach-no-eof": ("[1.37/websocket] attach-stdin", rk.MODE_REAL, None),
            "attach-silent": ("[1.37/spdy] attach-output", rk.MODE_FAKE, None),
            # P1-3: replayed logs / no live upgrade / no fresh marker / not live afterwards
            "attach-replayed": ("[1.37/websocket] attach-output", rk.MODE_REAL, None),
            "attach-no-101": ("[1.37/spdy] attach-output", rk.MODE_REAL, None),
            "attach-no-fresh-marker": ("[1.37/websocket] attach-output", rk.MODE_REAL, None),
            "attach-dies": ("[1.37/websocket] attach-output", rk.MODE_REAL, None),
            # P1-2: a SPDY fallback on ANY connection fails that requirement
            "attach-output-fallback": ("[1.37/websocket] attach-output", rk.MODE_REAL, None),
            "attach-stdin-fallback": ("[1.37/websocket] attach-stdin", rk.MODE_REAL, None),
            "exit-fallback": ("[1.37/websocket] exec-exit-code", rk.MODE_FAKE, None),
            "false-fallback": ("[1.37/websocket] exec-exit-code", rk.MODE_FAKE, None),
            "default-fallback": ("[1.37/websocket] exec-default-container", rk.MODE_FAKE, None),
            "half-close-fallback": ("[1.37/websocket] exec-stdin-half-close", rk.MODE_FAKE, None),
            "cp-up-fallback": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),
            "cp-test-d-fallback": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),  # R3 P1-2: only `test -d` fell back
            "cp-down-fallback": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),
            "sha-fallback": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),
            "sha-timeout": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),  # R2 P1-5
            "tty-fallback": ("[1.37/websocket] exec-tty", rk.MODE_FAKE, {"FAKE_TTY_FALLBACK": "1"}),
            "tty-resize-fallback": ("[1.37/websocket] exec-tty-resize", rk.MODE_REAL, {"FAKE_TTY_FALLBACK": "1"}),
            "cp-truncated-up": ("[1.37/websocket] cp-100mib", rk.MODE_REAL, None),
            "cp-truncated-down": ("[1.37/spdy] cp-100mib", rk.MODE_REAL, None),
            "ws-exit-code": ("upgrade-probe-websocket-v5", rk.MODE_FAKE, None),
            "spdy-protocol": ("upgrade-probe-spdy", rk.MODE_FAKE, None),
            "tty-exit-code": ("[1.37/websocket] exec-tty", rk.MODE_FAKE, {"FAKE_EXIT_RC": "0"}),
            "tty-resize-lost": ("[1.37/spdy] exec-tty-resize", rk.MODE_REAL, {"FAKE_RESIZE_BROKEN": "1"}),
        }
        for mutate, (req, mode, env) in cases.items():
            with self.subTest(mutate=mutate):
                res = self.run_suite(mode, mutate, env)
                self.assertEqual(res[req], rk.FAIL, (mutate, res))
                if mutate.endswith("-fallback") and env is None:  # only the connection that fell back fails
                    others = {n for n, st in res.items() if st == rk.FAIL}
                    self.assertEqual(others, {req}, (mutate, res))


if __name__ == "__main__":
    unittest.main()
