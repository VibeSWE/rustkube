#!/usr/bin/env python3
"""Offline unit tests for tools/nightly-conformance (no network, no ssh, no cargo, no root).

Run: python3 -m unittest -v tools/nightly-conformance/test_unit.py
Covers: --help / argument and env validation of the shell entry points, gates.py, nightly-analyze.py
(regressions, ledger monotonicity), ratelimit.py, slice consistency, and a privacy scan of every
committed file in this directory, tools/colab-offload/ and docs/process/."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
PRIVACY_ROOTS = [HERE, REPO / "tools" / "colab-offload", REPO / "docs" / "process"]

# Conventional Kubernetes defaults (pod network, kube-dns service IP) and loopback/any are allowed.
ALLOWED_IPS = {"10.244.0.0", "10.244.0.1", "10.96.0.10", "127.0.0.1", "0.0.0.0"}
FORBIDDEN = [
    (re.compile(r"/home/"), "absolute home path"),
    (re.compile(r"/Users/"), "absolute home path"),
    (re.compile(r"\.ts\.net\b", re.I), "private DNS name"),
    (re.compile(r"\btailnet\b", re.I), "private-network reference"),
    (re.compile(r"\bmcp:[0-9a-f]{6,}", re.I), "thread id"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "uuid / thread id"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}"), "email address"),
    (re.compile(r"rk-corpus|Backups/|\.ssh/|kubeconfig\.yaml|gdrive", re.I), "private data path"),
    (re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9/+_-]{12,}"), "secret value"),
]
IP_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")


def _private_ip(a: int, b: int) -> bool:
    return (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
            or (a == 100 and 64 <= b <= 127) or (a == 169 and b == 254))


def privacy_findings(roots: list[pathlib.Path]) -> list[str]:
    out = []
    for root in roots:
        for p in sorted(root.rglob("*")):
            if not p.is_file() or "__pycache__" in p.parts or p.suffix == ".pyc":
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            if p == pathlib.Path(__file__).resolve() or p.name == "test_unit.py":
                # The scanners' own pattern tables are the only allowed mention of these words.
                text = "\n".join(l for l in text.splitlines() if "re.compile" not in l and "ALLOWED_IPS" not in l)
            for n, line in enumerate(text.splitlines(), 1):
                for rx, why in FORBIDDEN:
                    if rx.search(line):
                        out.append(f"{p.relative_to(REPO)}:{n}: {why}: {line.strip()[:120]}")
                for m in IP_RE.finditer(line):
                    a, b = int(m.group(1)), int(m.group(2))
                    if _private_ip(a, b) and m.group(0) not in ALLOWED_IPS:
                        out.append(f"{p.relative_to(REPO)}:{n}: private IP {m.group(0)}")
    return out


def run(cmd: list[str], env: dict[str, str] | None = None, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"), "LC_ALL": "C"}
    e.update(env or {})
    return subprocess.run(cmd, env=e, input=stdin, capture_output=True, timeout=60)


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers(self) -> None:
        self.assertEqual(privacy_findings(PRIVACY_ROOTS), [])

    def test_scanner_catches_leaks(self) -> None:
        # Built by concatenation so this file never contains the literals it guards against.
        leak = "ssh " + "box.example" + ".ts" + ".net /ho" + "me/someone 192.168" + ".1.5 a@b" + ".example"
        findings = [why for rx, why in FORBIDDEN if rx.search(leak)]
        findings += [m.group(0) for m in IP_RE.finditer(leak) if _private_ip(int(m.group(1)), int(m.group(2)))]
        self.assertIn("private DNS name", findings)
        self.assertIn("absolute home path", findings)
        self.assertIn("email address", findings)
        self.assertIn("192.168" + ".1.5", findings)
        self.assertFalse(_private_ip(8, 8))

    def test_no_markdown_files(self) -> None:
        for root in PRIVACY_ROOTS:
            self.assertEqual([p for p in root.rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])


class ShellEntryPointsTest(unittest.TestCase):
    def test_nightly_help(self) -> None:
        r = run(["bash", str(HERE / "nightly.sh"), "--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        for k in (b"RK_NIGHTLY_NODE", b"RK_NIGHTLY_REFUSE_NODES", b"RK_NIGHTLY_BRANCH", b"Exit codes"):
            self.assertIn(k, r.stdout)
        self.assertNotIn(b"set -uo pipefail", r.stdout)

    def test_nightly_requires_node(self) -> None:
        r = run(["bash", str(HERE / "nightly.sh")])
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"RK_NIGHTLY_NODE", r.stdout)

    def test_nightly_refuses_listed_node(self) -> None:
        r = run(["bash", str(HERE / "nightly.sh")],
                {"RK_NIGHTLY_NODE": "venue-b", "RK_NIGHTLY_REFUSE_NODES": "venue-a venue-b"})
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"refusing venue-b", r.stdout)
        r = run(["bash", str(HERE / "nightly.sh"), "--node", "venue-a"], {"RK_NIGHTLY_REFUSE_NODES": "venue-a"})
        self.assertEqual(r.returncode, 2)

    def test_nightly_rejects_bad_values(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = {"RK_NIGHTLY_NODE": "venue", "RK_REPO": str(REPO), "RK_NIGHTLY_HOME": d}
            r = run(["bash", str(HERE / "nightly.sh"), "--slices", "s99"], base)
            self.assertEqual(r.returncode, 2)
            self.assertIn(b"unknown slice s99", r.stdout)
            r = run(["bash", str(HERE / "nightly.sh"), "--node", "bad;host"], base)
            self.assertEqual(r.returncode, 2)
            r = run(["bash", str(HERE / "nightly.sh"), "--bogus"], base)
            self.assertEqual(r.returncode, 2)
            r = run(["bash", str(HERE / "nightly.sh"), "--slices", "s00"], {**base, "RK_POD_CIDR": "x;rm"})
            self.assertEqual(r.returncode, 2)
            self.assertIn(b"bad value for RK_POD_CIDR", r.stdout)
            self.assertEqual(os.listdir(d), [])  # validation happens before any state is written

    def test_gboat_build_usage(self) -> None:
        r = run(["bash", str(HERE / "gboat-build.sh"), "--help"])
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"RK_GBOAT_BURN_CAP", r.stdout)
        self.assertEqual(run(["bash", str(HERE / "gboat-build.sh")]).returncode, 2)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run(["bash", str(HERE / "gboat-build.sh"), "abc", d]).returncode, 2)
            r = run(["bash", str(HERE / "gboat-build.sh"), "a" * 40, d, "main"], {"RK_GBOAT_BURN_CAP": "lots"})
            self.assertEqual(r.returncode, 2)

    def test_guard_help(self) -> None:
        r = run(["bash", str(HERE / "guard.sh"), "--help"])
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"RK_NIGHTLY_GUARD_UNIT", r.stdout)


class GatesTest(unittest.TestCase):
    def _gates(self, lines: list[str]) -> str:
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "ratchet.log").write_text("".join(l + "\n" for l in lines))
            summary = pathlib.Path(d, "summary.md")
            summary.write_text("x\n")
            r = run([sys.executable, "-I", str(HERE / "gates.py"), d, str(summary)])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("## Gates", summary.read_text())
            self.assertTrue(pathlib.Path(d, "gates.txt").exists())
            return r.stdout.decode()

    @staticmethod
    def _line(sha: str, passed: int, reg: int, mode: str = "full", status: str = "complete") -> str:
        return f"2026-01-01\t{sha}\t{passed}/462\tregressions={reg}\tnew=0\tmode={mode}\tstatus={status}\tdir=d"

    def test_empty(self) -> None:
        out = self._gates([])
        self.assertIn("conformance-70: not yet (0 full run(s)", out)
        self.assertIn("single-node venue", out)

    def test_seventy_ready(self) -> None:
        out = self._gates([self._line("aaaaaaaa", 400, 0), self._line("bbbbbbbb", 401, 0)])
        self.assertIn("conformance-70: READY", out)

    def test_partial_and_stopped_ignored(self) -> None:
        out = self._gates([self._line("aaaaaaaa", 400, 0), self._line("bbbbbbbb", 401, 1),
                           self._line("cccccccc", 400, 0, mode="partial(s00)"),
                           self._line("dddddddd", 400, 0, status="stopped")])
        self.assertIn("conformance-70: not yet", out)

    def test_hundred_needs_same_build(self) -> None:
        out = self._gates([self._line("aaaaaaaa", 462, 0)])
        self.assertIn("1 of 2: confirm with a second full run on aaaaaaaa", out)
        out = self._gates([self._line("aaaaaaaa", 462, 0), self._line("aaaaaaaa", 462, 0)])
        self.assertIn("conformance-100: READY", out)
        out = self._gates([self._line("aaaaaaaa", 462, 0), self._line("bbbbbbbb", 462, 0)])
        self.assertNotIn("conformance-100: READY", out)

    def test_help(self) -> None:
        self.assertEqual(run([sys.executable, "-I", str(HERE / "gates.py"), "--help"]).returncode, 0)
        self.assertEqual(run([sys.executable, "-I", str(HERE / "gates.py")]).returncode, 2)


class AnalyzeTest(unittest.TestCase):
    IDS = [
        "[sig-a] passes now [Conformance]",
        "[sig-a] passed before [Conformance]",
        "[sig-b] in ledger [Conformance]",
        "[sig-b] brand new [Conformance]",
    ]

    def _junit(self, cases: dict[str, str]) -> str:
        xs = []
        for name, st in cases.items():
            n = name.replace("&", "&amp;").replace('"', "&quot;")
            body = {"passed": "", "failed": '<failure message="boom">trace</failure>', "skipped": "<skipped/>"}[st]
            xs.append(f'<testcase name="[It] {n}" time="1.5">{body}</testcase>')
        return '<?xml version="1.0"?><testsuites><testsuite>' + "".join(xs) + "</testsuite></testsuites>"

    def test_regressions_and_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            nb, tools, out = root / "nightly", root / "tools", root / "nightly" / "2026-01-02-bbbbbbbb"
            (tools / "slices").mkdir(parents=True)
            (out / "slices" / "s00").mkdir(parents=True)
            (tools / "slices" / "s00.ids").write_text("\n".join(self.IDS) + "\n")
            (tools / "multinode.txt").write_text("")
            (tools / "vacuous.txt").write_text("")
            (nb / "seed-results.tsv").write_text(f"passed\ts00\t1\t{self.IDS[1]}\t\n")
            (nb / "seed-label.txt").write_text("an earlier full run\n")
            (nb / "pass-ledger.txt").write_text(self.IDS[2] + "\n")
            (out / "META").write_text("DATE=2026-01-02\nSHA8=bbbbbbbb\nSHA=" + "b" * 40 + "\nREV=main\nOS=TestOS 1\n")
            (out / "ledger.toml").write_text("".join(f'[[tests]]\nid = "{i}"\n' for i in self.IDS))
            (out / "slices" / "s00" / "junit_01.xml").write_text(self._junit({
                self.IDS[0]: "passed", self.IDS[1]: "failed", self.IDS[2]: "failed", self.IDS[3]: "passed"}))
            r = run([sys.executable, "-I", str(HERE / "nightly-analyze.py"), str(out), str(nb), str(tools), "full", "complete"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.decode().strip(), "PASS=2 RAN=4 REGRESSIONS=2 NEW=2")
            diff = (out / "diff.txt").read_text()
            self.assertIn("REGRESSION\ts00\t" + self.IDS[1], diff)
            self.assertIn("REGRESSION\ts00\t" + self.IDS[2], diff)
            summary = (out / "summary.md").read_text()
            self.assertIn("seed (an earlier full run)", summary)
            self.assertIn("TestOS 1", summary)
            self.assertIn("(main at", summary)
            ledger = set((nb / "pass-ledger.txt").read_text().split("\n")) - {""}
            self.assertEqual(ledger, {self.IDS[0], self.IDS[2], self.IDS[3]})  # monotonic: nothing removed

    def test_help(self) -> None:
        self.assertEqual(run([sys.executable, "-I", str(HERE / "nightly-analyze.py"), "--help"]).returncode, 0)


class MiscTest(unittest.TestCase):
    def test_ratelimit_copies_exactly(self) -> None:
        data = os.urandom(200_000)
        r = run([sys.executable, "-I", str(HERE / "ratelimit.py"), "100000000"], stdin=data)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, data)

    def test_slices_partition_the_suite(self) -> None:
        seen: dict[str, str] = {}
        for n in range(16):
            sl = f"s{n:02d}"
            ids = [l for l in (HERE / "slices" / f"{sl}.ids").read_text().splitlines() if l.strip()]
            rx = re.compile((HERE / "slices" / f"{sl}.regex").read_text().strip())
            for i in ids:
                self.assertNotIn(i, seen, f"{i} in {seen.get(i)} and {sl}")
                seen[i] = sl
                self.assertIn("[Conformance]", i)
                self.assertTrue(rx.search(i), f"{sl}.regex does not focus {i}")
        self.assertEqual(len(seen), 462)
        for i in (HERE / "multinode.txt").read_text().splitlines():
            self.assertIn(i, seen)

    def test_shell_syntax(self) -> None:
        for p in sorted(HERE.glob("*.sh")):
            r = run(["bash", "-n", str(p)])
            self.assertEqual(r.returncode, 0, f"{p.name}: {r.stderr.decode()}")


class PreguardPolicyTest(unittest.TestCase):
    """preguard.py's fdatasync trigger: strict by default, loosened only by explicit env knobs."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rk_preguard", HERE / "preguard.py")
        cls.pg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.pg)

    @staticmethod
    def scan(*took: float) -> dict:
        over = [t for t in took if t > 1.0]
        return {"slow_fdatasync_over_limit": len(over), "slow_fdatasync_max_secs": max(took) if took else None}

    def test_default_is_strict(self):
        secs, burst = self.pg.fdatasync_policy({})
        self.assertEqual((secs, burst), (1.0, 1))
        self.assertTrue(self.pg.fdatasync_trip(self.scan(1.01), secs, burst))
        self.assertEqual(self.pg.fdatasync_trip(self.scan(0.9), secs, burst), "")
        self.assertEqual(self.pg.fdatasync_trip(self.scan(), secs, burst), "")

    def test_loosened_policy(self):
        env = {"RK_PREGUARD_FDATASYNC_TRIP_SECS": "3", "RK_PREGUARD_FDATASYNC_BURST": "3"}
        secs, burst = self.pg.fdatasync_policy(env)
        self.assertEqual(self.pg.fdatasync_trip(self.scan(2.1), secs, burst), "")
        self.assertEqual(self.pg.fdatasync_trip(self.scan(1.5, 2.9), secs, burst), "")
        self.assertIn("burst", self.pg.fdatasync_trip(self.scan(1.1, 1.2, 1.3), secs, burst))
        self.assertIn("> 3s", self.pg.fdatasync_trip(self.scan(3.2), secs, burst))

    def test_knobs_cannot_tighten_below_default_or_disable(self):
        for env in ({"RK_PREGUARD_FDATASYNC_TRIP_SECS": "0.5"}, {"RK_PREGUARD_FDATASYNC_BURST": "0"}):
            with self.assertRaises(ValueError):
                self.pg.fdatasync_policy(env)

    def test_bad_config_fails_closed(self):
        env = dict(os.environ, RK_PREGUARD_FDATASYNC_BURST="0")
        r = subprocess.run([sys.executable, "-I", str(HERE / "preguard.py"), "check", "{}"],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 20, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith("TRIP bad preguard config"), r.stdout)

    def test_fdatasync_filter_logs_only_over_limit(self):
        import io
        lines = [
            '2026-12-07T21:49:49-06:00 h k3s[1]: {"level":"warn","msg":"slow fdatasync","took":"2.135065941s","expected-duration":"1s"}',
            '2026-12-07T21:49:50-06:00 h k3s[1]: {"level":"warn","msg":"slow fdatasync","took":"950ms","expected-duration":"1s"}',
            '2026-12-07T21:49:51-06:00 h k3s[1]: {"level":"warn","msg":"apply request took too long","took":"4s"}',
            '2026-12-07T21:49:52-06:00 h k3s[1]: {"level":"warn","msg":"slow fdatasync","took":"1m2s","expected-duration":"1s"}',
        ]
        out = io.StringIO()
        self.assertEqual(self.pg.fdatasync_filter(io.StringIO("\n".join(lines) + "\n"), out), 0)
        self.assertEqual(out.getvalue().splitlines(), [
            "2026-12-07T21:49:49-06:00 slow fdatasync 2.135s",
            "2026-12-07T21:49:52-06:00 slow fdatasync 62.000s",
        ])


if __name__ == "__main__":
    unittest.main()
