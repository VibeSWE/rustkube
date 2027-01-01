#!/usr/bin/env python3
"""Offline unit tests for tools/nightly-conformance (no network, no ssh, no cargo, no root).

Run: python3 -m unittest -v tools/nightly-conformance/test_unit.py
Covers: --help / argument and env validation of the shell entry points, gates.py, nightly-analyze.py
(regressions, ledger monotonicity), ratelimit.py, slice consistency, and a privacy scan of every
committed file in this directory, tools/colab-offload/, tools/certify/ and docs/process/."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
CERTIFY = REPO / "tools" / "certify"
PRIVACY_ROOTS = [HERE, CERTIFY, REPO / "tools" / "colab-offload", REPO / "docs" / "process"]

# Conventional Kubernetes defaults (pod network, kube-dns service IP), loopback/any, and the well-known cloud
# metadata resolver (setup-nspawn.sh's default node DNS on GCE) are allowed.
ALLOWED_IPS = {"10.244.0.0", "10.244.0.1", "10.96.0.10", "127.0.0.1", "0.0.0.0", "169.254.169.254"}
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
# The one email address meant to be public: the CNCF contact in tools/certify/product.json (read, never written here).
PUBLIC_CONTACT = json.loads((REPO / "tools" / "certify" / "product.json").read_text()).get("contact_email_address") or None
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
                # The CNCF product record must include its public contact address.
                if p == CERTIFY / "product.json" and line.strip() == '"contact_email_address": "me' '@vibeswe.dev",':
                    continue
                for rx, why in FORBIDDEN:
                    hits = [m.group(0) for m in rx.finditer(line)]
                    if why == "email address":
                        hits = [h for h in hits if h != PUBLIC_CONTACT]
                    if hits:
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

    def test_only_the_product_contact_email_is_allowed(self) -> None:
        self.assertTrue(PUBLIC_CONTACT and "@" in PUBLIC_CONTACT)
        with tempfile.TemporaryDirectory(dir=REPO / "tools" / "certify") as d:
            other = "someone" + "@" + "example.org"
            (pathlib.Path(d) / "x.txt").write_text(f"contact {PUBLIC_CONTACT}\nleak {other}\n")
            findings = privacy_findings([pathlib.Path(d)])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("email address", findings[0])
        self.assertIn(":2:", findings[0])

    def test_no_markdown_files(self) -> None:
        for root in PRIVACY_ROOTS:
            self.assertEqual([p for p in root.rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])


class BastionHostsTest(unittest.TestCase):
    def test_node_names_are_scoped_to_the_run(self):
        import runpy
        helper = runpy.run_path(str(HERE / "ssh_hosts.py"))
        resolve, update = helper["node_addresses"], helper["update_hosts"]
        rid = "abcd1234"
        nodes = [
            {"metadata": {"name": f"rk2n-{rid}-{role}"}, "status": {"addresses": [
                {"type": "ExternalIP", "address": "192.0.2.99"},
                {"type": "InternalIP", "address": "2001:db8::1"},
                {"type": "InternalIP", "address": f"192.0.2.{i}"}]}}
            for i, role in enumerate(("cp", "wk", "wk2"), 1)
        ]
        addresses = resolve(nodes, rid, 3)
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "hosts"
            original = b"127.0.0.1 localhost\n192.0.2.4 other # rk-e2e-ssh-1234abcd"
            path.write_bytes(original)
            update(path, rid, addresses)
            update(path, rid, addresses)
            for i, role in enumerate(("cp", "wk", "wk2"), 1):
                self.assertEqual(path.read_text().count(f"192.0.2.{i} rk2n-{rid}-{role} "), 1)
            update(path, rid, {})
            self.assertEqual(path.read_bytes(), original)
        for bad in (nodes[:2], nodes + nodes, nodes + [{"metadata": {"name": "foreign"}}]):
            with self.assertRaises(ValueError):
                resolve(bad, rid, 3)
        nodes[0]["status"]["addresses"].pop()
        with self.assertRaisesRegex(ValueError, "missing IPv4"):
            resolve(nodes, rid, 3)


class ShellEntryPointsTest(unittest.TestCase):
    def test_lab_disk_refuses_replacement_and_bad_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = pathlib.Path(tmp, "data.raw")
            script = str(HERE / "prepare-lab-disk.sh")
            for size in ("-1", "0", "1G"):
                self.assertNotEqual(run(["bash", script, str(image), size]).returncode, 0)
                self.assertFalse(image.exists())
            self.assertNotEqual(run(["bash", script, str(image), "32", "other"]).returncode, 0)
            self.assertFalse(image.exists())
            image.write_bytes(b"existing")
            self.assertNotEqual(run(["bash", script, str(image), "32"]).returncode, 0)
            self.assertEqual(image.read_bytes(), b"existing")
            self.assertEqual(list(image.parent.iterdir()), [image])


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
            r = run(["bash", str(HERE / "nightly-2n.sh"), "--server-node", "a", "--agent-node", "b", "--bin-dir", d],
                    {**base, "RK_2N_IFACE": "eth0;rm"})
            self.assertEqual(r.returncode, 2)
            self.assertIn(b"bad RK_2N_IFACE", r.stdout)
            self.assertEqual(os.listdir(d), [])
            for bad in ("10;rm", "3601", "-1"):
                r = run(["bash", str(HERE / "nightly-2n.sh"), "--server-node", "a", "--agent-node", "b", "--bin-dir", d],
                        {**base, "RK_2N_MVCC_STATS_SECS": bad})
                self.assertEqual(r.returncode, 2, bad)
                self.assertIn(b"bad RK_2N_MVCC_STATS_SECS", r.stdout)
            self.assertEqual(os.listdir(d), [])

    def test_collect_unit_logs_is_never_silent(self) -> None:
        # F-080: a missing run dir or no *.log files prints a NO_LOGS line (never an empty capture or a
        # literal '*.log' tail); present logs each get a `=== name` header.
        s = str(HERE / "collect-unit-logs.sh")
        with tempfile.TemporaryDirectory() as base:
            r = run(["sh", s, "abcd1234", "server", base])
            self.assertEqual(r.returncode, 0)
            self.assertTrue(r.stdout.startswith(b"NO_LOGS: run dir "), r.stdout)
            d = os.path.join(base, "rk2n-abcd1234-agent")
            os.makedirs(d)
            r = run(["sh", s, "abcd1234", "agent", base])
            self.assertTrue(r.stdout.startswith(b"NO_LOGS: no *.log files"), r.stdout)
            self.assertNotIn(b"tail:", r.stdout + r.stderr)
            for name, body in (("agent.log", b"a1\n"), ("rt.log", b"r1\n")):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(body)
            r = run(["sh", s, "abcd1234", "agent", base])
            self.assertEqual(r.stdout, b"=== agent.log\na1\n=== rt.log\nr1\n")
            for role in ("agent2", "agent3", "agent4", "agent5"):
                dest = os.path.join(base, f"rk2n-abcd1234-{role}")
                os.rename(d, dest)
                d = dest
                r = run(["sh", s, "abcd1234", role, base])
                self.assertEqual(r.returncode, 0, role)
                self.assertEqual(r.stdout, b"=== agent.log\na1\n=== rt.log\nr1\n", role)
            for bad in (["ab;cd", "agent", base], ["abcd1234", "etcd", base],
                        ["abcd1234", "agent1", base], ["abcd1234", "agent2/..", base]):
                r = run(["sh", s, *bad])
                self.assertEqual(r.returncode, 2, bad)
                self.assertTrue(r.stdout.startswith(b"NO_LOGS: bad "))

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


def _load_prepull():
    import importlib.util
    spec = importlib.util.spec_from_file_location("rk_nightly_prepull", HERE / "prepull.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeCluster:
    """kubectl stand-in: every pod becomes `outcome[image]` after `delay` polls."""

    def __init__(self, outcomes: dict[str, str], delay: int = 1, ns_exists: bool = False, delete_ok: bool = True):
        self.outcomes, self.delay, self.delete_ok = outcomes, delay, delete_ok
        self.ns = ns_exists
        self.pods: dict[str, list] = {}  # name -> [image, polls seen]
        self.max_active = 0
        self.deleted = False

    def __call__(self, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        ok = subprocess.CompletedProcess(args, 0, "", "")
        bad = subprocess.CompletedProcess(args, 1, "", "NotFound")
        if args[:2] == ("get", "namespace"):
            return ok if self.ns else bad
        if args[:2] == ("get", "serviceaccount"):
            return ok
        if args[:2] == ("apply", "-f"):
            doc = json.loads(stdin)
            if doc["kind"] == "Namespace":
                self.ns = True
            else:
                self.pods[doc["metadata"]["name"]] = [doc["spec"]["containers"][0]["image"], 0]
                live = sum(1 for img, _ in self.pods.values() if self.outcomes.get(img) != "gone")
                self.max_active = max(self.max_active, live)
            return ok
        if args[:2] == ("get", "pods"):
            items = []
            for name, st in self.pods.items():
                st[1] += 1
                out = self.outcomes[st[0]]
                if st[1] <= self.delay or out == "hang":
                    cs = [{"state": {"waiting": {"reason": "ContainerCreating"}}}]
                elif out == "pulled":
                    cs = [{"state": {"running": {}}}]
                elif out == "crash":
                    cs = [{"state": {"waiting": {"reason": "CrashLoopBackOff"}}}]
                else:
                    cs = [{"state": {"waiting": {"reason": out}}}]
                items.append({"metadata": {"name": name}, "status": {"containerStatuses": cs}})
                if out in ("pulled", "crash") and st[1] > self.delay:
                    self.outcomes[st[0]] = "gone"  # finished pods no longer count as in flight
            return subprocess.CompletedProcess(args, 0, json.dumps({"items": items}), "")
        if args[:2] == ("delete", "namespace"):
            self.deleted = True
            if self.delete_ok:
                self.ns = False
                return ok
            return bad
        raise AssertionError(f"unexpected kubectl {args}")


class PrepullTest(unittest.TestCase):
    pp = _load_prepull()

    def run_prepull(self, k: FakeCluster, images: list[str], timeout: float = 100, parallel: int = 2) -> dict:
        now = [0.0]
        return self.pp.prepull(k, "rk-prepull", images, timeout, parallel,
                               clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))

    def test_parse_image_list_drops_noise_unpullable_and_duplicates(self) -> None:
        text = "\n".join([
            "I1208 13:31:42.000 some log line",
            "registry.k8s.io/e2e-test-images/agnhost:2.56",
            "invalid.registry.k8s.io/invalid/alpine:3.1",
            "gcr.io/authenticated-image-pulling/alpine:3.7",
            "registry.k8s.io/etcd:3.6.4-0",
            "registry.k8s.io/e2e-test-images/agnhost:2.56",
            "registry.k8s.io/pause@sha256:" + "a" * 64,
            "",
        ])
        self.assertEqual(self.pp.parse_image_list(text), [
            "registry.k8s.io/e2e-test-images/agnhost:2.56",
            "registry.k8s.io/etcd:3.6.4-0",
            "registry.k8s.io/pause@sha256:" + "a" * 64,
        ])

    def test_classify(self) -> None:
        def pod(state):
            return {"status": {"containerStatuses": [{"state": state}]}}
        c = self.pp.classify
        self.assertEqual(c({}), "pending")
        self.assertEqual(c(pod({"waiting": {"reason": "ContainerCreating"}})), "pending")
        self.assertEqual(c(pod({"waiting": {"reason": "ErrImagePull"}})), "pending")  # retried by the kubelet
        self.assertEqual(c(pod({"waiting": {"reason": "ImagePullBackOff"}})), "failed:ImagePullBackOff")
        self.assertEqual(c(pod({"waiting": {"reason": "RunContainerError"}})), "pulled")
        self.assertEqual(c(pod({"running": {}})), "pulled")
        self.assertEqual(c(pod({"terminated": {"exitCode": 2}})), "pulled")

    def test_pod_manifest_reuses_pulled_images(self) -> None:
        m = self.pp.pod_manifest("rk-prepull", 7, "registry.k8s.io/etcd:3.6.4-0")
        self.assertEqual(m["metadata"]["name"], "prepull-007")
        self.assertEqual(m["spec"]["containers"][0]["imagePullPolicy"], "IfNotPresent")
        self.assertEqual(m["spec"]["restartPolicy"], "Never")
        self.assertFalse(m["spec"]["automountServiceAccountToken"])

    def test_pulls_with_bounded_parallelism_reports_failures_and_cleans_up(self) -> None:
        k = FakeCluster({"a/x:1": "pulled", "a/y:1": "crash", "a/z:1": "ImagePullBackOff", "a/w:1": "pulled", "a/v:1": "pulled"})
        r = self.run_prepull(k, ["a/x:1", "a/y:1", "a/z:1", "a/w:1", "a/v:1"], parallel=2)
        self.assertEqual(r["exit"], 0, r)
        self.assertEqual(sorted(r["pulled"]), ["a/v:1", "a/w:1", "a/x:1", "a/y:1"])
        self.assertEqual(r["failed"], {"a/z:1": "ImagePullBackOff"})
        self.assertEqual(r["timed_out"], [])
        self.assertLessEqual(k.max_active, 2)
        self.assertTrue(k.deleted and r["namespace_deleted"])

    def test_timeout_reports_unfinished_images_and_still_deletes(self) -> None:
        k = FakeCluster({"a/x:1": "pulled", "a/h:1": "hang", "a/q:1": "pulled"})
        r = self.run_prepull(k, ["a/h:1", "a/x:1", "a/q:1"], timeout=10, parallel=1)
        self.assertEqual(r["exit"], 0)
        self.assertEqual(r["timed_out"], ["a/h:1", "a/x:1", "a/q:1"])
        self.assertTrue(r["namespace_deleted"])

    def test_refuses_existing_namespace_without_touching_it(self) -> None:
        k = FakeCluster({}, ns_exists=True)
        r = self.run_prepull(k, ["a/x:1"])
        self.assertEqual(r["exit"], 4)
        self.assertFalse(k.deleted)

    def test_undeletable_namespace_is_exit_5(self) -> None:
        k = FakeCluster({"a/x:1": "pulled"}, delete_ok=False)
        r = self.run_prepull(k, ["a/x:1"])
        self.assertEqual(r["exit"], 5)
        self.assertFalse(r["namespace_deleted"])

    def test_main_usage_and_list_images_errors(self) -> None:
        self.assertEqual(self.pp.main([]), 2)
        base = ["--e2e", "/nonexistent/e2e.test", "--kubectl", "kubectl", "--kubeconfig", "kc"]
        self.assertEqual(self.pp.main([*base, "--parallel", "0"]), 2)
        self.assertEqual(self.pp.main([*base, "--namespace", "Bad_NS"]), 2)
        self.assertEqual(self.pp.main(base), 3)
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d) / "e2e.test"
            fake.write_text("#!/bin/sh\necho 'just a log line'\n")
            fake.chmod(0o755)
            self.assertEqual(self.pp.main(["--e2e", str(fake), "--kubectl", "kubectl", "--kubeconfig", "kc"]), 3)

    def test_wired_opt_in_into_the_slice_runner(self) -> None:
        one = (HERE / "run-one.sh").read_text()
        self.assertIn('if [ "${RK_PREPULL:-0}" = 1 ]; then', one)
        self.assertIn("GIVEUP prepull-cleanup", one)
        self.assertLess(one.index("GIVEUP node-up"), one.index('python3 "$C/prepull.py"'))
        self.assertLess(one.index('python3 "$C/prepull.py"'), one.index('run-slice.sh" "$SL"'))
        nightly = (HERE / "nightly.sh").read_text()
        self.assertIn("prepull.py,coredns.json", nightly)
        self.assertIn("PROCS RK_PREPULL; do", nightly)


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
    def _line(sha: str, passed: int, reg: int, mode: str = "full", status: str = "complete", qual: str = "1") -> str:
        return (f"2026-01-01\t{sha}\t{passed}/467\tregressions={reg}\tnew=0\tmode={mode}\tstatus={status}\tdir=d"
                + (f"\tqualifying={qual}" if qual else ""))

    def test_negative_non_qualifying_runs_never_count(self) -> None:
        for qual in ("0", ""):  # an iteration (non-RC) run, and a pre-policy-19 line without the field
            with self.subTest(qual=qual):
                out = self._gates([self._line("aaaaaaaa", 467, 0, qual=qual), self._line("aaaaaaaa", 467, 0, qual=qual)])
                self.assertIn("conformance-70: not yet (0 full run(s)", out)
                self.assertNotIn("READY", out)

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

    def test_incomplete_lines_never_count(self) -> None:
        inc = "2026-01-01\teeeeeeee\t462/467\tregressions=-\tnew=-\tmode=full\tstatus=incomplete\tdir=d\tqualifying=1"
        out = self._gates([inc, inc.replace("eeeeeeee", "ffffffff")])
        self.assertIn("conformance-70: not yet (0 full run(s)", out)
        self.assertIn("latest full run 0/467", out)

    def test_hundred_needs_same_build(self) -> None:
        out = self._gates([self._line("aaaaaaaa", 467, 0)])
        self.assertIn("1 of 2: confirm with a second full run on aaaaaaaa", out)
        out = self._gates([self._line("aaaaaaaa", 467, 0), self._line("aaaaaaaa", 467, 0)])
        self.assertIn("conformance-100: READY", out)
        out = self._gates([self._line("aaaaaaaa", 467, 0), self._line("bbbbbbbb", 467, 0)])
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

    def _junit(self, cases: dict[str, str], special: str = "") -> str:
        xs = []
        for name, st in cases.items():
            n = name.replace("&", "&amp;").replace('"', "&quot;")
            body = {"passed": "", "failed": '<failure message="boom">trace</failure>', "skipped": "<skipped/>",
                    "interrupted": '<error message="interrupted by User" type="interrupted"></error>'}[st]
            xs.append(f'<testcase name="[It] {n}" status="{st}" time="1.5">{body}</testcase>')
        props = f'<properties><property name="SpecialSuiteFailureReason" value="{special}"></property></properties>'
        return '<?xml version="1.0"?><testsuites><testsuite>' + props + "".join(xs) + "</testsuite></testsuites>"

    def _setup(self, root: pathlib.Path, meta: str = "", slices: dict[str, list[str]] | None = None):
        nb, tools, out = root / "nightly", root / "tools", root / "nightly" / "2026-01-02-bbbbbbbb"
        (tools / "slices").mkdir(parents=True)
        (out / "slices").mkdir(parents=True)
        for sl, ids in (slices or {"s00": self.IDS}).items():
            (tools / "slices" / f"{sl}.ids").write_text("\n".join(ids) + "\n")
        (tools / "multinode.txt").write_text(self.IDS[3] + "\n")
        (tools / "vacuous.txt").write_text("")
        (nb / "pass-ledger.txt").write_text(self.IDS[1] + "\n" + self.IDS[2] + "\n")
        (out / "META").write_text("DATE=2026-01-02\nSHA8=bbbbbbbb\nSHA=" + "b" * 40 + "\n" + meta)
        (out / "ledger.toml").write_text(self._ledger_toml({}))
        return nb, tools, out

    def _analyze(self, nb, tools, out, mode="full", status="complete") -> str:
        r = run([sys.executable, "-I", str(HERE / "nightly-analyze.py"), str(out), str(nb), str(tools), mode, status])
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.decode().strip()

    def _write(self, out, sl, cases, special=""):
        (out / "slices" / sl).mkdir(parents=True, exist_ok=True)
        (out / "slices" / sl / "junit_01.xml").write_text(self._junit(cases, special))

    def _statuses(self, out) -> dict[str, str]:
        return {r["id"]: r["status"] for r in json.loads((out / "results.json").read_text())}

    def test_negative_interrupted_suite_is_incomplete_and_never_counts(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d))
            ledger_before = (nb / "pass-ledger.txt").read_text()
            # The suite was interrupted: the spec it was running is "interrupted", the ones it never
            # reached are reported as skipped. Neither is a result.
            self._write(out, "s00", {self.IDS[0]: "passed", self.IDS[1]: "interrupted", self.IDS[2]: "skipped",
                                     self.IDS[3]: "skipped"}, special="Interrupted by User")
            line = self._analyze(nb, tools, out)
            self.assertTrue(line.startswith("INCOMPLETE=slices-all+interrupted-3 "), line)
            self.assertNotIn("REGRESSIONS=", line)
            st = self._statuses(out)
            self.assertEqual([st[i] for i in self.IDS], ["passed", "interrupted", "interrupted", "interrupted"])
            diff = (out / "diff.txt").read_text()
            self.assertNotIn("REGRESSION\t", diff)
            self.assertIn("INCOMPLETE_SLICE\ts00\tsuite: Interrupted by User", diff)
            self.assertIn("**Result: INCOMPLETE", (out / "summary.md").read_text())
            self.assertEqual((nb / "pass-ledger.txt").read_text(), ledger_before)

    def test_negative_spec_interrupted_alone_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d))
            self._write(out, "s00", {self.IDS[0]: "passed", self.IDS[1]: "interrupted", self.IDS[2]: "passed",
                                     self.IDS[3]: "passed"})
            self.assertTrue(self._analyze(nb, tools, out).startswith("INCOMPLETE=interrupted-1 "))

    def test_negative_missing_result_or_slice_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            self._write(out, "s00", {self.IDS[0]: "passed"})  # IDS[1] has no result; s01 never wrote JUnit
            line = self._analyze(nb, tools, out)
            self.assertTrue(line.startswith("INCOMPLETE=slices-s01+interrupted-2+notrun-1 "), line)
            self.assertEqual(self._statuses(out)[self.IDS[1]], "notrun")

    def test_negative_harness_marked_slice_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="INCOMPLETE_SLICES=s00 \n")
            self._write(out, "s00", {i: "passed" for i in self.IDS})
            self.assertTrue(self._analyze(nb, tools, out).startswith("INCOMPLETE=slices-all "))
            self.assertFalse((out / "diff.txt").read_text().count("REGRESSION\t"))

    def test_negative_requested_status_not_complete(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d))
            self._write(out, "s00", {i: "passed" for i in self.IDS})
            self.assertTrue(self._analyze(nb, tools, out, status="stopped").startswith("INCOMPLETE=status-stopped "))

    def test_partial_scope_excludes_unscheduled_slices_only(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="SLICES=s00\n",
                                         slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            self._write(out, "s00", {self.IDS[0]: "passed", self.IDS[1]: "passed"})
            self.assertEqual(self._analyze(nb, tools, out, mode="partial"), "PASS=2 RAN=2 REGRESSIONS=0 NEW=2")
            self.assertEqual(self._statuses(out)[self.IDS[2]], "unscheduled")

    def test_focus_run_scope_is_the_focused_specs(self) -> None:
        # nightly-2n.sh --focus: META SLICES lists every slice (one JUnit linked into each); the scope is FOCUS.
        with tempfile.TemporaryDirectory() as d:
            all_slices = "SLICES=s00 s01\nTOPOLOGY=two-node\n"
            focus = "FOCUS=" + re.escape(self.IDS[0]) + "|" + re.escape(self.IDS[3]) + "\n"
            nb, tools, out = self._setup(pathlib.Path(d) / "a", meta=all_slices + focus,
                                         slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            for sl in ("s00", "s01"):
                self._write(out, sl, {self.IDS[0]: "passed", self.IDS[3]: "failed"})
            self.assertEqual(self._analyze(nb, tools, out, mode="partial"), "PASS=1 RAN=2 REGRESSIONS=0 NEW=1")
            st = self._statuses(out)
            self.assertEqual([st[i] for i in self.IDS], ["passed", "unscheduled", "unscheduled", "failed"])
            # A focus that does not compile keeps every id in scope: fail closed (INCOMPLETE, not a smaller scope).
            nb, tools, out = self._setup(pathlib.Path(d) / "b", meta=all_slices + "FOCUS=([unclosed\n",
                                         slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            for sl in ("s00", "s01"):
                self._write(out, sl, {self.IDS[0]: "passed", self.IDS[3]: "failed"})
            self.assertTrue(self._analyze(nb, tools, out, mode="partial").startswith("INCOMPLETE=notrun-2 "))

    def test_negative_focus_matching_nothing_is_incomplete_not_green(self) -> None:
        # F-055: a FOCUS typo selects no ledger id and ginkgo ran nothing: never PASS=0 RAN=0 REGRESSIONS=0.
        with tempfile.TemporaryDirectory() as d:
            meta = "SLICES=s00 s01\nTOPOLOGY=two-node\nFOCUS=nomatch-typo\n"
            nb, tools, out = self._setup(pathlib.Path(d), meta=meta,
                                         slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            for sl in ("s00", "s01"):
                self._write(out, sl, {i: "skipped" for i in self.IDS})
            line = self._analyze(nb, tools, out, mode="partial")
            self.assertTrue(line.startswith("INCOMPLETE=scope-empty "), line)
            self.assertNotIn("REGRESSIONS=", line)
            self.assertEqual(set(self._statuses(out).values()), {"unscheduled"})
        # The same for a slice-partial run that names no slice.
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="SLICES=\n")
            self.assertTrue(self._analyze(nb, tools, out, mode="partial").startswith("INCOMPLETE=scope-empty "))

    def test_negative_focus_container_match_failure_is_a_regression(self) -> None:
        # F-055: ginkgo matches FOCUS against the container + leaf name, so it can run (and fail) a spec
        # whose ledger id the analyzer's search misses. That spec is in scope: its failure is a
        # regression (it is in the pass ledger), never "unscheduled" in a complete run.
        with tempfile.TemporaryDirectory() as d:
            meta = "SLICES=s00 s01\nTOPOLOGY=two-node\nFOCUS=" + re.escape(self.IDS[0]) + "\n"
            nb, tools, out = self._setup(pathlib.Path(d), meta=meta,
                                         slices={"s00": self.IDS[:2], "s01": self.IDS[2:]})
            cases = {self.IDS[0]: "passed", self.IDS[1]: "skipped", self.IDS[2]: "failed", self.IDS[3]: "skipped"}
            for sl in ("s00", "s01"):
                self._write(out, sl, cases)
            self.assertEqual(self._analyze(nb, tools, out, mode="partial"), "PASS=1 RAN=2 REGRESSIONS=1 NEW=1")
            st = self._statuses(out)
            self.assertEqual([st[i] for i in self.IDS], ["passed", "unscheduled", "failed", "unscheduled"])
            self.assertIn("REGRESSION\ts01\t" + self.IDS[2], (out / "diff.txt").read_text())

    def test_multinode_specs_count_on_a_two_node_venue(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            cases = {self.IDS[0]: "passed", self.IDS[1]: "passed", self.IDS[2]: "passed", self.IDS[3]: "failed"}
            nb, tools, out = self._setup(root)
            self._write(out, "s00", cases)
            self.assertEqual(self._analyze(nb, tools, out), "PASS=3 RAN=4 REGRESSIONS=0 NEW=3")
            self.assertEqual(self._statuses(out)[self.IDS[3]], "multinode")
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="TOPOLOGY=two-node (server + agent)\n")
            self._write(out, "s00", cases)
            self._analyze(nb, tools, out)
            self.assertEqual(self._statuses(out)[self.IDS[3]], "failed")

    def test_the_two_node_run_writes_the_topology_the_analysis_counts(self) -> None:
        sh = (HERE / "nightly-2n.sh").read_text()
        lines = [ln for ln in sh.splitlines() if ln.startswith(("TOPO=", '[ ${#NODES[@]} != 2 ] || TOPO=', "meta TOPOLOGY "))]
        self.assertEqual(len(lines), 3)
        self.assertIn('two_node = "two-node" in meta.get("TOPOLOGY", "")', (HERE / "nightly-analyze.py").read_text())
        for nodes, two in (("a b", True), ("a b c", False)):
            r = run(["bash", "-c", f"NODES=({nodes}); meta() {{ echo \"$1=$2\"; }}\n" + "\n".join(lines)])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual("two-node" in r.stdout.decode(), two, r.stdout)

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
            # pass-ledger.txt is retired: read as a baseline, never written. Not qualifying: no proposal.
            self.assertEqual((nb / "pass-ledger.txt").read_text(), self.IDS[2] + "\n")
            self.assertFalse((out / "ledger-proposed.toml").exists())
            self.assertIn("Qualifying | no", summary)

    def _ledger_toml(self, statuses: dict[str, str]) -> str:
        head = 'schema_version = 1\nkubernetes_version = "v1.38.0"\nwire_content_type = "application/vnd.kubernetes.protobuf"\n'
        return head + "".join(f'\n[[tests]]\nid = "{i}"\nstatus = "{statuses.get(i, "pending")}"\ntrack = "t"\n'
                              for i in self.IDS)

    def test_qualifying_full_run_proposes_monotonic_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="QUALIFYING=1\nRC_ID=rc9\nTOPOLOGY=two-node\n")
            (nb / "pass-ledger.txt").unlink()
            (out / "ledger.toml").write_text(self._ledger_toml({self.IDS[2]: "pass"}))
            self._write(out, "s00", {self.IDS[0]: "passed", self.IDS[1]: "failed", self.IDS[2]: "passed",
                                     self.IDS[3]: "passed"})
            self.assertEqual(self._analyze(nb, tools, out),
                             "PASS=3 RAN=4 REGRESSIONS=0 NEW=3 QUALIFYING=1 LEDGER_PROPOSED=2")
            prop = tomllib.loads((out / "ledger-proposed.toml").read_text())
            got = {t["id"]: (t["status"], t.get("since")) for t in prop["tests"]}
            self.assertEqual(got, {self.IDS[0]: ("pass", "bbbbbbbb"), self.IDS[1]: ("pending", None),
                                   self.IDS[2]: ("pass", None), self.IDS[3]: ("pass", "bbbbbbbb")})
            self.assertEqual(prop["wire_content_type"], "application/vnd.kubernetes.protobuf")
            self.assertIn("RC rc9", (out / "summary.md").read_text())

    def test_negative_qualifying_run_without_any_baseline_is_incomplete(self) -> None:
        # rc1 47501ab1: the VM had no pass-ledger.txt / seed, so 23 ledger passes that failed read REGRESSIONS=0.
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d), meta="QUALIFYING=1\nRC_ID=rc9\nTOPOLOGY=two-node\n")
            (nb / "pass-ledger.txt").unlink()
            self._write(out, "s00", {self.IDS[0]: "passed", self.IDS[1]: "failed", self.IDS[2]: "failed",
                                     self.IDS[3]: "passed"})
            self.assertTrue(self._analyze(nb, tools, out).startswith("INCOMPLETE=baseline-empty "))
            self.assertFalse((out / "ledger-proposed.toml").exists())
            # The same run with the retired pass-ledger present reports its regressions.
            (nb / "pass-ledger.txt").write_text(self.IDS[1] + "\n" + self.IDS[2] + "\n")
            self.assertTrue(self._analyze(nb, tools, out).startswith("PASS=2 RAN=4 REGRESSIONS=2 "))
            # A non-qualifying iteration run never counts anyway: unchanged behavior.
            (nb / "pass-ledger.txt").unlink()
            (out / "META").write_text("DATE=2026-01-02\nSHA8=bbbbbbbb\nSHA=" + "b" * 40 + "\nTOPOLOGY=two-node\n")
            self.assertTrue(self._analyze(nb, tools, out).startswith("PASS=2 RAN=4 REGRESSIONS=0 "))

    def test_negative_ledger_pass_that_fails_is_a_regression(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            nb, tools, out = self._setup(pathlib.Path(d))
            (nb / "pass-ledger.txt").unlink()
            (out / "ledger.toml").write_text(self._ledger_toml({self.IDS[0]: "pass"}))
            self._write(out, "s00", {self.IDS[0]: "failed", self.IDS[1]: "passed", self.IDS[2]: "passed",
                                     self.IDS[3]: "failed"})
            self.assertTrue(self._analyze(nb, tools, out).startswith("PASS=2 RAN=4 REGRESSIONS=1 "))

    def test_negative_timing_sensitive_parallel_pass_never_counts(self) -> None:
        ts = self.IDS[0]
        cases = {ts: "passed", self.IDS[1]: "passed", self.IDS[2]: "passed", self.IDS[3]: "passed"}
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            nb, tools, out = self._setup(root, meta="QUALIFYING=1\nPROCS=4\nE2E_EXTRA_ARGS=\n")
            (tools / "timing-sensitive.txt").write_text(ts + "\n")
            (nb / "pass-ledger.txt").write_text(ts + "\n")  # previously passing: still no regression
            self._write(out, "s00", cases)
            self.assertTrue(self._analyze(nb, tools, out).startswith("PASS=2 RAN=4 REGRESSIONS=0 "))
            self.assertEqual(self._statuses(out)[ts], "timing-parallel")
            self.assertEqual(self._statuses(out)[self.IDS[3]], "multinode")  # R2: single-node pass never counts
            prop = tomllib.loads((out / "ledger-proposed.toml").read_text())
            self.assertEqual({t["id"]: t["status"] for t in prop["tests"]}[ts], "pending")
            self.assertFalse((nb / "serial-passes.tsv").exists())

    def test_serial_default_flag_pass_unlocks_timing_sensitive_spec(self) -> None:
        ts = self.IDS[0]
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # Non-default flags or a non-qualifying build: a serial pass is not recorded.
            for meta in ("QUALIFYING=1\nPROCS=1\nE2E_EXTRA_ARGS=--x\nSLICES=s00\n", "PROCS=1\nSLICES=s00\n"):
                nb, tools, out = self._setup(root / str(len(meta)), meta=meta, slices={"s00": [ts], "s01": self.IDS[1:]})
                (tools / "timing-sensitive.txt").write_text(ts + "\n")
                self._write(out, "s00", {ts: "passed"})
                self._analyze(nb, tools, out, mode="partial")
                self.assertFalse((nb / "serial-passes.tsv").exists(), meta)
            # A qualifying scoped serial run at default flags records it ...
            nb, tools, out = self._setup(root / "ok", meta="QUALIFYING=1\nPROCS=1\nE2E_EXTRA_ARGS=\nSLICES=s00\n",
                                         slices={"s00": [ts], "s01": self.IDS[1:]})
            (tools / "timing-sensitive.txt").write_text(ts + "\n")
            self._write(out, "s00", {ts: "passed"})
            self.assertEqual(self._analyze(nb, tools, out, mode="partial"), "PASS=1 RAN=1 REGRESSIONS=0 NEW=1 QUALIFYING=1 LEDGER_PROPOSED=0")
            self.assertEqual((nb / "serial-passes.tsv").read_text().split("\t")[:2], ["b" * 40, ts])
            # ... and a later parallel full run on the SAME sha then counts its pass.
            full = nb / "2026-01-03-bbbbbbbb"
            (full / "slices").mkdir(parents=True)
            (full / "META").write_text("DATE=2026-01-03\nSHA8=bbbbbbbb\nSHA=" + "b" * 40 + "\nQUALIFYING=1\nPROCS=4\n")
            (full / "ledger.toml").write_text((out / "ledger.toml").read_text())
            self._write(full, "s00", {ts: "passed"})
            self._write(full, "s01", {i: "passed" for i in self.IDS[1:3]} | {self.IDS[3]: "failed"})
            self._analyze(nb, tools, full)
            self.assertEqual(self._statuses(full)[ts], "passed")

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
        self.assertEqual(len(seen), 467)
        for i in (HERE / "multinode.txt").read_text().splitlines():
            self.assertIn(i, seen)

    def test_shell_syntax(self) -> None:
        for p in sorted(HERE.glob("*.sh")):
            r = run(["bash", "-n", str(p)])
            self.assertEqual(r.returncode, 0, f"{p.name}: {r.stderr.decode()}")


class PreguardPolicyTest(unittest.TestCase):
    """preguard.py: the shadow-soak slow-fdatasync rule, fail closed on bad config or any error."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rk_preguard", HERE / "preguard.py")
        cls.pg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.pg)

    def scan(self, *took: float, rule=None) -> dict:
        lines = "\n".join(f'{{"level":"warn","msg":"slow fdatasync","took":"{t}s"}}' for t in took)
        return self.pg.ss.scan_k3s_journal(lines, rule or self.pg.fdatasync_rule({}))

    def test_default_rule_is_the_shadow_soak_rule(self):
        rule = self.pg.fdatasync_rule({})
        self.assertEqual(rule, self.pg.ss.FDATASYNC_RULE_DEFAULTS)
        trip = self.pg.ss.fdatasync_trip
        self.assertIsNone(trip(self.scan()))
        self.assertIsNone(trip(self.scan(2.1, 1.9)))                      # two > 1 s: under the burst count
        self.assertEqual(trip(self.scan(1.1, 1.2, 1.3))["condition"], "burst")
        self.assertIn("single", trip(self.scan(rule["max_secs"]))["condition"])  # >= max_secs trips alone

    def test_overrides_validated_and_old_knobs_refused(self):
        rule = self.pg.fdatasync_rule({"RK_PREGUARD_FDATASYNC_MAX_SECS": "2", "RK_PREGUARD_FDATASYNC_BURST_COUNT": "1",
                                       "RK_PREGUARD_FDATASYNC_BURST_SECS": "1"})
        self.assertEqual(self.pg.ss.fdatasync_trip(self.scan(1.5, rule=rule))["condition"], "burst")
        for env in ({"RK_PREGUARD_FDATASYNC_BURST_COUNT": "0"}, {"RK_PREGUARD_FDATASYNC_MAX_SECS": "x"},
                    {"RK_PREGUARD_FDATASYNC_BURST_SECS": "9", "RK_PREGUARD_FDATASYNC_MAX_SECS": "3"},
                    {"RK_PREGUARD_FDATASYNC_TRIP_SECS": "2.999"}, {"RK_PREGUARD_FDATASYNC_BURST": "3"}):
            with self.assertRaises(ValueError, msg=env):
                self.pg.fdatasync_rule(env)

    def test_bad_config_and_errors_fail_closed(self):
        for extra, base in (({"RK_PREGUARD_FDATASYNC_BURST_COUNT": "0"}, "{}"),
                            ({}, "not json")):  # a crashing check is a tripped check
            r = subprocess.run([sys.executable, "-I", str(HERE / "preguard.py"), "check", base],
                               env=dict(os.environ, **extra), capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 20, r.stdout + r.stderr)
            self.assertTrue(r.stdout.startswith("TRIP"), r.stdout)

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

class TwoNodeFailClosedTest(unittest.TestCase):
    """nightly-2n.sh host safety: refuses unguarded/uncapped runs on a host with the guarded unit, and
    never tears down (or does anything) on the nodes once the host guard has tripped. Host tools are stubs."""

    def setUp(self):
        import shutil
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)
        tools = self.d / "tools"
        shutil.copytree(HERE, tools / "nightly-conformance", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO / "tools" / "shadow-soak", tools / "shadow-soak", ignore=shutil.ignore_patterns("__pycache__"))
        h = tools / "two-node-cluster"; h.mkdir()
        self.log = self.d / "calls.log"
        stubs = {
            h / "run.sh": f'echo "run.sh $*" >> {self.log}\nexit 0\n',
            self.d / "home/.local/bin/systemctl": 'case "$1" in cat) exit 0;; show) echo 2;; is-active) echo active;; esac\nexit 0\n',
            self.d / "home/.local/bin/journalctl": f'case " $* " in *" -f "*) exit 0;; esac\ncat {self.d}/journal 2>/dev/null\nexit 0\n',
            self.d / "home/.local/bin/ssh": f'echo "ssh $*" >> {self.log}\nexit 0\n',
        }
        for path, body in stubs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/bin/bash\n" + body)
            path.chmod(0o755)
        self.script = tools / "nightly-conformance" / "nightly-2n.sh"
        self.env = {"HOME": str(self.d / "home"), "RK_REPO": str(REPO), "RK_NIGHTLY_HOME": str(self.d / "nh"),
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin")}

    def tearDown(self):
        self.tmp.cleanup()

    def run2n(self, *args, extra_env=None):
        env = {**self.env, **(extra_env or {})}
        return subprocess.run(["bash", str(self.script), "--server-node", "venue-a", "--agent-node", "venue-b", *args],
                              env=env, capture_output=True, text=True, timeout=120)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_extended_spec_is_separate_from_conformance_and_cleanup(self):
        common = ["--cap-cmd", "true", "--extended-spec", "[sig-network] example"]
        for extra, env in [
            (["--bin-dir", str(self.d), "--focus", "example"], {}),
            (["--cleanup-run", "abcdefgh"], {}),
            (["--bin-dir", str(self.d)], {"RK_RC_MANIFEST": "manifest"}),
        ]:
            r = self.run2n(*common, *extra, extra_env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("--extended-spec cannot be combined", r.stdout)
            self.assertEqual(self.calls(), [])

    def test_refuses_uncapped_or_unguarded_when_host_runs_the_unit(self):
        r = self.run2n("--bin-dir", str(self.d))
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("--cap-cmd", r.stdout)
        r = self.run2n("--bin-dir", str(self.d), "--cap-cmd", "true", extra_env={"RK_NIGHTLY_GUARD": "0"})
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("RK_NIGHTLY_GUARD=0 is not allowed", r.stdout)
        self.assertEqual(self.run2n("--cleanup-run", "BAD").returncode, 2)
        self.assertEqual(self.run2n("--bin-dir", str(self.d), "--uncap-cmd", "true").returncode, 2)
        self.assertFalse((self.d / "nh").exists())  # refused before any state is written
        self.assertEqual(self.calls(), [])

    def test_cleanup_runs_capped_and_under_the_guard(self):
        r = self.run2n("--cleanup-run", "abcd1234", "--cap-cmd", f"echo cap >> {self.log}",
                       "--uncap-cmd", f"echo uncap >> {self.log}")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.calls(), ["cap", "run.sh teardown --server-host venue-a --agent-host venue-b --run-id abcd1234", "uncap"])
        self.assertIn("DONE cleanup of abcd1234 status=complete teardown_rc=0", r.stdout)

    def test_no_teardown_after_a_guard_trip(self):
        (self.d / "journal").write_text(
            '{"level":"warn","msg":"slow fdatasync","took":"5.1s","expected-duration":"1s"}\n')
        r = self.run2n("--cleanup-run", "abcd1234", "--cap-cmd", f"sleep 3; echo cap >> {self.log}",
                       "--uncap-cmd", f"echo uncap >> {self.log}")
        self.assertEqual(r.returncode, 20, r.stdout)
        self.assertNotIn("teardown", "\n".join(self.calls()))  # fail closed: no teardown I/O after a trip
        self.assertIn("uncap", self.calls())
        out = next((self.d / "nh" / "nightly").glob("*-2n*"))
        self.assertEqual((out / "PENDING_CLEANUP").read_text().strip(), "abcd1234")
        self.assertIn("STILL PENDING", r.stdout)

    def stub_venue(self):
        b = self.d / "home/.local/bin"
        (b / "systemctl").write_text("#!/bin/bash\n[ \"$1\" != cat ]\n")  # no guarded unit here
        (b / "ssh").write_text(f"""#!/bin/bash
while [ "$1" = -o ]; do shift 2; done
# Both ends of the tar pipe log concurrently. Append each call and newline together.
args="$*"
printf 'ssh %s\\n' "${{args//$'\\n'/ }}" >> {self.log}
case "$*" in *"cmp -s - SHA256SUMS"*)
    # Only venue-a already has the requested build.
    [ "$1" = venue-a ] && cmp -s - {self.d}/bins/SHA256SUMS
    exit $? ;;
esac
case "$*" in *"cat /var/lib"*) echo kubeconfig;; *SETUP_OK*) echo SETUP_OK;; *client.kubeconfig\\'*|*"tar -x -C"*) cat >/dev/null;; esac
""")
        (b / "scp").write_text(f"""#!/bin/bash
echo "scp ${{@: -2}}" >> {self.log}
case "${{@: -1}}" in *:*) ;; *) d=$(mktemp -d); echo '<testsuites/>' > $d/junit_01.xml; echo EXIT=0 > $d/ginkgo.log; tar czf "${{@: -1}}" -C $d .; rm -r $d;; esac
""")
        (b / "scp").chmod(0o755)
        bins = self.d / "bins"
        bins.mkdir()
        for n in ("rustkube-server-single", "rustkube", "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
            (bins / n).write_text(n)
        subprocess.run("sha256sum * > S && mv S SHA256SUMS", shell=True, cwd=bins, check=True)
        return bins

    def test_failed_up_preserves_bounded_diagnostics_without_live_kubectl(self):
        bins = self.stub_venue()
        harness = self.d / "tools/two-node-cluster/run.sh"
        harness.write_text("""#!/bin/bash
if [ "$1" = up ]; then
  printf '[two-node-cluster] FAIL schedule-nodeselector: ImagePullBackOff %09000d\n' 0
  exit 1
fi
""")
        r = self.run2n("--bin-dir", str(bins), "--sha", "HEAD", "--focus", "x", "--no-rerun",
                       extra_env={"RK_NIGHTLY_GUARD": "0", "RK_2N_DEBUG_CAPTURE": "1"})
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("cluster-up-failed", r.stdout)
        capture = next((self.d / "nh" / "nightly").glob("*/debug/cluster.txt")).read_bytes()
        self.assertIn(b"ImagePullBackOff", capture)
        self.assertLessEqual(len(capture), 8192)
        self.assertFalse(any("--kubeconfig" in call for call in self.calls()))

    def test_e2e_client_gets_the_suite_and_nothing_else(self):
        # RK_2N_E2E_CLIENT: ginkgo and its results move to a host that is not a node; the cluster stays on the nodes.
        bins = self.stub_venue()
        for client, where in (("", "venue-a"), ("venue-c", "venue-c")):
            with self.subTest(client=client):
                self.log.unlink(missing_ok=True)
                r = self.run2n("--bin-dir", str(bins), "--sha", "HEAD", "--focus", "x", "--no-rerun", extra_env={
                    "RK_NIGHTLY_GUARD": "0", "RK_2N_E2E_SSH": "1", "RK_2N_E2E_CLIENT": client})
                self.assertIn("main:", r.stdout, r.stdout + r.stderr)
                calls = self.calls()
                hosts = lambda part: {re.match(r"(?:ssh |scp .* )(venue-\w)", c).group(1)  # noqa: E731
                                      for c in calls if part in c and re.match(r"(?:ssh |scp .* )venue-", c)}
                self.assertEqual(hosts("setsid"), {where})
                self.assertEqual(hosts("sudo -n python3 -I - "), {where})
                self.assertEqual(sum("sudo -n python3 -I - " in c for c in calls), 2)  # install and remove
                self.assertEqual(hosts("tar czf"), {where})
                self.assertEqual(hosts("rk-setup-node.sh"), {"venue-a", "venue-b", where})
                self.assertEqual(hosts("cd /opt/rk-2n-"), {"venue-a", "venue-b"})  # no RustKube on the client
                self.assertEqual(hosts("cmp -s - SHA256SUMS"), {"venue-a", "venue-b"})
                self.assertEqual(hosts("sudo -n tar -xJf"), {"venue-b"})
                self.assertEqual(hosts("get nodes -o wide"), {"venue-a"})
                self.assertEqual(hosts("client.kubeconfig"), {"venue-c"} if client else set())
                self.assertEqual(hosts("tar -x -C /var/lib/rk-e2e-ssh"), {"venue-c"} if client else set())
                up = [c for c in calls if c.startswith("run.sh up")]
                self.assertEqual(len(up), 1)
                self.assertNotIn("venue-c", up[0])


class RcQualifyTest(unittest.TestCase):
    """R3 / policy 19: a qualifying run refuses binaries that are not the RC build (e.g. thin LTO or
    --profile gate iteration binaries); the check is the harness's own rc_qualify function."""

    @staticmethod
    def _fn(script: str) -> str:
        text = (HERE / script).read_text()
        m = re.search(r"(?ms)^rc_qualify\(\) \{.*?^\}$", text)
        assert m, script
        return m.group(0)

    def test_negative_wrong_profile_binaries_refused(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("rc_unit", HERE.parent / "release-candidate" / "test_unit.py")
        rcu = importlib.util.module_from_spec(spec); spec.loader.exec_module(rcu)
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            repo, sha = rcu._make_fake_repo(root)
            rcbins, iterbins = root / "rcbins", root / "iterbins"
            rcu._make_fake_bins(rcbins); rcu._make_fake_bins(iterbins)
            (iterbins / "rustkube-server-single").write_bytes(b"#!/bin/sh\n# thin LTO iteration build\n")
            for b in (rcbins, iterbins):
                r = subprocess.run("sha256sum rustkube-server-single rustkube-anchor > SHA256SUMS", shell=True, cwd=b)
                self.assertEqual(r.returncode, 0)
            self.assertEqual(rcu.rc.main(["cut", "--rc-id", "rc1", "--commit", sha, "--branch", "t3/wave5-batch",
                                          "--repo", str(repo), "--from-bin-dir", str(rcbins), "--out-dir",
                                          str(root / "rc")]), 0)
            manifest = root / "rc" / "rc1" / "manifest.json"
            for script in ("nightly.sh", "nightly-2n.sh"):
                harness = ("set -u; say() { echo \"$*\"; }; meta() { echo \"$1=$2\" >> \"$OUT/META\"; }\n"
                           + self._fn(script) + '\nrc_qualify "$1"; echo "rc=$? QUAL=${QUAL:-0}"\n')
                def go(bins, commit, man):
                    o = root / f"out-{script}-{bins.name}-{commit[:4]}-{bool(man)}"; o.mkdir()
                    env = {**os.environ, "T": str(HERE), "SHA": commit, "OUT": str(o), "RK_RC_MANIFEST": man}
                    r = subprocess.run(["bash", "-c", harness, "x", str(bins)], env=env, capture_output=True, text=True)
                    meta_p = o / "META"
                    return r.stdout.strip().splitlines()[-1], meta_p.read_text() if meta_p.exists() else ""
                with self.subTest(script=script):
                    last, meta = go(rcbins, sha, str(manifest))
                    self.assertEqual(last, "rc=0 QUAL=1"); self.assertIn("QUALIFYING=1\nRC_ID=rc1", meta)
                    last, meta = go(iterbins, sha, str(manifest))
                    self.assertEqual(last, "rc=1 QUAL=0"); self.assertNotIn("QUALIFYING", meta)
                    last, _ = go(rcbins, "f" * 40, str(manifest))  # RC for another commit
                    self.assertEqual(last, "rc=1 QUAL=0")
                    last, meta = go(iterbins, sha, "")  # no manifest: an iteration run, never qualifying
                    self.assertEqual(last, "rc=0 QUAL=0"); self.assertIn("QUALIFYING=0", meta)


if __name__ == "__main__":
    unittest.main()
