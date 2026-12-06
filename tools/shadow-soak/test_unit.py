#!/usr/bin/env python3
"""Unit tests for `shadow_soak.py` (no cluster, no systemd, no network).

Run: ``python3 -m unittest discover -s tools/shadow-soak -p 'test_unit.py' -v``
and again with ``PYTHONOPTIMIZE=1`` (safety checks never use ``assert``).
Every cluster, systemd and ``/proc`` interaction goes through a fake
:class:`World`; the `rk-shadow-mirror` contract fixtures in ``fixtures/`` are
copied verbatim from ``crates/rk-shadow-mirror`` at the pinned commit and are
re-checked against the crate sources whenever those are reachable.
"""

from __future__ import annotations

import ast
import collections
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import shadow_soak as ss  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


USAGE = read(os.path.join(FIXTURES, "rk-shadow-mirror-usage.txt"))
METRICS = read(os.path.join(FIXTURES, "rk-shadow-mirror-metrics.prom"))
DiskUsage = collections.namedtuple("DiskUsage", "total used free")

RK_VERSION = {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "rustkube",
              "compiler": "rustc", "goVersion": "rustc", "platform": "linux/amd64"}
K3S_VERSION = {"major": "1", "minor": "33", "gitVersion": "v1.33.4+k3s1",
               "gitCommit": "0123456789abcdef0123456789abcdef01234567", "compiler": "gc", "goVersion": "go1.24"}
MUTATING_KUBECTL = {"apply", "create", "delete", "patch", "replace", "edit", "scale", "label", "annotate",
                    "drain", "cordon", "uncordon", "taint", "rollout", "set", "run", "expose", "cp", "exec"}


def metrics_text(**overrides: float) -> str:
    """The pinned exposition with selected values replaced."""
    out = []
    for line in METRICS.splitlines():
        name = line.split(" ", 1)[0]
        short = name.replace("rk_shadow_mirror_", "")
        if not line.startswith("#") and short in overrides:
            line = f"{name} {overrides[short]:g}"
        out.append(line)
    return "\n".join(out) + "\n"


class Cluster:
    def __init__(self, server: str, version: dict[str, str], uids: dict[str, str],
                 can_i: Optional[dict[str, bool]] = None) -> None:
        self.server = server
        self.version = version
        self.uids = uids
        self.can_i = can_i if can_i is not None else {v: v in ("get", "list", "watch")
                                                     for v in ("get", "list", "watch", *ss.SOURCE_FORBIDDEN_VERBS)}
        self.readyz = (True, "ok")
        self.metrics = "apiserver_storage_db_total_size_in_bytes{cluster=\"a\"} 1048576\napiserver_storage_objects{resource=\"pods\"} 12\n"
        self.items: dict[str, list[dict[str, Any]]] = {p: [] for p in ss.DEFAULT_QUIESCE_PATHS}
        self.rv = 100
        self.bump_on_list = False

    def get_raw(self, path: str) -> tuple[int, str, str]:
        if path == "/version":
            return 0, json.dumps(self.version), ""
        if path == "/readyz":
            ok, body = self.readyz
            return (0, body, "") if ok else (1, "", body)
        if path == "/metrics":
            return 0, self.metrics, ""
        m = re.match(r"^/api/v1/namespaces/([a-z0-9-]+)$", path)
        if m:
            uid = self.uids.get(m.group(1))
            if uid is None:
                return 1, "", "Error from server (NotFound): namespaces not found"
            return 0, json.dumps({"metadata": {"name": m.group(1), "uid": uid}}), ""
        if path in self.items:
            if self.bump_on_list:
                self.rv += 1
            items = self.items[path] + [{"metadata": {"name": "x", "namespace": "d", "uid": "u",
                                                      "resourceVersion": str(self.rv)}}]
            return 0, json.dumps({"items": items}), ""
        return 1, "", "Error from server (NotFound): the server could not find the requested resource"


class World:
    """Fake subprocess/HTTP/proc/disk environment recording every call."""

    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        self.calls: list[list[str]] = []
        self.clusters: dict[tuple[str, str], Cluster] = {}
        self.http: dict[str, tuple[Optional[int], str]] = {}
        self.http_seq: dict[str, list[tuple[Optional[int], str]]] = {}
        self.help_text = USAGE
        self.verify_results: list[tuple[int, str]] = []
        self.unit = {"ActiveState": "active", "MainPID": "4242", "NRestarts": "0"}
        self.tcp_open_result = False
        self.free = 500 * ss.GIB
        self.now = 1_800_000_000.0
        self.slept: list[float] = []
        self.proc_root = os.path.join(tmp, "proc")
        os.makedirs(self.proc_root)
        self.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["/opt/rk/bin/rk-shadow-mirror", "mirror"])
        self.out = io.StringIO()
        self.err = io.StringIO()

    def set_proc(self, pid: int, rss_kib: int, fds: int, argv: list[str]) -> None:
        d = os.path.join(self.proc_root, str(pid))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "fd"))
        with open(os.path.join(d, "status"), "w") as fh:
            fh.write(f"Name:\trk-shadow-mirro\nVmPeak:\t 999999 kB\nVmRSS:\t {rss_kib} kB\n")
        for i in range(fds):
            open(os.path.join(d, "fd", str(i)), "w").close()
        with open(os.path.join(d, "cmdline"), "wb") as fh:
            fh.write(b"\0".join(a.encode() for a in argv) + b"\0")

    def drop_proc(self, pid: int) -> None:
        shutil.rmtree(os.path.join(self.proc_root, str(pid)), ignore_errors=True)

    # -- Env members
    def run(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        prog = os.path.basename(argv[0])
        if prog == "kubectl":
            kc = ctx = ""
            rest = []
            for a in argv[1:]:
                if a.startswith("--kubeconfig="):
                    kc = a.split("=", 1)[1]
                elif a.startswith("--context="):
                    ctx = a.split("=", 1)[1]
                elif a.startswith("--request-timeout="):
                    pass
                else:
                    rest.append(a)
            cl = self.clusters.get((os.path.realpath(kc), ctx))
            if cl is None:
                return 1, "", f"no fake cluster for {kc!r} ctx {ctx!r}"
            if rest[:2] == ["get", "--raw"]:
                return cl.get_raw(rest[2])
            if rest[:2] == ["config", "view"]:
                return 0, json.dumps({"clusters": [{"name": "c", "cluster": {"server": cl.server}}]}), ""
            if rest[:2] == ["auth", "can-i"]:
                ans = cl.can_i.get(rest[2], False)
                return (0 if ans else 1), ("yes\n" if ans else "no\n"), ""
            return 1, "", "unsupported"
        if prog == "systemctl":
            if "show" in argv:
                props = [a.split("=", 1)[1] for a in argv if a.startswith("--property=")]
                return 0, "".join(f"{p}={self.unit.get(p, '')}\n" for p in props), ""
            if "stop" in argv:
                self.unit.update({"ActiveState": "inactive", "MainPID": "0"})
                self.drop_proc(4242)
                return 0, "", ""
            if "disable" in argv:
                return 0, "", ""
        if prog == "journalctl":
            return 0, "2026-12-05T00:00:00+0000 host rk-shadow-mirror[4242]: ok\n", ""
        if prog == "rk-shadow-mirror":
            if argv[1:] == ["--help"]:
                return 0, self.help_text, ""
            if argv[1:2] == ["verify"]:
                rc, out = self.verify_results.pop(0)
                return rc, out, ""
        return 127, "", f"unexpected command {argv!r}"

    def http_get(self, url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
        if self.http_seq.get(url):
            return self.http_seq[url].pop(0)
        return self.http.get(url, (None, "connection refused"))

    def env(self) -> ss.Env:
        return ss.Env(run=self.run, http_get=self.http_get, tcp_open=lambda h, p, t: self.tcp_open_result,
                      now=lambda: self.now, sleep=self.slept.append, proc_root=self.proc_root,
                      disk_usage=lambda p: DiskUsage(0, 0, self.free), stdout=self.out, stderr=self.err)

    def kubectl_subcommands(self) -> list[list[str]]:
        out = []
        for c in self.calls:
            if os.path.basename(c[0]) == "kubectl":
                out.append([a for a in c[1:] if not a.startswith("--kubeconfig=") and not a.startswith("--context=")
                            and not a.startswith("--request-timeout=")])
        return out


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="shadow-soak-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.w = World(self.tmp)
        self.src_kc = self._file("src.kubeconfig", "apiVersion: v1\nkind: Config\n")
        self.tgt_kc = self._file("tgt.kubeconfig", "apiVersion: v1\nkind: Config\n")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(self.state)
        self.wal = os.path.join(self.tmp, "data", "store", "wal")
        os.makedirs(self.wal)
        self._file("data/store/wal/seg-000001", "x" * 4096)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        self.bin = self._file("bin/rk-shadow-mirror", "#!/bin/sh\nexit 0\n", 0o755)
        self.src = Cluster("https://src.cluster.invalid:6443", K3S_VERSION,
                           {"kube-system": "uid-src-ks", "default": "uid-src-def", "kube-public": "uid-src-pub"})
        self.tgt = Cluster("https://tgt.cluster.invalid:6443", RK_VERSION,
                           {"kube-system": "uid-tgt-ks", "default": "uid-tgt-def"},
                           can_i={})
        self.w.clusters[(os.path.realpath(self.src_kc), "")] = self.src
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = self.tgt
        self.metrics_url = "http://127.0.0.1:9474/metrics"
        self.readyz_url = "http://127.0.0.1:9474/readyz"
        self.w.http[self.metrics_url] = (200, METRICS)
        self.w.http[self.readyz_url] = (200, "ok\n")
        self.ledger = os.path.join(self.state, "soak-ledger.jsonl")

    def _file(self, rel: str, content: str, mode: int = 0o600) -> str:
        p = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)
        os.chmod(p, mode)
        return p

    def common(self) -> list[str]:
        return ["--source-kubeconfig", self.src_kc, "--target-kubeconfig", self.tgt_kc,
                "--mirror-bin", self.bin, "--state-dir", self.state]

    def run_main(self, argv: list[str]) -> tuple[int, str, str]:
        self.w.out = io.StringIO()
        self.w.err = io.StringIO()
        rc = ss.main(argv, self.w.env())
        return rc, self.w.out.getvalue(), self.w.err.getvalue()

    def assert_never_mutates_clusters(self) -> None:
        for sub in self.w.kubectl_subcommands():
            self.assertNotIn(sub[0], MUTATING_KUBECTL, sub)
            ss.ReadOnlyKubectl.check_allowed(sub)  # raises on anything non-read-only


# ---------------------------------------------------------------------------
# rk-shadow-mirror contract
# ---------------------------------------------------------------------------


def _crate_source(rel: str) -> Optional[str]:
    path = os.path.join(REPO, "crates", "rk-shadow-mirror", "src", rel)
    if os.path.isfile(path):
        return read(path)
    try:
        return subprocess.run(["git", "-C", REPO, "show", f"{ss.MIRROR_CONTRACT_COMMIT}:crates/rk-shadow-mirror/src/{rel}"],
                              capture_output=True, text=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None


class ContractTests(Base):
    def test_usage_fixture_flags_equal_harness_flag_set(self) -> None:
        self.assertEqual(ss.parse_usage_flags(USAGE), set(ss.MIRROR_ALL_FLAGS))

    def test_fixture_matches_crate_usage_when_available(self) -> None:
        src = _crate_source("cli.rs")
        if src is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        m = re.search(r'pub const USAGE: &str = "\\\n(.*?)";\n', src, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), USAGE)
        parsed = set(re.findall(r'^\s+"(--[a-z-]+)"(?: \|[^=]*)? =>', src, re.M))
        parsed |= set(re.findall(r'"-h" \| "(--help)"', src))
        self.assertEqual(parsed, set(ss.MIRROR_ALL_FLAGS), "apply_flag() match arms drifted")
        self.assertIn('"mirror" | "run"', src)
        self.assertIn('"verify" =>', src)

    def test_metrics_match_crate_when_available(self) -> None:
        src = _crate_source("metrics.rs")
        if src is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        body = src[src.index("pub fn encode_prometheus"):src.index("fn write_counter")]
        pairs = re.findall(r'write_(counter|gauge)\(\s*&mut out,\s*"([a-z_]+)"', body)
        self.assertEqual([n for k, n in pairs if k == "counter"], list(ss.MIRROR_COUNTERS))
        self.assertEqual([n for k, n in pairs if k == "gauge"], list(ss.MIRROR_GAUGES))
        ready = src[src.index("pub fn is_ready"):src.index("pub(crate) fn attach_held_source")]
        for g in ss.READINESS_ZERO_GAUGES:
            self.assertIn(g.replace("rk_shadow_mirror_", "") + ".get() == 0", ready)
        self.assertIn('"/readyz"', src)
        self.assertIn("StatusCode::SERVICE_UNAVAILABLE", src)

    def test_anchor_namespaces_and_identity_match_crates_when_available(self) -> None:
        eng = _crate_source("engine.rs")
        if eng is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        m = re.search(r"IDENTITY_ANCHOR_NAMESPACES: \[&str; 3\] = \[(.*?)\];", eng)
        self.assertEqual(tuple(re.findall(r'"([^"]+)"', m.group(1))), ss.IDENTITY_ANCHOR_NAMESPACES)
        disc = os.path.join(REPO, "crates", "rk-apiserver", "src", "discovery.rs")
        if os.path.isfile(disc):
            text = read(disc)
            self.assertIn('"gitCommit": "rustkube"', text)
            self.assertIn('"compiler": "rustc"', text)

    def test_metrics_fixture_parses_all_eighteen(self) -> None:
        values, problems = ss.mirror_metrics(ss.parse_prometheus(METRICS))
        self.assertEqual(problems, [])
        self.assertEqual(len(values), 18)
        self.assertEqual(values["rk_shadow_mirror_unhealthy_watchers"], 0)
        self.assertEqual(values["rk_shadow_mirror_bootstrap_complete"], 1)

    def test_prometheus_parser_labels_types_and_garbage(self) -> None:
        p = ss.parse_prometheus('# TYPE a counter\na{x="1",y="q\\"z"} 2\na{x="2"} 3 1700000000\nb 1e3\nnot a metric line here\n')
        self.assertEqual(p.value("a"), 5.0)
        self.assertEqual(p.value("b"), 1000.0)
        self.assertEqual(p.types["a"], "counter")
        self.assertEqual(p.bad_lines, 1)
        self.assertIsNone(p.value("missing"))

    def test_metrics_contract_detects_missing_and_wrong_type(self) -> None:
        text = METRICS.replace("# TYPE rk_shadow_mirror_errors_total counter", "# TYPE rk_shadow_mirror_errors_total gauge")
        text = "\n".join(l for l in text.splitlines() if not l.startswith("rk_shadow_mirror_held_objects"))
        _, problems = ss.mirror_metrics(ss.parse_prometheus(text))
        self.assertIn("missing rk_shadow_mirror_held_objects", problems)
        self.assertTrue(any("errors_total has TYPE gauge" in p for p in problems))


# ---------------------------------------------------------------------------
# read-only kubectl + endpoint normalization
# ---------------------------------------------------------------------------


class ReadOnlyKubectlTests(unittest.TestCase):
    def test_allowlist(self) -> None:
        ok = [["get", "--raw", "/version"], ["config", "view", "--minify", "-o", "json"],
              ["auth", "can-i", "create", "*.*", "--all-namespaces"], ["version"]]
        for args in ok:
            ss.ReadOnlyKubectl.check_allowed(args)
        bad = [["apply", "-f", "x.yaml"], ["delete", "ns", "default"], ["get", "pods"],
               ["get", "--raw", "relative"], ["get", "--raw", "/api/v1/pods?watch=true"],
               ["config", "view", "--raw"], ["config", "use-context", "x"], ["patch", "node", "n"],
               ["auth", "reconcile", "-f", "x"], ["create", "ns", "x"], []]
        for args in bad:
            with self.assertRaises(ss.SoakError, msg=args):
                ss.ReadOnlyKubectl.check_allowed(args)

    def test_normalize_endpoint_matches_rust_semantics(self) -> None:
        n = ss.normalize_endpoint
        self.assertEqual(n("https://LOCALHOST:6443/"), n("https://127.0.0.1:6443"))
        self.assertEqual(n("https://[::1]:6443"), "https://loopback:6443")
        self.assertEqual(n("https://example.invalid"), "https://example.invalid:443")
        self.assertEqual(n("http://example.invalid"), "http://example.invalid:80")
        self.assertNotEqual(n("https://a.invalid:6443"), n("https://b.invalid:6443"))
        self.assertNotEqual(n("https://a.invalid:6443"), n("https://a.invalid:6444"))

    def test_loopback_hostport(self) -> None:
        self.assertTrue(ss.is_loopback_hostport("127.0.0.1:9474"))
        self.assertTrue(ss.is_loopback_hostport("[::1]:9474"))
        self.assertFalse(ss.is_loopback_hostport("0.0.0.0:9474"))
        self.assertFalse(ss.is_loopback_hostport("198.51.100.3:9474"))
        self.assertFalse(ss.is_loopback_hostport("127.0.0.1"))


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------


class PreflightTests(Base):
    def preflight(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal, *extra])
        doc = json.loads(out) if out.strip() else {}
        self.assert_never_mutates_clusters()
        return rc, {c["name"]: c for c in doc.get("checks", [])}

    def test_happy_path(self) -> None:
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, json.dumps(checks, indent=1))
        for name in ("distinct_kubeconfig", "distinct_endpoints", "distinct_cluster_uids", "target_is_rustkube",
                     "source_not_rustkube", "source_credentials_readonly", "source_credentials_can_read",
                     "mirror_binary", "mirror_flags_match", "state_dir_space", "target_wal_space",
                     "status_addr_loopback", "target_readyz", "harness_flags_known"):
            self.assertTrue(checks[name]["ok"], name)

    def test_refuses_same_kubeconfig_and_context(self) -> None:
        rc, out, _ = self.run_main(["preflight", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.src_kc, "--mirror-bin", self.bin, "--state-dir", self.state])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_kubeconfig"]["ok"])
        self.assertNotIn("target_is_rustkube", checks, "must stop before touching identities")

    def test_refuses_same_endpoint_via_loopback_aliases(self) -> None:
        self.src.server = "https://localhost:6443/"
        self.tgt.server = "https://127.0.0.1:6443"
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_endpoints"]["ok"])

    def test_refuses_same_cluster_uid(self) -> None:
        self.tgt.uids["default"] = self.src.uids["default"]
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_cluster_uids"]["ok"])
        self.assertIn("same cluster", checks["distinct_cluster_uids"]["detail"])

    def test_refuses_unprovable_distinctness(self) -> None:
        self.tgt.uids = {}
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_cluster_uids"]["ok"])

    def test_refuses_non_rustkube_target(self) -> None:
        self.tgt.version = dict(K3S_VERSION)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_is_rustkube"]["ok"])
        half = dict(RK_VERSION, gitCommit="deadbeef")
        self.tgt.version = half
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_is_rustkube"]["ok"], "compiler alone is not enough")

    def test_refuses_rustkube_source_swapped(self) -> None:
        self.src.version = dict(RK_VERSION)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_not_rustkube"]["ok"])

    def test_refuses_writable_source_credentials_unless_overridden(self) -> None:
        self.src.can_i["delete"] = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_readonly"]["ok"])
        rc, checks = self.preflight("--allow-writable-source-credentials")
        self.assertEqual(rc, 0)
        self.assertTrue(checks["source_credentials_readonly"].get("warning"))

    def test_refuses_source_without_watch(self) -> None:
        self.src.can_i["watch"] = False
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_can_read"]["ok"])

    def test_refuses_world_readable_kubeconfig(self) -> None:
        os.chmod(self.src_kc, 0o644)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_kubeconfig_file"]["ok"])

    def test_refuses_binary_missing_flag(self) -> None:
        self.w.help_text = USAGE.replace("--status-addr", "--status-address")
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("--status-addr", checks["mirror_flags_match"]["detail"])

    def test_refuses_missing_binary_and_low_space(self) -> None:
        self.w.free = 1024
        rc, out, _ = self.run_main(["preflight", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.tgt_kc, "--mirror-bin", "/nonexistent/rk-shadow-mirror",
                                    "--state-dir", self.state, "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["mirror_binary"]["ok"])
        self.assertFalse(checks["state_dir_space"]["ok"])
        self.assertFalse(checks["target_wal_space"]["ok"])

    def test_refuses_public_status_addr_and_root(self) -> None:
        rc, checks = self.preflight("--status-addr", "0.0.0.0:9474", "--run-as-user", "root")
        self.assertEqual(rc, 1)
        self.assertFalse(checks["status_addr_loopback"]["ok"])
        self.assertFalse(checks["run_as_non_root"]["ok"])

    def test_template_placeholders_refused(self) -> None:
        rc, out, _ = self.run_main(["preflight", "--config", os.path.join(HERE, "soak-config.template.json")])
        self.assertEqual(rc, 1)
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertFalse(checks["no_placeholders"]["ok"])
        self.assertEqual(self.w.kubectl_subcommands(), [], "no cluster contact with placeholder kubeconfigs")

    def test_missing_required_is_usage_error(self) -> None:
        rc, _, err = self.run_main(["preflight", "--target-kubeconfig", self.tgt_kc])
        self.assertEqual(rc, 2)
        self.assertIn("--source-kubeconfig", err)


# ---------------------------------------------------------------------------
# render-unit
# ---------------------------------------------------------------------------


def unit_exec_argv(unit: str) -> list[str]:
    m = re.search(r"^ExecStart=(.*?)(?=^\w+=)", unit, re.S | re.M)
    raw = m.group(1).replace("\\\n", " ")
    return [a.replace("%%", "%").replace("$$", "$") for a in shlex.split(raw)]


def rust_parse_args(args: list[str]) -> dict[str, Any]:
    """Python twin of cli.rs `parse_args`/`apply_flag` (raises on what Rust rejects)."""
    idx = 0
    mode = "continuous"
    out: dict[str, Any] = {"exclude": [], "include": [], "exclusive": False}
    if args and args[0] in ("mirror", "run"):
        idx = 1
    elif args and args[0] == "verify":
        mode, idx = "verify", 1
    while idx < len(args):
        flag, _, inline = args[idx].partition("=")
        if flag in ss.MIRROR_VALUE_FLAGS:
            if inline:
                val, idx = inline, idx + 1
            else:
                if idx + 1 >= len(args):
                    raise ValueError(f"{flag} requires a value")
                val, idx = args[idx + 1], idx + 2
            if flag == "--exclude-gvr":
                out["exclude"].append(val)
            elif flag == "--include-gvr":
                out["include"].append(val)
            else:
                out[flag] = val
        elif flag == "--exclusive-passive-target":
            out["exclusive"] = inline in ("", "true")
            idx += 1
        elif flag in ("--once", "--verify", "--json"):
            out[flag] = True
            idx += 1
        else:
            raise ValueError(f"unknown flag {flag!r}")
    for req in ("--source-kubeconfig", "--target-kubeconfig"):
        if req not in out:
            raise ValueError(f"missing {req}")
    out["mode"] = "once" if out.get("--once") else mode
    return out


class RenderUnitTests(Base):
    def render(self, *extra: str) -> tuple[int, str, str]:
        return self.run_main(["render-unit", *self.common(), *extra])

    def test_unit_flags_parse_with_rust_parser(self) -> None:
        rc, unit, _ = self.render("--exclude-gvr", "v1/secrets", "--exclude-gvr", "events.k8s.io",
                                  "--include-gvr", "apps", "--source-context", "src-ctx",
                                  "--exclusive-passive-target", "--max-concurrency", "8")
        self.assertEqual(rc, 0)
        argv = unit_exec_argv(unit)
        self.assertEqual(argv[0], self.bin)
        self.assertEqual(argv[1], "mirror")
        parsed = rust_parse_args(argv[1:])
        self.assertEqual(parsed["mode"], "continuous")
        self.assertEqual(parsed["--source-kubeconfig"], self.src_kc)
        self.assertEqual(parsed["--target-kubeconfig"], self.tgt_kc)
        self.assertEqual(parsed["--source-context"], "src-ctx")
        self.assertEqual(parsed["--status-addr"], "127.0.0.1:9474")
        self.assertEqual(parsed["--max-concurrency"], "8")
        self.assertEqual(parsed["--list-page-size"], "500")
        self.assertEqual(parsed["--reconcile-interval-secs"], "300")
        self.assertEqual(parsed["exclude"], ["v1/secrets", "events.k8s.io"])
        self.assertEqual(parsed["include"], ["apps"])
        self.assertTrue(parsed["exclusive"])
        self.assertNotIn("--once", parsed)
        self.assertNotIn("--verify", parsed)
        self.assertLessEqual({a for a in argv if a.startswith("--")}, ss.parse_usage_flags(USAGE))

    def test_isolation_flag_only_when_attested(self) -> None:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0)
        self.assertNotIn("--exclusive-passive-target", unit_exec_argv(unit))
        self.assertIn("WITHOUT --exclusive-passive-target", err)

    def test_hardening_directives(self) -> None:
        _, unit, _ = self.render("--run-as-group", "rk-shadow")
        for directive in ("User=rk-shadow", "Group=rk-shadow", "ProtectSystem=strict", "PrivateTmp=yes",
                          "NoNewPrivileges=yes", "ProtectHome=read-only", "PrivateDevices=yes",
                          "MemoryMax=2G", "MemoryHigh=1536M", "LimitNOFILE=65536", "TasksMax=512",
                          "CapabilityBoundingSet=\n", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                          "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
                          "RestartPreventExitStatus=2", "UMask=0077", "KillSignal=SIGTERM"):
            self.assertIn(directive, unit)
        self.assertNotRegex(unit, r"(?m)^User=root")

    def test_refusals(self) -> None:
        cases = [
            ("--run-as-user", "root"),
            ("--run-as-user", "0"),
            ("--status-addr", "0.0.0.0:9474"),
            ("--status-addr", "192.0.2.10:9474"),
            ("--memory-max", "lots"),
        ]
        for flag, value in cases:
            rc, _, err = self.render(flag, value)
            self.assertEqual(rc, 2, (flag, value, err))
        rc, _, err = self.run_main(["render-unit", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.src_kc, "--mirror-bin", self.bin])
        self.assertEqual(rc, 2)
        self.assertIn("identical", err)
        rc, _, _ = self.run_main(["render-unit", "--source-kubeconfig", "rel.kc", "--target-kubeconfig",
                                  self.tgt_kc, "--mirror-bin", self.bin])
        self.assertEqual(rc, 2)
        rc, _, _ = self.render("--exclude-gvr", 'v1/"secrets"')
        self.assertEqual(rc, 2)

    def test_systemd_escaping(self) -> None:
        self.assertEqual(ss.systemd_quote("/a/b"), "/a/b")
        self.assertEqual(ss.systemd_quote("/a b/c%d$e"), '"/a b/c%%d$$e"')
        for bad in ('a"b', "a\\b", "a\nb", ""):
            with self.assertRaises(ss.SoakError):
                ss.systemd_quote(bad)

    def test_health_timer_units(self) -> None:
        unit_dir = os.path.join(self.tmp, "units")
        os.makedirs(unit_dir)
        cfg = self._file("cfg/soak.json", "{}")
        out = os.path.join(unit_dir, "rk-shadow-mirror.service")
        rc, _, _ = self.render("--out", out, "--health-timer-dir", unit_dir, "--soak-config-path", cfg)
        self.assertEqual(rc, 0)
        svc = read(os.path.join(unit_dir, "rk-shadow-soak-health.service"))
        timer = read(os.path.join(unit_dir, "rk-shadow-soak-health.timer"))
        self.assertIn("check-health", svc)
        self.assertIn(f"--config {cfg}", svc)
        self.assertIn(f"ReadWritePaths={self.state}", svc)
        self.assertIn("OnUnitActiveSec=5min", timer)
        self.assertTrue(os.path.isfile(out))


# ---------------------------------------------------------------------------
# check-health
# ---------------------------------------------------------------------------


class CheckHealthTests(Base):
    def sample(self, *extra: str, advance: float = 300.0, **metric_overrides: float) -> tuple[int, dict[str, Any]]:
        self.w.now += advance
        if metric_overrides:
            self.w.http[self.metrics_url] = (200, metrics_text(**metric_overrides))
        rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service",
                                    "--target-wal-dir", self.wal, *extra])
        self.assert_never_mutates_clusters()
        return rc, json.loads(out)

    def progress(self, i: int, **kw: float) -> dict[str, float]:
        base = {"source_gets_total": 1200 + i, "bookmarks_total": 300 + i}
        base.update(kw)
        return base

    def slos(self, rec: dict[str, Any]) -> set[str]:
        return {v["slo"] for v in rec["violations"]}

    def test_healthy_sample_appends_ledger(self) -> None:
        rc, rec = self.sample()
        self.assertEqual(rc, 0, rec["violations"])
        self.assertTrue(rec["healthy"])
        self.assertEqual(rec["process"]["rss_bytes"], 200 * 1024 * 1024)
        self.assertEqual(rec["process"]["open_fds"], 40)
        self.assertEqual(rec["storage"]["wal_bytes"], 4096)
        self.assertEqual(rec["target"]["version"]["gitCommit"], "rustkube")
        self.assertEqual(rec["target"]["storage"]["apiserver_storage_db_total_size_in_bytes"], 1048576)
        ledger = ss.read_ledger(self.ledger)
        self.assertEqual(len(ledger.records), 1)
        self.assertEqual(oct(os.stat(self.ledger).st_mode & 0o777), "0o600")

    def test_unhealthy_watcher_violates(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample(**self.progress(1, unhealthy_watchers=1))
        self.assertEqual(rc, 1)
        self.assertIn("unhealthy_watchers", self.slos(rec))
        self.assertIn("mirror_readyz", self.slos(rec))
        self.assertNotIn("mirror_readyz_metrics_inconsistent", self.slos(rec))

    def test_readyz_503_with_held_report(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\nheld: v1/services default/x is held: address outside range\n")
        rc, rec = self.sample(**self.progress(1, held_objects=1))
        self.assertEqual(rc, 1)
        self.assertIn("mirror_readyz", self.slos(rec))
        self.assertIn("held_objects", self.slos(rec))
        self.assertIn("held: v1/services", rec["mirror"]["readyz_detail"])

    def test_readyz_metrics_inconsistency_after_recheck(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample()
        self.assertIn("mirror_readyz_metrics_inconsistent", self.slos(rec))
        # A transition between the two scrapes is absorbed by the recheck.
        self.w.http_seq[self.readyz_url] = [(503, "not ready\n"), (200, "ok\n")]
        rc, rec = self.sample(**self.progress(2))
        self.assertNotIn("mirror_readyz_metrics_inconsistent", self.slos(rec))

    def test_unreachable_mirror(self) -> None:
        del self.w.http[self.metrics_url]
        del self.w.http[self.readyz_url]
        rc, rec = self.sample()
        self.assertEqual(rc, 1)
        self.assertTrue({"mirror_readyz", "mirror_metrics"} <= self.slos(rec))

    def test_bootstrap_incomplete_and_pending(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample(bootstrap_complete=0, pending_gvrs=3)
        self.assertTrue({"mirror_bootstrap", "pending_gvrs"} <= self.slos(rec))

    def test_high_error_delta(self) -> None:
        self.sample(**self.progress(1, errors_total=3))
        rc, rec = self.sample(**self.progress(2, errors_total=4))
        self.assertEqual(rc, 0, rec["violations"])
        rc, rec = self.sample(**self.progress(3, errors_total=40))
        self.assertEqual(rc, 1)
        self.assertIn("error_rate", self.slos(rec))
        self.assertEqual(rec["derived"]["errors_delta"], 36)

    def test_restart_detected_from_counter_reset_and_nrestarts(self) -> None:
        self.sample(**self.progress(10))
        rc, rec = self.sample(**self.progress(0, source_gets_total=5, creates_total=1))
        self.assertIn("mirror_restarted", self.slos(rec))
        self.sample(**self.progress(20))
        self.w.unit["NRestarts"] = "1"
        rc, rec = self.sample(**self.progress(21))
        self.assertIn("mirror_restarted", self.slos(rec))

    def test_watch_stall(self) -> None:
        self.sample(**self.progress(1))
        for _ in range(6):
            rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rec["derived"]["watch_stall_secs"], 1800.0)
        self.assertEqual(rc, 0)
        rc, rec = self.sample(**self.progress(1))
        self.assertIn("watch_stall", self.slos(rec))
        rc, rec = self.sample(**self.progress(2))
        self.assertNotIn("watch_stall", self.slos(rec))

    def test_memory_leak_threshold(self) -> None:
        for i in range(12):
            self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["rk-shadow-mirror"])
            rc, _ = self.sample(**self.progress(i))
            self.assertEqual(rc, 0)
        self.w.set_proc(4242, rss_kib=290 * 1024, fds=40, argv=["rk-shadow-mirror"])
        rc, rec = self.sample(**self.progress(13))
        self.assertEqual(rc, 0, "+45% stays under the 50% ratio")
        self.assertEqual(rec["derived"]["rss_baseline_bytes"], 200 * 1024 * 1024)
        self.w.set_proc(4242, rss_kib=400 * 1024, fds=40, argv=["rk-shadow-mirror"])
        rc, rec = self.sample(**self.progress(14))
        self.assertEqual(rc, 1)
        self.assertIn("rss_leak", self.slos(rec))

    def test_absolute_rss_and_fd_limits(self) -> None:
        self.w.set_proc(4242, rss_kib=3 * 1024 * 1024, fds=20, argv=["rk-shadow-mirror"])
        rc, rec = self.sample("--slo", "max_open_fds=10")
        self.assertTrue({"rss_max", "open_fds"} <= self.slos(rec))

    def test_rss_probe_required(self) -> None:
        self.w.unit["MainPID"] = "0"
        rc, rec = self.sample()
        self.assertIn("rss_unmonitored", self.slos(rec))
        rc, rec = self.sample("--slo", "require_rss_probe=false", **self.progress(5))
        self.assertNotIn("rss_unmonitored", self.slos(rec))

    def test_target_identity_rechecked_every_sample(self) -> None:
        self.tgt.version = dict(K3S_VERSION)
        rc, rec = self.sample()
        self.assertIn("target_identity", self.slos(rec))
        self.tgt.version = dict(RK_VERSION)
        self.tgt.readyz = (False, "[-]etcd failed")
        rc, rec = self.sample(**self.progress(2))
        self.assertIn("target_readyz", self.slos(rec))

    def test_wal_limits(self) -> None:
        rc, rec = self.sample("--slo", "max_wal_bytes=1000")
        self.assertIn("wal_size", self.slos(rec))
        self.w.free = 10
        rc, rec = self.sample(**self.progress(3))
        self.assertTrue({"wal_free", "state_free"} <= self.slos(rec))

    def test_drift_transient_vs_persistent_and_cadence(self) -> None:
        diff = lambda name: {"gvr": "v1/configmaps", "namespace": "d", "name": name,  # noqa: E731
                             "detail": {"kind": "content_mismatch", "paths": ["/data"]}}
        report = lambda *names: (1 if names else 0, json.dumps(  # noqa: E731
            {"checked_gvrs": 40, "checked_source_objects": 900, "checked_target_objects": 900,
             "diffs": [diff(n) for n in names]}))
        self.w.verify_results = [report("a", "b"), report("b", "c")]
        rc, rec = self.sample("--verify-drift")
        self.assertEqual(rec["drift"]["persistent_objects"], 1)
        self.assertEqual(rec["drift"]["transient_objects"], 1)
        self.assertIn("persistent_drift", self.slos(rec))
        self.assertEqual(self.w.slept, [60.0])
        verify_calls = [c for c in self.w.calls if c[0] == self.bin and c[1:2] == ["verify"]]
        self.assertEqual(len(verify_calls), 2)
        self.assertEqual(rust_parse_args(verify_calls[0][1:])["mode"], "verify")
        self.assertIn("--json", verify_calls[0])
        # transient-only drift is lag, not a violation
        self.w.verify_results = [report("x"), report("y")]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(4))
        self.assertEqual(rec["drift"]["persistent_objects"], 0)
        self.assertNotIn("persistent_drift", self.slos(rec))
        # cadence: a recent verify suppresses the next one
        rc, rec = self.sample("--verify-drift", **self.progress(5))
        self.assertIsNone(rec["drift"])
        self.assertEqual(self.w.verify_results, [])

    def test_verify_failure_is_violation(self) -> None:
        self.w.verify_results = [(2, "")]
        rc, rec = self.sample("--verify-drift")
        self.assertIn("drift_verify", self.slos(rec))
        self.w.verify_results = [(0, json.dumps({"diffs": [{"gvr": "v1/x"}]}))]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(3))
        self.assertIn("drift_verify", self.slos(rec), "exit 0 with diffs is incoherent")

    def test_clock_regression(self) -> None:
        self.sample()
        rc, rec = self.sample(advance=-10, **self.progress(3))
        self.assertIn("clock_regression", self.slos(rec))

    def test_torn_ledger_tail_is_repaired_on_append(self) -> None:
        self.sample()
        with open(self.ledger, "ab") as fh:
            fh.write(b'{"schema": "rk-shadow-soak.ledger/v1", "ts": 1')
        self.assertTrue(ss.read_ledger(self.ledger).torn_tail)
        self.sample(**self.progress(3))
        ledger = ss.read_ledger(self.ledger)
        self.assertFalse(ledger.torn_tail)
        self.assertEqual(len(ledger.records), 2)
        self.assertEqual(ledger.malformed_lines, 1)


# ---------------------------------------------------------------------------
# soak-report
# ---------------------------------------------------------------------------


def synth_record(ts: float, healthy: bool = True, errors: float = 3, rss: int = 200 * ss.MIB,
                 drift: Optional[int] = None, restart: bool = False, slo: str = "unhealthy_watchers") -> dict[str, Any]:
    return {
        "schema": ss.LEDGER_SCHEMA, "ts": ts, "time": ss.iso(ts), "healthy": healthy,
        "violations": [] if healthy else [{"slo": slo, "detail": "x"}],
        "mirror": {"readyz_status": 200 if healthy else 503,
                   "metrics": {"rk_shadow_mirror_errors_total": errors, "rk_shadow_mirror_pending_gvrs": 0,
                               "rk_shadow_mirror_held_objects": 0,
                               "rk_shadow_mirror_unhealthy_watchers": 0 if healthy else 2}},
        "process": {"rss_bytes": rss, "open_fds": 40},
        "storage": {"wal_bytes": 4096},
        "target": {},
        "drift": {"checked": True, "persistent_objects": 0, "transient_objects": drift} if drift is not None else None,
        "derived": {"restart_detected": restart, "watch_stall_secs": 0.0},
    }


class SoakReportTests(Base):
    STEP = 600.0
    T0 = 1_790_000_000.0

    def write(self, recs: list[dict[str, Any]], extra: bytes = b"") -> None:
        with open(self.ledger, "wb") as fh:
            for r in recs:
                fh.write((json.dumps(r) + "\n").encode())
            fh.write(extra)

    def series(self, days: float, start: float = T0, **kw: Any) -> list[dict[str, Any]]:
        n = int(days * 86400 / self.STEP) + 1
        return [synth_record(start + i * self.STEP, drift=(1 if i % 6 == 0 else None), **kw) for i in range(n)]

    def report(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["soak-report", "--state-dir", self.state, *extra])
        return rc, json.loads(out)

    def test_thirty_day_pass(self) -> None:
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["current_healthy_streak_secs"], 30 * 86400)
        self.assertEqual(rep["uptime_pct"], 100.0)
        self.assertEqual(rep["soak_progress_pct"], 100.0)
        self.assertTrue(rep["drift"]["cadence_ok"])
        self.assertEqual(rep["drift"]["max_transient_objects"], 1)

    def test_in_progress_before_thirty_days(self) -> None:
        recs = self.series(10.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 1
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (3, "IN_PROGRESS"))
        self.assertAlmostEqual(rep["soak_progress_pct"], 100 / 3, places=3)

    def test_unhealthy_snapshot_resets_streak_and_uptime(self) -> None:
        recs = self.series(31.0)
        bad = 2 * 86400 // int(self.STEP)
        recs[bad] = synth_record(recs[bad]["ts"], healthy=False)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["current_healthy_streak_secs"], recs[-1]["ts"] - recs[bad + 1]["ts"])
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - self.STEP)
        self.assertEqual(rep["violation_counts"], {"unhealthy_watchers": 1})
        self.assertEqual(rep["lag"]["max_unhealthy_watchers"], 2)

    def test_monitoring_gap_breaks_streak(self) -> None:
        recs = self.series(20.0) + self.series(15.0, start=self.T0 + 20 * 86400 + 3600)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["monitoring_gaps"], 1)
        self.assertEqual(rep["unknown_gap_secs"], 3600)
        self.assertEqual(rep["current_healthy_streak_secs"], 15 * 86400)
        self.assertEqual(rep["longest_healthy_streak_secs"], 20 * 86400)
        self.assertLess(rep["uptime_pct"], 100.0)

    def test_latest_unhealthy_fails(self) -> None:
        recs = self.series(31.0)
        recs[-1] = synth_record(recs[-1]["ts"], healthy=False, slo="persistent_drift")
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("persistent_drift", rep["reasons"][0])

    def test_stale_ledger_fails_unless_allowed(self) -> None:
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 7200
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        rc, rep = self.report("--allow-stale")
        self.assertEqual(rep["verdict"], "PASS")

    def test_error_delta_is_reset_aware_and_restarts_counted(self) -> None:
        recs = [synth_record(self.T0 + i * 300, errors=e) for i, e in enumerate([3, 5, 9, 1, 4])]
        recs[3]["derived"]["restart_detected"] = True
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        _, rep = self.report()
        self.assertEqual(rep["errors"]["errors_total_delta"], 2 + 4 + 1 + 3)
        self.assertEqual(rep["errors"]["restarts"], 1)

    def test_malformed_middle_line_fails_torn_tail_tolerated(self) -> None:
        recs = self.series(30.0)
        self.write(recs, extra=b'{"schema":"rk-shadow-soak.ledger/v1","ts":')
        self.w.now = recs[-1]["ts"]
        _, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS")
        self.assertTrue(rep["torn_tail"])
        with open(self.ledger, "wb") as fh:
            for i, r in enumerate(recs):
                fh.write((json.dumps(r) + "\n").encode())
                if i == 5:
                    fh.write(b"garbage\n")
        _, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(rep["malformed_lines"], 1)

    def test_drift_cadence_required_for_pass(self) -> None:
        recs = [synth_record(self.T0 + i * self.STEP) for i in range(int(30 * 86400 / self.STEP) + 1)]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertFalse(rep["drift"]["cadence_ok"])
        rc, rep = self.report("--slo", "drift_verify_max_interval_secs=0")
        self.assertEqual(rep["verdict"], "PASS")

    def test_empty_or_missing_ledger(self) -> None:
        rc, _, _ = self.run_main(["soak-report", "--state-dir", self.state])
        self.assertEqual(rc, 1)
        self.write([])
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))

    def test_report_out_written(self) -> None:
        recs = self.series(1.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        out = os.path.join(self.tmp, "report.json")
        self.report("--report-out", out)
        self.assertEqual(json.loads(read(out))["schema"], ss.REPORT_SCHEMA)


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


class RollbackTests(Base):
    def rollback(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state,
                                    "--target-wal-dir", self.wal, *extra])
        return rc, json.loads(out)

    def setUp(self) -> None:
        super().setUp()
        with open(self.ledger, "w") as fh:
            fh.write(json.dumps(synth_record(1.0)) + "\n")

    def assert_source_untouched(self) -> None:
        for call in self.w.calls:
            joined = " ".join(call)
            self.assertNotIn(self.src_kc, joined)
            self.assertNotIn("src.cluster.invalid", joined)
        self.assert_never_mutates_clusters()

    def test_safe_rollback(self) -> None:
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 0, json.dumps(rep["steps"], indent=1))
        for name in ("systemctl_stop", "unit_inactive", "no_mirror_writer_processes", "status_port_closed",
                     "target_quiescent", "ledger_preserved", "wal_snapshot"):
            self.assertTrue(steps[name]["ok"], name)
        fdir = rep["forensics_dir"]
        self.assertTrue(fdir.startswith(os.path.join(self.state, "forensics", "rollback-")))
        for f in ("soak-ledger.jsonl", "pre-stop-metrics.prom", "pre-stop-readyz.txt", "journal.txt",
                  "target-wal/seg-000001", "rollback-report.json"):
            self.assertTrue(os.path.isfile(os.path.join(fdir, f)), f)
        self.assertEqual(rep["manifest"]["target-wal/seg-000001"]["bytes"], 4096)
        self.assertEqual(read(os.path.join(fdir, "soak-ledger.jsonl")), read(self.ledger))
        self.assertEqual(self.w.slept, [20.0])
        stop = [c for c in self.w.calls if c[0] == "systemctl" and "stop" in c]
        self.assertEqual(stop, [["systemctl", "stop", "rk-shadow-mirror.service"]])
        self.assert_source_untouched()

    def test_rollback_never_accepts_source_kubeconfig(self) -> None:
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            ss.build_parser().parse_args(["rollback", "--source-kubeconfig", self.src_kc])
        cfg = self._file("cfg.json", json.dumps({"source_kubeconfig": self.src_kc, "target_kubeconfig": self.tgt_kc,
                                                 "state_dir": self.state}))
        ns = ss.parse_args(["rollback", "--config", cfg])
        self.assertFalse(hasattr(ns, "source_kubeconfig"))
        rc, _ = self.rollback("--config", cfg)
        self.assertEqual(rc, 0)
        self.assert_source_untouched()

    def test_fails_when_mutating_mirror_process_survives(self) -> None:
        self.w.set_proc(5151, rss_kib=1, fds=1, argv=["/usr/local/bin/rk-shadow-mirror", "--once",
                                                      "--source-kubeconfig", "a", "--target-kubeconfig", "b"])
        self.w.set_proc(5152, rss_kib=1, fds=1, argv=["/usr/local/bin/rk-shadow-mirror", "verify", "--json"])
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["no_mirror_writer_processes"]["ok"])
        self.assertIn("5151", steps["no_mirror_writer_processes"]["detail"])
        self.assertNotIn("5152", steps["no_mirror_writer_processes"]["detail"])
        self.assertTrue(os.path.isfile(os.path.join(rep["forensics_dir"], "soak-ledger.jsonl")),
                        "forensics are preserved even on failure")

    def test_fails_when_target_still_written(self) -> None:
        self.tgt.bump_on_list = True
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["target_quiescent"]["ok"])

    def test_fails_when_unit_does_not_stop_or_port_open(self) -> None:
        orig = self.w.run

        def stubborn(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["systemctl"] and "stop" in argv:
                self.w.calls.append(argv)
                return 1, "", "Job failed"
            return orig(argv, timeout)

        self.w.run = stubborn  # type: ignore[method-assign]
        self.w.tcp_open_result = True
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["systemctl_stop"]["ok"])
        self.assertFalse(steps["unit_inactive"]["ok"])
        self.assertFalse(steps["status_port_closed"]["ok"])

    def test_dry_run_changes_nothing(self) -> None:
        rc, rep = self.rollback("--dry-run", "--disable", "--systemd-scope", "user")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["dry_run"])
        self.assertEqual(self.w.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.state, "forensics")))
        self.assertIn("systemctl --user disable rk-shadow-mirror.service", rep["plan"])

    def test_never_overwrites_bundle_and_checks_space(self) -> None:
        rc, rep = self.rollback()
        self.assertEqual(rc, 0)
        self.w.unit.update({"ActiveState": "active", "MainPID": "4242"})
        rc, _, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state])
        self.assertEqual(rc, 1, "same timestamp must not reuse the bundle")
        self.assertIn("refusing to overwrite", err)
        self.w.now += 1
        self.w.free = 100
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["wal_snapshot"]["ok"])


# ---------------------------------------------------------------------------
# config, SLO parsing, optimize-mode safety
# ---------------------------------------------------------------------------


class ConfigAndOptimizeTests(Base):
    def test_config_keys_flags_override_and_typos_refused(self) -> None:
        cfg = self._file("c.json", json.dumps({"source_kubeconfig": self.src_kc, "target_kubeconfig": self.tgt_kc,
                                               "mirror_bin": self.bin, "max_concurrency": 4,
                                               "exclude_gvr": ["v1/secrets"], "_comment": "x",
                                               "slo": {"max_errors_per_hour": 5}}))
        ns = ss.parse_args(["render-unit", "--config", cfg, "--max-concurrency", "6"])
        self.assertEqual(ns.max_concurrency, 6)
        self.assertEqual(ns.exclude_gvr, ["v1/secrets"])
        self.assertEqual(ns.slo_config, {"max_errors_per_hour": 5})
        bad = self._file("bad.json", json.dumps({"source_kubeconfg": "x"}))
        rc, _, err = self.run_main(["render-unit", "--config", bad])
        self.assertEqual(rc, 2)
        self.assertIn("source_kubeconfg", err)

    def test_slo_validation(self) -> None:
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, {"nope": 1})
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, None, ["max_rss_bytes=-1"])
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, None, ["require_rss_probe=1"])
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, ["max_errors_per_hour=2.5"])["max_errors_per_hour"], 2.5)

    def test_template_is_valid_config(self) -> None:
        ns = ss.parse_args(["check-health", "--config", os.path.join(HERE, "soak-config.template.json")])
        self.assertIn(ss.PLACEHOLDER_MARK, ns.source_kubeconfig)
        ss.merge_slo(ss.DEFAULT_SLO, ns.slo_config)

    def test_no_assert_statements_in_harness(self) -> None:
        tree = ast.parse(read(os.path.join(HERE, "shadow_soak.py")))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(asserts, [], "safety checks must survive python -O")

    def test_refusals_hold_under_python_optimize(self) -> None:
        env = dict(os.environ, PYTHONOPTIMIZE="2")
        base = [sys.executable, os.path.join(HERE, "shadow_soak.py"), "render-unit", "--source-kubeconfig",
                self.src_kc, "--target-kubeconfig", self.tgt_kc, "--mirror-bin", self.bin]
        root = subprocess.run(base + ["--run-as-user", "root"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(root.returncode, 2, root.stderr)
        public = subprocess.run(base + ["--status-addr", "0.0.0.0:1"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(public.returncode, 2, public.stderr)
        same = subprocess.run(base[:4] + [self.src_kc, "--target-kubeconfig", self.src_kc, "--mirror-bin", self.bin],
                              capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(same.returncode, 2, same.stderr)
        ok = subprocess.run(base, capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        code = ("import sys; sys.path.insert(0, %r); import shadow_soak as s\n"
                "try:\n s.ReadOnlyKubectl.check_allowed(['delete','ns','x'])\nexcept s.SoakError:\n sys.exit(7)\n"
                "sys.exit(0)") % HERE
        guard = subprocess.run([sys.executable, "-c", code], env=env, timeout=60)
        self.assertEqual(guard.returncode, 7)

    def test_reports_optimize_mode(self) -> None:
        sys.stderr.write(f"[sys.flags.optimize={sys.flags.optimize}] ")


if __name__ == "__main__":
    unittest.main()
